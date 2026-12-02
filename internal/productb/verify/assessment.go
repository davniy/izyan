package verify

// This file implements the triage-owned ClaimVerifier with the existing
// claim-shape, capability and observation machinery. It answers one narrow
// typed assertion at a time and never treats the compiled graph decision as a
// triage answer:
//
//   - CONFIRMED: the admitted evidence establishes the requested polarity;
//   - CONTRADICTED: matching evidence establishes the opposite polarity (a
//     concrete contradiction);
//   - UNVERIFIED: evidence or capability cannot establish the assertion —
//     including an empty partial search, which is context, never absence;
//   - INVALID: the assertion or its evidence binding is malformed, foreign or
//     carries a quotation that does not occur in the captured bytes.
//
// Assertion and evidence ids are role/session-local. Every result carries the
// complete assertion content plus a VerificationOwner, so reports for two
// roles are never merged, and a report about another assessment, session,
// snapshot or build is a foreign artifact.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/productb/claimshape"
	triage "github.com/davniy/izyan/internal/productb/triage"
)

// AssessmentVerifier implements triage.ClaimVerifier and
// triage.ClaimCheckRegistry. Advisory supplies the deterministic advisory
// context for applicability assertions; Caller/Budget enable live
// re-derivation through the same PlanQueries/ExecuteLive path. Offline mode
// uses only frozen assessments, recorded observations and captured source
// spans.
type AssessmentVerifier struct {
	Offline  bool
	Advisory claimshape.AdvisoryFacts
	Caller   ToolCaller
	Budget   LiveBudget
	// Sink persists live observations so a witness cited in the report can be
	// replayed. It is required whenever Caller is set and unused in offline
	// mode.
	Sink triage.ClaimObservationSink
}

var (
	_ triage.ClaimVerifier      = AssessmentVerifier{}
	_ triage.ClaimCheckRegistry = AssessmentVerifier{}
)

// claimCheckParameterSchema is the parameter vocabulary a predicate accepts.
// Parameters are part of the proposition: a count-based interpretation that
// ignores field/value/guard/origin would confirm a weaker claim than the one
// asserted, so each predicate names its own keys.
type claimCheckParameterSchema struct {
	allowed map[string]bool
}

func parameterSet(keys ...string) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, key := range keys {
		out[key] = true
	}
	return out
}

var claimCheckScopeOnly = claimCheckParameterSchema{allowed: parameterSet("scope")}

var claimCheckParameterSchemas = map[claimshape.Shape]claimCheckParameterSchema{
	claimshape.ShapeConfigurationPredicate:  {allowed: parameterSet("field", "value", "class", "scope")},
	claimshape.ShapeControlPresent:          {allowed: parameterSet("guard", "scope")},
	claimshape.ShapeControlAbsent:           {allowed: parameterSet("guard", "scope")},
	claimshape.ShapeInputOrigin:             {allowed: parameterSet("origin", "class", "surface", "scope")},
	claimshape.ShapeInputAttackerControlled: {allowed: parameterSet("origin", "class", "surface", "scope")},
	claimshape.ShapeEnvironmentBuildGate:    {allowed: parameterSet("goos", "goarch", "build_tags", "scope")},
	claimshape.ShapeApplicabilityVersionInRange: {
		allowed: parameterSet("module", "resolved_version", "version_basis", "advisory_digest", "scope"),
	},
	claimshape.ShapePerimeterExposure: {allowed: parameterSet("surface", "scope")},
	claimshape.ShapeBuildPackageInImportClosure: {
		allowed: parameterSet("entrypoint", "module_root", "recipe_ref", "recipe_sha256", "recipe_build_id", "scope_hash", "root_import_path", "scope"),
	},
}

func claimCheckParametersFor(shape claimshape.Shape) claimCheckParameterSchema {
	if schema, ok := claimCheckParameterSchemas[shape]; ok {
		return schema
	}
	return claimCheckScopeOnly
}

// ValidateClaimCheck applies the registry-owned predicate and parameter
// schema. It validates the request shape, not whether current evidence can
// establish it: an implementable predicate with no observations is
// UNVERIFIED, not malformed.
func (v AssessmentVerifier) ValidateClaimCheck(predicate string, subject triage.ClaimCheckSubject, parameters map[string]string) error {
	shape, err := claimCheckShape(predicate)
	if err != nil {
		return err
	}
	kind := claimshape.SubjectKind(strings.TrimSpace(subject.Kind))
	if !claimCheckSubjectKind(kind) {
		return fmt.Errorf("predicate %q does not accept subject kind %q", predicate, subject.Kind)
	}
	switch shape {
	case claimshape.ShapeControlPresent, claimshape.ShapeControlAbsent,
		claimshape.ShapeInputOrigin, claimshape.ShapeInputAttackerControlled:
		if kind != claimshape.SubjectCallSite {
			return fmt.Errorf("predicate %q requires a call_site subject", predicate)
		}
		file, line := siteParts(strings.TrimSpace(subject.Name))
		if strings.TrimSpace(file) == "" || line < 1 {
			return fmt.Errorf("predicate %q requires a call_site subject named file.go:LINE", predicate)
		}
	case claimshape.ShapeBuildPackageInImportClosure:
		if kind != claimshape.SubjectPackage {
			return fmt.Errorf("predicate %q requires a package subject", predicate)
		}
		if err := validatePackageImportSubject(subject.Name); err != nil {
			return fmt.Errorf("predicate %q: %w", predicate, err)
		}
		for _, key := range []string{"entrypoint", "module_root", "recipe_ref", "recipe_sha256", "recipe_build_id", "scope_hash"} {
			if strings.TrimSpace(parameters[key]) == "" {
				return fmt.Errorf("predicate %q requires parameter %q bound to the pinned release scope", predicate, key)
			}
		}
		if err := affected.ValidateReleaseEntrypoint(parameters["entrypoint"]); err != nil {
			return fmt.Errorf("predicate %q entrypoint: %w", predicate, err)
		}
	}
	schema := claimCheckParametersFor(shape)
	for key := range parameters {
		if !schema.allowed[key] {
			return fmt.Errorf("predicate %q has unsupported parameter %q", predicate, key)
		}
	}
	return nil
}

// parameterVerdict is the semantic result of checking a typed assertion's
// non-scope parameters against its admitted evidence. It is deliberately
// separate from the generic count-based capability outcome: a configuration
// field with the opposite value, or a guard/flow with no matching identity,
// must never inherit a CONFIRMED answer from an unrelated count.
type parameterVerdict int

const (
	parameterNotApplicable parameterVerdict = iota
	parameterUnknown
	// parameterEstablished means the parameters match the admitted evidence,
	// but the generic shape evaluation still owns the predicate's truth (a
	// matching build context does not by itself prove a build gate exists).
	parameterEstablished
	parameterHolds
	parameterDisproves
)

// semanticParameters removes scope, which selects the proposition's context
// rather than one of its values.
func semanticParameters(parameters map[string]string) map[string]string {
	out := make(map[string]string, len(parameters))
	for key, value := range parameters {
		if key == "scope" {
			continue
		}
		out[key] = strings.TrimSpace(value)
	}
	return out
}

// parameterVerdictFor evaluates only the parameters the predicate actually
// propagates. observations must already be restricted to the witness records
// admitted for this assertion; using every role-local observation would let
// unrelated evidence establish a weaker proposition.
func parameterVerdictFor(assertion triage.ClaimCheckAssertion, observations []triage.RecordedObservation) parameterVerdict {
	params := semanticParameters(assertion.Parameters)
	if len(params) == 0 {
		return parameterNotApplicable
	}
	if len(observations) == 0 {
		return parameterUnknown
	}
	shape, err := claimCheckShape(assertion.Predicate)
	if err != nil {
		return parameterUnknown
	}
	switch shape {
	case claimshape.ShapeConfigurationPredicate:
		return configurationParameterVerdict(params, observations)
	case claimshape.ShapeControlPresent, claimshape.ShapeControlAbsent:
		return controlParameterVerdict(shape, params, observations)
	case claimshape.ShapeInputOrigin, claimshape.ShapeInputAttackerControlled:
		return inputParameterVerdict(shape, params, observations)
	case claimshape.ShapeEnvironmentBuildGate:
		return buildGateParameterVerdict(params, observations)
	case claimshape.ShapeBuildPackageInImportClosure:
		return packageImportClosureParameterVerdict(params, observations)
	case claimshape.ShapeApplicabilityVersionInRange:
		return versionParameterVerdict(params, observations)
	case claimshape.ShapePerimeterExposure:
		return perimeterParameterVerdict(params, observations)
	}
	// A predicate with semantic parameters but no matching rule cannot prove
	// the stricter proposition. The generic outcome may still be retained only
	// when the assertion is parameterless.
	return parameterUnknown
}

func configurationParameterVerdict(params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	field := params["field"]
	if field == "" {
		return parameterUnknown
	}
	want, hasValue := params["value"]
	class := params["class"]
	sawMatch, sawOpposite := false, false
	for i := range observations {
		data, _ := payloadEnvelope(&observations[i])
		for _, raw := range listOf(data, "assignments") {
			assignment, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if got := strOf(assignment, "field", "name", "path"); got != field {
				continue
			}
			if class != "" && !strings.EqualFold(strOf(assignment, "class", "kind", "category"), class) {
				continue
			}
			if !hasValue {
				sawMatch = true
				continue
			}
			got := scalarString(assignment["value"])
			if got == "" {
				continue
			}
			if got == want {
				sawMatch = true
			} else {
				sawOpposite = true
			}
		}
	}
	switch {
	case sawMatch && sawOpposite:
		return parameterUnknown // the witness contradicts itself
	case sawMatch:
		return parameterHolds
	case sawOpposite:
		return parameterDisproves
	default:
		return parameterUnknown
	}
}

func controlParameterVerdict(shape claimshape.Shape, params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	guard := params["guard"]
	if guard == "" {
		return parameterUnknown
	}
	for i := range observations {
		data, top := payloadEnvelope(&observations[i])
		gotGuard := strOf(data, "guard", "guard_name", "control", "name")
		if gotGuard == "" {
			if sd := scopeDetailsMap(top); sd != nil {
				gotGuard = strOf(sd, "guard", "control", "subject")
			}
		}
		if gotGuard == "" || !strings.EqualFold(gotGuard, guard) {
			continue
		}
		gated, gatedOK := boolOf(data, "gated")
		dead, deadOK := boolOf(data, "dead_code")
		if !gatedOK && !deadOK {
			continue
		}
		present := gated || dead
		holds := present
		if shape == claimshape.ShapeControlAbsent {
			holds = !present
		}
		if holds {
			return parameterHolds
		}
		return parameterDisproves
	}
	return parameterUnknown
}

func inputParameterVerdict(shape claimshape.Shape, params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	origin := params["origin"]
	if origin == "" {
		return parameterUnknown
	}
	for i := range observations {
		data, _ := payloadEnvelope(&observations[i])
		if shape == claimshape.ShapeInputAttackerControlled {
			attacker, ok := boolOf(data, "attacker_controlled")
			if !ok || !attacker {
				continue
			}
		}
		origins := listOf(data, "origins")
		if len(origins) == 0 {
			for _, raw := range listOf(data, "data_flows") {
				if flow, ok := raw.(map[string]any); ok {
					if got := strOf(flow, "origin"); got != "" {
						origins = append(origins, got)
					}
				}
			}
		}
		matched := false
		for _, raw := range origins {
			if strings.EqualFold(scalarString(raw), origin) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if class := params["class"]; class != "" &&
			!strings.EqualFold(strOf(data, "origin_class", "class"), class) {
			continue
		}
		if surface := params["surface"]; surface != "" &&
			!strings.EqualFold(strOf(data, "surface", "perimeter_surface"), surface) {
			continue
		}
		return parameterHolds
	}
	return parameterUnknown
}

func buildGateParameterVerdict(params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	if params["goos"] == "" && params["goarch"] == "" && params["build_tags"] == "" {
		return parameterUnknown
	}
	for i := range observations {
		data, top := payloadEnvelope(&observations[i])
		build := mapOf(data, "build_context")
		if build == nil {
			if sd := scopeDetailsMap(top); sd != nil {
				build = mapOf(sd, "build_context")
			}
		}
		if build == nil {
			continue
		}
		if goos := params["goos"]; goos != "" && !strings.EqualFold(strOf(build, "goos"), goos) {
			continue
		}
		if goarch := params["goarch"]; goarch != "" && !strings.EqualFold(strOf(build, "goarch"), goarch) {
			continue
		}
		if tags := params["build_tags"]; tags != "" && !buildTagsMatch(build["build_tags"], tags) {
			continue
		}
		return parameterEstablished
	}
	return parameterUnknown
}

func buildTagsMatch(raw any, want string) bool {
	var got []string
	switch value := raw.(type) {
	case []any:
		for _, item := range value {
			if tag := strings.TrimSpace(scalarString(item)); tag != "" {
				got = append(got, tag)
			}
		}
	case []string:
		got = append(got, value...)
	case string:
		got = strings.Split(value, ",")
	}
	wantTags := strings.Split(want, ",")
	if len(got) != len(wantTags) {
		return false
	}
	counts := make(map[string]int, len(got))
	for _, tag := range got {
		counts[strings.TrimSpace(tag)]++
	}
	for _, tag := range wantTags {
		tag = strings.TrimSpace(tag)
		if counts[tag] == 0 {
			return false
		}
		counts[tag]--
	}
	return true
}

func versionParameterVerdict(params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	module := params["module"]
	version := params["resolved_version"]
	if module == "" && version == "" {
		return parameterUnknown
	}
	for i := range observations {
		data, _ := payloadEnvelope(&observations[i])
		gotModule := strOf(data, "module", "module_path", "path", "effective_path")
		if module != "" && !strings.EqualFold(gotModule, module) {
			if gotModule != "" {
				continue
			}
			// Enumerated module lists carry the path per entry.
			found := false
			for _, raw := range listOf(data, "modules") {
				entry, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if strings.EqualFold(strOf(entry, "effective_path", "path"), module) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if version == "" {
			if present, ok := boolOf(data, "present"); ok && !present {
				continue
			}
			return parameterEstablished
		}
		gotVersion := strOf(data, "resolved_version", "observed_version", "version", "effective_version", "selected_version")
		if gotVersion == "" {
			for _, raw := range listOf(data, "modules") {
				entry, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				entryModule := strOf(entry, "effective_path", "path")
				if module != "" && !strings.EqualFold(entryModule, module) {
					continue
				}
				if got := strOf(entry, "resolved_version", "version"); got != "" {
					gotVersion = got
					break
				}
			}
		}
		if gotVersion == "" || !strings.EqualFold(gotVersion, version) {
			continue
		}
		return parameterEstablished
	}
	return parameterUnknown
}

func perimeterParameterVerdict(params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	surface := params["surface"]
	if surface == "" {
		return parameterUnknown
	}
	for i := range observations {
		data, top := payloadEnvelope(&observations[i])
		got := strOf(data, "surface", "perimeter_surface")
		if got == "" {
			if sd := scopeDetailsMap(top); sd != nil {
				got = strOf(sd, "surface", "perimeter_surface")
			}
		}
		if strings.EqualFold(got, surface) {
			return parameterEstablished
		}
	}
	return parameterUnknown
}

// scalarString renders a JSON scalar for identity comparison.
func scalarString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return fmt.Sprintf("%g", typed)
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

// claimCheckShape resolves a registered predicate string to its canonical
// shape. Derived graph predicates are not narrow checkable propositions and
// are rejected here.
func claimCheckShape(predicate string) (claimshape.Shape, error) {
	shape := claimshape.Shape(strings.TrimSpace(predicate))
	if shape == claimshape.ShapeUnsupported || claimshape.ShapePredicate(shape) == "" {
		return "", fmt.Errorf("unsupported claim-check predicate %q", predicate)
	}
	if strings.HasPrefix(string(shape), "derived.") {
		return "", fmt.Errorf("claim-check predicate %q is a graph derivation, not a narrow check", predicate)
	}
	return shape, nil
}

// claimCheckSubjectKind reports whether the wire kind is a canonical subject
// kind the claim model can evaluate.
func claimCheckSubjectKind(kind claimshape.SubjectKind) bool {
	switch kind {
	case claimshape.SubjectModule, claimshape.SubjectPackage, claimshape.SubjectSymbol,
		claimshape.SubjectPattern, claimshape.SubjectPath, claimshape.SubjectCallSite,
		claimshape.SubjectAdvisory, claimshape.SubjectSnapshot, claimshape.SubjectModuleGraph,
		claimshape.SubjectManifest, claimshape.SubjectComponent, claimshape.SubjectBuildContext,
		claimshape.SubjectClaimSet:
		return true
	}
	return false
}

// VerifyClaims answers every declared assertion of both role assessments. A
// malformed request is an error; a malformed or unverifiable assertion is an
// INVALID/UNVERIFIED result, because one bad request must not erase the
// remaining owner-qualified answers.
func (v AssessmentVerifier) VerifyClaims(ctx context.Context, req triage.ClaimVerificationRequest) (triage.VerificationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return triage.VerificationReport{}, err
	}
	if err := validateClaimVerificationRequest(req); err != nil {
		return triage.VerificationReport{}, err
	}
	if v.Offline && v.Caller != nil {
		return triage.VerificationReport{}, fmt.Errorf("offline assessment verification cannot use a live tool caller")
	}
	if !v.Offline && v.Caller != nil && v.Sink == nil {
		return triage.VerificationReport{}, fmt.Errorf("live assessment verification requires a ClaimObservationSink so live witnesses are persisted")
	}
	if !v.Offline && v.Budget.MaxCalls <= 0 {
		v.Budget = LiveBudget{MaxCalls: DefaultLiveBudget}
	}

	roles := []triage.ClaimVerificationRole{req.Investigator}
	if req.BlindReviewer != nil {
		roles = append(roles, *req.BlindReviewer)
	}
	var checks []triage.ClaimCheckResult
	var contradictions []triage.VerificationContradiction
	for _, role := range roles {
		owner := triage.VerificationOwner{
			Role:           role.Role,
			AssessmentHash: triage.CanonicalAgentAssessmentHash(role.Assessment),
			SessionID:      role.SessionID,
		}
		if err := owner.Validate(); err != nil {
			return triage.VerificationReport{}, err
		}
		roleChecks, roleContradictions, err := v.verifyRole(ctx, req, role, owner)
		if err != nil {
			return triage.VerificationReport{}, err
		}
		checks = append(checks, roleChecks...)
		contradictions = append(contradictions, roleContradictions...)
	}
	contradictions = append(contradictions, crossSessionContradictions(checks, req)...)
	sort.Slice(checks, func(i, j int) bool {
		if checks[i].Owner.Role != checks[j].Owner.Role {
			return checks[i].Owner.Role < checks[j].Owner.Role
		}
		if checks[i].Owner.SessionID != checks[j].Owner.SessionID {
			return checks[i].Owner.SessionID < checks[j].Owner.SessionID
		}
		return checks[i].Assertion.ID < checks[j].Assertion.ID
	})
	sort.Slice(contradictions, func(i, j int) bool {
		left, right := "", ""
		if contradictions[i].Owner != nil {
			left = verificationOwnerKey(*contradictions[i].Owner)
		}
		if contradictions[j].Owner != nil {
			right = verificationOwnerKey(*contradictions[j].Owner)
		}
		if left != right {
			return left < right
		}
		return contradictions[i].ID < contradictions[j].ID
	})
	return triage.NewVerificationReport(req.FindingID, req.SnapshotHash, req.BuildContext, checks, contradictions), nil
}

// validateClaimVerificationRequest checks the request's frozen identity and
// session separation. It does not decide assertion outcomes.
func validateClaimVerificationRequest(req triage.ClaimVerificationRequest) error {
	if strings.TrimSpace(req.FindingID) == "" {
		return fmt.Errorf("claim verification finding_id is required")
	}
	if strings.TrimSpace(req.SnapshotHash) == "" {
		return fmt.Errorf("claim verification snapshot_hash is required")
	}
	if strings.TrimSpace(req.BuildContext) == "" {
		return fmt.Errorf("claim verification build_context is required")
	}
	if req.Snapshot.ContentHash != "" && req.Snapshot.ContentHash != req.SnapshotHash {
		return fmt.Errorf("claim verification snapshot manifest content hash %q does not match the pinned snapshot %q", req.Snapshot.ContentHash, req.SnapshotHash)
	}
	if req.Snapshot.FindingID != "" && req.Snapshot.FindingID != req.FindingID {
		return fmt.Errorf("claim verification snapshot manifest finding %q does not match %q", req.Snapshot.FindingID, req.FindingID)
	}
	if req.Investigator.Role != triage.VerificationRoleInvestigator {
		return fmt.Errorf("investigator role is %q, want %s", req.Investigator.Role, triage.VerificationRoleInvestigator)
	}
	if req.BlindReviewer != nil && req.BlindReviewer.Role != triage.VerificationRoleBlindReviewer {
		return fmt.Errorf("blind reviewer role is %q, want %s", req.BlindReviewer.Role, triage.VerificationRoleBlindReviewer)
	}
	if strings.TrimSpace(req.Investigator.SessionID) == "" {
		return fmt.Errorf("investigator session_id is required")
	}
	if req.BlindReviewer != nil && strings.TrimSpace(req.BlindReviewer.SessionID) == "" {
		return fmt.Errorf("blind reviewer session_id is required")
	}
	if req.BlindReviewer != nil && req.Investigator.SessionID == req.BlindReviewer.SessionID {
		return fmt.Errorf("investigator and blind reviewer must use distinct sessions")
	}
	check := func(name string, role triage.ClaimVerificationRole) error {
		if role.Assessment.SchemaVersion != triage.AssessmentV4SchemaVersion {
			return fmt.Errorf("%s assessment schema_version %q is not %s", name, role.Assessment.SchemaVersion, triage.AssessmentV4SchemaVersion)
		}
		if role.Assessment.FindingID != req.FindingID {
			return fmt.Errorf("%s assessment finding_id %q does not match the pinned finding %q", name, role.Assessment.FindingID, req.FindingID)
		}
		return nil
	}
	if err := check("investigator", req.Investigator); err != nil {
		return err
	}
	if req.BlindReviewer != nil {
		if err := check("blind reviewer", *req.BlindReviewer); err != nil {
			return err
		}
	}
	return nil
}

// verifyRole answers the assertions of one role in its own namespace.
func (v AssessmentVerifier) verifyRole(ctx context.Context, req triage.ClaimVerificationRequest, role triage.ClaimVerificationRole, owner triage.VerificationOwner) ([]triage.ClaimCheckResult, []triage.VerificationContradiction, error) {
	evidenceByID := make(map[string]triage.EvidenceRef, len(role.Assessment.Evidence))
	for _, ev := range role.Assessment.Evidence {
		if _, dup := evidenceByID[ev.ID]; dup {
			return nil, nil, fmt.Errorf("role %s repeats local evidence id %q", role.Role, ev.ID)
		}
		evidenceByID[ev.ID] = ev
	}
	claims := make(map[string]bool, len(role.Assessment.Claims))
	for _, c := range role.Assessment.Claims {
		claims[c.ID] = true
	}
	assertionIDs := make(map[string]bool, len(role.Assessment.ClaimCheckAssertions))
	observations := roleLocalObservations(role, req)

	var checks []triage.ClaimCheckResult
	var contradictions []triage.VerificationContradiction
	for _, assertion := range role.Assessment.ClaimCheckAssertions {
		if assertionIDs[assertion.ID] {
			return nil, nil, fmt.Errorf("role %s repeats local claim_check_assertion id %q", role.Role, assertion.ID)
		}
		assertionIDs[assertion.ID] = true
		result, conflict, err := v.verifyAssertion(ctx, req, role, owner, assertion, evidenceByID, claims, observations)
		if err != nil {
			return nil, nil, err
		}
		checks = append(checks, result)
		if conflict {
			contradictions = append(contradictions, sameOwnerConflict(result))
		}
	}
	return checks, contradictions, nil
}

// roleLocalObservations keeps only observations bound to the request's
// snapshot/build/run context. Foreign records are never mixed into an
// evaluation group; a cited foreign record is rejected by verifyAssertion.
func roleLocalObservations(role triage.ClaimVerificationRole, req triage.ClaimVerificationRequest) []triage.RecordedObservation {
	out := make([]triage.RecordedObservation, 0, len(role.Observations))
	for _, obs := range role.Observations {
		if req.SnapshotHash != "" && obs.SnapshotHash != "" && obs.SnapshotHash != req.SnapshotHash {
			continue
		}
		if req.BuildContextHash != "" && obs.BuildContextHash != "" && obs.BuildContextHash != req.BuildContextHash {
			continue
		}
		if role.RunID != "" && obs.RunID != "" && obs.RunID != role.RunID {
			continue
		}
		if obs.Role != "" && obs.Role != role.Role {
			continue
		}
		if obs.SessionID != "" && obs.SessionID != role.SessionID {
			continue
		}
		out = append(out, obs)
	}
	return out
}

// verifyAssertion answers one narrow typed assertion. The boolean reports an
// in-context observation conflict that also belongs in the report's
// contradiction list.
func (v AssessmentVerifier) verifyAssertion(ctx context.Context, req triage.ClaimVerificationRequest, role triage.ClaimVerificationRole, owner triage.VerificationOwner, assertion triage.ClaimCheckAssertion, evidenceByID map[string]triage.EvidenceRef, claims map[string]bool, observations []triage.RecordedObservation) (triage.ClaimCheckResult, bool, error) {
	if err := assertion.ValidateShape(); err != nil {
		return invalidAssertion(owner, assertion, err.Error()), false, nil
	}
	if err := v.ValidateClaimCheck(assertion.Predicate, assertion.Subject, assertion.Parameters); err != nil {
		return invalidAssertion(owner, assertion, err.Error()), false, nil
	}
	if !claims[assertion.ClaimID] {
		return invalidAssertion(owner, assertion, fmt.Sprintf("assertion cites undeclared role-local claim %q", assertion.ClaimID)), false, nil
	}
	observations = observationsForAssertion(observations, assertion.ID)

	observedIDs, weakEvidence, invalidReason := v.bindAssertionEvidence(ctx, req, role, assertion, evidenceByID)
	if invalidReason != "" {
		return invalidAssertion(owner, assertion, invalidReason), false, nil
	}

	advisory := advisoryWithRequestDependency(v.Advisory, req.Dependency)
	if reason := applicabilityBindingReason(assertion, advisory); reason != "" {
		result := triage.ClaimCheckResult{
			Owner:        owner,
			Assertion:    assertion,
			Status:       triage.ClaimCheckUnverified,
			Reason:       reason,
			EvidenceRefs: append([]string(nil), assertion.EvidenceRefs...),
		}
		return result, false, nil
	}
	if reason := applicabilityBindingInvalid(assertion, advisory); reason != "" {
		return invalidAssertion(owner, assertion, reason), false, nil
	}
	if reason := applicabilityObservationReason(assertion, role, evidenceByID, advisory); reason != "" {
		return triage.ClaimCheckResult{
			Owner:        owner,
			Assertion:    assertion,
			Status:       triage.ClaimCheckUnverified,
			Reason:       reason,
			EvidenceRefs: append([]string(nil), assertion.EvidenceRefs...),
		}, false, nil
	}
	claim, err := assertionClaim(assertion, advisory)
	if err != nil {
		return invalidAssertion(owner, assertion, err.Error()), false, nil
	}
	claim.Scope.SnapshotHash = req.SnapshotHash
	claim.Scope.BuildContextHash = req.BuildContextHash
	claim.EvidenceRefs = uniqueStrings(append(append([]string(nil), assertion.EvidenceRefs...), observedIDs...))

	var liveWitnesses []string
	liveIDs := map[string]bool{}
	for _, observation := range observations {
		if observation.Role != "" || observation.SessionID != "" || observation.AssertionID != "" {
			liveIDs[observation.ID] = true
		}
	}
	if !v.Offline && v.Caller != nil && len(PlanQueries(claim)) > 0 {
		liveIn := Input{
			RunID:        role.RunID,
			FindingID:    req.FindingID,
			Claims:       []claimshape.CanonicalClaim{claim},
			Observations: observations,
			Advisory:     advisory,
			SnapshotHash: req.SnapshotHash,
		}
		live, err := ExecuteLive(ctx, liveIn, v.Caller, v.Budget)
		if err != nil {
			return triage.ClaimCheckResult{}, false, err
		}
		for i := range live {
			live[i].ID = roleQualifiedObservationID(role, assertion.ID, live[i].ID)
			live[i].Role = role.Role
			live[i].SessionID = role.SessionID
			live[i].AssertionID = assertion.ID
			liveIDs[live[i].ID] = true
		}
		if v.Sink != nil {
			for _, observation := range live {
				if err := v.Sink.RecordClaimObservation(observation); err != nil {
					return triage.ClaimCheckResult{}, false, fmt.Errorf("persist live observation %q: %w", observation.ID, err)
				}
			}
		}
		observations = append(observations, live...)
	}

	ev, witnesses := EvaluateClaimWithWitnesses(Input{
		RunID:            role.RunID,
		FindingID:        req.FindingID,
		Claims:           []claimshape.CanonicalClaim{claim},
		Observations:     observations,
		Advisory:         advisory,
		SnapshotHash:     req.SnapshotHash,
		AssumeArchiveRun: v.Offline,
	}, claim)
	for _, id := range witnesses {
		if liveIDs[id] {
			liveWitnesses = append(liveWitnesses, id)
		}
	}

	refs := uniqueStrings(append(append([]string(nil), claim.EvidenceRefs...), liveWitnesses...))
	result := triage.ClaimCheckResult{
		Owner:        owner,
		Assertion:    assertion,
		Status:       triage.ClaimCheckUnverified,
		Reason:       "evidence or capability cannot establish the typed assertion",
		EvidenceRefs: refs,
	}
	if ev.Reason != "" {
		result.Reason += ": " + ev.Reason
	}
	if len(weakEvidence) > 0 {
		result.Reason += "; " + strings.Join(weakEvidence, "; ")
	}

	switch ev.Outcome {
	case OutcomeTrue:
		result.Status = triage.ClaimCheckConfirmed
		result.Observed = assertion.Expected
		result.Reason = "typed assertion confirmed against role-local evidence"
		if ev.Reason != "" {
			result.Reason += ": " + ev.Reason
		}
	case OutcomeFalse:
		result.Status = triage.ClaimCheckContradicted
		result.Observed = oppositePolarity(assertion.Expected)
		result.Reason = "matching evidence establishes the opposite of the requested polarity"
		if ev.Reason != "" {
			result.Reason += ": " + ev.Reason
		}
	case OutcomeConflicting:
		result.Status = triage.ClaimCheckUnverified
		result.Observed = ""
		result.Reason = "matching observations conflict inside their provenance context; no single value is established"
		if len(refs) == 0 {
			return invalidAssertion(owner, assertion, "assertion conflict carries no evidence reference"), false, nil
		}
		return result, true, nil
	case OutcomeUnknown:
		// UNVERIFIED is the honest answer: an empty partial search or an
		// unsupported semantic check never becomes a veto by itself.
		if len(weakEvidence) == 0 && ev.Predicate == PredicateUnknown {
			result.Reason = "no admissible evidence establishes the typed assertion"
			if ev.Reason != "" {
				result.Reason += ": " + ev.Reason
			}
		}
	default:
		result.Status = triage.ClaimCheckUnverified
		result.Observed = ""
	}
	relevant := observationsByIDs(observations, witnesses)
	applyParameterVerdict(&result, assertion, parameterVerdictFor(assertion, relevant))
	return result, false, nil
}

// applyParameterVerdict degrades a generic count-based outcome when the typed
// parameters cannot be established, and aligns a decided outcome with the
// predicate's actual values. It never strengthens an UNVERIFIED result.
func applyParameterVerdict(result *triage.ClaimCheckResult, assertion triage.ClaimCheckAssertion, verdict parameterVerdict) {
	if verdict == parameterNotApplicable {
		return
	}
	// An applicability assertion carries its own deterministic binding:
	// module, observed version, basis and advisory digest were already
	// checked against the pinned fact, and the range comparison is derived
	// from that fact. It does not need a second, model-cited payload match.
	if claimshape.Shape(assertion.Predicate) == claimshape.ShapeApplicabilityVersionInRange &&
		assertion.Parameters["version_basis"] != "" {
		return
	}
	if result.Status != triage.ClaimCheckConfirmed && result.Status != triage.ClaimCheckContradicted {
		return
	}
	switch verdict {
	case parameterUnknown:
		result.Status = triage.ClaimCheckUnverified
		result.Observed = ""
		result.Reason = "admitted evidence does not establish the typed assertion's parameters; a weaker generic match is not confirmation"
	case parameterEstablished:
		// The parameters match, so the generic shape evaluation remains the
		// honest answer for predicate truth.
		return
	case parameterHolds, parameterDisproves:
		observed := triage.ClaimCheckHolds
		if verdict == parameterDisproves {
			observed = triage.ClaimCheckDisproved
		}
		result.Observed = observed
		if observed == assertion.Expected {
			result.Status = triage.ClaimCheckConfirmed
			result.Reason = "typed assertion parameters were established by the admitted evidence"
		} else {
			result.Status = triage.ClaimCheckContradicted
			result.Reason = "admitted evidence establishes the opposite of the typed assertion's parameters"
		}
	}
}

// roleQualifiedObservationID names a live observation inside its owner's
// namespace so two roles or two assertions cannot collide on live-0001.
func roleQualifiedObservationID(role triage.ClaimVerificationRole, assertionID, id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		id = "live"
	}
	return fmt.Sprintf("%s/%s/%s/%s", role.Role, role.SessionID, assertionID, id)
}

// observationsForAssertion keeps run-recorded observations plus live
// observations produced for this assertion. Replay receives all captured live
// observations in the role's archive; without this scope an assertion could
// consume another assertion's live evidence and reach a different answer than
// the live run.
func observationsForAssertion(observations []triage.RecordedObservation, assertionID string) []triage.RecordedObservation {
	out := make([]triage.RecordedObservation, 0, len(observations))
	for _, observation := range observations {
		if observation.AssertionID != "" && observation.AssertionID != assertionID {
			continue
		}
		out = append(out, observation)
	}
	return out
}

func observationsByIDs(observations []triage.RecordedObservation, ids []string) []triage.RecordedObservation {
	if len(ids) == 0 {
		return nil
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	var out []triage.RecordedObservation
	for _, observation := range observations {
		if wanted[observation.ID] {
			out = append(out, observation)
		}
	}
	return out
}

// bindAssertionEvidence resolves every assertion evidence reference inside the
// role's namespace. Missing, foreign and invented-quotation bindings are
// INVALID; a bound observation that completed without a fact weakens the
// assertion to UNVERIFIED rather than pretending the reference is malformed.
func (v AssessmentVerifier) bindAssertionEvidence(ctx context.Context, req triage.ClaimVerificationRequest, role triage.ClaimVerificationRole, assertion triage.ClaimCheckAssertion, evidenceByID map[string]triage.EvidenceRef) (observedIDs, weak []string, invalidReason string) {
	for _, ref := range assertion.EvidenceRefs {
		ev, ok := evidenceByID[ref]
		if !ok {
			return nil, nil, fmt.Sprintf("assertion cites undeclared role-local evidence %q", ref)
		}
		loc := strings.TrimSpace(ev.Locator)
		if loc == "" {
			return nil, nil, fmt.Sprintf("evidence %q has no locator", ref)
		}
		if _, isObservation := triage.ObservationLocatorID(loc); isObservation {
			obs, found := triage.FindRecordedObservation(role.Observations, loc)
			if !found {
				return nil, nil, fmt.Sprintf("evidence %q cites observation %q that the role session did not record", ref, loc)
			}
			if reason := foreignObservationReason(obs, role, req); reason != "" {
				return nil, nil, fmt.Sprintf("evidence %q: %s", ref, reason)
			}
			if strings.TrimSpace(ev.Quote) != "" && !strings.Contains(string(obs.Payload), ev.Quote) {
				return nil, nil, fmt.Sprintf("evidence %q: quoted text does not occur in the captured observation payload", ref)
			}
			if obs.Status != "OK" {
				weak = append(weak, fmt.Sprintf("evidence %q cites an observation whose call recorded status %q", ref, obs.Status))
			}
			observedIDs = append(observedIDs, obs.ID)
			continue
		}
		if !triage.IsSourceEvidence(ev.Kind, loc) {
			// Advisory, component, revision, artifact and other contextual
			// citations do not carry the captured-span contract. Live
			// verification accepts them as context; they neither prove a
			// capability nor make the assertion invalid.
			continue
		}
		fileIdentityOnly := triage.IsWholeFileIdentity(ev.Kind, ev.Quote)
		if strings.TrimSpace(ev.Quote) == "" && !fileIdentityOnly {
			return nil, nil, fmt.Sprintf("source evidence %q requires a verbatim quote", ref)
		}
		rc, err := triage.ValidateEvidenceSpan(ctx, req.Snapshot, ev, role.CapturedSpans, v.Offline)
		if err != nil {
			return nil, nil, err.Error()
		}
		if rc.Status != triage.FactValid {
			return nil, nil, fmt.Sprintf("evidence %q: %s", ref, rc.Reason)
		}
		if !rc.QuoteVerified && !fileIdentityOnly {
			return nil, nil, fmt.Sprintf("evidence %q: quotation was not verified against captured bytes", ref)
		}
	}
	return observedIDs, weak, ""
}

// foreignObservationReason rejects a cited observation recorded by another
// run, snapshot or build context.
func foreignObservationReason(obs *triage.RecordedObservation, role triage.ClaimVerificationRole, req triage.ClaimVerificationRequest) string {
	if role.RunID != "" && obs.RunID != "" && obs.RunID != role.RunID {
		return fmt.Sprintf("observation %q belongs to run %q, not role run %q", obs.ID, obs.RunID, role.RunID)
	}
	if req.SnapshotHash != "" && obs.SnapshotHash != "" && obs.SnapshotHash != req.SnapshotHash {
		return fmt.Sprintf("observation %q is bound to snapshot %q, not the pinned %q", obs.ID, obs.SnapshotHash, req.SnapshotHash)
	}
	if req.BuildContextHash != "" && obs.BuildContextHash != "" && obs.BuildContextHash != req.BuildContextHash {
		return fmt.Sprintf("observation %q is bound to build context %q, not the pinned %q", obs.ID, obs.BuildContextHash, req.BuildContextHash)
	}
	if obs.Role != "" && obs.Role != role.Role {
		return fmt.Sprintf("observation %q belongs to role %q, not %s", obs.ID, obs.Role, role.Role)
	}
	if obs.SessionID != "" && obs.SessionID != role.SessionID {
		return fmt.Sprintf("observation %q belongs to session %q, not %q", obs.ID, obs.SessionID, role.SessionID)
	}
	return ""
}

// advisoryWithRequestDependency overlays the run's typed dependency fact on
// the verifier's advisory context. The request value is authoritative for the
// pinned run; the verifier's default is only a fallback for callers that
// already carried the same fact.
func advisoryWithRequestDependency(base claimshape.AdvisoryFacts, dep *triage.DependencyApplicability) claimshape.AdvisoryFacts {
	out := base
	if dep == nil {
		return out
	}
	if dep.AdvisoryDigest != "" {
		out.DependencyDigest = dep.AdvisoryDigest
	}
	if dep.VersionBasis.Valid() {
		out.DependencyBasis = string(dep.VersionBasis)
	}
	if dep.Result.Valid() {
		out.DependencyResult = string(dep.Result)
	}
	if dep.ModulePath != "" {
		out.DependencyModule = dep.ModulePath
		if out.Module == "" {
			out.Module = dep.ModulePath
		}
	}
	if dep.ObservedVersion != "" {
		out.DependencyVersion = dep.ObservedVersion
	}
	if dep.AffectedEntry != "" {
		out.DependencyAttested = dep.AffectedEntry
	}
	if len(dep.AffectedRanges) > 0 {
		out.AffectedRanges = make([]claimshape.VersionRange, 0, len(dep.AffectedRanges))
		for _, r := range dep.AffectedRanges {
			out.AffectedRanges = append(out.AffectedRanges, claimshape.VersionRange{
				Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected,
			})
		}
	}
	return out
}

// applicabilityBindingInvalid rejects an assertion whose pinned identifiers
// are forged or contradictory before any range comparison runs.
func applicabilityBindingInvalid(assertion triage.ClaimCheckAssertion, advisory claimshape.AdvisoryFacts) string {
	if claimshape.Shape(assertion.Predicate) != claimshape.ShapeApplicabilityVersionInRange {
		return ""
	}
	params := semanticParameters(assertion.Parameters)
	if digest := params["advisory_digest"]; digest != "" {
		if advisory.DependencyDigest == "" {
			return "assertion advisory_digest is not bound to a captured advisory"
		}
		if !strings.EqualFold(digest, advisory.DependencyDigest) {
			return fmt.Sprintf("assertion advisory_digest %s does not match the pinned advisory digest %s", digest, advisory.DependencyDigest)
		}
	}
	if basis := params["version_basis"]; basis != "" {
		if !triage.DependencyVersionBasis(basis).Valid() {
			return fmt.Sprintf("assertion version_basis %q is not a supported basis", basis)
		}
	}
	if kind := strings.TrimSpace(assertion.Subject.Kind); kind != "" && kind != "module" {
		return fmt.Sprintf("applicability assertion requires a module subject, got %q", kind)
	}
	subjectModule := strings.TrimSpace(assertion.Subject.Name)
	if subjectModule == "" {
		subjectModule = strings.TrimSpace(assertion.Subject.Package)
	}
	if subjectModule == "" {
		return "applicability assertion requires a module subject"
	}
	if advisory.DependencyModule != "" && !sameModulePath(subjectModule, advisory.DependencyModule) {
		return fmt.Sprintf("assertion module subject %s does not match the pinned dependency fact module %s", subjectModule, advisory.DependencyModule)
	}
	if module := params["module"]; module != "" && advisory.DependencyModule != "" &&
		!sameModulePath(module, advisory.DependencyModule) {
		return fmt.Sprintf("assertion module %s does not match the pinned dependency fact module %s", module, advisory.DependencyModule)
	}
	if version := params["resolved_version"]; version != "" && advisory.DependencyVersion != "" &&
		!sameModuleVersion(version, advisory.DependencyVersion) {
		return fmt.Sprintf("assertion resolved_version %s does not match the pinned dependency fact version %s", version, advisory.DependencyVersion)
	}
	return ""
}

// applicabilityBindingReason refuses to let a weaker basis establish a
// stronger assertion. The declared/build distinction is the whole point of
// the typed fact; an UNKNOWN fact establishes nothing about range membership.
func applicabilityBindingReason(assertion triage.ClaimCheckAssertion, advisory claimshape.AdvisoryFacts) string {
	if claimshape.Shape(assertion.Predicate) != claimshape.ShapeApplicabilityVersionInRange {
		return ""
	}
	params := semanticParameters(assertion.Parameters)
	if advisory.DependencyResult == string(triage.DependencyRangeUnknown) {
		return "the pinned dependency applicability fact is UNKNOWN"
	}
	if len(advisory.AffectedRanges) == 0 {
		return "no advisory affected range is bound to the pinned dependency fact"
	}
	want := triage.DependencyVersionBasis(params["version_basis"])
	if want == "" {
		return "the assertion must name the pinned version_basis; a digest alone does not prove version scope"
	}
	have := triage.DependencyVersionBasis(advisory.DependencyBasis)
	if have == "" {
		return "no deterministic dependency version basis is bound to the pinned fact"
	}
	if want != have {
		if want == triage.DependencyBasisResolvedBuild && have == triage.DependencyBasisDeclaredRequirement {
			return "a declared requirement cannot establish a build-scoped version assertion"
		}
		return fmt.Sprintf("asserted version basis %s does not match the pinned fact basis %s", want, have)
	}
	return ""
}

// applicabilityObservationReason requires an explicit role-local dependency
// observation matching the pinned fact. A digest or advisory citation alone
// cannot prove the version scope; the tool observation carries the module,
// version and basis that were actually bound.
func applicabilityObservationReason(assertion triage.ClaimCheckAssertion, role triage.ClaimVerificationRole, evidenceByID map[string]triage.EvidenceRef, advisory claimshape.AdvisoryFacts) string {
	if claimshape.Shape(assertion.Predicate) != claimshape.ShapeApplicabilityVersionInRange {
		return ""
	}
	for _, ref := range assertion.EvidenceRefs {
		ev, ok := evidenceByID[ref]
		if !ok {
			continue
		}
		loc := strings.TrimSpace(ev.Locator)
		if _, isObservation := triage.ObservationLocatorID(loc); !isObservation {
			continue
		}
		obs, found := triage.FindRecordedObservation(role.Observations, loc)
		if !found || obs.Status != "OK" || obs.Tool != "check_dependency_applicability" {
			continue
		}
		var data map[string]any
		if err := json.Unmarshal(obs.Payload, &data); err != nil {
			continue
		}
		if !strings.EqualFold(scalarString(data["advisory_digest"]), advisory.DependencyDigest) ||
			!strings.EqualFold(scalarString(data["module_path"]), advisory.DependencyModule) ||
			!sameModuleVersion(scalarString(data["observed_version"]), advisory.DependencyVersion) ||
			!strings.EqualFold(scalarString(data["version_basis"]), advisory.DependencyBasis) ||
			!strings.EqualFold(scalarString(data["result"]), advisory.DependencyResult) {
			continue
		}
		return ""
	}
	return "the assertion requires a matching role-local check_dependency_applicability observation; an advisory or digest citation alone does not establish the version scope"
}

func sameModulePath(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return strings.EqualFold(a, b) || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func sameModuleVersion(a, b string) bool {
	strip := func(s string) string {
		s = strings.TrimSpace(strings.ToLower(s))
		return strings.TrimPrefix(s, "v")
	}
	return strip(a) == strip(b)
}

// assertionClaim translates the typed assertion into the canonical claim the
// capability machinery evaluates. The expected polarity is preserved exactly;
// it is never inferred from the cited observation.
func assertionClaim(a triage.ClaimCheckAssertion, advisory claimshape.AdvisoryFacts) (claimshape.CanonicalClaim, error) {
	shape, err := claimCheckShape(a.Predicate)
	if err != nil {
		return claimshape.CanonicalClaim{}, err
	}
	params := make(map[string]any, len(a.Parameters)+2)
	for key, value := range a.Parameters {
		params[key] = value
	}
	subject := claimshape.Subject{
		Kind:    claimshape.SubjectKind(strings.TrimSpace(a.Subject.Kind)),
		Name:    strings.TrimSpace(a.Subject.Name),
		Package: strings.TrimSpace(a.Subject.Package),
		Symbol:  strings.TrimSpace(a.Subject.Symbol),
	}
	if shape == claimshape.ShapeApplicabilityVersionInRange {
		if _, ok := params["module"]; !ok && subject.Name != "" {
			params["module"] = subject.Name
		}
		if len(advisory.AffectedRanges) > 0 {
			params["affected_ranges"] = advisory.AffectedRanges
		}
	}
	polarity := claimshape.PolarityTrue
	if a.Expected == triage.ClaimCheckDisproved {
		polarity = claimshape.PolarityFalse
	}
	return claimshape.CanonicalClaim{
		ID:                   a.ID,
		Shape:                shape,
		Polarity:             polarity,
		Subject:              subject,
		Predicate:            claimshape.ShapePredicate(shape),
		Parameters:           params,
		EvidenceRefs:         append([]string(nil), a.EvidenceRefs...),
		RequiredCapabilities: claimshape.RequiredCapabilities(shape),
	}, nil
}

func invalidAssertion(owner triage.VerificationOwner, assertion triage.ClaimCheckAssertion, reason string) triage.ClaimCheckResult {
	return triage.ClaimCheckResult{
		Owner:        owner,
		Assertion:    assertion,
		Status:       triage.ClaimCheckInvalid,
		Reason:       reason,
		EvidenceRefs: append([]string(nil), assertion.EvidenceRefs...),
	}
}

func oppositePolarity(p triage.ClaimCheckPolarity) triage.ClaimCheckPolarity {
	if p == triage.ClaimCheckHolds {
		return triage.ClaimCheckDisproved
	}
	return triage.ClaimCheckHolds
}

// sameOwnerConflict records an in-context observation conflict for one
// owner-qualified assertion.
func sameOwnerConflict(result triage.ClaimCheckResult) triage.VerificationContradiction {
	owner := result.Owner
	return triage.VerificationContradiction{
		ID:           "conflict:" + result.Assertion.ID,
		Owner:        &owner,
		ClaimID:      result.Assertion.ClaimID,
		AssertionID:  result.Assertion.ID,
		Summary:      fmt.Sprintf("assertion %q observed conflicting evidence in one provenance context", result.Assertion.ID),
		EvidenceRefs: append([]string(nil), result.EvidenceRefs...),
	}
}

// crossSessionContradictions retains opposite observations made by distinct,
// explicitly owned sessions on the same matching proposition. Both sides stay
// visible: the verifier never resolves the disagreement by choosing one.
func crossSessionContradictions(checks []triage.ClaimCheckResult, req triage.ClaimVerificationRequest) []triage.VerificationContradiction {
	type entry struct {
		result triage.ClaimCheckResult
		key    string
	}
	byKey := make(map[string][]entry)
	var order []string
	for _, check := range checks {
		if check.Status != triage.ClaimCheckConfirmed && check.Status != triage.ClaimCheckContradicted {
			continue
		}
		if !check.Observed.Valid() {
			continue
		}
		key := propositionKey(check.Assertion, req)
		if _, ok := byKey[key]; !ok {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], entry{result: check, key: key})
	}
	var out []triage.VerificationContradiction
	seen := map[string]bool{}
	for _, key := range order {
		entries := byKey[key]
		for i := range entries {
			for j := i + 1; j < len(entries); j++ {
				left, right := entries[i].result, entries[j].result
				if verificationOwnerKey(left.Owner) == verificationOwnerKey(right.Owner) {
					continue
				}
				if left.Observed == right.Observed {
					continue
				}
				for _, pair := range [][2]triage.ClaimCheckResult{{left, right}, {right, left}} {
					self, other := pair[0], pair[1]
					id := "cross-session:" + string(self.Owner.Role) + ":" + self.Assertion.ID +
						":" + string(other.Owner.Role) + ":" + other.Assertion.ID
					ownerKey := verificationOwnerKey(self.Owner) + "\x00" + id
					if seen[ownerKey] {
						continue
					}
					seen[ownerKey] = true
					owner := self.Owner
					out = append(out, triage.VerificationContradiction{
						ID:          id,
						Owner:       &owner,
						ClaimID:     self.Assertion.ClaimID,
						AssertionID: self.Assertion.ID,
						Summary: fmt.Sprintf(
							"role %s assertion %q observed %s while role %s assertion %q observed %s for the same predicate, subject, scope and pinned context",
							self.Owner.Role, self.Assertion.ID, self.Observed,
							other.Owner.Role, other.Assertion.ID, other.Observed),
						EvidenceRefs: append([]string(nil), self.EvidenceRefs...),
					})
				}
			}
		}
	}
	return out
}

// propositionKey is the matching key cross-session comparison requires:
// predicate, complete subject, parameters, scope and pinned snapshot/build.
// Expected polarity is deliberately excluded — it is the assertion being
// compared, while the proposition must match exactly.
func propositionKey(a triage.ClaimCheckAssertion, req triage.ClaimVerificationRequest) string {
	paramKeys := make([]string, 0, len(a.Parameters))
	for key := range a.Parameters {
		paramKeys = append(paramKeys, key)
	}
	sort.Strings(paramKeys)
	var params strings.Builder
	for _, key := range paramKeys {
		params.WriteString(key)
		params.WriteByte('\x00')
		params.WriteString(a.Parameters[key])
		params.WriteByte('\x00')
	}
	return strings.Join([]string{
		a.Predicate,
		a.Subject.Kind,
		a.Subject.Name,
		a.Subject.Package,
		a.Subject.Symbol,
		params.String(),
		a.Scope,
		req.SnapshotHash,
		req.BuildContext,
		req.BuildContextHash,
	}, "\x01")
}

func verificationOwnerKey(o triage.VerificationOwner) string {
	return string(o.Role) + "\x00" + o.AssessmentHash + "\x00" + o.SessionID
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, value := range in {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// validatePackageImportSubject keeps the closure predicate on one exact
// package import path. Patterns, file lists and relative selectors are not
// package identities and must never be admitted by spelling.
func validatePackageImportSubject(name string) error {
	subject := strings.TrimSpace(name)
	if subject == "" {
		return fmt.Errorf("package subject is required")
	}
	if subject != name {
		return fmt.Errorf("package subject %q has surrounding whitespace", name)
	}
	if strings.ContainsAny(subject, " \t\r\n\x00*?[],") || strings.Contains(subject, "...") {
		return fmt.Errorf("package subject %q is a pattern or file list, not one import path", name)
	}
	if strings.HasSuffix(subject, ".go") || strings.HasPrefix(subject, "./") || strings.HasPrefix(subject, "/") {
		return fmt.Errorf("package subject %q is not an absolute Go import path", name)
	}
	return nil
}

// packageImportClosureParameterVerdict binds the assertion's scope
// parameters to the admitted payload. A summary match is not enough: the
// binding fields must be identical before the interpreter's graph result is
// allowed to establish the proposition.
func packageImportClosureParameterVerdict(params map[string]string, observations []triage.RecordedObservation) parameterVerdict {
	for i := range observations {
		data, _ := payloadEnvelope(&observations[i])
		payload, ok := decodeReleaseClosurePayload(data)
		if !ok {
			continue
		}
		if params["entrypoint"] != payload.Binding.Scope.Entrypoint ||
			params["module_root"] != payload.Binding.Scope.ModuleRoot ||
			params["recipe_ref"] != payload.Binding.Scope.RecipeRef ||
			params["recipe_sha256"] != payload.Binding.Scope.RecipeSHA256 ||
			params["recipe_build_id"] != payload.Binding.Scope.RecipeBuildID ||
			params["scope_hash"] != payload.Binding.ScopeHash {
			continue
		}
		if root := params["root_import_path"]; root != "" && root != payload.Binding.RootImportPath {
			continue
		}
		return parameterEstablished
	}
	return parameterUnknown
}
