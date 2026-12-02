package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

// RoleAdmissionInput is the pinned, role-local configuration for one
// pre-seal admission gate. It deliberately carries only the finding, the
// snapshot and the observations owned by this role/session: an investigator
// admission can never read the blind archive, and a blind admission can never
// read investigator material.
type RoleAdmissionInput struct {
	// Name is the audit-facing role label ("investigator" or
	// "blind reviewer"). It names a role, never a case or a verdict.
	Name      string
	SessionID string
	// RunID optionally pins the observation run identity. When set, an
	// observation stamped with another run is an ownership failure.
	RunID      string
	Finding    FindingInput
	Snapshot   SnapshotManifest
	Dependency *DependencyApplicability
	// Observations returns the current role-local archive. It is read at
	// validation time so observations recorded by the same session during
	// exploration are visible without letting another session's ids in.
	Observations func() []RecordedObservation
	// CapturedSpans supplies exact source bytes for an offline admission.
	// Live admission leaves this nil and validates against the pinned
	// snapshot files.
	CapturedSpans []CapturedSourceSpan
	// Offline disables every working-tree read. It exists for archive/replay
	// tests; the live runner uses the default live path.
	Offline bool
}

// AdmissionIssue is one bounded, structured repair diagnostic. It names the
// exact binding to repair, never a verdict or a claim about the product. The
// Correction is code-owned text; Field and EvidenceID are bounded,
// control-character-stripped identifiers from the pinned finding or the
// rejected role response.
type AdmissionIssue struct {
	Code       string `json:"issue_code"`
	Field      string `json:"field,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Correction string `json:"correction"`
	// Detail is the deterministic validator sentence. It stays out of the
	// JSON report so untrusted prose is never echoed to the model; Error()
	// carries it for operator diagnostics.
	Detail string `json:"-"`
}

// AdmissionReport is the bounded structured feedback a rejected role
// assessment receives. It contains only role-local citation ids, the
// finding's declared advisory ids, the finding component and the resolved
// dependency fact. No claim prose, no other role's evidence and no raw model
// text is included.
type AdmissionReport struct {
	Role                string           `json:"role,omitempty"`
	Issues              []AdmissionIssue `json:"issues"`
	DeclaredAdvisoryIDs []string         `json:"declared_advisory_ids,omitempty"`
	FindingComponent    string           `json:"finding_component,omitempty"`
	ResolvedDependency  string           `json:"resolved_dependency,omitempty"`
	CitationIDs         []string         `json:"citation_ids,omitempty"`
	ObservationIDs      []string         `json:"observation_ids,omitempty"`
}

// AdmissionError is one rejected role assessment. Issues are repairable by a
// fresh response through the same admission gate. A non-empty TerminalClass
// marks an integrity or authority failure that must stop the session: a
// corrupted observation payload, an observation owned by another session or
// run, and another archive/ownership violation are never handed back to the
// model for repair.
type AdmissionError struct {
	Role       string
	Issues     []AdmissionIssue
	Report     AdmissionReport
	ErrorClass string
}

// Error renders the deterministic validator details. The bounded structured
// report travels separately through RepairFeedback.
func (e *AdmissionError) Error() string {
	if e == nil {
		return "role admission rejected the assessment"
	}
	var b strings.Builder
	b.WriteString(e.Role)
	b.WriteString(" admission rejected: ")
	for i, issue := range e.Issues {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "code=%s", issue.Code)
		if issue.Field != "" {
			fmt.Fprintf(&b, " field=%s", issue.Field)
		}
		if issue.EvidenceID != "" {
			fmt.Fprintf(&b, " evidence=%s", issue.EvidenceID)
		}
		if issue.Detail != "" {
			b.WriteString(": ")
			b.WriteString(issue.Detail)
		}
	}
	return b.String()
}

// TerminalClass implements the session engine's terminal-decode contract. An
// empty class keeps the rejection repairable.
func (e *AdmissionError) TerminalClass() string {
	if e == nil {
		return ""
	}
	return e.ErrorClass
}

// RepairFeedback returns the bounded JSON admission report. JSON escaping is
// the only quoting applied to identifiers, so control characters in a model
// id cannot become instructions.
func (e *AdmissionError) RepairFeedback() string {
	if e == nil {
		return ""
	}
	return marshalAdmissionReport(e.Report)
}

const (
	maxAdmissionIssues      = 8
	maxAdmissionIDLength    = 96
	maxAdmissionIDs         = 16
	maxAdmissionCorrection  = 320
	maxAdmissionDetail      = 360
	maxAdmissionReportBytes = 6 << 10
)

var admissionEvidenceIDPattern = regexp.MustCompile(`evidence "([^"]+)"`)

// NewRoleAdmission returns the single pre-seal admission gate for one role
// session. The returned value is safe for concurrent use.
func NewRoleAdmission(in RoleAdmissionInput) *RoleAdmission {
	return &RoleAdmission{in: in, accepted: make(map[string]FactValidation)}
}

// RoleAdmission composes the strict assessment contract (enforced by the
// session decoder), the optional observation-quote derivation (applied before
// this validator runs), the role-local evidence rule and the finding fact gate
// on exactly the same pinned finding and observations. It caches the accepted
// fact validation by effective assessment hash so the caller can hand off the
// captured spans without re-running a second validator.
type RoleAdmission struct {
	in RoleAdmissionInput

	mu       sync.Mutex
	accepted map[string]FactValidation
}

// Validate is the SessionInput.ValidateFinal function for one role session.
// It never rewrites the value and never grants authority; every accepted
// FactValidation, including PARTIAL, is recorded as returned by the gate.
func (a *RoleAdmission) Validate(value any) error {
	if a == nil {
		return fmt.Errorf("role admission: gate is nil")
	}
	name := strings.TrimSpace(a.in.Name)
	if name == "" {
		name = "role"
	}
	assessment, ok := value.(AgentAssessment)
	if !ok {
		return &AdmissionError{
			Role: name,
			Issues: []AdmissionIssue{{
				Code:       "assessment.shape",
				Field:      "assessment",
				Correction: "return one complete assessment.v4 JSON object as message content",
			}},
			Report: AdmissionReport{Role: name, Issues: []AdmissionIssue{{
				Code:       "assessment.shape",
				Field:      "assessment",
				Correction: "return one complete assessment.v4 JSON object as message content",
			}}},
		}
	}
	if want := strings.TrimSpace(a.in.Finding.Finding.FindingID); want != "" && assessment.FindingID != want {
		issue := AdmissionIssue{
			Code:       "assessment.finding_id",
			Field:      "finding_id",
			Correction: "keep the pinned finding_id; an assessment cannot be re-bound to another finding",
			Detail:     fmt.Sprintf("assessment finding_id %q does not match the pinned finding %q", assessment.FindingID, want),
		}
		return a.newError([]AdmissionIssue{issue}, "", assessment)
	}

	observations := a.observations()
	if issue, fatal := observationIntegrityIssue(a.in.SessionID, a.in.RunID, observations); issue != nil {
		return a.newError([]AdmissionIssue{*issue}, fatal, assessment)
	}
	if err := ValidateRoleEvidence(context.Background(), name, assessment, a.in.Snapshot, observations,
		a.in.CapturedSpans, a.in.SessionID, a.in.RunID, a.in.Offline); err != nil {
		issue, fatal := roleEvidenceAdmissionIssue(err)
		return a.newError([]AdmissionIssue{issue}, fatal, assessment)
	}

	gate := FactGate{Observations: admissionObservationPins(observations), Offline: a.in.Offline}
	fv := gate.Validate(context.Background(), a.in.Finding, a.in.Snapshot, legacyAssessmentFromAgent(assessment))
	if fv.Status == ValidationFailed {
		var issues []AdmissionIssue
		fatalClass := ""
		for _, rc := range fv.References {
			if rc.Status == FactValid {
				continue
			}
			issue, fatal := admissionIssueForFactCheck(rc, a.in.Finding, a.in.Dependency)
			issues = append(issues, issue)
			if fatal != "" && fatalClass == "" {
				fatalClass = fatal
			}
		}
		if len(issues) == 0 {
			issues = append(issues, AdmissionIssue{
				Code:       "fact.invalid",
				Field:      "evidence",
				Correction: "repair the evidence bindings so the deterministic fact gate can re-derive them",
				Detail:     strings.Join(fv.Limitations, "; "),
			})
		}
		return a.newError(issues, fatalClass, assessment)
	}

	// Bind the exact bytes the archive will hand to the writer and replay.
	// This is the same role-evidence rule re-run over the fact gate's
	// captured spans instead of the working tree: a declared-but-unreferenced
	// source citation has no captured span, so the publication gate would
	// reject it later. Doing it here keeps one repairable admission point
	// rather than allowing a second, post-seal rejection path.
	spans := append(append([]CapturedSourceSpan(nil), a.in.CapturedSpans...), fv.CapturedSourceSpans()...)
	if err := ValidateRoleEvidence(context.Background(), name, assessment, a.in.Snapshot, observations,
		spans, a.in.SessionID, a.in.RunID, true); err != nil {
		issue, fatal := roleEvidenceAdmissionIssue(err)
		return a.newError([]AdmissionIssue{issue}, fatal, assessment)
	}

	a.mu.Lock()
	if a.accepted == nil {
		a.accepted = make(map[string]FactValidation)
	}
	a.accepted[CanonicalAgentAssessmentHash(assessment)] = fv
	a.mu.Unlock()
	return nil
}

// Accepted returns the fact validation that admitted this effective
// assessment in this role session.
func (a *RoleAdmission) Accepted(assessment AgentAssessment) (FactValidation, bool) {
	if a == nil {
		return FactValidation{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fv, ok := a.accepted[CanonicalAgentAssessmentHash(assessment)]
	return fv, ok
}

func (a *RoleAdmission) observations() []RecordedObservation {
	if a.in.Observations == nil {
		return nil
	}
	return a.in.Observations()
}

func (a *RoleAdmission) newError(issues []AdmissionIssue, fatalClass string, assessment AgentAssessment) error {
	name := strings.TrimSpace(a.in.Name)
	if name == "" {
		name = "role"
	}
	issues = boundAdmissionIssues(issues)
	report := AdmissionReport{
		Role:                name,
		Issues:              issues,
		DeclaredAdvisoryIDs: boundedAdmissionIDs(a.in.Finding.Finding.Vulnerability.IDs),
		FindingComponent:    admissionComponentLabel(a.in.Finding.Finding.Component),
		ResolvedDependency:  admissionDependencyLabel(a.in.Dependency),
		CitationIDs:         boundedAdmissionIDs(assessmentCitationIDs(assessment)),
		ObservationIDs:      boundedAdmissionIDs(assessmentObservationIDs(a.observations())),
	}
	return &AdmissionError{Role: name, Issues: issues, Report: report, ErrorClass: fatalClass}
}

// observationIntegrityIssue rejects corrupt or foreign role observations
// before any citation is interpreted. Such a failure is terminal: model text
// can never repair corrupted evidence or another session's archive.
func observationIntegrityIssue(sessionID, runID string, observations []RecordedObservation) (*AdmissionIssue, string) {
	for _, o := range observations {
		id := sanitizeAdmissionID(o.ID)
		if o.SessionID != "" && sessionID != "" && o.SessionID != sessionID {
			return &AdmissionIssue{
				Code:       "observation.ownership",
				Field:      "observations." + id,
				EvidenceID: id,
				Correction: "use only observations recorded in this role session; foreign session evidence cannot be admitted",
				Detail:     fmt.Sprintf("observation %q belongs to session %q, not %q", o.ID, o.SessionID, sessionID),
			}, ErrClassInternal
		}
		if runID != "" && o.RunID != "" && o.RunID != runID {
			return &AdmissionIssue{
				Code:       "observation.ownership",
				Field:      "observations." + id,
				EvidenceID: id,
				Correction: "use only observations recorded in this run; foreign run evidence cannot be admitted",
				Detail:     fmt.Sprintf("observation %q belongs to run %q, not %q", o.ID, o.RunID, runID),
			}, ErrClassInternal
		}
		if len(o.Payload) > 0 && strings.TrimSpace(o.DataSHA256) != "" && !payloadDigestMatches(o.Payload, o.DataSHA256) {
			return &AdmissionIssue{
				Code:       "observation.payload.corrupt",
				Field:      "observations." + id,
				EvidenceID: id,
				Correction: "discard the corrupted observation; recorded evidence bytes must match their pinned digest before any citation is admitted",
				Detail:     fmt.Sprintf("observation %q payload does not match its recorded digest", o.ID),
			}, ErrClassInternal
		}
	}
	return nil, ""
}

// roleEvidenceAdmissionIssue maps the shared role-evidence rule onto one
// structured issue. Ownership failures are terminal; citation and quote
// failures are repairable by a fresh response.
func roleEvidenceAdmissionIssue(err error) (AdmissionIssue, string) {
	if err == nil {
		return AdmissionIssue{Code: "evidence.invalid"}, ""
	}
	msg := err.Error()
	evidenceID := ""
	if match := admissionEvidenceIDPattern.FindStringSubmatch(msg); len(match) == 2 {
		evidenceID = sanitizeAdmissionID(match[1])
	}
	field := "evidence"
	if evidenceID != "" {
		field = "evidence." + evidenceID
	}
	issue := AdmissionIssue{EvidenceID: evidenceID, Field: field, Detail: boundAdmissionText(msg, maxAdmissionDetail)}
	switch {
	case strings.Contains(msg, "changed since the snapshot was pinned") ||
		strings.Contains(msg, "not bound to the snapshot hash") ||
		strings.Contains(msg, "captured source span is invalid"):
		issue.Code = "source.pin.mismatch"
		issue.Correction = "stop: the cited bytes no longer match the pinned snapshot; no model repair can admit this evidence"
		return issue, ErrClassInternal
	case strings.Contains(msg, "belongs to session"):
		issue.Code = "observation.ownership"
		issue.Correction = "use only observations recorded in this role session; another session's archive is not admissible"
		return issue, ErrClassInternal
	case strings.Contains(msg, "belongs to run"):
		issue.Code = "observation.ownership"
		issue.Correction = "use only observations recorded in this run; another run's archive is not admissible"
		return issue, ErrClassInternal
	case strings.Contains(msg, "has no locator"):
		issue.Code = "evidence.locator.missing"
		issue.Correction = "give the evidence entry a locator; a citation id is not a locator, and observation locators are exactly obs:<id> or det:<id>"
	case strings.Contains(msg, "did not record"):
		issue.Code = "observation.citation.missing"
		issue.Correction = "cite an observation recorded in this role session as locator obs:<id> or det:<id>; the evidence entry id and the observation locator are different fields"
	case strings.Contains(msg, "quoted text does not occur") && strings.Contains(msg, "observation"):
		issue.Code = "observation.quote.mismatch"
		issue.Correction = "omit the optional observation quote, or quote exact bytes from the recorded observation data payload; a coverage or status summary is not payload text"
	case strings.Contains(msg, "quoted text does not occur"):
		issue.Code = "source.quote.mismatch"
		issue.Correction = "copy a contiguous substring byte-for-byte from the exact cited lines, including tabs; cite only the complete range containing it, or cite the whole file with kind \"file\" and its sha256"
	case strings.Contains(msg, "requires a verbatim quote"):
		issue.Code = "source.quote.missing"
		issue.Correction = "quote the exact cited lines byte-for-byte, or use the whole-file identity form: kind \"file\", a bare path locator and the snapshot file sha256"
	case strings.Contains(msg, "no captured source span"):
		issue.Code = "source.span.uncaptured"
		issue.Correction = "cite this source evidence from a claim so its exact span is captured, remove the unreferenced evidence entry, or use the whole-file identity form with kind \"file\" and its snapshot sha256"
	case strings.Contains(msg, "sha256"):
		issue.Code = "source.hash.mismatch"
		issue.Correction = "correct the declared sha256 to the captured span or whole-file hash, or omit it when the locator alone identifies the fact"
	case strings.Contains(msg, "not declared in the snapshot manifest") || strings.Contains(msg, "malformed"):
		issue.Code = "source.locator"
		issue.Correction = "cite a path declared by the pinned snapshot and a line range inside it"
	default:
		issue.Code = "evidence.invalid"
		issue.Correction = "repair the cited binding so the shared evidence rule can re-derive it"
	}
	return issue, ""
}

// admissionIssueForFactCheck derives the structured repair for one failed
// fact check. Only the fact gate's status, scope, ids and deterministic
// message are read; claim prose and verdict text are never repeated.
func admissionIssueForFactCheck(rc ReferenceCheck, in FindingInput, dep *DependencyApplicability) (AdmissionIssue, string) {
	evidenceID := sanitizeAdmissionID(rc.EvidenceID)
	subject := sanitizeAdmissionID(rc.Subject)
	field := "evidence"
	if rc.Scope == factScopeClaim || (rc.EvidenceID == "" && subject != "") {
		field = "claims." + subject
	} else if evidenceID != "" {
		field = "evidence." + evidenceID
	}
	issue := AdmissionIssue{
		EvidenceID: evidenceID,
		Field:      field,
		Detail:     boundAdmissionText(rc.Reason, maxAdmissionDetail),
	}
	reason := strings.ToLower(rc.Reason)
	// A working tree that no longer matches the pinned snapshot, or a
	// captured span that is not bound to that snapshot, is an archive/pin
	// integrity failure. No fresh model response can repair it.
	if strings.Contains(reason, "changed since the snapshot was pinned") ||
		strings.Contains(reason, "not bound to the snapshot hash") ||
		strings.Contains(reason, "captured source span is invalid") {
		issue.Code = "source.pin.mismatch"
		issue.Correction = "stop: the cited bytes no longer match the pinned snapshot; no model repair can admit this evidence"
		return issue, ErrClassInternal
	}
	switch rc.Status {
	case FactUnreferenced:
		issue.Code = "closure.claim_unreferenced"
		issue.Correction = "bind this decision-relevant claim to a declared evidence id, or remove the claim when it is not an action premise; correct the premise graph instead of demoting a real premise"
	case FactUnavailable:
		issue.Code = "evidence.unavailable"
		issue.Correction = "cite a fact present in the pinned snapshot or this role session's recorded observations"
	case FactConflicting:
		issue.Code = "evidence.conflicting"
		issue.Correction = "reconcile the citation with the pinned fact; the two identities must agree"
	case FactInvalid:
		issue.Code = "evidence.invalid"
	default:
		issue.Code = "evidence.nonvalid"
	}
	switch rc.Scope {
	case factScopeAdvisory:
		issue.Code = "advisory.citation"
		issue.Correction = admissionAdvisoryCorrection(in)
		// The report and the repair text carry only the finding's declared
		// advisory ids; the rejected alias stays in the raw transcript.
		issue.Detail = "cited advisory id is not among the finding's declared ids"
	case factScopeComponent:
		issue.Code = "component.identity"
		issue.Correction = admissionComponentCorrection(in, dep)
		issue.Detail = "cited component identity does not match the finding component; the resolved dependency is a different identity"
	case factScopeRevision:
		issue.Code = "revision.identity"
		issue.Correction = "cite the snapshot revision exactly; a different commit, tag alias that resolves elsewhere, or no ref is not the pinned revision"
	case factScopeSource, factScopeFile:
		switch {
		case strings.Contains(reason, "quoted text does not occur"):
			issue.Code = "source.quote.mismatch"
			issue.Correction = "copy a contiguous substring byte-for-byte from the exact cited lines, including tabs; cite only the complete range containing it, or cite the whole file with kind \"file\" and its snapshot sha256"
		case strings.Contains(reason, "requires a verbatim quote"):
			issue.Code = "source.quote.missing"
			issue.Correction = "quote the exact cited lines byte-for-byte, or use the whole-file identity form: kind \"file\", a bare path locator and the snapshot file sha256"
		case strings.Contains(reason, "sha256"):
			issue.Code = "source.hash.mismatch"
			issue.Correction = "correct the declared sha256 to the captured span or whole-file hash, or omit it"
		case strings.Contains(reason, "not declared") || strings.Contains(reason, "malformed") || strings.Contains(reason, "outside"):
			issue.Code = "source.locator"
			issue.Correction = "cite a path declared by the pinned snapshot and a line range inside it"
		}
	case factScopeObservation:
		switch {
		case strings.Contains(reason, "not among"), strings.Contains(reason, "not re-derivable"):
			issue.Code = "observation.citation.missing"
			issue.Correction = "cite an observation recorded in this role session as locator obs:<id> or det:<id>; the evidence entry id is not the observation locator"
		case strings.Contains(reason, "quoted text"):
			issue.Code = "observation.quote.mismatch"
			issue.Correction = "omit the optional observation quote, or quote exact bytes from the recorded observation data payload"
		case strings.Contains(reason, "coverage"), strings.Contains(reason, "status"):
			issue.Code = "observation.unavailable"
			issue.Correction = "cite an observation whose call completed with status OK and COMPLETE coverage, or rerun the check in a scope it can close"
		}
	}
	return issue, ""
}

func admissionAdvisoryCorrection(in FindingInput) string {
	ids := boundedAdmissionIDs(in.Finding.Vulnerability.IDs)
	if len(ids) == 0 {
		return "the finding declares no advisory id; cite only the advisory facts it declares instead of inventing an identifier"
	}
	return "cite exactly one advisory id declared by the finding (" + strings.Join(ids, ", ") + "); an alias, another advisory, or a dependency module is not the declared advisory"
}

func admissionComponentCorrection(in FindingInput, dep *DependencyApplicability) string {
	component := admissionComponentLabel(in.Finding.Component)
	dependency := admissionDependencyLabel(dep)
	switch {
	case component != "" && dependency != "":
		return "cite the finding component " + component + "; the resolved dependency " + dependency + " is a different identity and cannot be cited as the finding component"
	case component != "":
		return "cite the finding component " + component + "; a resolved dependency or another package is not the finding component"
	case dependency != "":
		return "the finding declares no component identity; cite the resolved dependency " + dependency + " only as its own dependency fact"
	default:
		return "cite the finding component identity declared by the pinned finding; do not substitute a dependency module"
	}
}

// admissionObservationPins builds the fact gate's observation index from the
// same role-local archive the evidence validator read. Status and coverage are
// preserved exactly; a denied or partial call is never laundered into a fact.
func admissionObservationPins(observations []RecordedObservation) map[string]ObservationPin {
	pins := make(map[string]ObservationPin, len(observations))
	for _, o := range observations {
		if o.ID == "" {
			continue
		}
		if _, exists := pins[o.ID]; exists {
			continue
		}
		pins[o.ID] = ObservationPin{
			Status:     o.Status,
			Coverage:   string(o.Completeness),
			DataSHA256: o.DataSHA256,
			Tool:       o.Tool,
		}
	}
	return pins
}

func assessmentCitationIDs(assessment AgentAssessment) []string {
	ids := make([]string, 0, len(assessment.Evidence))
	for _, ev := range assessment.Evidence {
		if strings.TrimSpace(ev.ID) != "" {
			ids = append(ids, ev.ID)
		}
	}
	return ids
}

func assessmentObservationIDs(observations []RecordedObservation) []string {
	ids := make([]string, 0, len(observations))
	for _, o := range observations {
		if strings.TrimSpace(o.ID) != "" {
			ids = append(ids, o.ID)
		}
	}
	return ids
}

func admissionComponentLabel(c Component) string {
	name := strings.TrimSpace(c.Package)
	if name == "" {
		name = strings.TrimSpace(c.Name)
	}
	if name == "" {
		return ""
	}
	if c.Name != "" && c.Package != "" && c.Name != c.Package {
		name = strings.TrimSpace(c.Name) + " (" + name + ")"
	}
	if version := strings.TrimSpace(c.Version); version != "" {
		name += "@" + version
	}
	if ecosystem := strings.TrimSpace(c.Ecosystem); ecosystem != "" {
		name += " [" + ecosystem + "]"
	}
	return name
}

func admissionDependencyLabel(dep *DependencyApplicability) string {
	if dep == nil {
		return ""
	}
	name := strings.TrimSpace(dep.ModulePath)
	if name == "" {
		name = strings.TrimSpace(dep.AffectedEntry)
	}
	if name == "" {
		return ""
	}
	if version := strings.TrimSpace(dep.ObservedVersion); version != "" {
		name += "@" + version
	}
	return name
}

func boundAdmissionIssues(issues []AdmissionIssue) []AdmissionIssue {
	if len(issues) == 0 {
		return []AdmissionIssue{{
			Code:       "assessment.invalid",
			Field:      "assessment",
			Correction: "repair the assessment contract and return one complete assessment.v4 object",
		}}
	}
	if len(issues) > maxAdmissionIssues {
		issues = issues[:maxAdmissionIssues]
	}
	out := make([]AdmissionIssue, 0, len(issues))
	for _, issue := range issues {
		issue.Code = sanitizeAdmissionID(issue.Code)
		issue.Field = boundAdmissionText(issue.Field, maxAdmissionIDLength)
		issue.EvidenceID = boundAdmissionText(issue.EvidenceID, maxAdmissionIDLength)
		issue.Correction = boundAdmissionText(issue.Correction, maxAdmissionCorrection)
		issue.Detail = boundAdmissionText(issue.Detail, maxAdmissionDetail)
		out = append(out, issue)
	}
	return out
}

func boundedAdmissionIDs(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, min(len(ids), maxAdmissionIDs))
	for _, id := range ids {
		id = sanitizeAdmissionID(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) == maxAdmissionIDs {
			break
		}
	}
	return out
}

func sanitizeAdmissionID(id string) string {
	id = strings.TrimSpace(id)
	id = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, id)
	return boundAdmissionText(id, maxAdmissionIDLength)
}

func boundAdmissionText(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if limit > 0 && len(text) > limit {
		text = text[:limit] + "…"
	}
	return text
}

func marshalAdmissionReport(report AdmissionReport) string {
	if len(report.Issues) == 0 {
		return ""
	}
	report = boundAdmissionReport(report)
	data, err := json.Marshal(report)
	if err != nil {
		return ""
	}
	if len(data) <= maxAdmissionReportBytes {
		return string(data)
	}
	// The per-field bounds keep ordinary reports well inside the cap. If an
	// extreme finding still exceeds it, drop issues from the tail rather than
	// emitting truncated JSON; at least one bounded issue always remains.
	for len(report.Issues) > 1 {
		report.Issues = report.Issues[:len(report.Issues)-1]
		data, err = json.Marshal(report)
		if err == nil && len(data) <= maxAdmissionReportBytes {
			return string(data)
		}
	}
	// Even the single-issue report can exceed the cap when every bounded id
	// list is full. Drop the optional context in that extreme case; the
	// issue itself and its correction always remain.
	report.DeclaredAdvisoryIDs = nil
	report.CitationIDs = nil
	report.ObservationIDs = nil
	report.FindingComponent = ""
	report.ResolvedDependency = ""
	data, err = json.Marshal(report)
	if err == nil && len(data) <= maxAdmissionReportBytes {
		return string(data)
	}
	if len(data) > maxAdmissionReportBytes {
		return ""
	}
	return string(data)
}

func boundAdmissionReport(report AdmissionReport) AdmissionReport {
	report.Issues = boundAdmissionIssues(report.Issues)
	report.DeclaredAdvisoryIDs = boundedAdmissionIDs(report.DeclaredAdvisoryIDs)
	report.CitationIDs = boundedAdmissionIDs(report.CitationIDs)
	report.ObservationIDs = boundedAdmissionIDs(report.ObservationIDs)
	report.FindingComponent = boundAdmissionText(report.FindingComponent, maxAdmissionIDLength)
	report.ResolvedDependency = boundAdmissionText(report.ResolvedDependency, maxAdmissionIDLength)
	report.Role = boundAdmissionText(report.Role, maxAdmissionIDLength)
	return report
}

var (
	admissionRelevantOutsidePattern = regexp.MustCompile(`decision-relevant claim "([^"]+)" is outside the decisive premise closure`)
	admissionDecisiveNotRelevant    = regexp.MustCompile(`decisive claim "([^"]+)" must be decision-relevant`)
	admissionUndeclaredEvidence     = regexp.MustCompile(`undeclared (?:supporting )?evidence id "([^"]+)"`)
)

// assessmentRepairReport derives the bounded structured report for one
// decoder/validator rejection. An AdmissionError already carries the pinned
// role context; a plain assessment contract error is classified into the same
// issue shape so closure failures are as actionable as fact-gate failures.
func assessmentRepairReport(role string, err error) AdmissionReport {
	var admission *AdmissionError
	if errors.As(err, &admission) {
		report := admission.Report
		if report.Role == "" {
			report.Role = role
		}
		return boundAdmissionReport(report)
	}
	return boundAdmissionReport(AdmissionReport{Role: role, Issues: classifyAssessmentAdmissionError(err)})
}

func classifyAssessmentAdmissionError(err error) []AdmissionIssue {
	if err == nil {
		return nil
	}
	msg := err.Error()
	issue := func(code, field, evidenceID, correction string) []AdmissionIssue {
		return []AdmissionIssue{{Code: code, Field: field, EvidenceID: evidenceID, Correction: correction}}
	}
	if match := admissionRelevantOutsidePattern.FindStringSubmatch(msg); len(match) == 2 {
		id := sanitizeAdmissionID(match[1])
		return issue("closure.relevant_outside_closure", "claims."+id, "",
			"add claim "+id+" to proposed_action.decisive_claim_ids, directly or through a depends_on chain from a decisive claim, when it is a real action premise; otherwise remove the claim and its dependents — do not set decision_relevant=false merely to pass the closure check")
	}
	if match := admissionDecisiveNotRelevant.FindStringSubmatch(msg); len(match) == 2 {
		id := sanitizeAdmissionID(match[1])
		return issue("closure.decisive_not_relevant", "claims."+id, "",
			"keep claim "+id+" in the action's decisive closure and mark it decision_relevant=true when it is a real premise; do not demote a premise merely to pass the closure check")
	}
	if strings.Contains(msg, "negative_argument cites no claim in the proposed action's decisive closure") {
		return issue("closure.negative_unbound", "negative_argument.supporting_claim_ids", "",
			"bind negative_argument to at least one claim in proposed_action's decisive closure, or correct the action's premise graph")
	}
	if match := admissionUndeclaredEvidence.FindStringSubmatch(msg); len(match) == 2 {
		id := sanitizeAdmissionID(match[1])
		return issue("reference.undeclared_evidence", "evidence_refs", id,
			"declare evidence "+id+" in the top-level evidence array before citing it, or cite an evidence id already declared in this response")
	}
	if strings.Contains(strings.ToLower(msg), "forbidden") {
		return issue("authority.forbidden", "assessment", "",
			"remove the named code-owned authority, verification or resolution field; those fields are never model output")
	}
	return issue("assessment.contract", "assessment", "",
		"repair the named assessment.v4 contract violation and return one complete object; do not change the verdict to avoid a check")
}

// sessionRepairRole returns the audit-facing role label used in admission
// feedback. It names the phase, never the case.
func sessionRepairRole(role SessionRole, phase SessionPhase) string {
	switch {
	case role == SessionRoleInvestigator:
		return "investigator"
	case role == SessionRoleReviewer && phase == SessionPhaseBlindReview:
		return "blind reviewer"
	case role == SessionRoleReviewer:
		return "reviewer"
	default:
		return string(role)
	}
}
