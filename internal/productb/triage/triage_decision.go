package triage

// This file derives the productive, top-level triage decision: one
// exploitability recommendation plus one action. It is deliberately separate
// from FinalResolution, which remains the only dispatch authority. The
// derivation is pure: it consumes the frozen investigator/blind/review
// opinions and the typed reachability facts projected from the recorded
// observations, and it never rewrites a model verdict.
//
// The rules are intentionally narrow:
//
//   - a qualified static path, or a direct product call/reference site, for
//     the exact subject makes source reachability EXPLOITABLE;
//   - only an admitted closed-scope PREREQUISITE_ABSENT fact may support a
//     scoped NOT_EXPLOITABLE; NO_SITES_OBSERVED and model agreement never do;
//   - an unresolved fact, a failed/capped trace, a may-call/interface or
//     dependency-internal lead, or a missing exact-subject probe makes the
//     decision INCONCLUSIVE with the missing measurement named;
//   - a unanimous, evidence-backed EXPLOITABLE opinion remains a separate
//     AGENT_CONSENSUS basis when no typed positive fact exists.
//
// A reviewer dissent never erases a typed fact, a failed review never creates
// authority, and raw model opinions are preserved verbatim.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ExploitabilityVerdict is the primary triage decision. It is not the
// resolution verdict and carries no authority.
type ExploitabilityVerdict string

const (
	ExploitabilityExploitable    ExploitabilityVerdict = "EXPLOITABLE"
	ExploitabilityNotExploitable ExploitabilityVerdict = "NOT_EXPLOITABLE"
	ExploitabilityInconclusive   ExploitabilityVerdict = "INCONCLUSIVE"
)

func (v ExploitabilityVerdict) Valid() bool {
	switch v {
	case ExploitabilityExploitable, ExploitabilityNotExploitable, ExploitabilityInconclusive:
		return true
	}
	return false
}

// TriageDecisionBasis names the evidence class the effective decision rests
// on. It is diagnostic provenance, never model input.
type TriageDecisionBasis string

const (
	TriageBasisObservedCallSite      TriageDecisionBasis = "OBSERVED_CALL_SITE"
	TriageBasisCallPath              TriageDecisionBasis = "AST_CALL_PATH"
	TriageBasisCallPathAbsent        TriageDecisionBasis = "AST_CALL_PATH_ABSENT"
	TriageBasisNoObservedCallSite    TriageDecisionBasis = "NO_OBSERVED_CALL_SITE"
	TriageBasisPrerequisiteAbsent    TriageDecisionBasis = "PREREQUISITE_ABSENT"
	TriageBasisAgentConsensus        TriageDecisionBasis = "AGENT_CONSENSUS"
	TriageBasisReviewedNegative      TriageDecisionBasis = "REVIEWED_NEGATIVE_ARGUMENT"
	TriageBasisInsufficientEvidence  TriageDecisionBasis = "INSUFFICIENT_EVIDENCE"
	TriageBasisContradictoryEvidence TriageDecisionBasis = "CONTRADICTORY_EVIDENCE"
)

func (b TriageDecisionBasis) Valid() bool {
	switch b {
	case TriageBasisObservedCallSite, TriageBasisCallPath, TriageBasisCallPathAbsent,
		TriageBasisNoObservedCallSite, TriageBasisPrerequisiteAbsent,
		TriageBasisAgentConsensus, TriageBasisReviewedNegative, TriageBasisInsufficientEvidence,
		TriageBasisContradictoryEvidence:
		return true
	}
	return false
}

// TriageRawOpinions preserves the three independent model opinions exactly as
// recorded. The effective top-level decision may differ from any of them; the
// raw values are never rewritten.
type TriageRawOpinions struct {
	InvestigatorVerdict    Verdict                   `json:"investigator_verdict"`
	InvestigatorConfidence DecisionConfidenceLevel   `json:"investigator_confidence"`
	BlindVerdict           Verdict                   `json:"blind_verdict,omitempty"`
	BlindConfidence        DecisionConfidenceLevel   `json:"blind_confidence,omitempty"`
	ChallengeDecision      AdversarialReviewDecision `json:"challenge_decision,omitempty"`
	ChallengeVerdict       Verdict                   `json:"challenge_verdict,omitempty"`
	ChallengeConfidence    DecisionConfidenceLevel   `json:"challenge_confidence,omitempty"`
}

func (o TriageRawOpinions) Validate() error {
	if !o.InvestigatorVerdict.Valid() {
		return fmt.Errorf("investigator_verdict %q is invalid", o.InvestigatorVerdict)
	}
	if !o.InvestigatorConfidence.Valid() {
		return fmt.Errorf("investigator_confidence %q is invalid", o.InvestigatorConfidence)
	}
	if o.BlindVerdict != "" && !o.BlindVerdict.Valid() {
		return fmt.Errorf("blind_verdict %q is invalid", o.BlindVerdict)
	}
	if o.BlindConfidence != "" && !o.BlindConfidence.Valid() {
		return fmt.Errorf("blind_confidence %q is invalid", o.BlindConfidence)
	}
	if o.ChallengeDecision != "" && !o.ChallengeDecision.Valid() {
		return fmt.Errorf("challenge_decision %q is invalid", o.ChallengeDecision)
	}
	if o.ChallengeVerdict != "" && !o.ChallengeVerdict.Valid() {
		return fmt.Errorf("challenge_verdict %q is invalid", o.ChallengeVerdict)
	}
	if o.ChallengeConfidence != "" && !o.ChallengeConfidence.Valid() {
		return fmt.Errorf("challenge_confidence %q is invalid", o.ChallengeConfidence)
	}
	return nil
}

type triageDecision struct {
	Verdict      ExploitabilityVerdict
	Scope        string
	Confidence   DecisionConfidenceLevel
	Limitations  []string
	EvidenceRefs []string
	Action       HumanActionKind
	Basis        TriageDecisionBasis
	Raw          TriageRawOpinions
}

var triageActions = map[HumanActionKind]bool{
	HumanActionRemediate:                     true,
	HumanActionLowerPriority:                 true,
	HumanActionKeepOpen:                      true,
	HumanActionObtainEvidence:                true,
	HumanActionClose:                         true,
	HumanActionAcceptEnvironmentalMitigation: true,
}

func triageActionValid(kind HumanActionKind) bool {
	return triageActions[kind]
}

// validateTriageDecision enforces the productive mapping. It deliberately
// rejects an automatic CLOSE: closing still requires the existing
// negative-closure proof gates, which this artifact does not carry.
func (r RecommendationArtifact) validateTriageDecision() error {
	if !r.Exploitability.Valid() {
		return fmt.Errorf("invalid exploitability %q", r.Exploitability)
	}
	if strings.TrimSpace(r.ExploitabilityScope) == "" {
		return fmt.Errorf("exploitability_scope is required")
	}
	if !r.ExploitabilityConfidence.Valid() {
		return fmt.Errorf("invalid exploitability_confidence %q", r.ExploitabilityConfidence)
	}
	if len(r.ExploitabilityLimitations) == 0 {
		return fmt.Errorf("exploitability_limitations are required")
	}
	if err := validateStringList("exploitability_evidence_refs", r.ExploitabilityEvidenceRefs, true); err != nil {
		return err
	}
	if !triageActionValid(r.DecisionAction) {
		return fmt.Errorf("invalid decision_action %q", r.DecisionAction)
	}
	if !r.DecisionBasis.Valid() {
		return fmt.Errorf("invalid decision_basis %q", r.DecisionBasis)
	}
	if r.RawOpinions == nil {
		return fmt.Errorf("raw_opinions are required")
	}
	if err := r.RawOpinions.Validate(); err != nil {
		return fmt.Errorf("raw_opinions: %w", err)
	}
	switch r.Exploitability {
	case ExploitabilityExploitable:
		if r.DecisionAction == HumanActionClose || r.DecisionAction == HumanActionObtainEvidence {
			return fmt.Errorf("EXPLOITABLE cannot map to %s", r.DecisionAction)
		}
	case ExploitabilityNotExploitable:
		if r.DecisionAction == HumanActionClose {
			return fmt.Errorf("NOT_EXPLOITABLE cannot CLOSE without the negative-closure proof gates")
		}
		if r.DecisionAction == HumanActionRemediate {
			return fmt.Errorf("NOT_EXPLOITABLE must not REMEDIATE; a dependency update remains a separate recommendation")
		}
		if r.SchemaVersion == RecommendationSchemaVersionV2 && r.DecisionBasis != TriageBasisPrerequisiteAbsent && r.DecisionBasis != TriageBasisCallPathAbsent {
			return fmt.Errorf("NOT_EXPLOITABLE requires an admitted PREREQUISITE_ABSENT or STATIC_PATH_ABSENT fact; %s is not a negative basis", r.DecisionBasis)
		}
	case ExploitabilityInconclusive:
		if r.DecisionAction != HumanActionObtainEvidence {
			return fmt.Errorf("INCONCLUSIVE must OBTAIN_EVIDENCE, got %s", r.DecisionAction)
		}
	}
	return nil
}

// deriveTriageDecision computes the effective top-level decision. It never
// returns an authority field and never mutates its inputs.
func deriveTriageDecision(in RecommendationBuildInput, decisiveRefs []string, facts []ReachabilityFact) triageDecision {
	raw := rawOpinions(in)
	advisorySymbols := mergeAdvisorySymbols(in.AdvisorySymbols, AffectedSymbolNames(in.AffectedSymbols), advisorySymbolsFromObservations(in.Observations))
	targets := advisoryTargetsForDecision(in, advisorySymbols)

	baseScope := decisionScope(in, facts)
	baseLimitations := reachabilityFactLimitations(facts)
	baseLimitations = append(baseLimitations, rawOpinionLimitations(in)...)
	baseLimitations = append(baseLimitations,
		"raw model opinions and the investigator-authored recommendation text are preserved and are not rewritten by the effective decision",
		"scope is the analyzed static source/release build, not a shipped binary or every GOOS/GOARCH/tag configuration",
		"runtime reflection, plugins, generated code loaded at runtime and cgo-external code are outside static analysis")

	switch {
	case hasQualifiedStaticPath(facts, targets):
		fact := firstFactWithKindAndPath(facts, ReachabilityFactStaticPathObserved, ReachabilityPathResolvedEntrypoint)
		return triageDecision{
			Verdict:      ExploitabilityExploitable,
			Scope:        baseScope + "; a resolved, fully static call path from a product entrypoint to the vulnerable symbol was recorded",
			Confidence:   DecisionConfidenceHigh,
			Limitations:  dedupeStrings(append(baseLimitations, fact.Limitations...)),
			EvidenceRefs: decisionRefs(reachabilityFactRefs([]ReachabilityFact{fact}), decisiveRefs),
			Action:       HumanActionRemediate,
			Basis:        TriageBasisCallPath,
			Raw:          raw,
		}
	case hasProductStaticSite(facts, targets):
		fact := firstFactWithKindAndPath(facts, ReachabilityFactStaticPathObserved, ReachabilityPathProductStaticSite)
		limitations := append(baseLimitations, fact.Limitations...)
		if fact.TargetProvenance == ReachabilityTargetInvestigativeCandidate {
			limitations = append(limitations,
				"the target is an investigator-chosen candidate, not an advisory-defined symbol; the observed site proves source reachability to that candidate only")
		}
		return triageDecision{
			Verdict:      ExploitabilityExploitable,
			Scope:        baseScope + "; an observed call/reference site exists in the analyzed product scope",
			Confidence:   DecisionConfidenceHigh,
			Limitations:  dedupeStrings(limitations),
			EvidenceRefs: decisionRefs(reachabilityFactRefs([]ReachabilityFact{fact}), decisiveRefs),
			Action:       HumanActionRemediate,
			Basis:        TriageBasisObservedCallSite,
			Raw:          raw,
		}
	case admittedNegativeCoversTargets(facts, targets):
		fact := firstFactWithKind(facts, ReachabilityFactPrerequisiteAbsent)
		limitations := append(baseLimitations,
			fact.Reason,
			"even a proved package absence is not a product-wide safety verdict; closing still requires the existing negative-closure proof gates")
		return triageDecision{
			Verdict:      ExploitabilityNotExploitable,
			Scope:        baseScope + "; scoped to the replay-admitted, complete release import closure and the absent prerequisite " + fact.Subject,
			Confidence:   DecisionConfidenceMedium,
			Limitations:  dedupeStrings(append(limitations, fact.Limitations...)),
			EvidenceRefs: decisionRefs(reachabilityFactRefs([]ReachabilityFact{fact}), decisiveRefs),
			Action:       HumanActionLowerPriority,
			Basis:        TriageBasisPrerequisiteAbsent,
			Raw:          raw,
		}
	case admittedStaticPathAbsenceCoversTargets(facts, targets):
		fact := firstFactWithKind(facts, ReachabilityFactStaticPathAbsent)
		limitations := append(baseLimitations,
			fact.Reason,
			"the closed static graph is not a product-wide safety verdict; dynamic dispatch, reflection, runtime registration and unloaded modules remain outside it")
		return triageDecision{
			Verdict:      ExploitabilityNotExploitable,
			Scope:        baseScope + "; scoped to the closed reverse static caller graph over the loaded product and dependency scope",
			Confidence:   DecisionConfidenceMedium,
			Limitations:  dedupeStrings(append(limitations, fact.Limitations...)),
			EvidenceRefs: decisionRefs(reachabilityFactRefs([]ReachabilityFact{fact}), decisiveRefs),
			Action:       HumanActionLowerPriority,
			Basis:        TriageBasisCallPathAbsent,
			Raw:          raw,
		}
	case hasReachabilityConflict(facts):
		return triageDecision{
			Verdict:    ExploitabilityInconclusive,
			Scope:      baseScope,
			Confidence: DecisionConfidenceLow,
			Limitations: dedupeStrings(append(baseLimitations,
				"recorded reachability facts contain a concrete conflict; no exploitability verdict is derived from them")),
			EvidenceRefs: decisionRefs(reachabilityFactRefs(facts), decisiveRefs),
			Action:       HumanActionObtainEvidence,
			Basis:        TriageBasisContradictoryEvidence,
			Raw:          raw,
		}
	case unanimousExploitableConsensus(in, facts, targets):
		missing := "no typed AST call/reference probe was recorded for the affected package; the decision rests on independent agent analysis of cited evidence"
		scope := baseScope + "; source/dependency evidence only, with no typed product reachability site"
		if len(advisorySymbols) > 0 {
			missing = "no product source call path to the frozen affected symbols was established; declaration, dependency-internal caller and may-call probes do not connect product code to the subject, and the decision rests on independent agent analysis of cited evidence"
			scope = baseScope + "; no product source call path to the frozen affected symbols was established"
		}
		return triageDecision{
			Verdict:      ExploitabilityExploitable,
			Scope:        scope,
			Confidence:   consensusConfidence(in),
			Limitations:  dedupeStrings(append(baseLimitations, missing)),
			EvidenceRefs: decisionRefs(nil, decisiveRefs),
			Action:       HumanActionRemediate,
			Basis:        TriageBasisAgentConsensus,
			Raw:          raw,
		}
	}

	if unresolved := unresolvedFacts(facts); len(unresolved) > 0 {
		limitations := baseLimitations
		for _, fact := range unresolved {
			if strings.TrimSpace(fact.Reason) != "" {
				limitations = append(limitations, fact.Reason)
			}
			if strings.TrimSpace(fact.NextMeasurement) != "" {
				limitations = append(limitations, "next measurement: "+fact.NextMeasurement)
			}
		}
		return triageDecision{
			Verdict:      ExploitabilityInconclusive,
			Scope:        baseScope,
			Confidence:   DecisionConfidenceLow,
			Limitations:  dedupeStrings(append(limitations, "no admitted negative fact and no typed product positive fact were recorded; the finding stays open")),
			EvidenceRefs: decisionRefs(reachabilityFactRefs(facts), decisiveRefs),
			Action:       HumanActionObtainEvidence,
			Basis:        TriageBasisInsufficientEvidence,
			Raw:          raw,
		}
	}

	// A unanimous NOT_EXPLOITABLE opinion is still an opinion. Without an
	// admitted PREREQUISITE_ABSENT fact it cannot support a negative.
	if verdict, _, ok := unanimousEvidenceBackedVerdict(in); ok && verdict == ExploitabilityNotExploitable {
		return triageDecision{
			Verdict:    ExploitabilityInconclusive,
			Scope:      baseScope,
			Confidence: DecisionConfidenceLow,
			Limitations: dedupeStrings(append(baseLimitations,
				"the independent opinions agreed on a negative, but no admitted closed-scope PREREQUISITE_ABSENT fact supports it",
				"model agreement and confidence labels cannot fill a coverage gap")),
			EvidenceRefs: decisionRefs(nil, decisiveRefs),
			Action:       HumanActionObtainEvidence,
			Basis:        TriageBasisInsufficientEvidence,
			Raw:          raw,
		}
	}

	return triageDecision{
		Verdict:    ExploitabilityInconclusive,
		Scope:      baseScope,
		Confidence: DecisionConfidenceLow,
		Limitations: dedupeStrings(append(baseLimitations,
			"no admitted negative fact, no typed product positive fact and no unanimous evidence-backed positive opinion were recorded")),
		EvidenceRefs: decisionRefs(reachabilityFactRefs(facts), decisiveRefs),
		Action:       HumanActionObtainEvidence,
		Basis:        TriageBasisInsufficientEvidence,
		Raw:          raw,
	}
}

func rawOpinions(in RecommendationBuildInput) TriageRawOpinions {
	raw := TriageRawOpinions{
		InvestigatorVerdict:    in.InvestigatorAssessment.Verdict,
		InvestigatorConfidence: in.InvestigatorAssessment.Confidence.Level,
	}
	if raw.InvestigatorConfidence == "" {
		raw.InvestigatorConfidence = DecisionConfidenceLow
	}
	if in.BlindAssessment != nil {
		raw.BlindVerdict = in.BlindAssessment.Verdict
		raw.BlindConfidence = in.BlindAssessment.Confidence.Level
	}
	if in.Review != nil {
		raw.ChallengeDecision = in.Review.Decision
		raw.ChallengeVerdict = in.Review.Verdict
		raw.ChallengeConfidence = in.Review.Confidence.Level
	}
	return raw
}

func rawOpinionLimitations(in RecommendationBuildInput) []string {
	var out []string
	appendUncertainties := func(confidence DecisionConfidence) {
		for _, text := range confidence.MaterialUncertainties {
			if strings.TrimSpace(text) != "" {
				out = append(out, text)
			}
		}
	}
	appendUncertainties(in.InvestigatorAssessment.Confidence)
	if in.BlindAssessment != nil {
		appendUncertainties(in.BlindAssessment.Confidence)
	}
	if in.Review != nil {
		appendUncertainties(in.Review.Confidence)
		for _, text := range in.Review.RemainingUncertainties {
			if strings.TrimSpace(text) != "" {
				out = append(out, text)
			}
		}
	}
	return out
}

// unanimousEvidenceBackedVerdict requires all three independent opinions to
// agree on a definite verdict and the investigator to cite at least one
// decisive claim with evidence.
func unanimousEvidenceBackedVerdict(in RecommendationBuildInput) (ExploitabilityVerdict, DecisionConfidenceLevel, bool) {
	if in.BlindAssessment == nil || in.Review == nil {
		return "", "", false
	}
	verdict := in.InvestigatorAssessment.Verdict
	if verdict != VerdictExploitable && verdict != VerdictNotExploitable {
		return "", "", false
	}
	if in.BlindAssessment.Verdict != verdict || in.Review.Verdict != verdict {
		return "", "", false
	}
	if in.Review.Decision != AdversarialReviewAccept {
		return "", "", false
	}
	if !hasDecisiveEvidence(in.InvestigatorAssessment) {
		return "", "", false
	}
	if verdict == VerdictNotExploitable && in.InvestigatorAssessment.NegativeArgument == nil {
		return "", "", false
	}
	out := ExploitabilityNotExploitable
	if verdict == VerdictExploitable {
		out = ExploitabilityExploitable
	}
	return out, lowestConfidence(in.InvestigatorAssessment.Confidence.Level, in.BlindAssessment.Confidence.Level, in.Review.Confidence.Level), true
}

func hasDecisiveEvidence(a AgentAssessment) bool {
	evidence := map[string]bool{}
	for _, ev := range a.Evidence {
		evidence[ev.ID] = true
	}
	for _, claim := range a.Claims {
		if !claim.DecisionRelevant {
			continue
		}
		if len(claim.EvidenceRefs) > 0 {
			return true
		}
	}
	return len(evidence) > 0
}

func lowestConfidence(levels ...DecisionConfidenceLevel) DecisionConfidenceLevel {
	rank := map[DecisionConfidenceLevel]int{DecisionConfidenceLow: 0, DecisionConfidenceMedium: 1, DecisionConfidenceHigh: 2}
	lowest := DecisionConfidenceHigh
	seen := false
	for _, level := range levels {
		if level == "" {
			return DecisionConfidenceLow
		}
		r, ok := rank[level]
		if !ok {
			return DecisionConfidenceLow
		}
		seen = true
		if r < rank[lowest] {
			lowest = level
		}
	}
	if !seen {
		return DecisionConfidenceLow
	}
	return lowest
}

func decisionScope(in RecommendationBuildInput, facts []ReachabilityFact) string {
	parts := []string{"scoped to the analyzed source/release snapshot"}
	if in.Scope.SnapshotHash != "" {
		parts = append(parts, in.Scope.SnapshotHash)
	}
	if dep := in.Dependency; dep != nil && dep.ModulePath != "" {
		detail := dep.ModulePath
		if dep.ObservedVersion != "" {
			detail += "@" + dep.ObservedVersion
		}
		if dep.ManifestSpan != "" {
			detail += " (" + dep.ManifestSpan + ")"
		}
		parts = append(parts, "affected dependency "+detail)
	}
	if entry := firstFactEntrypoint(facts); entry != "" {
		parts = append(parts, "release entrypoint "+entry)
	}
	return strings.Join(parts, "; ")
}

func mergeAdvisorySymbols(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, group := range groups {
		for _, symbol := range group {
			symbol = strings.TrimSpace(symbol)
			if symbol == "" || seen[symbol] {
				continue
			}
			seen[symbol] = true
			out = append(out, symbol)
		}
	}
	sort.Strings(out)
	return out
}

func advisorySymbolsFromObservations(observations []RecordedObservation) []string {
	var out []string
	for _, obs := range observations {
		if obs.Tool != "lookup_advisory" {
			continue
		}
		var doc struct {
			AffectedSymbols []struct {
				Package string `json:"package"`
				Symbol  string `json:"symbol"`
			} `json:"affected_symbols"`
		}
		if err := json.Unmarshal(obs.Payload, &doc); err != nil {
			continue
		}
		for _, symbol := range doc.AffectedSymbols {
			full := strings.TrimSpace(symbol.Symbol)
			if symbol.Package != "" && full != "" {
				full = symbol.Package + "." + full
			}
			if full != "" {
				out = append(out, full)
			}
		}
	}
	return mergeAdvisorySymbols(out)
}

func decisionRefs(primary, fallback []string) []string {
	out := append([]string(nil), primary...)
	out = append(out, fallback...)
	out = dedupeStrings(out)
	sort.Strings(out)
	if len(out) == 0 {
		out = []string{"no recorded evidence reference"}
	}
	return out
}

// advisoryTargetsForDecision recovers the advisory-defined exact subjects for
// negative coverage. Empty targets never mean an exhaustive empty set.
func advisoryTargetsForDecision(in RecommendationBuildInput, advisorySymbols []string) []reachabilityTarget {
	input := ReachabilityFactInput{
		FindingID:             in.FindingID,
		Scope:                 in.Scope,
		SnapshotHash:          in.SnapshotHash,
		Dependency:            in.Dependency,
		AdvisorySymbols:       in.AdvisorySymbols,
		AffectedSymbols:       in.AffectedSymbols,
		Observations:          in.Observations,
		BlindObservations:     in.BlindObservations,
		ChallengeObservations: in.ChallengeObservations,
	}
	var out []reachabilityTarget
	seen := map[string]bool{}
	for _, target := range collectReachabilityTargets(input) {
		if target.Provenance != ReachabilityTargetAdvisoryDefined || seen[target.Subject] {
			continue
		}
		seen[target.Subject] = true
		out = append(out, target)
	}
	// The advisory symbol list is authoritative even when no lookup payload
	// is present in this observation set.
	for _, name := range advisorySymbols {
		if seen[name] {
			continue
		}
		seen[name] = true
		pkg, symbol := splitExactSubject(name)
		out = append(out, reachabilityTarget{
			Subject: name, Package: pkg, Symbol: symbol, PackageOnly: symbol == "",
			Provenance: ReachabilityTargetAdvisoryDefined,
		})
	}
	return out
}

func firstFactWithKind(facts []ReachabilityFact, kind ReachabilityFactKind) ReachabilityFact {
	for _, fact := range facts {
		if fact.Kind == kind {
			return fact
		}
	}
	return ReachabilityFact{}
}

func firstFactWithKindAndPath(facts []ReachabilityFact, kind ReachabilityFactKind, pathKind string) ReachabilityFact {
	var fallback ReachabilityFact
	for _, fact := range facts {
		if fact.Kind != kind || fact.PathKind != pathKind {
			continue
		}
		if fact.TargetProvenance == ReachabilityTargetAdvisoryDefined {
			return fact
		}
		if fallback.Kind == "" {
			fallback = fact
		}
	}
	return fallback
}

func hasQualifiedStaticPath(facts []ReachabilityFact, _ []reachabilityTarget) bool {
	for _, fact := range facts {
		if fact.Kind != ReachabilityFactStaticPathObserved || fact.PathKind != ReachabilityPathResolvedEntrypoint || !fact.Qualified {
			continue
		}
		// An investigator-chosen candidate is not an advisory-defined subject:
		// its path proves reachability to that candidate only and cannot carry
		// the high-confidence AST_CALL_PATH decision.
		if fact.TargetProvenance != ReachabilityTargetAdvisoryDefined {
			continue
		}
		return true
	}
	return false
}

func hasProductStaticSite(facts []ReachabilityFact, targets []reachabilityTarget) bool {
	allowCandidate := !hasAdvisorySymbolTargets(targets)
	for _, fact := range facts {
		if fact.Kind != ReachabilityFactStaticPathObserved || fact.PathKind != ReachabilityPathProductStaticSite {
			continue
		}
		if fact.TargetProvenance == ReachabilityTargetAdvisoryDefined || allowCandidate {
			return true
		}
	}
	return false
}

func hasAdvisorySymbolTargets(targets []reachabilityTarget) bool {
	for _, target := range targets {
		if target.Provenance == ReachabilityTargetAdvisoryDefined && target.Symbol != "" {
			return true
		}
	}
	return false
}

// admittedNegativeCoversTargets requires every advisory-defined exact subject
// to be covered by an admitted package-absence fact in the same package, with
// no unresolved positive lead or conflict for that subject.
func admittedNegativeCoversTargets(facts []ReachabilityFact, targets []reachabilityTarget) bool {
	var absences []ReachabilityFact
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactPrerequisiteAbsent {
			absences = append(absences, fact)
		}
	}
	if len(absences) == 0 {
		return false
	}
	for _, target := range targets {
		covered := false
		for _, absence := range absences {
			if sameReachabilityPackage(target.Package, absence.Package) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactPrerequisiteAbsent {
			continue
		}
		if fact.Conflict {
			return false
		}
		// A synthetic "no probe recorded" placeholder is not a measurement;
		// the admitted package absence already covers that package's named
		// surface. A concrete unresolved lead with a witness still blocks.
		if fact.Kind == ReachabilityFactUnresolved && len(fact.Witnesses) > 0 &&
			fact.ScanScope != "no probe recorded" {
			return false
		}
	}
	return true
}

// unresolvedFactBlocksAdvisoryAbsence reports whether one UNRESOLVED fact is
// attributable to an advisory-defined exact symbol target. A failed probe
// with no exact subject, or an investigative candidate that cannot be tied to
// an advisory target, is a recorded limitation: it cannot be silently
// promoted into a blocker for an otherwise complete advisory batch absence.
func unresolvedFactBlocksAdvisoryAbsence(fact ReachabilityFact, targets []reachabilityTarget) bool {
	if fact.Kind != ReachabilityFactUnresolved {
		return false
	}
	if fact.Conflict {
		return true
	}
	if strings.TrimSpace(fact.Subject) == "" {
		return false
	}
	for _, target := range targets {
		if target.Provenance != ReachabilityTargetAdvisoryDefined || target.PackageOnly || target.Symbol == "" {
			continue
		}
		if fact.Subject == target.Subject {
			return true
		}
		if fact.Symbol != "" && fact.Package == target.Package && fact.Symbol == target.Symbol {
			return true
		}
	}
	return false
}

// admittedStaticPathAbsenceCoversTargets requires every advisory-defined
// exact symbol subject to be covered by a qualified STATIC_PATH_ABSENT fact
// for the same exact subject, with no same-subject positive path or conflict.
func admittedStaticPathAbsenceCoversTargets(facts []ReachabilityFact, targets []reachabilityTarget) bool {
	var absences []ReachabilityFact
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactStaticPathAbsent && fact.Qualified {
			absences = append(absences, fact)
		}
	}
	if len(absences) == 0 {
		return false
	}
	symbolTargets := 0
	for _, target := range targets {
		if target.Provenance != ReachabilityTargetAdvisoryDefined {
			continue
		}
		if target.PackageOnly {
			if target.FromSymbol {
				// Derived from an exact symbol; the symbol fact covers it.
				continue
			}
			// A complete advisory symbol batch for this package covers the
			// package's named surface. An independently affected package
			// with no symbol batch needs its own package-level absence fact.
			batch := 0
			batchCovered := 0
			for _, symbolTarget := range targets {
				if symbolTarget.Provenance != ReachabilityTargetAdvisoryDefined ||
					symbolTarget.PackageOnly || symbolTarget.Package != target.Package {
					continue
				}
				batch++
				for _, absence := range absences {
					if absence.Subject == symbolTarget.Subject {
						batchCovered++
						break
					}
				}
			}
			if batch > 0 && batchCovered == batch {
				continue
			}
			covered := false
			for _, fact := range facts {
				if fact.Kind == ReachabilityFactPrerequisiteAbsent && fact.Qualified &&
					sameReachabilityPackage(fact.Package, target.Package) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
			continue
		}
		if target.Symbol == "" {
			continue
		}
		symbolTargets++
		covered := false
		for _, absence := range absences {
			if absence.Subject == target.Subject {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	if symbolTargets == 0 {
		// A package-only target has no exact symbol whose static caller
		// graph was closed; a symbol trace cannot cover it.
		return false
	}
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactStaticPathAbsent && fact.Qualified {
			continue
		}
		if fact.Conflict {
			return false
		}
		if fact.Kind == ReachabilityFactStaticPathObserved {
			for _, absence := range absences {
				if fact.Subject == absence.Subject {
					return false
				}
			}
		}
		if unresolvedFactBlocksAdvisoryAbsence(fact, targets) {
			return false
		}
	}
	return true
}

func hasReachabilityConflict(facts []ReachabilityFact) bool {
	for _, fact := range facts {
		if fact.Conflict {
			return true
		}
	}
	return false
}

func unresolvedFacts(facts []ReachabilityFact) []ReachabilityFact {
	var out []ReachabilityFact
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactUnresolved {
			out = append(out, fact)
		}
	}
	return out
}

func unanimousExploitableConsensus(in RecommendationBuildInput, facts []ReachabilityFact, targets []reachabilityTarget) bool {
	verdict, _, ok := unanimousEvidenceBackedVerdict(in)
	if !ok || verdict != ExploitabilityExploitable {
		return false
	}
	// Consensus cannot fill a wholly missing exact-subject evidence base.
	// When the advisory names symbols, at least one real reachability probe
	// must have targeted an exact subject; the synthetic "no probe recorded"
	// placeholder is not evidence.
	if hasAdvisorySymbolTargets(targets) {
		probed := false
		for _, fact := range facts {
			if fact.ScanScope != "no probe recorded" && len(fact.ObservationRefs) > 0 {
				probed = true
				break
			}
		}
		if !probed {
			return false
		}
	}
	return true
}

func consensusConfidence(in RecommendationBuildInput) DecisionConfidenceLevel {
	if _, confidence, ok := unanimousEvidenceBackedVerdict(in); ok {
		return confidence
	}
	return DecisionConfidenceLow
}

func reachabilityFactLimitations(facts []ReachabilityFact) []string {
	var out []string
	for _, fact := range facts {
		out = append(out, fact.Limitations...)
		if fact.Kind == ReachabilityFactPrerequisiteAbsent && strings.TrimSpace(fact.Reason) != "" {
			out = append(out, fact.Reason)
		}
	}
	return dedupeStrings(out)
}

func reachabilityFactRefs(facts []ReachabilityFact) []string {
	var out []string
	for _, fact := range facts {
		for _, ref := range fact.ObservationRefs {
			out = append(out, "obs:"+ref.ID)
		}
		out = append(out, fact.VerificationRefs...)
	}
	return dedupeStrings(out)
}

func firstFactEntrypoint(facts []ReachabilityFact) string {
	for _, fact := range facts {
		if strings.TrimSpace(fact.Entrypoint) != "" {
			return fact.Entrypoint
		}
	}
	return ""
}
