package triage

import (
	"fmt"
	"strings"
)

// CLI exit codes for `izyan triage`. A policy threshold hit is not a
// technical failure, so it gets its own code distinct from input/agent/fact
// gate errors.
const (
	// ExitCodeOK — all completed assessments passed the configured thresholds.
	ExitCodeOK = 0
	// ExitCodePolicy — at least one assessment matched a --fail-on threshold.
	ExitCodePolicy = 1
	// ExitCodeError — technical failure: bad input, agent run error, fact gate
	// failure, or an unknown --fail-on value.
	ExitCodeError = 2
)

// FailOn is one historical --fail-on threshold for the decision-package.v4
// triage CLI. It reads diagnostic machine axes, not the LLM-first authority:
// new callers use ResolutionFailOn against FinalResolution instead.
type FailOn string

// The spec §2.3 fail-on thresholds for decision packages. They are the
// only values --fail-on and policy.fail_on accept: the compatibility
// assessment-level thresholds (exploitable/unverified-negative/
// inconclusive) are gone; an unknown value still fails closed.
const (
	FailOnUnchanged             FailOn = "unchanged"
	FailOnLowSupport            FailOn = "low-support"
	FailOnConditional           FailOn = "conditional"
	FailOnUnverifiedDisposition FailOn = "unverified-disposition"
)

// PackagePolicyHit reports whether the composed package trips one §2.3
// threshold. The check is pure policy evaluation — no field of the package
// is ever mutated, and a hit is a delivery/policy signal, never a statement
// about safety. Each threshold reads exactly one result axis:
//
//   - unchanged: the machine disposition establishes no reduction;
//   - low-support: the human support derived from the decisive premises is
//     INSUFFICIENT or LIMITED;
//   - conditional: decisive human assumptions/unknowns or machine
//     conditional premises remain open;
//   - unverified-disposition: the machine recorded demotions or an
//     admission limitation, so the entitlement to a reduction was not
//     established.
func PackagePolicyHit(p DecisionPackage, f FailOn) bool {
	switch f {
	case FailOnUnchanged:
		return p.MachineDisposition.Recommendation == RecommendationUnchanged
	case FailOnLowSupport:
		return p.Support.Level == SupportLevelInsufficient || p.Support.Level == SupportLevelLimited
	case FailOnConditional:
		if len(p.Unknowns) > 0 {
			return true
		}
		for _, pr := range p.Premises {
			switch pr.Basis {
			case PremiseAssumed, PremiseUnresolved, PremiseConflicting:
				return true
			}
		}
		if len(p.MachineDisposition.ConditionalProfiles) > 0 {
			return true
		}
		for _, a := range p.MachineDisposition.ResidualAssumptions {
			if a.Status != ConditionSatisfied {
				return true
			}
		}
		return false
	case FailOnUnverifiedDisposition:
		return len(p.MachineDisposition.Demotions) > 0
	}
	return false
}

func (f FailOn) Valid() bool {
	switch f {
	case FailOnUnchanged, FailOnLowSupport, FailOnConditional, FailOnUnverifiedDisposition:
		return true
	}
	return false
}

// ParseFailOn validates one --fail-on flag value.
func ParseFailOn(s string) (FailOn, error) {
	f := FailOn(s)
	if !f.Valid() {
		return "", fmt.Errorf("unknown --fail-on %q (want unchanged|low-support|conditional|unverified-disposition)", s)
	}
	return f, nil
}

// EvaluateMachineAutomation derives the historical decision-package.v4
// machine policy outcome from the machine disposition alone. It is retained
// only to decode/audit v4 records and to fill their historical automation
// field: it is NOT a live triage authority and decision-package.v5 has no
// automation field. New code must consume FinalResolution.
//
// The verdict × reference-completeness matrix it replaces is gone: the model
// judgment, the proposed human action, the derived support and a human
// acceptance can never raise or lower it.
//
//   - BLOCK when a machine prerequisite is invalid or failed: fact
//     validation is FAILED/unknown, the recommendation is invalid, a
//     demotion withdrew the reduction, or the arbitration recorded a
//     divergence the machine layer could not resolve;
//   - WARN for every valid package whose machine disposition establishes
//     no reduction — including a stated machine limitation such as absent
//     severity metadata;
//   - ALLOW only for a machine reduction the rule/check/proof path actually
//     admitted: a complete fact basis with no recorded demotion and no
//     still-open blocking premise.
func EvaluateMachineAutomation(m MachineDisposition, validation FactValidationStatus) AutomationStatus {
	if validation != ValidationComplete && validation != ValidationPartial {
		return AutomationBlock
	}
	if !m.Recommendation.Valid() {
		return AutomationBlock
	}
	if m.Recommendation == RecommendationUnchanged {
		return AutomationWarn
	}
	if len(m.Demotions) > 0 || m.Arbitration == ArbitrationDivergeHuman {
		return AutomationBlock
	}
	for _, c := range m.ResidualAssumptions {
		if c.Status != ConditionSatisfied && strings.HasPrefix(c.Effect, "blocks_") {
			return AutomationBlock
		}
	}
	if validation != ValidationComplete {
		// The reduction is admissible, but a partial fact basis is not a
		// complete automation basis.
		return AutomationWarn
	}
	return AutomationAllow
}

// ExitCode evaluates the historical decision-package.v4 run against the
// configured --fail-on thresholds. The LLM-first CLI path uses
// ResolutionExitCode. ExitCodeError (2) wins whenever any finding failed
// technically — a technical error is never masked by a policy outcome — and
// whenever a successful assessment lacks its decision package or a threshold
// value is invalid, since both are configuration/consistency errors that must fail
// closed rather than be silently ignored. Otherwise ExitCodePolicy (1) when
// at least one composed package trips a configured threshold, else
// ExitCodeOK (0). An empty failOn list means no thresholds are configured:
// nothing can trip and the run passes. Policy evaluation is pure: it never
// mutates recommendation, facts, rationale or audit.
func ExitCode(assessments []Assessment, decisions []DecisionPackage, failures int, failOn []FailOn) int {
	for _, f := range failOn {
		if !f.Valid() {
			return ExitCodeError
		}
	}
	if failures > 0 {
		return ExitCodeError
	}
	if len(decisions) < len(assessments) {
		return ExitCodeError
	}
	for _, p := range decisions {
		for _, f := range failOn {
			if PackagePolicyHit(p, f) {
				return ExitCodePolicy
			}
		}
	}
	return ExitCodeOK
}

// ResolutionFailOn is the LLM-first CI policy vocabulary. It reads the one
// code-owned FinalResolution and never the historical machine-disposition
// automation field. The legacy decision-package.v4 thresholds above describe
// a diagnostic axis and remain only for the pre-cutover CLI; new callers use
// this vocabulary.
type ResolutionFailOn string

const (
	// ResolutionFailOnHumanRequired trips when the agents/verifier did not
	// satisfy the automatic-resolution contract and a human packet was
	// prepared.
	ResolutionFailOnHumanRequired ResolutionFailOn = "human-required"
	// ResolutionFailOnUnauthorized trips when a decided outcome exists but
	// was not authorized (shadow mode or a closure cap).
	ResolutionFailOnUnauthorized ResolutionFailOn = "unauthorized"
	// ResolutionFailOnExploitable trips on an authorized or recorded
	// EXPLOITABLE decision.
	ResolutionFailOnExploitable ResolutionFailOn = "exploitable"
	// ResolutionFailOnNotDecided trips on any non-DECIDED outcome.
	ResolutionFailOnNotDecided ResolutionFailOn = "not-decided"
)

// Valid reports whether f belongs to the resolution vocabulary. The obsolete
// machine-disposition thresholds ("unchanged", "low-support", "conditional",
// "unverified-disposition") are intentionally not accepted here: silently
// aliasing them would preserve the old authority under a new name.
func (f ResolutionFailOn) Valid() bool {
	switch f {
	case ResolutionFailOnHumanRequired, ResolutionFailOnUnauthorized,
		ResolutionFailOnExploitable, ResolutionFailOnNotDecided:
		return true
	}
	return false
}

// ParseResolutionFailOn validates one resolution-vocabulary --fail-on value.
func ParseResolutionFailOn(s string) (ResolutionFailOn, error) {
	f := ResolutionFailOn(s)
	if !f.Valid() {
		return "", fmt.Errorf("unknown resolution --fail-on %q (want human-required|unauthorized|exploitable|not-decided)", s)
	}
	return f, nil
}

// ResolutionPolicyHit reports whether one final resolution trips f. It is a
// pure read of the authority object: deterministic diagnostics and the
// historical machine disposition cannot influence it.
func ResolutionPolicyHit(r FinalResolution, f ResolutionFailOn) bool {
	switch f {
	case ResolutionFailOnHumanRequired:
		return r.Outcome == ResolutionOutcomeHumanRequired
	case ResolutionFailOnUnauthorized:
		return r.Outcome == ResolutionOutcomeDecided && !r.Authorized
	case ResolutionFailOnExploitable:
		return r.Outcome == ResolutionOutcomeDecided && r.Verdict == ResolutionVerdictExploitable
	case ResolutionFailOnNotDecided:
		return r.Outcome != ResolutionOutcomeDecided
	}
	return false
}

// ResolutionExitCode evaluates decision-package.v5 resolutions against the
// configured resolution thresholds. ExitCodeError (2) wins whenever a
// technical failure or missing exact input was recorded, any package is
// malformed, a threshold value is invalid, or the caller reports a failure:
// a technical error is never masked by a policy outcome. Otherwise
// ExitCodePolicy (1) applies when at least one resolution trips a threshold,
// else ExitCodeOK (0). An empty failOn list means no thresholds are
// configured and the run passes.
func ResolutionExitCode(packages []AgentDecisionPackage, failures int, failOn []ResolutionFailOn) int {
	for _, f := range failOn {
		if !f.Valid() {
			return ExitCodeError
		}
	}
	if failures > 0 {
		return ExitCodeError
	}
	for _, p := range packages {
		if err := p.Validate(); err != nil {
			return ExitCodeError
		}
		switch p.Resolution.Outcome {
		case ResolutionOutcomeFailed, ResolutionOutcomeInputUnavailable:
			// A terminal technical/input state is an error channel, not a
			// policy threshold hit.
			return ExitCodeError
		}
	}
	for _, p := range packages {
		for _, f := range failOn {
			if ResolutionPolicyHit(p.Resolution, f) {
				return ExitCodePolicy
			}
		}
	}
	return ExitCodeOK
}
