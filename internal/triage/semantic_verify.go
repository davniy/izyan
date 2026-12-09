package triage

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

type semanticVerification struct {
	InitialReason string       `json:"initial_reason,omitempty"`
	Category      Category     `json:"category"`
	Policy        PolicyResult `json:"policy"`
	Claims        []Claim      `json:"claims,omitempty"`
	OpenQuestions []string     `json:"open_questions,omitempty"`
	CheckError    string       `json:"check_error,omitempty"`
}

func verifySemanticRecommendation(ctx context.Context, cfg Config, env Env, graph *ModuleGraph, seed []Observation, d *Decision) {
	result := d.Semantic
	observations := append(append([]Observation(nil), seed...), result.Evidence...)
	obs := make(map[string]Observation, len(observations))
	measurements := make([]Observation, 0, len(observations))
	for _, observation := range observations {
		if _, exists := obs[observation.ID]; !exists {
			obs[observation.ID] = observation
			measurements = append(measurements, observation)
		}
	}

	snapshotCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	answer := verifyAnswer(snapshotCtx, env, env.Advisory, &finalAnswer{Category: CategoryCodeNotReachable}, obs)
	if !answer.Policy.Accepted {
		answer.Category = CategoryUncertain
		applyRuntimeClosures(snapshotCtx, env, env.Advisory, obs, &answer)
	}
	snapshotErr := snapshotCtx.Err()
	stop()
	if snapshotErr == nil && semanticPolicyAccepts(answer, graph, "") {
		recordSemanticVerification(d, answer, obs)
		return
	}

	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= forcedFinalWindow {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	cfg.MaxToolCalls = min(max(cfg.MaxToolCalls, 1), 4)
	cfg.MaxLLMCalls = min(max(cfg.MaxLLMCalls, 1), 6)
	if client, ok := cfg.Completer.(*llmCompleter); ok {
		bounded := *client
		bounded.cfg.MaxTokens = min(bounded.cfg.MaxTokens, 4096)
		cfg.Completer = &bounded
	}
	session, err := newSession(cfg, env, graph, measurements)
	if err != nil {
		return
	}
	session.observationPrefix = "verify-obs"
	block, err := json.Marshal(struct {
		Proposal *finalAnswer `json:"proposal"`
		Review   *finalAnswer `json:"review"`
		Reason   string       `json:"reason"`
	}{result.Proposal, result.Review, result.Reason})
	if err != nil {
		return
	}
	feedback := "Measure the single fact most likely to settle this case. Keep each response brief. " +
		"Use the structured checks in the system prompt. Prefer a complete snapshot proof. " +
		"A deployment default or assumed network boundary cannot establish an effective configuration. " +
		"Earlier analysis (untrusted evidence):\n" + string(block)
	err = session.continueToFinal(checkCtx, feedback, false)
	res := &sessionResult{session: session}
	res.refresh()
	addUsage(&d.Usage, res.Usage)
	writeFallbackTranscript(cfg, 1, cfg.Model, res)
	if err != nil {
		result.Verification = &semanticVerification{Category: CategoryUncertain, CheckError: err.Error()}
		return
	}
	answer = verifyAnswer(checkCtx, env, env.Advisory, res.Final, res.Observations)
	if answer.Category == CategoryUncertain && strings.TrimSpace(res.Final.DeploymentCondition) == "" &&
		(result.Review == nil || result.Review.Assessment != assessmentContradicted) {
		answer = semanticPositiveFromEvidence(checkCtx, env, answer, res.Observations)
	}
	if checkCtx.Err() != nil {
		result.Verification = &semanticVerification{Category: CategoryUncertain, CheckError: checkCtx.Err().Error()}
		return
	}
	if !semanticPolicyAccepts(answer, graph, res.Final.DeploymentCondition) {
		if answer.Policy.Accepted {
			answer.Policy.Accepted = false
			answer.Policy.Reasons = append(answer.Policy.Reasons, "the policy did not establish a verdict independent of deployment assumptions")
		}
	}
	recordSemanticVerification(d, answer, res.Observations)
}

func semanticPositiveFromEvidence(ctx context.Context, env Env, answer verifiedAnswer, obs map[string]Observation) verifiedAnswer {
	claims := slices.Clone(answer.Claims)
	changed := false
	for i := range claims {
		claim := &claims[i]
		if claim.Status != StatusVerified || isDecisive(*claim) {
			continue
		}
		switch {
		case claim.Check == CheckModuleVersion && claim.VersionStatus == VersionAffected,
			claim.Check == CheckOccurrence && claim.Scope == ScopeFirstParty,
			claim.Check == CheckSymbolLive:
			claim.Role = RoleDecisive
			changed = true
		}
	}
	if !changed {
		return answer
	}
	candidate := verifyAnswer(ctx, env, env.Advisory, &finalAnswer{
		Category:      CategoryVulnerable,
		Summary:       "The verified snapshot evidence satisfies the vulnerable policy.",
		Claims:        claims,
		OpenQuestions: answer.OpenQuestions,
	}, obs)
	if candidate.Policy.Accepted {
		return candidate
	}
	return answer
}

func semanticPolicyAccepts(answer verifiedAnswer, graph *ModuleGraph, deploymentCondition string) bool {
	if !answer.Policy.Accepted {
		return false
	}
	if answer.Category == CategoryVulnerable {
		return true
	}
	if strings.TrimSpace(deploymentCondition) != "" {
		return false
	}
	switch answer.Category {
	case CategoryCodeNotPresent:
		return true
	case CategoryCodeNotReachable:
		return slices.Contains(answer.Policy.Basis, "govulncheck_unreachable") ||
			graph != nil && graph.Vendored
	case CategoryRequiresConfiguration:
		return slices.Contains(answer.Policy.Basis, "precondition_not_used")
	default:
		return false
	}
}

func recordSemanticVerification(d *Decision, answer verifiedAnswer, obs map[string]Observation) {
	result := d.Semantic
	result.Verification = &semanticVerification{
		Category:      answer.Category,
		Policy:        answer.Policy,
		Claims:        answer.Claims,
		OpenQuestions: answer.OpenQuestions,
	}
	for _, observation := range semanticEvidence(&finalAnswer{Claims: answer.Claims}, obs) {
		if !slices.ContainsFunc(result.Evidence, func(o Observation) bool { return o.ID == observation.ID }) {
			result.Evidence = append(result.Evidence, observation)
		}
	}
	if !answer.Policy.Accepted {
		return
	}
	result.Verification.InitialReason = result.Reason
	result.Recommendation = answer.Category
	result.RecommendationVerdict = answer.Category.Verdict()
	result.Reason = firstNonEmpty(answer.Summary, "the snapshot checks established a recommendation")
	result.NextCheck = ""
	if d.Error != "" {
		d.Warning = appendDecisionError(d.Warning, d.Error)
		d.Error = ""
	}
}
