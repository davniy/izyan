package triage

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
)

type semanticConfiguration struct {
	Scope        string   `json:"scope"`
	Prerequisite string   `json:"prerequisite"`
	Exclusion    string   `json:"exclusion"`
	Boundary     string   `json:"boundary"`
	Observations []string `json:"observations"`
}

func (c *semanticConfiguration) scopeLabel() string {
	if c.Scope == "default_configuration" {
		return "source defaults"
	}
	return "shipped code"
}

func canNarrowSemanticRecommendation(proposal *finalAnswer) bool {
	return proposal.Category == CategoryCodeNotReachable && proposal.Configuration == nil &&
		strings.TrimSpace(proposal.DeploymentCondition) == ""
}

func sourceObservationProblem(o Observation) string {
	if !semanticObservationSucceeded(o) || obsHashText(o.Result) != o.Hash {
		return "an unavailable source observation"
	}
	switch o.Kind {
	case KindRead, kindPackageGraph:
		return ""
	case KindSearch, KindSymbols:
		header, _, _ := strings.Cut(o.Result, "\n")
		if !strings.HasSuffix(header, " skipped=0") || strings.Contains(o.Result, "\n... truncated") {
			return "an incomplete source measurement"
		}
		return ""
	default:
		return "an observation outside product source analysis"
	}
}

func productReadPath(o Observation) string {
	if o.Kind != KindRead {
		return ""
	}
	rel, _ := obsArgString(o.Args, "path")
	if !path.IsAbs(rel) && !strings.HasPrefix(rel, "mod:") && scopeAccepts(ScopeFirstParty, path.Clean(rel)) {
		return rel
	}
	return ""
}

func semanticSourceIDs(obs map[string]Observation) (reads, other []string) {
	for id, observation := range obs {
		if sourceObservationProblem(observation) == "" {
			if file := productReadPath(observation); file != "" {
				reads = append(reads, fmt.Sprintf("%s (%s)", id, file))
			} else {
				other = append(other, id)
			}
		}
	}
	slices.Sort(reads)
	slices.Sort(other)
	return reads, other
}

func semanticConfigurationMeasurements(answer *finalAnswer, obs map[string]Observation) ([]Observation, string) {
	c := answer.Configuration
	if c.Scope != "default_configuration" && c.Scope != "shipped_code" {
		return nil, "use default_configuration or shipped_code for the configuration scope"
	}
	if strings.TrimSpace(c.Prerequisite) == "" || strings.TrimSpace(c.Exclusion) == "" || strings.TrimSpace(c.Boundary) == "" {
		return nil, "name the prerequisite, what excludes it and the boundary of the measured configuration"
	}
	if strings.TrimSpace(answer.DeploymentCondition) != "" {
		return nil, "the scoped conclusion still depends on an unmeasured deployment condition"
	}
	if len(c.Observations) == 0 {
		return nil, "cite the source observations for the configuration conclusion"
	}
	firstPartyRead := false
	seen := map[string]bool{}
	var measurements []Observation
	for _, id := range c.Observations {
		if seen[id] {
			continue
		}
		seen[id] = true
		o, ok := obs[id]
		if !ok {
			return nil, fmt.Sprintf("configuration cites an unavailable source observation %q", id)
		}
		if problem := sourceObservationProblem(o); problem != "" {
			return nil, fmt.Sprintf("configuration cites %s %q", problem, id)
		}
		if o.Kind == kindPackageGraph && c.Scope != "shipped_code" {
			return nil, fmt.Sprintf("package graph observation %q only supports a shipped_code profile", id)
		}
		firstPartyRead = firstPartyRead || productReadPath(o) != ""
		measurements = append(measurements, o)
	}
	if !firstPartyRead {
		return nil, "configuration requires a source read of the product's own code"
	}
	return measurements, ""
}

func replaySemanticConfiguration(ctx context.Context, env Env, answer *finalAnswer, obs map[string]Observation) string {
	measurements, problem := semanticConfigurationMeasurements(answer, obs)
	if problem != "" {
		return problem
	}
	for _, o := range measurements {
		value, err := ReplayObservation(ctx, env, o)
		if err != nil || obsHashText(value) != o.Hash {
			return fmt.Sprintf("configuration source observation %q did not replay", o.ID)
		}
	}
	return ""
}

func checkSemanticConfigurationReview(proposal *semanticConfiguration, review *sessionResult) string {
	answer := review.Final
	if proposal == nil {
		if answer.Configuration == nil {
			return "the narrowed conclusion needs a complete source profile"
		}
		_, problem := semanticConfigurationMeasurements(answer, review.Observations)
		return problem
	}
	if answer.Configuration != nil {
		return "assess the original profile and omit the configuration object"
	}
	if strings.TrimSpace(answer.DeploymentCondition) != "" {
		return "the profile still depends on an unmeasured deployment condition"
	}
	for _, claim := range answer.Claims {
		for _, id := range claim.Observations {
			if slices.Contains(proposal.Observations, id) && productReadPath(review.Observations[id]) != "" {
				return ""
			}
		}
	}
	return "the reviewer must cite a first-party Go read from the original profile"
}

func reviewSemanticConfiguration(ctx context.Context, cfg Config, proposal *finalAnswer, review *sessionResult) (string, string) {
	profile := proposal.Configuration
	if profile == nil && (!canNarrowSemanticRecommendation(proposal) || review.Final.Configuration == nil) {
		return "", ""
	}
	problem := checkSemanticConfigurationReview(profile, review)
	if problem == "" {
		return "", ""
	}
	var err error
	if profile != nil {
		feedback := fmt.Sprintf("Configuration issue: %s. Assess the exact proposed profile. On accept omit configuration and cite a first-party read from the proposed profile IDs %q in claims. If evidence is still missing, use needs_evidence and name the decisive issue. Use contradicted if the evidence contradicts the conclusion.", problem, profile.Observations)
		err = review.ContinueFinalOnce(ctx, feedback)
	} else {
		instruction := "If the measured source supports a narrower conclusion, give the complete profile and cite a relevant product Go read in configuration.observations. Put overrides outside the profile in open_questions. If evidence is still missing, use needs_evidence and name the decisive issue. Use contradicted if the evidence contradicts the conclusion."
		err = repairSemanticConfiguration(ctx, review, problem, instruction)
	}
	if err != nil {
		logf(cfg, "triage: could not complete configuration review: %v", err)
		return problem, ""
	}
	citations, _ := semanticClaimProblem(review.Final, review.Observations, review.Final.Assessment != assessmentNeedsEvidence)
	if citations != "" || review.Final.Assessment != assessmentAccept {
		return "", citations
	}
	return checkSemanticConfigurationReview(profile, review), ""
}

func clarifySemanticConfiguration(ctx context.Context, cfg Config, primary *sessionResult) string {
	answer := primary.Final
	var problem string
	switch answer.Category {
	case CategoryRequiresConfiguration:
		problem = "name the checked source configuration"
	case CategoryCodeNotReachable:
		if answer.Configuration == nil && strings.TrimSpace(answer.DeploymentCondition) == "" {
			return ""
		}
		problem = "name the checked source scope for the reachability conclusion"
	default:
		return ""
	}
	if answer.Configuration != nil {
		_, problem = semanticConfigurationMeasurements(answer, primary.Observations)
	}
	if problem == "" {
		return ""
	}
	feedback := "If the measured source excludes a necessary advisory condition, give the complete profile and cite a relevant product Go read in configuration.observations. Put changes outside the profile in open_questions. If a necessary fact inside the profile remains unknown, identify it in deployment_condition or return uncertain."
	if err := repairSemanticConfiguration(ctx, primary, problem, feedback); err != nil {
		logf(cfg, "triage: could not complete investigator configuration: %v", err)
		return problem
	}
	if primary.Final.Configuration != nil {
		_, problem = semanticConfigurationMeasurements(primary.Final, primary.Observations)
	}
	return problem
}

func repairSemanticConfiguration(ctx context.Context, result *sessionResult, problem, instruction string) error {
	reads, other := semanticSourceIDs(result.Observations)
	feedback := fmt.Sprintf("Configuration issue: %s. %s First-party reads (cite the ID only): %q. Other eligible source observations: %q. Use these IDs in configuration.observations. Put toolchain, module-version and advisory observations in supporting claims. If the required source has not been read, request one read of the relevant product Go file and then return final JSON. Cite the new read if it supports the conclusion.", problem, instruction, reads, other)
	s := result.session
	limit := s.maxCalls
	s.maxCalls = min(limit, s.usage.LLMCalls+2)
	defer func() { s.maxCalls = limit }()
	return result.Continue(ctx, feedback)
}
