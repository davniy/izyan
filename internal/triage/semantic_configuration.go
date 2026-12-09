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

func (c *semanticConfiguration) matches(other *semanticConfiguration) bool {
	return other != nil && c.Scope == other.Scope &&
		(strings.TrimSpace(other.Prerequisite) == "" || strings.TrimSpace(c.Prerequisite) == strings.TrimSpace(other.Prerequisite)) &&
		(strings.TrimSpace(other.Exclusion) == "" || strings.TrimSpace(c.Exclusion) == strings.TrimSpace(other.Exclusion)) &&
		(strings.TrimSpace(other.Boundary) == "" || strings.TrimSpace(c.Boundary) == strings.TrimSpace(other.Boundary))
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
	case KindRead:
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

func semanticSourceIDs(obs map[string]Observation) []string {
	var ids []string
	for id, observation := range obs {
		if sourceObservationProblem(observation) == "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func checkSemanticConfiguration(ctx context.Context, env Env, answer *finalAnswer, obs map[string]Observation) string {
	c := answer.Configuration
	if c.Scope != "default_configuration" && c.Scope != "shipped_code" {
		return "use default_configuration or shipped_code for the configuration scope"
	}
	if strings.TrimSpace(c.Prerequisite) == "" || strings.TrimSpace(c.Exclusion) == "" || strings.TrimSpace(c.Boundary) == "" {
		return "name the prerequisite, what excludes it and the boundary of the measured configuration"
	}
	if strings.TrimSpace(answer.DeploymentCondition) != "" {
		return "the scoped conclusion still depends on an unmeasured deployment condition"
	}
	if len(c.Observations) == 0 {
		return "cite the source observations for the configuration conclusion"
	}
	firstPartyRead := false
	seen := map[string]bool{}
	for _, id := range c.Observations {
		if seen[id] {
			continue
		}
		seen[id] = true
		o, ok := obs[id]
		if !ok {
			return fmt.Sprintf("configuration cites an unavailable source observation %q", id)
		}
		if problem := sourceObservationProblem(o); problem != "" {
			return fmt.Sprintf("configuration cites %s %q", problem, id)
		}
		if o.Kind == KindRead {
			rel, _ := obsArgString(o.Args, "path")
			if !path.IsAbs(rel) && !strings.HasPrefix(rel, "mod:") && scopeAccepts(ScopeFirstParty, path.Clean(rel)) {
				firstPartyRead = true
			}
		}
		value, err := ReplayObservation(ctx, env, o)
		if err != nil || obsHashText(value) != o.Hash {
			return fmt.Sprintf("configuration source observation %q did not replay", id)
		}
	}
	if !firstPartyRead {
		return "configuration requires a source read of the product's own code"
	}
	return ""
}

func checkSemanticConfigurationReview(ctx context.Context, env Env, proposal *semanticConfiguration, review *sessionResult) string {
	if !proposal.matches(review.Final.Configuration) {
		return "the reviewer did not confirm the same source configuration and exclusion"
	}
	confirmation := *proposal
	confirmation.Observations = review.Final.Configuration.Observations
	confirmed := *review.Final
	confirmed.Configuration = &confirmation
	return checkSemanticConfiguration(ctx, env, &confirmed, review.Observations)
}

func clarifySemanticConfiguration(ctx context.Context, cfg Config, env Env, primary *sessionResult) bool {
	answer := primary.Final
	var problem string
	switch answer.Category {
	case CategoryRequiresConfiguration:
		problem = "name the checked source configuration"
	case CategoryCodeNotReachable:
		if answer.Configuration == nil && strings.TrimSpace(answer.DeploymentCondition) == "" {
			return false
		}
		problem = "name the checked source scope for the reachability conclusion"
	default:
		return false
	}
	if answer.Configuration != nil {
		problem = checkSemanticConfiguration(ctx, env, answer, primary.Observations)
	}
	if problem == "" {
		return false
	}
	feedback := fmt.Sprintf("Configuration issue: %s. Return brief final JSON. If the measured source defaults or shipped code exclude a necessary advisory condition, use configuration with scope, prerequisite, exclusion, boundary and observations limited to these complete source IDs: %q. Put changes that would leave the profile in open_questions. If a necessary fact inside the proposed profile is still unknown, identify it in deployment_condition or return uncertain.", problem, semanticSourceIDs(primary.Observations))
	if err := primary.ContinueFinalOnce(ctx, feedback); err != nil {
		logf(cfg, "triage: could not complete investigator configuration: %v", err)
		return false
	}
	return true
}
