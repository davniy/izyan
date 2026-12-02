package triage

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/davniy/izyan/internal/llm"
)

// recordedAssessmentVersion selects a supported recorded schema without
// rewriting a byte. The full strict decoder still owns every ingress gate.
func recordedAssessmentVersion(content string) string {
	remaining := content
	for {
		candidate := llm.ExtractJSON(remaining)
		if candidate == "" {
			return ""
		}
		var head struct {
			SchemaVersion string `json:"schema_version"`
		}
		if json.Unmarshal([]byte(candidate), &head) == nil && (head.SchemaVersion == AssessmentSchemaVersion || head.SchemaVersion == "assessment.v2") {
			return head.SchemaVersion
		}
		pos := strings.Index(remaining, candidate)
		if pos < 0 {
			return ""
		}
		remaining = remaining[pos+len(candidate):]
	}
}

// historicalDecisionPackageV3SchemaVersion is the pre-v4 decision envelope.
// It is readable only through the historical extractors: it lacks the
// multi-agent provenance a live replay requires.
const historicalDecisionPackageV3SchemaVersion = "decision-package.v3"

// isHistoricalDecisionSchema reports whether version is one of the two
// history-only decision envelopes. A v5 package is live and must use
// PrepareAgentReplay, never a historical extractor or the v3/v4 replay path.
func isHistoricalDecisionSchema(version string) bool {
	return version == historicalDecisionPackageV3SchemaVersion || version == DecisionPackageSchemaVersion
}

func validateRecordedDecisionJSON(data []byte, version string) error {
	if version == DecisionPackageV7SchemaVersion || version == DecisionPackageV5SchemaVersion || version == DecisionPackageV6SchemaVersion {
		return fmt.Errorf("%w: decision.json schema_version %q is the live LLM-first envelope; use PrepareAgentReplay", ErrAgentReplayRequired, version)
	}
	if !isHistoricalDecisionSchema(version) {
		return unsupportedLiveSchema("decision.json", version, DecisionPackageSchemaVersion)
	}
	var p DecisionPackage
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if version == historicalDecisionPackageV3SchemaVersion && (p.HumanReviewPlan != nil || p.ProposedAction.Kind == HumanActionAcceptEnvironmentalMitigation) {
		return fmt.Errorf("decision-package.v3 cannot carry later environment branch semantics")
	}
	return p.validateSchema(version)
}
