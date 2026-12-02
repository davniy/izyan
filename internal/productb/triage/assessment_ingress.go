package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// AssessmentIngressPolicyVersion names the one raw-assessment representation
// policy applied before the strict assessment decoder. It is pinned in
// manifest-bound role artifacts; replay selects the policy from those bytes,
// never from the raw field shape or the verdict.
const AssessmentIngressPolicyVersion = "assessment-ingress.v2"
const markdownFenceDerivation = "UNWRAP_MARKDOWN_FENCE"

// AssessmentIngress is the provenance of one raw-assessment derivation:
// the policy version and the accepted representation conversions in
// deterministic order. It never carries model prose.
type AssessmentIngress struct {
	Policy      string
	Derivations []string
}

// assessmentIngressParents is the closed allowlist. Only these fields accept
// a single string as a one-item array. All other lists, IDs, refs, roots,
// locators, hashes and verifier/authority fields stay strict.
var assessmentIngressParents = []struct {
	object string
	fields []string
}{
	{
		object: "negative_argument",
		fields: []string{
			"alternative_implementations",
			"alternative_entrypoints",
			"alternative_dispatch_paths",
			"alternative_configuration_paths",
			"generated_artifacts_considered",
			"unresolved_remainder",
		},
	},
	{
		object: "confidence",
		fields: []string{"material_uncertainties"},
	},
}

// DecodeAgentAssessmentWithIngress applies the versioned representation
// policy to the raw model bytes, then runs the existing strict decode and
// finding binding. The returned derivations are the accepted conversions only.
func DecodeAgentAssessmentWithIngress(data []byte, wantFindingID string) (AgentAssessment, AssessmentIngress, error) {
	return decodeAssessmentWithPolicy(data, wantFindingID, AssessmentIngressPolicyVersion)
}

func decodeAssessmentWithPolicy(data []byte, wantFindingID, policy string) (AgentAssessment, AssessmentIngress, error) {
	ingress := AssessmentIngress{Policy: policy}
	if policy == AssessmentIngressPolicyVersion {
		if body, ok := assessmentFenceBody(data); ok {
			data = body
			ingress.Derivations = []string{markdownFenceDerivation}
		}
	}
	derived, derivations, err := applyAssessmentIngressPolicy(data)
	if err != nil {
		return AgentAssessment{}, AssessmentIngress{Policy: policy}, err
	}
	ingress.Derivations = append(ingress.Derivations, derivations...)
	var a AgentAssessment
	if err := json.Unmarshal(derived, &a); err != nil {
		return a, ingress, err
	}
	if strings.TrimSpace(wantFindingID) == "" {
		return a, ingress, fmt.Errorf("assessment binding requires a finding id")
	}
	if a.FindingID != wantFindingID {
		return a, ingress, fmt.Errorf("assessment finding_id %q does not match input %q", a.FindingID, wantFindingID)
	}
	return a, ingress, nil
}

func assessmentFenceBody(data []byte) ([]byte, bool) {
	block := bytes.TrimSpace(data)
	open, rest, ok := bytes.Cut(block, []byte("\n"))
	if !ok {
		return nil, false
	}
	switch string(bytes.TrimSuffix(open, []byte("\r"))) {
	case "```json", "```":
		body, closed := bytes.CutSuffix(rest, []byte("\n```"))
		return body, closed
	default:
		return nil, false
	}
}

// ValidateAssessmentIngressPolicy accepts the supported pins and the empty historical marker.
func ValidateAssessmentIngressPolicy(policy string) error {
	switch strings.TrimSpace(policy) {
	case "", "assessment-ingress.v1", AssessmentIngressPolicyVersion:
		return nil
	default:
		return fmt.Errorf("unsupported assessment ingress policy %q", policy)
	}
}

func hasIngressDerivation(derivations []string) bool {
	for _, entry := range derivations {
		if entry == markdownFenceDerivation || strings.HasPrefix(entry, "WRAP_SINGLETON_STRING ") {
			return true
		}
	}
	return false
}

// DeriveEffectiveAssessment applies the policy selected by the artifact to the
// exact raw bytes, then runs the existing optional observation-quote
// derivation. It returns the effective assessment and the combined,
// deterministic derivation entries (ingress conversions first, observation
// quote diagnostics second).
func DeriveEffectiveAssessment(
	raw []byte,
	findingID string,
	policy string,
	observations []RecordedObservation,
) (AgentAssessment, []string, error) {
	if err := ValidateAssessmentIngressPolicy(policy); err != nil {
		return AgentAssessment{}, nil, err
	}
	var decoded AgentAssessment
	var ingressDerivations []string
	var err error
	switch strings.TrimSpace(policy) {
	case "":
		decoded, err = DecodeAgentAssessmentHistorical(raw, findingID)
	default:
		var ingress AssessmentIngress
		decoded, ingress, err = decodeAssessmentWithPolicy(raw, findingID, strings.TrimSpace(policy))
		ingressDerivations = ingress.Derivations
	}
	if err != nil {
		return AgentAssessment{}, nil, err
	}
	effective, observationDerivations := NormalizeObservationEvidenceQuotes(decoded, observations)
	combined := make([]string, 0, len(ingressDerivations)+len(observationDerivations))
	combined = append(combined, ingressDerivations...)
	combined = append(combined, observationDerivations...)
	return effective, combined, nil
}

// DecodeAgentAssessmentHistorical is the exact pre-policy path: only the
// historical silent unresolved_remainder scalar handling, no new conversions
// and no backfilled derivations. It exists solely for artifacts that carry no
// ingress-policy pin.
func DecodeAgentAssessmentHistorical(data []byte, wantFindingID string) (AgentAssessment, error) {
	derived, err := deriveHistoricalUnresolvedRemainder(data)
	if err != nil {
		return AgentAssessment{}, err
	}
	var a AgentAssessment
	if err := json.Unmarshal(derived, &a); err != nil {
		return a, err
	}
	if strings.TrimSpace(wantFindingID) == "" {
		return a, fmt.Errorf("assessment binding requires a finding id")
	}
	if a.FindingID != wantFindingID {
		return a, fmt.Errorf("assessment finding_id %q does not match input %q", a.FindingID, wantFindingID)
	}
	return a, nil
}

// applyAssessmentIngressPolicy rewrites only the allowlisted non-empty string
// values into one-item arrays. It preserves every other byte-level shape for
// the strict decoder, and it rejects duplicate object members before any map
// rewrite so a conversion can never hide a conflicting spelling.
func applyAssessmentIngressPolicy(data []byte) ([]byte, []string, error) {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, nil, err
	}
	var derivations []string
	changed := false
	for _, parent := range assessmentIngressParents {
		raw, ok := root[parent.object]
		if !ok {
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &fields); err != nil {
			// A non-object parent is left untouched for the strict decoder to
			// reject; wrapping is never used to repair a malformed structure.
			continue
		}
		parentChanged := false
		for _, field := range parent.fields {
			value, ok := fields[field]
			if !ok {
				continue
			}
			trimmedValue := bytes.TrimSpace(value)
			if len(trimmedValue) == 0 || bytes.Equal(trimmedValue, []byte("null")) || trimmedValue[0] != '"' {
				continue
			}
			var text string
			if err := json.Unmarshal(trimmedValue, &text); err != nil {
				return nil, nil, err
			}
			if strings.TrimSpace(text) == "" {
				// Blank prose is not a one-item list. Leave the string for
				// the strict []string decoder to reject.
				continue
			}
			wrapped, err := json.Marshal([]string{text})
			if err != nil {
				return nil, nil, err
			}
			fields[field] = wrapped
			derivations = append(derivations, "WRAP_SINGLETON_STRING /"+parent.object+"/"+field)
			parentChanged = true
		}
		if parentChanged {
			encoded, err := json.Marshal(fields)
			if err != nil {
				return nil, nil, err
			}
			root[parent.object] = encoded
			changed = true
		}
	}
	if !changed {
		return data, nil, nil
	}
	derived, err := json.Marshal(root)
	if err != nil {
		return nil, nil, err
	}
	return derived, derivations, nil
}

// deriveHistoricalUnresolvedRemainder reproduces the old NegativeArgument
// UnmarshalJSON normalization exactly: only unresolved_remainder, only a
// string, no derivation record.
func deriveHistoricalUnresolvedRemainder(data []byte) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	raw, ok := root["negative_argument"]
	if !ok {
		return data, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return data, nil
	}
	value, ok := fields["unresolved_remainder"]
	if !ok {
		return data, nil
	}
	trimmed := bytes.TrimSpace(value)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		delete(fields, "unresolved_remainder")
	} else if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return data, nil
		}
		wrapped, err := json.Marshal([]string{text})
		if err != nil {
			return nil, err
		}
		fields["unresolved_remainder"] = wrapped
	} else {
		return data, nil
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	root["negative_argument"] = encoded
	return json.Marshal(root)
}

// rejectDuplicateJSONKeys rejects any duplicate object member, using a
// case-folded key so two spellings that Go's decoder would bind to the same
// field cannot silently hide one another. It runs before the map rewrite.
func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]string{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				folded := strings.ToLower(key)
				if prior, dup := seen[folded]; dup {
					return fmt.Errorf("assessment raw JSON has duplicate object member %q (conflicts with %q)", key, prior)
				}
				seen[folded] = key
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("assessment raw JSON has trailing content")
		}
		return err
	}
	return nil
}
