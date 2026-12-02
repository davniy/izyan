package triage

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type ingressField struct {
	parent string
	field  string
	set    func(*AgentAssessment, []string)
}

func ingressFields() []ingressField {
	neg := func(field string, set func(*NegativeArgument, []string)) func(*AgentAssessment, []string) {
		return func(a *AgentAssessment, values []string) {
			if a.NegativeArgument == nil {
				t := agentContractValidAssessment()
				a.NegativeArgument = t.NegativeArgument
			}
			set(a.NegativeArgument, values)
		}
	}
	return []ingressField{
		{"negative_argument", "alternative_implementations", neg("alternative_implementations", func(n *NegativeArgument, v []string) { n.AlternativeImplementations = v })},
		{"negative_argument", "alternative_entrypoints", neg("alternative_entrypoints", func(n *NegativeArgument, v []string) { n.AlternativeEntrypoints = v })},
		{"negative_argument", "alternative_dispatch_paths", neg("alternative_dispatch_paths", func(n *NegativeArgument, v []string) { n.AlternativeDispatchPaths = v })},
		{"negative_argument", "alternative_configuration_paths", neg("alternative_configuration_paths", func(n *NegativeArgument, v []string) { n.AlternativeConfigurationPaths = v })},
		{"negative_argument", "generated_artifacts_considered", neg("generated_artifacts_considered", func(n *NegativeArgument, v []string) { n.GeneratedArtifactsConsidered = v })},
		{"negative_argument", "unresolved_remainder", neg("unresolved_remainder", func(n *NegativeArgument, v []string) { n.UnresolvedRemainder = v })},
		{"confidence", "material_uncertainties", func(a *AgentAssessment, v []string) { a.Confidence.MaterialUncertainties = v }},
	}
}

func assessmentRawValue(t *testing.T, a AgentAssessment, parent, field string, value any) []byte {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	object, _ := root[parent].(map[string]any)
	if object == nil {
		object = map[string]any{}
		root[parent] = object
	}
	object[field] = value
	raw, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAssessmentIngressSingletonWireEquivalence(t *testing.T) {
	const text = "first, branch\nsecond line"
	for _, tc := range ingressFields() {
		t.Run(tc.parent+"/"+tc.field, func(t *testing.T) {
			arrayAssessment := agentContractValidAssessment()
			tc.set(&arrayAssessment, []string{text})
			scalarAssessment := agentContractValidAssessment()
			tc.set(&scalarAssessment, []string{text})

			arrayRaw := assessmentRawValue(t, arrayAssessment, tc.parent, tc.field, []string{text})
			scalarRaw := assessmentRawValue(t, scalarAssessment, tc.parent, tc.field, text)

			arrayDecoded, arrayIngress, err := DecodeAgentAssessmentWithIngress(arrayRaw, "finding-example")
			if err != nil {
				t.Fatalf("array form rejected: %v", err)
			}
			scalarDecoded, scalarIngress, err := DecodeAgentAssessmentWithIngress(scalarRaw, "finding-example")
			if err != nil {
				t.Fatalf("singleton string rejected: %v", err)
			}
			if len(arrayIngress.Derivations) != 0 {
				t.Fatalf("array form recorded derivations: %v", arrayIngress.Derivations)
			}
			if scalarIngress.Policy != AssessmentIngressPolicyVersion ||
				len(scalarIngress.Derivations) != 1 ||
				scalarIngress.Derivations[0] != "WRAP_SINGLETON_STRING /"+tc.parent+"/"+tc.field {
				t.Fatalf("scalar ingress = %+v", scalarIngress)
			}
			if CanonicalAgentAssessmentHash(arrayDecoded) != CanonicalAgentAssessmentHash(scalarDecoded) {
				t.Fatal("scalar and singleton array produce different effective assessment hashes")
			}
			arrayJSON, _ := json.Marshal(arrayDecoded)
			scalarJSON, _ := json.Marshal(scalarDecoded)
			if !bytes.Equal(arrayJSON, scalarJSON) {
				t.Fatalf("scalar content changed semantics:\narray=%s\nscalar=%s", arrayJSON, scalarJSON)
			}
			got := scalarDecoded
			values := func() []string {
				switch tc.field {
				case "alternative_implementations":
					return got.NegativeArgument.AlternativeImplementations
				case "alternative_entrypoints":
					return got.NegativeArgument.AlternativeEntrypoints
				case "alternative_dispatch_paths":
					return got.NegativeArgument.AlternativeDispatchPaths
				case "alternative_configuration_paths":
					return got.NegativeArgument.AlternativeConfigurationPaths
				case "generated_artifacts_considered":
					return got.NegativeArgument.GeneratedArtifactsConsidered
				case "unresolved_remainder":
					return got.NegativeArgument.UnresolvedRemainder
				default:
					return got.Confidence.MaterialUncertainties
				}
			}()
			if len(values) != 1 || values[0] != text {
				t.Fatalf("decoded value = %#v, want exact %q", values, text)
			}
		})
	}
}

func TestAssessmentIngressRejectsNonSingletonShapes(t *testing.T) {
	rejected := map[string]any{
		"empty string":   "",
		"whitespace":     "   ",
		"number":         7,
		"boolean":        true,
		"object":         map[string]any{"value": "one"},
		"nested array":   [][]string{{"one"}},
		"invalid member": []any{"one", 2},
	}
	for _, tc := range ingressFields() {
		for name, value := range rejected {
			t.Run(tc.parent+"/"+tc.field+"/"+name, func(t *testing.T) {
				a := agentContractValidAssessment()
				tc.set(&a, []string{"baseline"})
				raw := assessmentRawValue(t, a, tc.parent, tc.field, value)
				if _, _, err := DecodeAgentAssessmentWithIngress(raw, "finding-example"); err == nil {
					t.Fatalf("shape %v was accepted", value)
				}
			})
		}
	}
}

func TestAssessmentIngressArrayAndNullStayStrict(t *testing.T) {
	for _, tc := range ingressFields() {
		t.Run(tc.parent+"/"+tc.field+"/array", func(t *testing.T) {
			a := agentContractValidAssessment()
			tc.set(&a, []string{"one", "two"})
			raw := assessmentRawValue(t, a, tc.parent, tc.field, []string{"one", "two"})
			_, ingress, err := DecodeAgentAssessmentWithIngress(raw, "finding-example")
			if err != nil {
				t.Fatalf("array rejected: %v", err)
			}
			if len(ingress.Derivations) != 0 {
				t.Fatalf("array recorded derivations: %v", ingress.Derivations)
			}
		})
		t.Run(tc.parent+"/"+tc.field+"/null", func(t *testing.T) {
			a := agentContractValidAssessment()
			tc.set(&a, []string{"baseline"})
			raw := assessmentRawValue(t, a, tc.parent, tc.field, nil)
			_, ingress, err := DecodeAgentAssessmentWithIngress(raw, "finding-example")
			if err != nil {
				t.Fatalf("null rejected: %v", err)
			}
			if len(ingress.Derivations) != 0 {
				t.Fatalf("null recorded derivations: %v", ingress.Derivations)
			}
		})
	}
}

func TestAssessmentIngressNonAllowlistedListsStayStrict(t *testing.T) {
	a := agentContractValidAssessment()
	raw := assessmentRawValue(t, a, "confidence", "material_uncertainties", "one uncertainty")
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	claims := root["claims"].([]any)
	claim := claims[0].(map[string]any)
	claim["evidence_refs"] = "ev-1"
	action := root["proposed_action"].(map[string]any)
	action["decisive_claim_ids"] = "c1"
	data, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeAgentAssessmentWithIngress(data, "finding-example"); err == nil {
		t.Fatal("non-allowlisted list accepted a scalar")
	}

	supporting := agentContractValidAssessment()
	supporting.NegativeArgument.SupportingClaimIDs = []string{"c1"}
	raw = assessmentRawValue(t, supporting, "negative_argument", "supporting_claim_ids", "c1")
	if _, _, err := DecodeAgentAssessmentWithIngress(raw, "finding-example"); err == nil {
		t.Fatal("supporting_claim_ids accepted a scalar")
	}
}

func TestAssessmentIngressDuplicateMembersAreRejected(t *testing.T) {
	cases := []string{
		`{"negative_argument":{"alternative_configuration_paths":"one","alternative_configuration_paths":["two"]}}`,
		`{"negative_argument":{"alternative_configuration_paths":"one","Alternative_Configuration_Paths":["two"]}}`,
		`{"confidence":{"material_uncertainties":"one","Material_Uncertainties":["two"]}}`,
		`{"confidence":{"level":"HIGH","level":"LOW"}}`,
	}
	for _, raw := range cases {
		if _, _, err := DecodeAgentAssessmentWithIngress([]byte(raw), "finding-example"); err == nil {
			t.Fatalf("duplicate members accepted: %s", raw)
		}
	}

	for _, tc := range ingressFields() {
		a := agentContractValidAssessment()
		tc.set(&a, []string{"one"})
		raw := assessmentRawValue(t, a, tc.parent, tc.field, []string{"one", "one"})
		if _, _, err := DecodeAgentAssessmentWithIngress(raw, "finding-example"); err == nil {
			t.Fatalf("%s/%s duplicate list members accepted", tc.parent, tc.field)
		}
	}
}

func TestAssessmentIngressDoesNotHideAuthorityOrClosureFailures(t *testing.T) {
	a := agentContractValidAssessment()
	raw := assessmentRawValue(t, a, "confidence", "material_uncertainties", "one uncertainty")
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	root["authority"] = "GRANTED"
	data, _ := json.Marshal(root)
	if _, _, err := DecodeAgentAssessmentWithIngress(data, "finding-example"); err == nil {
		t.Fatal("authority injection hidden by the ingress policy")
	}

	root = map[string]any{}
	_ = json.Unmarshal(raw, &root)
	claims := root["claims"].([]any)
	claims = append(claims, map[string]any{
		"id": "c2", "statement": "an unrelated decision-relevant premise",
		"basis": "INTERPRETED", "subject": "fixture", "scope": "captured build",
		"decision_relevant": true, "evidence_refs": []any{"ev-1"},
	})
	root["claims"] = claims
	data, _ = json.Marshal(root)
	if _, _, err := DecodeAgentAssessmentWithIngress(data, "finding-example"); err == nil ||
		!strings.Contains(err.Error(), "outside the decisive premise closure") {
		t.Fatalf("closure failure = %v, want the existing strict closure error", err)
	}
}

func TestAssessmentIngressWrappedEvidenceStillGated(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	foreignPayload := json.RawMessage(`{"content":"package main\n"}`)
	foreign := []RecordedObservation{{
		ID: "obs-0001", SessionID: "other-session", Status: string(ToolStatusOK),
		Completeness: "COMPLETE", Payload: foreignPayload, DataSHA256: hashBytes(foreignPayload),
	}}
	a := admissionTestEvidence(EvidenceRef{ID: "ev-1", Kind: "observation", Locator: "obs:obs-0001"})
	a.Confidence.MaterialUncertainties = []string{"one unresolved uncertainty"}
	raw := assessmentRawValue(t, a, "confidence", "material_uncertainties", "one unresolved uncertainty")
	decoded, ingress, err := DecodeAgentAssessmentWithIngress(raw, admissionTestFindingID)
	if err != nil {
		t.Fatalf("wrapped assessment decode: %v", err)
	}
	if len(ingress.Derivations) != 1 {
		t.Fatalf("derivations = %v", ingress.Derivations)
	}
	admission := admissionTestGate(t, "investigator", "session-wrap-foreign", in, m, foreign)
	err = admission.Validate(decoded)
	if err == nil || !strings.Contains(err.Error(), "observation.ownership") {
		t.Fatalf("foreign observation after wrap = %v, want ownership rejection", err)
	}

	mismatch := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "source_span", Locator: "go.mod:1-1",
		Quote: "module  example.org/component",
	})
	mismatch.Confidence.MaterialUncertainties = []string{"one unresolved uncertainty"}
	raw = assessmentRawValue(t, mismatch, "confidence", "material_uncertainties", "one unresolved uncertainty")
	decoded, _, err = DecodeAgentAssessmentWithIngress(raw, admissionTestFindingID)
	if err != nil {
		t.Fatalf("mismatch assessment decode: %v", err)
	}
	admission = admissionTestGate(t, "blind reviewer", "session-wrap-mismatch", in, m, nil)
	err = admission.Validate(decoded)
	var admissionErr *AdmissionError
	if err == nil || !errors.As(err, &admissionErr) || admissionErr.Issues[0].Code != "source.quote.mismatch" {
		t.Fatalf("mismatched quote after wrap = %v, want source.quote.mismatch", err)
	}
}

func TestAssessmentIngressReplayRejectsTamperedDerivationAndRaw(t *testing.T) {
	a := agentContractValidAssessment()
	a.NegativeArgument.AlternativeConfigurationPaths = []string{"one configuration path"}
	raw := assessmentRawValue(t, a, "negative_argument", "alternative_configuration_paths", "one configuration path")
	effective, derivation, err := DeriveEffectiveAssessment(raw, "finding-example", AssessmentIngressPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "WRAP_SINGLETON_STRING /negative_argument/alternative_configuration_paths"
	if len(derivation) != 1 || derivation[0] != want {
		t.Fatalf("derivation = %v", derivation)
	}
	if _, missing, err := DeriveEffectiveAssessment(raw, "finding-example", AssessmentIngressPolicyVersion, nil); err != nil || len(missing) != 1 {
		t.Fatal("derivation did not reproduce")
	}
	tampered := bytes.Replace(raw, []byte("one configuration path"), []byte("another configuration path"), 1)
	altered, _, err := DeriveEffectiveAssessment(tampered, "finding-example", AssessmentIngressPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	if CanonicalAgentAssessmentHash(altered) == CanonicalAgentAssessmentHash(effective) {
		t.Fatal("tampered raw content reproduced the effective assessment hash")
	}
	if _, _, err := DeriveEffectiveAssessment(raw, "finding-example", "", nil); err == nil {
		t.Fatal("historical policy accepted a non-unresolved singleton field")
	}
}

func TestAssessmentIngressHistoricalPath(t *testing.T) {
	a := agentContractValidAssessment()
	a.NegativeArgument.UnresolvedRemainder = []string{"one unresolved branch"}
	raw := assessmentRawValue(t, a, "negative_argument", "unresolved_remainder", "one unresolved branch")

	historical, err := DecodeAgentAssessmentHistorical(raw, "finding-example")
	if err != nil {
		t.Fatalf("historical unresolved_remainder path rejected: %v", err)
	}
	if len(historical.NegativeArgument.UnresolvedRemainder) != 1 ||
		historical.NegativeArgument.UnresolvedRemainder[0] != "one unresolved branch" {
		t.Fatalf("historical remainder = %#v", historical.NegativeArgument.UnresolvedRemainder)
	}

	alternative := agentContractValidAssessment()
	alternative.NegativeArgument.AlternativeConfigurationPaths = []string{"one configuration path"}
	raw = assessmentRawValue(t, alternative, "negative_argument", "alternative_configuration_paths", "one configuration path")
	if _, err := DecodeAgentAssessmentHistorical(raw, "finding-example"); err == nil {
		t.Fatal("historical path accepted a non-unresolved singleton field")
	}

	if _, _, err := DeriveEffectiveAssessment(raw, "finding-example", "assessment-ingress.unknown", nil); err == nil {
		t.Fatal("unknown ingress policy was interpreted")
	}
}

func TestAssessmentIngressSingleMarkdownBlock(t *testing.T) {
	a := agentContractValidAssessment()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	fence := func(value string) string { return "```json\n" + value + "\n```" }
	for _, raw := range []string{fence(body), "\n```\r\n" + body + "\r\n```\n"} {
		got, ingress, err := DecodeAgentAssessmentWithIngress([]byte(raw), a.FindingID)
		if err != nil || CanonicalAgentAssessmentHash(got) != CanonicalAgentAssessmentHash(a) {
			t.Fatalf("fenced assessment: %v", err)
		}
		if len(ingress.Derivations) != 1 {
			t.Fatalf("missing fence derivation: %+v", ingress)
		}
		for _, oldPolicy := range []string{"", "assessment-ingress.v1"} {
			if _, _, err := DeriveEffectiveAssessment([]byte(raw), a.FindingID, oldPolicy, nil); err == nil {
				t.Fatalf("old policy %q accepted fenced bytes", oldPolicy)
			}
		}
	}
	for _, raw := range []string{"intro\n" + fence(body), fence(body) + "\ntrailer", fence(body) + "\n" + fence(body),
		"```json\n" + body, fence(body + body), fence("{}"), fence(strings.Replace(body, a.FindingID, "other", 1))} {
		if _, err := DecodeAgentAssessmentJSON([]byte(raw), a.FindingID); err == nil {
			t.Fatal("accepted ambiguous or invalid assessment")
		}
	}
}
