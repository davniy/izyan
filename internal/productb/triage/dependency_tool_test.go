package triage

import (
	"context"
	"strings"
	"testing"
)

func TestCheckDependencyApplicabilityTool(t *testing.T) {
	rt, _ := toolsFixture(t)
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	rt.Dependency = &fact

	obs := callTool(t, &rt, context.Background(), "check_dependency_applicability", map[string]any{})
	if obs.Status != ToolStatusOK {
		t.Fatalf("status = %s limitations=%v", obs.Status, obs.Limitations)
	}
	data := obsData(t, obs)
	if data["result"] != string(DependencyRangeInRange) {
		t.Fatalf("result = %v, want IN_RANGE", data["result"])
	}
	if data["version_basis"] != string(DependencyBasisDeclaredRequirement) {
		t.Fatalf("version_basis = %v", data["version_basis"])
	}
	if data["observed_version"] != "v0.50.0" || data["module_path"] != "github.com/quic-go/quic-go" {
		t.Fatalf("fact payload = %v", data)
	}
}

func TestCheckDependencyApplicabilityToolRejectsModelInputs(t *testing.T) {
	rt, _ := toolsFixture(t)
	obs := callTool(t, &rt, context.Background(), "check_dependency_applicability", map[string]any{
		"resolved_version": "v9.9.9",
		"affected_ranges":  []any{"[0.0.0, 9.9.9)"},
	})
	if obs.Status != ToolStatusError || !strings.Contains(strings.Join(obs.Limitations, " "), "takes no arguments") {
		t.Fatalf("model-supplied fact inputs accepted: %+v", obs)
	}
}

func TestCheckDependencyApplicabilityToolUnavailable(t *testing.T) {
	rt, _ := toolsFixture(t)
	obs := callTool(t, &rt, context.Background(), "check_dependency_applicability", map[string]any{})
	if obs.Status != ToolStatusUnavailable {
		t.Fatalf("status = %s, want UNAVAILABLE", obs.Status)
	}
}
