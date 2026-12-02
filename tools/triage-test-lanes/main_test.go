package main

import (
	"strings"
	"testing"
)

func TestAccountRejectsMissingTerminalRecord(t *testing.T) {
	ordinary := lane{name: "ordinary", required: true, ordinary: true}
	result := laneResult{lane: ordinary, events: map[string]string{"TestA": "pass"}}
	if err := account([]laneResult{result}, []string{"TestA", "TestB"}, []lane{ordinary}); err == nil {
		t.Fatal("accounting accepted a test with no terminal record")
	}
}

func TestAccountRejectsRequiredSkip(t *testing.T) {
	l := lane{name: "caddy", required: true, tests: []string{"TestCaddy"}}
	result := laneResult{lane: l, events: map[string]string{"TestCaddy": "skip"}}
	if err := account([]laneResult{result}, []string{"TestCaddy"}, []lane{l}); err == nil {
		t.Fatal("accounting accepted a skip in a required lane")
	}
}

func TestAccountAllowsOptionalSkip(t *testing.T) {
	l := lane{name: "saved-captures", required: false, tests: []string{"TestSaved"}}
	result := laneResult{lane: l, events: map[string]string{"TestSaved": "skip"}}
	if err := account([]laneResult{result}, []string{"TestSaved"}, []lane{l}); err != nil {
		t.Fatalf("optional skip was rejected: %v", err)
	}
}

func TestAccountRejectsDuplicate(t *testing.T) {
	ordinary := lane{name: "ordinary", required: true, ordinary: true}
	extra := lane{name: "caddy", required: true, tests: []string{"TestA"}}
	results := []laneResult{
		{lane: ordinary, events: map[string]string{"TestA": "pass"}},
		{lane: extra, events: map[string]string{"TestA": "pass"}},
	}
	if err := account(results, []string{"TestA"}, []lane{ordinary, extra}); err == nil {
		t.Fatal("accounting accepted one test in two lanes")
	}
}

func TestAccountRejectsFailedRequiredProcess(t *testing.T) {
	l := lane{name: "caddy", required: true, tests: []string{"TestA"}}
	result := laneResult{lane: l, events: map[string]string{"TestA": "pass"}, exitErr: errTest}
	if err := account([]laneResult{result}, []string{"TestA"}, []lane{l}); err == nil {
		t.Fatal("accounting accepted a failed test process")
	}
}

func TestCompileSkipExprIsAnchored(t *testing.T) {
	expr := compileSkipExpr()
	if !strings.HasPrefix(expr, "^(") || !strings.HasSuffix(expr, ")$") {
		t.Fatalf("skip expression is not anchored: %s", expr)
	}
	if !strings.Contains(expr, "TestCaddyQUICGoASTProbe") || !strings.Contains(expr, "TestTriageDecisionCaddySavedArtifact") {
		t.Fatalf("skip expression omits assigned integration tests: %s", expr)
	}
	for _, name := range []string{"TestEchoRootedBuildAttestation", "TestGitleaksRootedBuildAttestation"} {
		if !strings.Contains(expr, name) {
			t.Fatalf("skip expression omits rooted pinned test %s: %s", name, expr)
		}
	}
}

func TestRootedPassOneTestsAreRegisteredInFixtureLanes(t *testing.T) {
	want := map[string]string{
		"TestEchoRootedBuildAttestation":     "echo",
		"TestGitleaksRootedBuildAttestation": "gitleaks",
	}
	for test, name := range want {
		var found bool
		for _, l := range lanes {
			for _, candidate := range l.tests {
				if candidate != test {
					continue
				}
				found = true
				if l.name != name {
					t.Fatalf("%s is registered in lane %s, want %s", test, l.name, name)
				}
				if !l.required || !l.hasFixtures || !l.parallelOne {
					t.Fatalf("%s lane %s is not a required fixture lane run serially", test, l.name)
				}
			}
		}
		if !found {
			t.Fatalf("%s is not registered in any lane", test)
		}
	}
}

func TestValidateAssignmentsRejectsUnknownAndDuplicate(t *testing.T) {
	if err := validateAssignments([]string{"TestCaddyQUICGoASTProbe"}); err == nil {
		t.Fatal("validateAssignments accepted names missing from the inventory")
	}
	if err := validateAssignments(testInventory()); err != nil {
		t.Fatalf("validateAssignments rejected the declared inventory: %v", err)
	}
}

func testInventory() []string {
	seen := map[string]bool{}
	var inventory []string
	for _, l := range lanes {
		for _, test := range l.tests {
			if !seen[test] {
				seen[test] = true
				inventory = append(inventory, test)
			}
		}
	}
	return inventory
}

var errTest = testError("boom")

type testError string

func (e testError) Error() string { return string(e) }
