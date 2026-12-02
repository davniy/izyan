// Command triage-test-lanes runs the triage test inventory in isolated
// processes and accounts for every top-level test from go test JSON records.
//
// Ordinary tests run without external fixtures. Named integration groups run
// with -parallel=1 against pinned external snapshots resolved from
// internal/productb/triage/testdata/integration-fixtures.json. The Caddy
// consensus diagnostic runs in its own process without fixtures. Saved
// captures are optional and their skips are reported separately.
//
// A test that is missing from every selected lane, appears twice, or is
// skipped in a required lane fails the accounting. A killed shard therefore
// cannot pass: its tests have no terminal record.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const packagePath = "./internal/productb/triage"

const (
	fixtureRootEnv  = "IZYAN_TRIAGE_FIXTURE_ROOT"
	fixtureModeEnv  = "IZYAN_TRIAGE_FIXTURES"
	fixtureCacheEnv = "IZYAN_TRIAGE_FIXTURE_GOMODCACHE"
	fixtureRequired = "required"
)

type lane struct {
	name        string
	required    bool
	hasFixtures bool
	tests       []string
	ordinary    bool
	timeout     string
	parallelOne bool
	description string
}

var lanes = []lane{
	{
		name:        "ordinary",
		required:    true,
		ordinary:    true,
		timeout:     "15m",
		description: "all non-integration triage tests with the named integration tests skipped",
	},
	{
		name:        "diagnostic-caddy",
		required:    true,
		timeout:     "15m",
		description: "synthetic Caddy consensus contract, isolated for its own timeout stack",
		tests:       []string{"TestCaddyPinnedSymbolsKeepAgentConsensusWithoutCallPath"},
	},
	{
		name:        "caddy",
		required:    true,
		hasFixtures: true,
		timeout:     "30m",
		parallelOne: true,
		description: "pinned Caddy checkout and advisory probes",
		tests: []string{
			"TestCaddyQUICGoASTProbe",
			"TestCaddyPreparedCaseBindsDeclaredRange",
			"TestCaddyLiveAcquisitionAnswersExploitableInferred",
		},
	},
	{
		name:        "headscale",
		required:    true,
		hasFixtures: true,
		timeout:     "30m",
		parallelOne: true,
		description: "pinned Headscale release, trace and batched symbol probes",
		tests: []string{
			"TestHeadscaleHTMLTraceClosure",
			"TestHeadscaleGoDBSymbolsProduceScopedAbsence",
			"TestHeadscaleReleaseEntrypointInventory",
		},
	},
	{
		name:        "echo",
		required:    true,
		hasFixtures: true,
		timeout:     "30m",
		parallelOne: true,
		description: "pinned Echo library-root, rooted pass-one and acquisition probes",
		tests: []string{
			"TestEchoAcquisitionLeavesOperationAndSiblingOpen",
			"TestEchoLibraryRootInventory",
			"TestEchoRootedBuildAttestation",
			"TestEchoSupplementalAdvisoryGroundsOperation",
		},
	},
	{
		name:        "gitleaks",
		required:    true,
		hasFixtures: true,
		timeout:     "30m",
		parallelOne: true,
		description: "pinned Gitleaks acquisition census, rooted pass-one and repo-root binding",
		tests: []string{
			"TestGitleaksAcquisitionLeavesCensusOpen",
			"TestGitleaksReleaseScopeBindsRepoRoot",
			"TestGitleaksRootedBuildAttestation",
		},
	},
	{
		name:        "saved-captures",
		required:    false,
		timeout:     "30m",
		parallelOne: true,
		description: "optional archived run captures; skips are reported separately",
		tests: []string{
			"TestHeadscaleCapturedClosedGraphYieldsV7Negative",
			"TestHeadscaleSavedTraceStillNeedsClosure",
			"TestHistoricalReplaySurfacesRecordedAnswer",
			"TestTriageDecisionCaddySavedArtifact",
			"TestTriageDecisionHeadscaleSavedASTObservations",
			"TestTriageDecisionLiveHeadscaleBatchAbsence",
		},
	},
}

type testEvent struct {
	Action string
	Test   string
	Output string
}

type laneResult struct {
	lane     lane
	exitErr  error
	events   map[string]string
	skips    map[string]string
	outputs  map[string][]string
	jsonPath string
	errPath  string
}

func main() {
	var (
		outDir      = flag.String("out", "", "directory for per-lane JSON and stderr logs")
		fixtureRoot = flag.String("fixture-root", "", "root containing repos/<owner>/<repo>/<sha> fixture checkouts")
		selected    = flag.String("lanes", "", "comma-separated lane names (default: all)")
		allowPart   = flag.Bool("allow-partial", false, "allow accounting for a selected subset of lanes")
	)
	flag.Parse()

	if err := run(*outDir, *fixtureRoot, *selected, *allowPart); err != nil {
		fmt.Fprintf(os.Stderr, "triage test lanes: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir, fixtureRoot, selected string, allowPartial bool) error {
	if outDir == "" {
		return errors.New("-out is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	chosen, err := selectLanes(selected)
	if err != nil {
		return err
	}
	if !allowPartial && len(chosen) != len(lanes) {
		return fmt.Errorf("selected %d of %d lanes; pass -lanes with every lane for a complete accounting, or -allow-partial for diagnosis", len(chosen), len(lanes))
	}

	inventory, err := listTests(outDir)
	if err != nil {
		return err
	}
	if len(inventory) == 0 {
		return errors.New("go test -list returned no tests")
	}
	if err := validateAssignments(inventory); err != nil {
		return err
	}
	assigned := map[string]bool{}
	for _, l := range lanes {
		for _, test := range l.tests {
			assigned[test] = true
		}
	}
	for _, test := range inventory {
		if !assigned[test] && !hasOrdinary(lanes) {
			return fmt.Errorf("test %s is in the inventory but no lane can run it", test)
		}
	}
	skipExpr := compileSkipExpr()
	fixtureCache, err := goModCache()
	if err != nil && anyFixtureLane(chosen) {
		return fmt.Errorf("resolve GOMODCACHE for fixture lanes: %w", err)
	}
	if anyFixtureLane(chosen) && fixtureRoot == "" {
		fixtureRoot = os.Getenv(fixtureRootEnv)
	}
	if anyFixtureLane(chosen) && fixtureRoot == "" {
		return fmt.Errorf("%s is required for fixture lanes (or pass -fixture-root)", fixtureRootEnv)
	}
	if fixtureRoot != "" {
		abs, err := filepath.Abs(fixtureRoot)
		if err != nil {
			return err
		}
		fixtureRoot = abs
	}

	fmt.Printf("inventory: %d top-level tests\n", len(inventory))
	var results []laneResult
	for _, l := range chosen {
		result := runLane(l, outDir, fixtureRoot, fixtureCache, skipExpr)
		results = append(results, result)
		printLaneSummary(result)
	}
	return account(results, inventory, chosen)
}

func selectLanes(selected string) ([]lane, error) {
	if strings.TrimSpace(selected) == "" {
		return lanes, nil
	}
	known := map[string]lane{}
	for _, l := range lanes {
		known[l.name] = l
	}
	var out []lane
	seen := map[string]bool{}
	for _, name := range strings.Split(selected, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		l, ok := known[name]
		if !ok {
			return nil, fmt.Errorf("unknown lane %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("lane %q selected twice", name)
		}
		seen[name] = true
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, errors.New("no lanes selected")
	}
	return out, nil
}

func hasOrdinary(ls []lane) bool {
	for _, l := range ls {
		if l.ordinary {
			return true
		}
	}
	return false
}

func anyFixtureLane(ls []lane) bool {
	for _, l := range ls {
		if l.hasFixtures {
			return true
		}
	}
	return false
}

func listTests(outDir string) ([]string, error) {
	cmd := exec.Command("go", "test", "-list", "^Test", packagePath)
	cmd.Env = os.Environ()
	out, err := cmd.Output()
	path := filepath.Join(outDir, "inventory.txt")
	_ = os.WriteFile(path, out, 0o644)
	if err != nil {
		return nil, fmt.Errorf("go test -list (log %s): %w", path, err)
	}
	var tests []string
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Test") && !strings.ContainsAny(line, " \t") {
			tests = append(tests, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sort.Strings(tests)
	return tests, nil
}

func validateAssignments(inventory []string) error {
	known := map[string]bool{}
	for _, test := range inventory {
		known[test] = true
	}
	seen := map[string]string{}
	for _, l := range lanes {
		for _, test := range l.tests {
			if !known[test] {
				return fmt.Errorf("lane %s names %s, which is not in go test -list", l.name, test)
			}
			if prior, ok := seen[test]; ok {
				return fmt.Errorf("test %s assigned to both %s and %s", test, prior, l.name)
			}
			seen[test] = l.name
		}
	}
	return nil
}

func compileSkipExpr() string {
	names := []string{}
	for _, l := range lanes {
		if l.ordinary {
			continue
		}
		names = append(names, l.tests...)
	}
	sort.Strings(names)
	for i, name := range names {
		names[i] = regexp.QuoteMeta(name)
	}
	return "^(" + strings.Join(names, "|") + ")$"
}

func runLane(l lane, outDir, fixtureRoot, fixtureCache, skipExpr string) laneResult {
	result := laneResult{
		lane:    l,
		events:  map[string]string{},
		skips:   map[string]string{},
		outputs: map[string][]string{},
	}
	args := []string{"test", "-count=1", "-json", "-timeout", l.timeout, packagePath}
	if l.ordinary {
		args = append(args, "-skip", skipExpr)
	} else {
		quoted := make([]string, 0, len(l.tests))
		for _, test := range l.tests {
			quoted = append(quoted, regexp.QuoteMeta(test))
		}
		args = append(args, "-run", "^("+strings.Join(quoted, "|")+")$")
		if l.parallelOne {
			args = append(args, "-parallel=1")
		}
	}
	base := filepath.Join(outDir, l.name)
	result.jsonPath = base + ".json"
	result.errPath = base + ".stderr.log"

	var stdout, stderr bytes.Buffer
	cmd := exec.Command("go", args...)
	mode := "optional"
	if l.hasFixtures {
		mode = fixtureRequired
	}
	cmd.Env = append(os.Environ(), fixtureModeEnv+"="+mode)
	if fixtureRoot != "" {
		cmd.Env = append(cmd.Env, fixtureRootEnv+"="+fixtureRoot)
	}
	if fixtureCache != "" {
		cmd.Env = append(cmd.Env, "GOMODCACHE="+fixtureCache, fixtureCacheEnv+"="+fixtureCache)
	}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	fmt.Printf("lane %s: go %s\n", l.name, strings.Join(args, " "))
	result.exitErr = cmd.Run()
	if writeErr := os.WriteFile(result.jsonPath, stdout.Bytes(), 0o644); writeErr != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", result.jsonPath, writeErr)
	}
	if writeErr := os.WriteFile(result.errPath, stderr.Bytes(), 0o644); writeErr != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", result.errPath, writeErr)
	}
	parseEvents(stdout.Bytes(), &result)
	return result
}

func parseEvents(raw []byte, result *laneResult) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 16<<20)
	for scanner.Scan() {
		var event testEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if event.Test == "" {
			continue
		}
		if event.Output != "" {
			result.outputs[event.Test] = append(result.outputs[event.Test], event.Output)
		}
		switch event.Action {
		case "pass", "fail", "skip":
			result.events[event.Test] = event.Action
			if event.Action == "skip" {
				result.skips[event.Test] = skipReason(result.outputs[event.Test])
			}
		}
	}
}

func skipReason(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.Contains(line, "skip") || strings.Contains(line, "SKIP") {
			return line
		}
	}
	return "no reason recorded"
}

func printLaneSummary(result laneResult) {
	counts := map[string]int{}
	for _, action := range result.events {
		counts[action]++
	}
	fmt.Printf("lane %s: pass=%d fail=%d skip=%d", result.lane.name, counts["pass"], counts["fail"], counts["skip"])
	if result.exitErr != nil {
		fmt.Printf(" exit=%v", result.exitErr)
	}
	fmt.Println()
	if len(result.skips) > 0 {
		names := make([]string, 0, len(result.skips))
		for name := range result.skips {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Printf("  skip %s: %s\n", name, result.skips[name])
		}
	}
}

func account(results []laneResult, inventory []string, chosen []lane) error {
	known := map[string]bool{}
	for _, test := range inventory {
		known[test] = true
	}
	seen := map[string]string{}
	var problems []string
	for _, result := range results {
		if result.lane.ordinary {
			for test, action := range result.events {
				if strings.Contains(test, "/") || !known[test] {
					continue
				}
				if prior, ok := seen[test]; ok {
					problems = append(problems, fmt.Sprintf("%s appears in both %s and %s", test, prior, result.lane.name))
					continue
				}
				seen[test] = result.lane.name
				if result.lane.required && action != "pass" {
					problems = append(problems, fmt.Sprintf("%s: required lane %s ended in %s", test, result.lane.name, action))
				}
			}
		} else {
			for _, test := range result.lane.tests {
				action, ok := result.events[test]
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: %s has no terminal JSON record (killed, timed out, or filtered out)", result.lane.name, test))
					continue
				}
				if prior, ok := seen[test]; ok {
					problems = append(problems, fmt.Sprintf("%s appears in both %s and %s", test, prior, result.lane.name))
					continue
				}
				seen[test] = result.lane.name
				if result.lane.required && action != "pass" {
					problems = append(problems, fmt.Sprintf("%s: required lane %s ended in %s", test, result.lane.name, action))
				}
			}
			for test := range result.events {
				if strings.Contains(test, "/") || !known[test] {
					continue
				}
				owned := false
				for _, expected := range result.lane.tests {
					if test == expected {
						owned = true
						break
					}
				}
				// Non-owned top-level tests can only appear if -run leaked them.
				if !owned {
					problems = append(problems, fmt.Sprintf("%s: lane %s recorded an unassigned test", test, result.lane.name))
				}
			}
		}
		if result.exitErr != nil {
			problems = append(problems, fmt.Sprintf("%s: test process failed: %v (stderr %s)", result.lane.name, result.exitErr, result.errPath))
		}
	}
	if hasOrdinary(chosen) {
		for _, test := range inventory {
			if seen[test] == "" {
				problems = append(problems, fmt.Sprintf("%s: no selected lane produced a terminal record", test))
			}
		}
	}
	if len(problems) > 0 {
		for _, problem := range problems {
			fmt.Fprintf(os.Stderr, "UNACCOUNTED: %s\n", problem)
		}
		return fmt.Errorf("%d accounting problem(s); every listed test must have one terminal record", len(problems))
	}
	fmt.Printf("accounted: %d/%d tests across %d lane(s)\n", len(seen), len(inventory), len(chosen))
	return nil
}

func goModCache() (string, error) {
	cmd := exec.Command("go", "env", "GOMODCACHE")
	cmd.Env = os.Environ()
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	cache := strings.TrimSpace(string(out))
	if cache == "" {
		return "", errors.New("go env GOMODCACHE is empty")
	}
	return cache, nil
}
