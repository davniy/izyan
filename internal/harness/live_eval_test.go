package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type evalCorpusFile struct {
	Cases []evalCorpusCase `json:"cases"`
}

type evalCorpusCase struct {
	ID       string            `json:"id"`
	Vuln     string            `json:"vuln"`
	VulnFile string            `json:"vuln_file"`
	Module   string            `json:"module"`
	Deps     map[string]string `json:"deps"`
	Expect   []string          `json:"expect"`
}

type evalOSVAdvisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		EcosystemSpecific struct {
			Imports []struct {
				Path    string   `json:"path"`
				Symbols []string `json:"symbols"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// TestLiveCorpusSample runs the standalone harness against a small sample of
// materialized eval/corpus-real.json cases when IZYAN_LIVE_ENV_FILE is set.
// Skipped during regular go test ./... runs.
func TestLiveCorpusSample(t *testing.T) {
	envFile := strings.TrimSpace(os.Getenv("IZYAN_LIVE_ENV_FILE"))
	if envFile == "" {
		t.Skip("set IZYAN_LIVE_ENV_FILE to run live harness validation")
	}
	if err := LoadDotEnv(envFile); err != nil {
		t.Fatalf("load env file: %v", err)
	}
	cfg, err := ConfigFromEnv(os.Getenv("IZYAN_LIVE_MODEL"))
	if err != nil {
		t.Fatalf("config from env: %v", err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	rawCorpus, err := os.ReadFile(filepath.Join(repoRoot, "eval", "corpus-real.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var corpus evalCorpusFile
	if err := json.Unmarshal(rawCorpus, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	byID := make(map[string]evalCorpusCase, len(corpus.Cases))
	for _, c := range corpus.Cases {
		byID[c.ID] = c
	}

	selected := []string{
		"real-yaml-http",
		"real-yaml-const",
		"real-yaml-file",
		"real-jwt-auth",
		"real-getter-const",
		"real-micro-plain-6443",
		"real-micro-wrap-6443",
		"real-ssh-keyparse",
	}
	if only := strings.TrimSpace(os.Getenv("IZYAN_LIVE_CASES")); only != "" {
		selected = strings.Split(only, ",")
	}
	outRoot := strings.TrimSpace(os.Getenv("IZYAN_LIVE_OUT"))

	client := NewClient(cfg)
	runner := &Runner{Client: client}

	t.Logf("Model: %s | ReasoningEffort: %q | MaxTokens: %d", cfg.Model, cfg.ReasoningEffort, cfg.MaxTokens)
	t.Logf("%-24s %-22s %-18s %-5s %-5s %-4s %-8s %-7s %-6s",
		"CASE", "ASSESSMENT", "INPUT_ORIGIN", "STEP", "TOOL", "REP", "PROMPT", "CACHED", "TIME")

	for _, rawID := range selected {
		id := strings.TrimSpace(rawID)
		c, ok := byID[id]
		if !ok {
			t.Errorf("case %q not found in eval/corpus-real.json", id)
			continue
		}
		caseRepo := filepath.Join(repoRoot, "eval", ".gen", id)
		if _, err := os.Stat(caseRepo); err != nil {
			t.Skipf("materialized repo missing for %s (%v)", id, err)
			continue
		}
		adv, err := loadEvalAdvisory(filepath.Join(repoRoot, "eval", c.VulnFile))
		if err != nil {
			t.Errorf("load advisory for %s: %v", id, err)
			continue
		}
		depMod, depVer := firstDepEntry(c.Deps)
		facts := Facts{
			CaseID:   c.ID,
			RepoDir:  caseRepo,
			Advisory: adv,
			Product: ProductBrief{
				MainModule: c.Module,
				DepVersion: depMod + "@" + depVer,
			},
		}

		caseOut := ""
		if outRoot != "" {
			caseOut = filepath.Join(outRoot, id)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		res, runErr := runner.Run(ctx, facts, RunConfig{
			MaxSteps:   10,
			MaxRepairs: 2,
			OutDir:     caseOut,
		})
		cancel()

		assess := "ERROR"
		origin := "-"
		summary := ""
		question := ""
		if res != nil && res.Submission != nil {
			assess = res.Submission.Assessment
			origin = res.Submission.InputOrigin
			summary = res.Submission.Summary
			question = res.Submission.ExternalQuestion
		} else if runErr != nil {
			assess = "ERR: " + truncateText(runErr.Error(), 17)
		}
		steps, tools, reps := 0, 0, 0
		var promptTok, cachedTok, elapsed int64
		if res != nil {
			steps = res.Steps
			tools = res.ToolCalls
			reps = res.Repairs
			promptTok = res.Usage.PromptTokens
			cachedTok = res.Usage.CachedTokens
			elapsed = res.ElapsedMS
		}
		t.Logf("%-24s %-22s %-18s %-5d %-5d %-4d %-8d %-7d %5.1fs",
			id, assess, origin, steps, tools, reps, promptTok, cachedTok, float64(elapsed)/1000.0)
		if summary != "" {
			t.Logf("  summary: %s", summary)
		}
		if question != "" {
			t.Logf("  question: %s", question)
		}
		if runErr != nil {
			t.Errorf("case %s failed: %v", id, runErr)
		}
	}
}

func loadEvalAdvisory(path string) (AdvisoryBrief, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return AdvisoryBrief{}, err
	}
	var a evalOSVAdvisory
	if err := json.Unmarshal(raw, &a); err != nil {
		return AdvisoryBrief{}, err
	}
	brief := AdvisoryBrief{
		ID:      a.ID,
		Aliases: a.Aliases,
		Summary: a.Summary,
		Details: a.Details,
	}
	pkgSeen := map[string]bool{}
	symSeen := map[string]bool{}
	for _, af := range a.Affected {
		if brief.Module == "" {
			brief.Module = af.Package.Name
		}
		for _, imp := range af.EcosystemSpecific.Imports {
			if !pkgSeen[imp.Path] {
				pkgSeen[imp.Path] = true
				brief.Packages = append(brief.Packages, imp.Path)
			}
			for _, sym := range imp.Symbols {
				if !symSeen[sym] {
					symSeen[sym] = true
					brief.Symbols = append(brief.Symbols, sym)
				}
			}
		}
	}
	return brief, nil
}

func firstDepEntry(m map[string]string) (string, string) {
	for k, v := range m {
		return k, v
	}
	return fmt.Sprintf(""), ""
}
