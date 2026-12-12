package triage

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type BuildProfile struct {
	Target    string `json:"target"`
	ModuleDir string `json:"module_dir,omitempty"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	GOARM     string `json:"goarm,omitempty"`
	Tags      string `json:"tags,omitempty"`
}

type BuildProfileResult struct {
	BuildProfile
	Scope        *BuildScope   `json:"scope,omitempty"`
	Verdict      Verdict       `json:"verdict"`
	Category     Category      `json:"category,omitempty"`
	Policy       PolicyResult  `json:"policy"`
	Claims       []Claim       `json:"claims,omitempty"`
	Observations []Observation `json:"observations,omitempty"`
	Error        string        `json:"error,omitempty"`
}

var goPlatformName = regexp.MustCompile(`^[a-z0-9]+$`)

func runBuildMatrix(ctx context.Context, cfg Config, env Env, d *Decision) error {
	d.SnapshotVerdict = VerdictUnknown
	if cfg.Govulncheck.Target != "" || cfg.Govulncheck.Tags != "" || cfg.Govulncheck.Mode.effective() == GovulncheckModeOff {
		return fmt.Errorf("a build matrix requires govulncheck with targets and tags supplied by the matrix")
	}
	profiles := cfg.Govulncheck.BuildProfiles
	if len(profiles) == 0 {
		return fmt.Errorf("a build matrix requires at least one profile")
	}
	seen := make(map[BuildProfile]bool, len(profiles))
	results := make([]BuildProfileResult, len(profiles))
	for i, p := range profiles {
		p.Target = strings.TrimSpace(p.Target)
		p.Tags = strings.TrimSpace(p.Tags)
		p.ModuleDir = strings.TrimSpace(p.ModuleDir)
		if p.ModuleDir != "" && (p.ModuleDir == "." || !fs.ValidPath(p.ModuleDir) || strings.Contains(p.ModuleDir, "\\")) {
			return fmt.Errorf("build profile %d requires a module_dir relative to the snapshot", i+1)
		}
		if p.Target == "" || !goPlatformName.MatchString(p.GOOS) || !goPlatformName.MatchString(p.GOARCH) {
			return fmt.Errorf("build profile %d requires a target, GOOS and GOARCH", i+1)
		}
		if (p.GOARCH == "arm" && p.GOARM != "5" && p.GOARM != "6" && p.GOARM != "7") || (p.GOARCH != "arm" && p.GOARM != "") {
			return fmt.Errorf("build profile %d requires GOARM 5, 6 or 7 for ARM and no GOARM for other architectures", i+1)
		}
		if seen[p] {
			return fmt.Errorf("duplicate build profile %d", i+1)
		}
		seen[p] = true
		results[i] = BuildProfileResult{BuildProfile: p, Verdict: VerdictUnknown}
	}
	d.BuildProfiles = results
	digest, err := buildSnapshotDigest(ctx, env.Repo)
	if err != nil {
		return err
	}
	started := time.Now()
	jobs := make(chan int)
	var workers sync.WaitGroup
	concurrency := cfg.Govulncheck.MaxConcurrent
	if concurrency < 0 {
		concurrency = len(profiles)
	}
	for range min(len(profiles), max(1, concurrency)) {
		workers.Go(func() {
			for i := range jobs {
				result := &d.BuildProfiles[i]
				profileCfg := cfg
				profileCfg.Govulncheck.Target = result.Target
				profileCfg.Govulncheck.Tags = result.Tags
				profileCfg.Govulncheck.buildProfile = &result.BuildProfile
				build := &Decision{Category: CategoryUncertain}
				moduleEnv, err := buildModuleEnv(env, result.ModuleDir)
				if err == nil {
					err = runBuildScan(ctx, profileCfg, moduleEnv, build)
				}
				if err != nil {
					result.Error = err.Error()
				}
				result.Scope, result.Policy = build.Case.BuildScope, build.Policy
				result.Claims, result.Observations = build.Claims, build.RuntimeObservations
				if result.Error == "" && result.Scope.SnapshotSHA256 != digest {
					result.Error = "profile scanned a different source snapshot"
				}
				if result.Error == "" {
					result.Verdict = build.BuildVerdict
					result.Category = build.Category
				}
				logf(cfg, "triage: matrix profile %d/%d %s %s/%s %s: %s", i+1, len(profiles), result.Target, result.GOOS, result.GOARCH, result.GOARM, result.Verdict)
			}
		})
	}
	for i := range profiles {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	d.Timing.ScanMS = time.Since(started).Milliseconds()
	goVersion := strings.TrimPrefix(strings.TrimSpace(cfg.Case.GoVersion), "go")
	fixed := 0
	for i, result := range d.BuildProfiles {
		if result.Verdict != VerdictNotAffected {
			d.Policy.Reasons = append(d.Policy.Reasons, fmt.Sprintf("build profile %d remains unresolved", i+1))
		} else if goVersion != "" && strings.TrimPrefix(result.Scope.GoVersion, "go") != goVersion {
			d.Policy.Reasons = append(d.Policy.Reasons, fmt.Sprintf("build profile %d used %s instead of declared Go %s", i+1, result.Scope.GoVersion, goVersion))
		} else if first := d.BuildProfiles[0].Scope; first != nil && result.Scope.GoVersion != first.GoVersion {
			d.Policy.Reasons = append(d.Policy.Reasons, fmt.Sprintf("build profile %d used a different Go version", i+1))
		}
		if result.Category == CategoryCodeNotPresent {
			fixed++
		}
	}
	if len(d.Policy.Reasons) > 0 {
		return nil
	}
	if err := d.BuildProfiles[0].Scope.verifySnapshot(ctx, env.Repo); err != nil {
		return err
	}
	d.SnapshotVerdict = VerdictNotAffected
	d.Category = CategoryCodeNotReachable
	basis := "govulncheck_unreachable for every build profile"
	if fixed == len(d.BuildProfiles) {
		d.Category = CategoryCodeNotPresent
		basis = "fixed_code_present+module_version for every build profile"
	} else if fixed > 0 {
		basis = "verified fixed code or unreachable advisory code for every build profile"
	}
	d.Policy = PolicyResult{Accepted: true, Basis: []string{basis}}
	return nil
}

func buildModuleEnv(env Env, moduleDir string) (Env, error) {
	env.snapshotRoot = env.Repo
	if moduleDir != "" {
		env.Repo = filepath.Join(env.snapshotRoot, filepath.FromSlash(moduleDir))
		if !pathWithinRoot(env.snapshotRoot, env.Repo) {
			return env, fmt.Errorf("build module directory %q is outside the snapshot", moduleDir)
		}
		env.Graph = nil
	}
	if env.Graph == nil {
		graph, err := LoadModuleGraph(env.Repo)
		if err != nil {
			return env, err
		}
		env.Graph = graph
	}
	return env, nil
}
