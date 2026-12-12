package triage

import (
	"context"
	"fmt"
	"go/token"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"golang.org/x/mod/module"
)

type ArgumentCheck struct {
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
	Index   *int   `json:"argument_index"`
	Shape   string `json:"shape"`
}

type ArgumentEvidence struct {
	Check   ArgumentCheck `json:"requirement"`
	Outcome string        `json:"outcome"`
	goanalysis.ArgumentTypes
}

func (c ArgumentCheck) validate(adv *Advisory) error {
	receiver, name, method := strings.Cut(c.Symbol, ".")
	if c.Index == nil || *c.Index < 0 || c.Shape != "slice_of_struct" || module.CheckImportPath(c.Package) != nil ||
		!token.IsIdentifier(receiver) || (method && !token.IsIdentifier(name)) {
		return fmt.Errorf("argument check requires a package, Go symbol, nonnegative argument_index and supported shape (slice_of_struct)")
	}
	for _, entry := range adv.GoPackages() {
		if slices.Contains(entry.ImportPaths, c.Package) && slices.Contains(entryPathSymbols(entry, c.Package), c.Symbol) {
			return nil
		}
	}
	return fmt.Errorf("advisory does not list %s.%s as an affected symbol", c.Package, c.Symbol)
}

func runBuildArguments(ctx context.Context, cfg Config, env Env, d *Decision) error {
	if cfg.Govulncheck.BuildProfiles != nil {
		return fmt.Errorf("argument check requires one explicit build target")
	}
	if err := cfg.ArgumentCheck.validate(env.Advisory); err != nil {
		return err
	}
	scope, err := prepareBuildScope(ctx, cfg, env)
	if err != nil {
		return err
	}
	d.Case.BuildScope = scope
	d.BuildVerdict = VerdictUnknown
	d.Arguments = &ArgumentEvidence{Check: *cfg.ArgumentCheck, Outcome: "unresolved"}
	started := time.Now()
	defer func() { d.Timing.ScanMS = time.Since(started).Milliseconds() }()
	cfg.Govulncheck.buildScope = scope
	runEnv := setEnvValue(govulncheckRunEnv(env, cfg.Govulncheck, env.Repo), "GOPACKAGESDRIVER", "off")
	goVersion := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	goVersion.Dir, goVersion.Env = env.Repo, runEnv
	version, err := goVersion.Output()
	if err != nil {
		return fmt.Errorf("measure argument check toolchain: %w", err)
	}
	scope.GoVersion = strings.TrimSpace(string(version))
	d.Case.GoVersion = strings.TrimPrefix(scope.GoVersion, "go")
	check := cfg.ArgumentCheck
	logf(cfg, "triage: measure call argument types for %s on %s/%s", scope.Target, scope.GOOS, scope.GOARCH)
	measure, err := goanalysis.InspectArgumentTypes(ctx, env.Repo, runEnv, scope.Target, scope.Tags,
		domain.SymbolRef{Package: check.Package, Symbol: check.Symbol}, *check.Index)
	if err != nil {
		return fmt.Errorf("measure call argument types: %w", err)
	}
	if err := scope.verifySnapshot(ctx, env.Repo); err != nil {
		return err
	}
	d.Arguments.ArgumentTypes = measure
	d.Arguments.Outcome = argumentOutcome(measure)
	logf(cfg, "triage: inspected %d call arguments for %s, shape %s", len(measure.Calls), scope.Target, d.Arguments.Outcome)
	return nil
}

func argumentOutcome(measure goanalysis.ArgumentTypes) string {
	if slices.ContainsFunc(measure.Calls, func(c goanalysis.ArgumentType) bool { return c.Shape == "present" }) {
		return "present"
	}
	if len(measure.Indirect) > 0 || len(measure.Calls) == 0 ||
		slices.ContainsFunc(measure.Calls, func(c goanalysis.ArgumentType) bool { return c.Shape != "absent" }) {
		return "unresolved"
	}
	return "absent"
}
