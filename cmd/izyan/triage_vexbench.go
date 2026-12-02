package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/agentauto"
	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
	pbvuln "github.com/davniy/izyan/internal/productb/vulnerability"
	"github.com/davniy/izyan/internal/toolchain"
)

const (
	vexTriageUsage = `usage:
  izyan eval vex-triage prepare --tasks <vex_bench.jsonl> --repos-dir <dir> --advisories-dir <dir> --out <dir> [--case <id|glob>]
  izyan eval vex-triage execute --bundle <prepared-bundle-dir> --out <dir> --authorize-execution [flags]
  izyan eval vex-triage score --bundle <prepared-bundle-dir> --runs <runs-dir> --out <dir>

Prepare a shared, blinded VEX input bundle for both Product A and Product B.
Execution requires the explicit --authorize-execution flag. It runs the real
agent session(s) and writes one immutable vex-triage-run.v2 record per attempt;
a refused or skipped case is never reported as executed.
Scoring aggregates Product A, Product B recommendation and Automation metrics independently.
`
	vexTriageToolRegistryVersion = "triage-readonly-tools/1"
	vexTriageFreezeSchema        = "vex-triage-freeze.v1"
	vexTriagePromptContract      = "investigator.assessment.v4+dynamic-tools"
)

func runVexTriage(args []string) error {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, vexTriageUsage)
		return errors.New("eval vex-triage: subcommand required (prepare, execute)")
	}
	switch args[0] {
	case "prepare":
		return runVexTriagePrepare(args[1:])
	case "execute":
		return runVexTriageExecute(args[1:])
	case "score":
		return runVexTriageScore(args[1:])
	default:
		fmt.Fprint(os.Stderr, vexTriageUsage)
		return fmt.Errorf("eval vex-triage: unknown subcommand %q", args[0])
	}
}

const profileSelectionSchemaVersion = "triage-profile-selection.v1"

type profileSelectionManifest struct {
	SchemaVersion string                 `json:"schema_version"`
	Profiles      []triage.TriageProfile `json:"profiles"`
}

// loadProfileSelection reads exactly one selected profile definition. The
// manifest is not a global catalog: the selected id must match exactly one
// entry, the digest is recomputed from the identity and pinned material, and
// an operator can never mark a deployment profile verified.
func loadProfileSelection(path, id string) (triage.TriageProfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return triage.TriageProfile{}, fmt.Errorf("read profile selection: %w", err)
	}
	var manifest profileSelectionManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return triage.TriageProfile{}, fmt.Errorf("decode profile selection: %w", err)
	}
	if manifest.SchemaVersion != profileSelectionSchemaVersion {
		return triage.TriageProfile{}, fmt.Errorf("profile selection schema %q is not %s", manifest.SchemaVersion, profileSelectionSchemaVersion)
	}
	var matches []triage.TriageProfile
	for _, profile := range manifest.Profiles {
		if strings.TrimSpace(profile.ID) == strings.TrimSpace(id) {
			matches = append(matches, profile)
		}
	}
	if len(matches) != 1 {
		return triage.TriageProfile{}, fmt.Errorf("profile id %q matches %d definitions; exactly one is required", id, len(matches))
	}
	selected := matches[0]
	recorded := strings.TrimSpace(selected.SHA256)
	selected.SHA256 = ""
	selected = triage.NewTriageProfile(selected)
	if recorded != "" && recorded != selected.SHA256 {
		return triage.TriageProfile{}, fmt.Errorf("profile %q digest %s does not match its recomputed identity %s", selected.ID, recorded, selected.SHA256)
	}
	if selected.Kind == triage.TriageProfileDeployment && selected.Verified {
		return triage.TriageProfile{}, errors.New("an operator-selected profile cannot set deployment verified")
	}
	return selected, nil
}

func runVexTriagePrepare(args []string) error {
	fs := flag.NewFlagSet("eval vex-triage prepare", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, vexTriageUsage) }

	tasksPath := fs.String("tasks", "", "path to vex_bench.jsonl")
	reposDir := fs.String("repos-dir", "", "path to snapshot repositories directory")
	advisoriesDir := fs.String("advisories-dir", "", "path to frozen OSV advisories directory")
	outDir := fs.String("out", "", "output directory for prepared cases bundle")
	caseFilter := fs.String("case", "", "comma-separated task ID filter or glob")
	profileID := fs.String("profile", "", "selected profile id for every case in this bundle; omission preserves profile absence")
	profileManifest := fs.String("profile-manifest", "", "triage-profile-selection.v1 file defining the selected profile")
	investigationInputs := fs.String("investigation-inputs", "", "case-specific investigation-inputs.v1 manifest (requires --case selecting exactly one task)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*tasksPath) == "" || strings.TrimSpace(*reposDir) == "" ||
		strings.TrimSpace(*advisoriesDir) == "" || strings.TrimSpace(*outDir) == "" {
		fs.Usage()
		return errors.New("eval vex-triage prepare: --tasks, --repos-dir, --advisories-dir, and --out are required")
	}
	if (*profileID == "") != (*profileManifest == "") {
		return errors.New("eval vex-triage prepare: --profile and --profile-manifest must be supplied together")
	}
	if *investigationInputs != "" && strings.TrimSpace(*caseFilter) == "" {
		return errors.New("eval vex-triage prepare: --investigation-inputs is case-specific; pass --case selecting exactly one task")
	}

	tasks, err := vexbench.LoadGoTasks(*tasksPath)
	if err != nil {
		return fmt.Errorf("eval vex-triage prepare: %w", err)
	}
	if *caseFilter != "" {
		tasks, err = filterVexTasks(tasks, *caseFilter)
		if err != nil {
			return fmt.Errorf("eval vex-triage prepare: filter tasks: %w", err)
		}
	}
	if len(tasks) == 0 {
		return errors.New("eval vex-triage prepare: no matching tasks")
	}
	var selectedProfile *triage.TriageProfile
	if *profileID != "" {
		selected, err := loadProfileSelection(*profileManifest, *profileID)
		if err != nil {
			return fmt.Errorf("eval vex-triage prepare: %w", err)
		}
		selectedProfile = &selected
	}
	var caseInvestigation triage.InvestigationInputs
	if *investigationInputs != "" {
		if len(tasks) != 1 {
			return fmt.Errorf("eval vex-triage prepare: --investigation-inputs applies to exactly one selected case, matched %d", len(tasks))
		}
		loaded, err := triage.LoadInvestigationInputs(*investigationInputs)
		if err != nil {
			return fmt.Errorf("eval vex-triage prepare: --investigation-inputs: %w", err)
		}
		if loaded.Profile != nil && *profileID == "" {
			return errors.New("eval vex-triage prepare: the manifest defines a profile; pass the matching --profile id")
		}
		if loaded.Profile != nil && selectedProfile != nil && loaded.Profile.SHA256 != selectedProfile.SHA256 {
			return errors.New("eval vex-triage prepare: the manifest profile and --profile define different identities")
		}
		caseInvestigation = loaded
	}
	if selectedProfile != nil && caseInvestigation.Profile == nil {
		caseInvestigation.Profile = selectedProfile
	}

	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage prepare: resolve out dir: %w", err)
	}
	casesDir := vexbench.CasesDir(absOut)
	for _, dir := range []string{absOut, casesDir, vexbench.ControlDir(absOut)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("eval vex-triage prepare: create %s: %w", dir, err)
		}
	}

	var controlJoins []vexbench.ControlJoin
	var preparedCases []vexbench.PreparedCase

	for _, task := range tasks {
		investigation := caseInvestigation
		profile := *profileID
		if investigation.Profile != nil {
			if profile != "" && investigation.Profile.ID != profile {
				return fmt.Errorf("eval vex-triage prepare: task %s profile %q does not match --profile %q", task.TaskID, investigation.Profile.ID, profile)
			}
			profile = investigation.Profile.ID
		}
		prep, err := task.PrepareTriageCase(*reposDir, *advisoriesDir, casesDir, vexbench.PrepareTriageOptions{
			Investigation: investigation,
			ProfileID:     profile,
		})
		if err != nil {
			return fmt.Errorf("eval vex-triage prepare: task %s: %w", task.TaskID, err)
		}
		preparedCases = append(preparedCases, prep)
		controlJoins = append(controlJoins, task.ControlJoin())

		caseFile := vexbench.CasePath(absOut, prep.FindingID)
		data, err := json.MarshalIndent(prep, "", "  ")
		if err != nil {
			return fmt.Errorf("eval vex-triage prepare: marshal prepared case %s: %w", prep.FindingID, err)
		}
		if err := writeSnapshotOnce(caseFile, data); err != nil {
			return fmt.Errorf("eval vex-triage prepare: write prepared case %s: %w", prep.FindingID, err)
		}
	}

	// Control joins are control-plane data: they live outside the cases root
	// and are never materialized into an agent attempt.
	if err := vexbench.WriteControlJoins(absOut, controlJoins); err != nil {
		return fmt.Errorf("eval vex-triage prepare: %w", err)
	}

	manifestFile := filepath.Join(absOut, "prepared-cases-manifest.json")
	manifestData, err := json.MarshalIndent(preparedCases, "", "  ")
	if err != nil {
		return fmt.Errorf("eval vex-triage prepare: marshal manifest: %w", err)
	}
	if err := writeSnapshotOnce(manifestFile, manifestData); err != nil {
		return fmt.Errorf("eval vex-triage prepare: write manifest: %w", err)
	}

	fmt.Printf("Prepared %d cases in %s (agent cases: %s; control: %s)\n",
		len(preparedCases), absOut, casesDir, vexbench.ControlDir(absOut))
	return nil
}

type vexTriageExecConfig struct {
	InvestigatorModel  string
	InvestigatorFamily string
	ReviewerModel      string
	ReviewerFamily     string
	AllowCorrelated    bool
	Limits             triage.AgentLimits
	Budget             triage.FindingBudgetLimits
}

type vexTriageAttempt struct {
	Run        vexbench.VexTriageRun
	Case       vexbench.PreparedCase
	CasePath   string
	BundleDir  string
	AttemptDir string
	InputDir   string
	Freeze     vexbench.ExecutionFreeze
	Reviewer   triage.ReviewerConfig
	Limits     triage.AgentLimits
	Budget     triage.FindingBudgetLimits
	Mode       triage.DecisionMode
}

type vexTriageExecutor interface {
	Execute(context.Context, vexTriageAttempt) (vexbench.VexTriageRun, error)
}

// vexTriageExecutorFor is injectable so CLI contract tests exercise the real
// controller loop without model traffic. The production factory is the only
// place that constructs provider clients.
var vexTriageExecutorFor = newVexTriageExecutor

func runVexTriageExecute(args []string) error {
	fs := flag.NewFlagSet("eval vex-triage execute", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, vexTriageUsage) }

	bundleDir := fs.String("bundle", "", "path to prepared cases bundle directory")
	outDir := fs.String("out", "", "output directory for execution results")
	authorized := fs.Bool("authorize-execution", false, "explicit authorization required to spend model budget and execute arm")
	model := fs.String("model", "", "investigator model override")
	investigatorFamily := fs.String("investigator-family", "", "declared investigator model family")
	reviewerModel := fs.String("reviewer-model", "", "reviewer model override (full arm)")
	reviewerFamily := fs.String("reviewer-family", "", "declared reviewer model family (full arm)")
	allowCorrelated := fs.Bool("allow-correlated-review", false, "explicitly allow a same-family reviewer pairing")
	arm := fs.String("arm", vexbench.ArmFull, "execution arm: full|single_agent")
	repeats := fs.Int("repeats", 1, "fixed number of repeats per case")
	caseFilter := fs.String("case", "", "comma-separated finding ID, CVE ID, task ID or glob filter")
	maxSteps := fs.Int("max-steps", 8, "maximum initial investigator exchanges")
	maxToolCalls := fs.Int("max-tool-calls", 24, "maximum tool calls per session")
	maxSourceBytes := fs.Int64("max-source-bytes", 1<<20, "maximum source bytes per session")
	timeoutSec := fs.Int("timeout", 600, "per-attempt end-to-end timeout in seconds")
	llmEnv := fs.String("llm-env", "", "optional .env file with LLM_* configuration")
	image := fs.String("image", "local-process", "frozen runtime image identity")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundleDir) == "" || strings.TrimSpace(*outDir) == "" {
		return errors.New("eval vex-triage execute: --bundle and --out are required")
	}
	if !*authorized {
		return errors.New("eval vex-triage execute: explicit run authorization required: pass --authorize-execution to allow benchmark execution")
	}
	if *arm != vexbench.ArmFull && *arm != vexbench.ArmSingleAgent {
		return fmt.Errorf("eval vex-triage execute: --arm must be %s or %s", vexbench.ArmFull, vexbench.ArmSingleAgent)
	}
	if *repeats < 1 {
		return errors.New("eval vex-triage execute: --repeats must be >= 1")
	}
	if *maxSteps < 1 || *maxToolCalls < 1 || *maxSourceBytes < 1 || *timeoutSec < 1 {
		return errors.New("eval vex-triage execute: limits must be positive")
	}
	if *llmEnv != "" {
		if err := llm.LoadDotEnv(*llmEnv); err != nil {
			return fmt.Errorf("eval vex-triage execute: --llm-env: %w", err)
		}
	}

	absBundle, err := filepath.Abs(*bundleDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: resolve bundle dir: %w", err)
	}
	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: resolve out dir: %w", err)
	}
	if err := vexbench.EnsureOutside(filepath.Join(absOut, "attempts"), absBundle); err != nil {
		return fmt.Errorf("eval vex-triage execute: results root must be outside the bundle: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(absOut, "attempts"), 0o755); err != nil {
		return fmt.Errorf("eval vex-triage execute: create out dir: %w", err)
	}

	manifestPath := filepath.Join(absBundle, "prepared-cases-manifest.json")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: read prepared manifest: %w", err)
	}
	var preparedCases []vexbench.PreparedCase
	if err := json.Unmarshal(manifestData, &preparedCases); err != nil {
		return fmt.Errorf("eval vex-triage execute: decode manifest: %w", err)
	}
	selected, err := filterPreparedCases(absBundle, preparedCases, *caseFilter)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: %w", err)
	}
	if len(selected) == 0 {
		return errors.New("eval vex-triage execute: no matching cases")
	}

	reviewerCfg, err := resolveVexReviewerConfig(*model, *investigatorFamily, *reviewerModel, *reviewerFamily, *allowCorrelated, *arm)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: reviewer configuration: %w", err)
	}
	limits := triage.AgentLimits{
		MaxSteps:       *maxSteps,
		MaxToolCalls:   *maxToolCalls,
		MaxSourceBytes: *maxSourceBytes,
		Timeout:        time.Duration(*timeoutSec) * time.Second,
	}
	budget := triage.FindingBudgetLimits{
		MaxExchanges:   triage.MaxFindingExchanges,
		MaxToolCalls:   triage.MaxFindingToolCalls,
		MaxSourceBytes: triage.MaxFindingSourceBytes,
		Deadline:       limits.Timeout,
	}
	cfg := vexTriageExecConfig{
		InvestigatorModel:  reviewerCfg.InvestigatorModel,
		InvestigatorFamily: reviewerCfg.InvestigatorFamily,
		ReviewerModel:      reviewerCfg.ReviewerModel,
		ReviewerFamily:     reviewerCfg.ReviewerFamily,
		AllowCorrelated:    reviewerCfg.AllowCorrelatedReview,
		Limits:             limits,
		Budget:             budget,
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: locate executable: %w", err)
	}
	executableHash, err := fileSHA256(exePath)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: hash executable: %w", err)
	}
	promptContract, err := frozenPromptContract()
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: freeze prompt: %w", err)
	}
	freezeWant := vexbench.ExecutionFreeze{
		SchemaVersion:           vexTriageFreezeSchema,
		InputBundleHash:         vexbench.HashInputBundle(manifestData),
		CodeCommit:              firstNonEmptyString(os.Getenv("IZYAN_CODE_COMMIT"), "worktree"),
		ExecutableSHA256:        executableHash,
		Image:                   *image,
		Toolchain:               runtime.Version(),
		ToolRegistryVersion:     vexTriageToolRegistryVersion,
		PromptContract:          promptContract,
		PromptSchemaVersion:     triage.PromptInputSchemaVersion,
		AssessmentSchemaVersion: triage.AssessmentV4SchemaVersion,
		PolicyHash:              vexTriagePolicyHash(reviewerCfg, limits, promptContract),
		ScorerVersion:           vexbench.TriageScoreSchemaVersion,
		Investigator: vexbench.ModelPin{
			RequestedModel: reviewerCfg.InvestigatorModel,
			Family:         reviewerCfg.InvestigatorFamily,
			MutableAlias:   true,
		},
		ReviewerConfig: reviewerCfg,
		MaxSteps:       limits.MaxSteps,
		MaxToolCalls:   limits.MaxToolCalls,
		MaxSourceBytes: limits.MaxSourceBytes,
		TimeoutSeconds: *timeoutSec,
		Repeats:        *repeats,
		Arms:           []string{vexbench.ArmFull, vexbench.ArmSingleAgent},
	}
	if strings.TrimSpace(reviewerCfg.ReviewerModel) != "" {
		freezeWant.Reviewer = &vexbench.ModelPin{
			RequestedModel: reviewerCfg.ReviewerModel,
			Family:         reviewerCfg.ReviewerFamily,
			MutableAlias:   true,
		}
	}
	freeze, err := vexbench.LoadOrCreateFreeze(filepath.Join(absOut, "freeze.json"), freezeWant)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: %w", err)
	}

	executor, err := vexTriageExecutorFor(cfg)
	if err != nil {
		return fmt.Errorf("eval vex-triage execute: create executor: %w", err)
	}

	var executed, failed, unavailable, duplicates int
	var failures []string
	seenKeys := map[string]bool{}

	for _, pc := range selected {
		caseFile := vexbench.CasePath(absBundle, pc.FindingID)
		caseData, err := os.ReadFile(caseFile)
		if err != nil {
			return fmt.Errorf("eval vex-triage execute: read case %s: %w", pc.FindingID, err)
		}
		caseHash := vexbench.HashInputBundle(caseData)
		if err := pc.VerifySnapshotDrift(); err != nil {
			return fmt.Errorf("eval vex-triage execute: case %s: %w", pc.FindingID, err)
		}
		for repeat := 1; repeat <= *repeats; repeat++ {
			key := vexbench.ComputeAttemptKey(vexbench.AttemptKeyInput{
				FindingID:        pc.FindingID,
				Arm:              *arm,
				Repeat:           repeat,
				InputBundleHash:  freeze.InputBundleHash,
				PreparedCaseHash: caseHash,
				FreezeHash:       freeze.IdentityHash(),
				ProfileDigest:    pc.ProfileDigest,
			})
			if seenKeys[key] {
				duplicates++
				failures = append(failures, fmt.Sprintf("%s repeat %d: duplicate attempt key %s in this invocation", pc.FindingID, repeat, key))
				continue
			}
			seenKeys[key] = true
			attemptDir := filepath.Join(absOut, "attempts", key)
			if _, statErr := os.Stat(attemptDir); statErr == nil {
				duplicates++
				failures = append(failures, fmt.Sprintf("%s repeat %d: attempt %s already exists; refusing to overwrite", pc.FindingID, repeat, key))
				continue
			}
			if err := os.MkdirAll(attemptDir, 0o755); err != nil {
				return fmt.Errorf("eval vex-triage execute: create attempt dir: %w", err)
			}
			prepared, inputDir, err := vexbench.MaterializeCaseInput(absBundle, pc.FindingID, attemptDir)
			if err != nil {
				return fmt.Errorf("eval vex-triage execute: isolate case %s: %w", pc.FindingID, err)
			}
			run := vexbench.VexTriageRun{
				SchemaVersion:       vexbench.VexTriageRunSchemaVersion,
				AttemptKey:          key,
				FindingID:           pc.FindingID,
				Arm:                 *arm,
				Repeat:              repeat,
				InputBundleHash:     freeze.InputBundleHash,
				PreparedCaseHash:    caseHash,
				FreezeHash:          freeze.IdentityHash(),
				ProfileDigest:       pc.ProfileDigest,
				CodeCommit:          pc.CommitSHA,
				Toolchain:           freeze.Toolchain,
				ToolRegistryVersion: freeze.ToolRegistryVersion,
				Model: vexbench.ModelPin{
					RequestedModel: freeze.Investigator.RequestedModel,
					Family:         freeze.Investigator.Family,
					MutableAlias:   true,
				},
				Authorized: true,
				ExecutedAt: time.Now().UTC(),
			}
			if freeze.Reviewer != nil {
				rev := *freeze.Reviewer
				run.ReviewerModel = &rev
			}
			attempt := vexTriageAttempt{
				Run:        run,
				Case:       prepared,
				CasePath:   filepath.Join(inputDir, "prepared-case.json"),
				BundleDir:  absBundle,
				AttemptDir: attemptDir,
				InputDir:   inputDir,
				Freeze:     freeze,
				Reviewer:   reviewerCfg,
				Limits:     limits,
				Budget:     budget,
				Mode:       triage.DecisionModeAgentAuto,
			}
			attemptStarted := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), limits.Timeout)
			run, runErr := executor.Execute(ctx, attempt)
			cancel()
			run.ExecutedAt = attemptStarted.UTC()
			run.ElapsedMS = time.Since(attemptStarted).Milliseconds()
			run.ComputeUsage()
			if run.PromptHash == "" && len(run.Roles) > 0 {
				run.PromptHash = run.Roles[0].PromptHash
				run.PromptInput = run.Roles[0].PromptInput
			}
			if run.Roles != nil && len(run.Roles) > 0 {
				run.Model.ReturnedModel = firstNonEmptyString(run.Model.ReturnedModel, run.Roles[0].ReturnedModel)
			}
			if err := run.Validate(); err != nil {
				return fmt.Errorf("eval vex-triage execute: invalid attempt record for %s: %w", pc.FindingID, err)
			}
			if err := run.Save(filepath.Join(attemptDir, "vex-triage-run.json")); err != nil {
				return fmt.Errorf("eval vex-triage execute: %w", err)
			}
			switch run.Status {
			case vexbench.StatusExecuted:
				executed++
			case vexbench.StatusUnavailable:
				unavailable++
			default:
				failed++
			}
			if runErr != nil {
				failures = append(failures, fmt.Sprintf("%s repeat %d: %v", pc.FindingID, repeat, runErr))
			}
		}
	}

	total := executed + failed + unavailable + duplicates
	fmt.Printf("Attempted %d case-repeat(s) into %s: executed=%d failed=%d input_unavailable=%d duplicate_refused=%d\n",
		total, absOut, executed, failed, unavailable, duplicates)
	if executed > 0 {
		fmt.Printf("Executed %d of %d attempt(s) with real model sessions under explicit authorization\n", executed, total)
	} else {
		fmt.Printf("No benchmark attempt reached an executed state; metadata/provenance files alone are not an execution result\n")
	}
	if len(failures) > 0 {
		sort.Strings(failures)
		return fmt.Errorf("eval vex-triage execute: %d attempt(s) did not execute cleanly: %s", len(failures), strings.Join(failures, "; "))
	}
	if executed == 0 {
		return errors.New("eval vex-triage execute: no attempts executed")
	}
	return nil
}

func filterPreparedCases(bundleDir string, cases []vexbench.PreparedCase, filter string) ([]vexbench.PreparedCase, error) {
	patterns := splitCSV(filter)
	if len(patterns) == 0 {
		return cases, nil
	}
	taskByFinding := map[string]string{}
	if data, err := os.ReadFile(vexbench.ControlJoinsPath(bundleDir)); err == nil {
		var joins []vexbench.ControlJoin
		if json.Unmarshal(data, &joins) == nil {
			for _, j := range joins {
				taskByFinding[j.FindingID] = j.TaskID
			}
		}
	}
	var out []vexbench.PreparedCase
	for _, pc := range cases {
		for _, p := range patterns {
			candidates := []string{pc.FindingID, pc.CVEID}
			if task := taskByFinding[pc.FindingID]; task != "" {
				candidates = append(candidates, task)
			}
			matched := false
			for _, candidate := range candidates {
				ok, err := matchCasePattern(p, candidate)
				if err != nil {
					return nil, err
				}
				if ok || strings.EqualFold(candidate, p) {
					matched = true
					break
				}
			}
			if matched {
				out = append(out, pc)
				break
			}
		}
	}
	return out, nil
}

func matchCasePattern(pattern, value string) (bool, error) {
	if strings.ContainsAny(pattern, "*?[") {
		return filepath.Match(pattern, value)
	}
	return false, nil
}

func resolveVexReviewerConfig(model, investigatorFamily, reviewerModel, reviewerFamily string, allowCorrelated bool, arm string) (triage.ReviewerConfig, error) {
	cfg := triage.ReviewerConfig{
		InvestigatorModel:     firstNonEmptyString(strings.TrimSpace(model), strings.TrimSpace(os.Getenv("LLM_ANALYZE_MODEL"))),
		InvestigatorFamily:    firstNonEmptyString(strings.TrimSpace(investigatorFamily), strings.TrimSpace(os.Getenv("LLM_INVESTIGATOR_FAMILY"))),
		ReviewerModel:         firstNonEmptyString(strings.TrimSpace(reviewerModel), strings.TrimSpace(os.Getenv("LLM_REVIEWER_MODEL"))),
		ReviewerFamily:        firstNonEmptyString(strings.TrimSpace(reviewerFamily), strings.TrimSpace(os.Getenv("LLM_REVIEWER_FAMILY"))),
		AllowCorrelatedReview: allowCorrelated,
	}
	if strings.TrimSpace(cfg.InvestigatorModel) == "" {
		return cfg, errors.New("investigator model is required (--model or LLM_ANALYZE_MODEL)")
	}
	if strings.TrimSpace(cfg.InvestigatorFamily) == "" {
		return cfg, errors.New("investigator family is required (--investigator-family or LLM_INVESTIGATOR_FAMILY)")
	}
	if arm == vexbench.ArmFull {
		if strings.TrimSpace(cfg.ReviewerModel) == "" {
			return cfg, errors.New("reviewer model is required for the full arm (--reviewer-model or LLM_REVIEWER_MODEL)")
		}
		if strings.TrimSpace(cfg.ReviewerFamily) == "" {
			return cfg, errors.New("reviewer family is required for the full arm (--reviewer-family or LLM_REVIEWER_FAMILY)")
		}
		return cfg, cfg.Validate()
	}
	if strings.TrimSpace(cfg.ReviewerModel) != "" && strings.TrimSpace(cfg.ReviewerFamily) != "" {
		return cfg, cfg.Validate()
	}
	// The control arm never starts a reviewer; an absent reviewer config is
	// expected and recorded as such.
	cfg.ReviewerModel, cfg.ReviewerFamily = "", ""
	return cfg, nil
}

func frozenPromptContract() (string, error) {
	defs := (&triage.ReadOnlyTools{}).Definitions()
	system := vexbench.BuildBenchmarkInvestigatorPrompt(defs, false)
	if strings.TrimSpace(system) == "" {
		return "", errors.New("investigator prompt is empty")
	}
	return vexbench.HashInputBundle([]byte(system)), nil
}

func vexTriagePolicyHash(reviewer triage.ReviewerConfig, limits triage.AgentLimits, promptContract string) string {
	payload, _ := json.Marshal(struct {
		Mode             string                `json:"mode"`
		Reviewer         triage.ReviewerConfig `json:"reviewer"`
		Limits           triage.AgentLimits    `json:"limits"`
		PromptContract   string                `json:"prompt_contract"`
		ToolRegistry     string                `json:"tool_registry"`
		AssessmentSchema string                `json:"assessment_schema"`
		Scorer           string                `json:"scorer"`
	}{
		Mode:             string(triage.DecisionModeAgentAuto),
		Reviewer:         reviewer,
		Limits:           limits,
		PromptContract:   promptContract,
		ToolRegistry:     vexTriageToolRegistryVersion,
		AssessmentSchema: triage.AssessmentV4SchemaVersion,
		Scorer:           vexbench.TriageScoreSchemaVersion,
	})
	return vexbench.HashInputBundle(payload)
}

func writeSnapshotOnce(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err == nil {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	existing, readErr := os.ReadFile(path)
	if readErr != nil {
		return readErr
	}
	if string(existing) != string(data) {
		return fmt.Errorf("refusing to overwrite %s with different content", path)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// newVexTriageExecutor builds the production executor. Both arms share the
// same investigator provider configuration; only the full arm constructs the
// reviewer client and runs the reviewer phases.
func newVexTriageExecutor(cfg vexTriageExecConfig) (vexTriageExecutor, error) {
	if !llm.ConfigFromEnv().Enabled {
		return nil, errors.New("LLM is not enabled (LLM_ENABLED is not truthy); pass --llm-env or set LLM_* variables")
	}
	base := llm.ConfigFromEnv()
	if strings.TrimSpace(base.BaseURL) == "" {
		return nil, errors.New("LLM_BASE_URL is empty")
	}
	invCfg := base
	invCfg.AnalyzeModel, invCfg.BuildModel = cfg.InvestigatorModel, cfg.InvestigatorModel
	inv := llm.NewClient(invCfg)
	var rev triage.ChatClient
	if strings.TrimSpace(cfg.ReviewerModel) != "" {
		revCfg := base
		revCfg.AnalyzeModel, revCfg.BuildModel = cfg.ReviewerModel, cfg.ReviewerModel
		rev = llm.NewClient(revCfg)
	}
	return &agentAutoBenchmarkExecutor{cfg: cfg, investigator: inv, reviewer: rev}, nil
}

type agentAutoBenchmarkExecutor struct {
	cfg          vexTriageExecConfig
	investigator triage.ChatClient
	reviewer     triage.ChatClient
}

func (e *agentAutoBenchmarkExecutor) Execute(ctx context.Context, attempt vexTriageAttempt) (vexbench.VexTriageRun, error) {
	run := attempt.Run
	if attempt.Run.Arm == vexbench.ArmSingleAgent {
		return e.executeSingleAgent(ctx, attempt, run)
	}
	return e.executeFull(ctx, attempt, run)
}

func (e *agentAutoBenchmarkExecutor) pin(ctx context.Context, attempt vexTriageAttempt) (agentauto.PinnedCase, error) {
	pc := attempt.Case
	snapshot, err := (triage.LocalSnapshotBuilder{}).Build(ctx, pc.ProductBInput)
	if err != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("snapshot build: %w", err)
	}
	if snapshot.ContentHash != pc.ContentHash {
		return agentauto.PinnedCase{}, fmt.Errorf("snapshot drift: prepared %s, observed %s", pc.ContentHash, snapshot.ContentHash)
	}
	raw := pc.ProductBInput.Raw
	if len(raw) == 0 {
		raw, _ = json.MarshalIndent(pc.ProductBInput.Finding, "", "  ")
	}
	s0 := compatStage0(pc.ProductBInput, snapshot, attempt.Freeze.IdentityHash())
	s0.Raw.Raw = raw
	s0.Investigation = pc.Investigation
	// A prepared case is executable from its isolated material. The archived
	// projection is authoritative; the case file is the recorded binding the
	// rederivation must reproduce.
	if archived, aerr := triage.ReadInvestigationInputs(attempt.InputDir); aerr != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("prepared investigation material: %w", aerr)
	} else if !archived.Empty() {
		s0.Investigation = archived
	}
	if len(s0.Investigation.Records) > 0 {
		// Primary selection is digest+role explicit: a reviewed supplemental
		// relation names the primary digest, so a supplemental record with
		// overlapping aliases can never become the frozen primary advisory.
		primaryRec, ok := s0.Investigation.PrimaryCapturedRecord(pc.ProductBInput.Finding.Vulnerability.IDs)
		if !ok {
			return agentauto.PinnedCase{}, fmt.Errorf("prepared primary advisory is missing or ambiguous")
		}
		if len(primaryRec.Raw) == 0 {
			advisoryPath := pc.AdvisoryFile
			if _, statErr := os.Stat(advisoryPath); statErr != nil {
				advisoryPath = filepath.Join(attempt.InputDir, "advisory", filepath.Base(pc.AdvisoryFile))
			}
			body, readErr := os.ReadFile(advisoryPath)
			if readErr != nil {
				return agentauto.PinnedCase{}, fmt.Errorf("read prepared advisory: %w", readErr)
			}
			sum := sha256.Sum256(body)
			if sha := hex.EncodeToString(sum[:]); sha != primaryRec.SHA256 {
				return agentauto.PinnedCase{}, fmt.Errorf("prepared advisory digest %s does not match recorded %s", sha, primaryRec.SHA256)
			}
			primaryRec.Raw = body
			for i := range s0.Investigation.Records {
				if s0.Investigation.Records[i].RecordID == primaryRec.RecordID {
					s0.Investigation.Records[i].Raw = body
				}
			}
		}
		s0.Advisory = pbvuln.FrozenAdvisory{
			SchemaVersion: pbvuln.FrozenAdvisorySchemaVersion,
			ID:            primaryRec.RecordID,
			ResolvedID:    primaryRec.RecordID,
			Source:        pbvuln.AdvisoryFrozenOSV,
			Path:          pc.AdvisoryFile,
			SHA256:        primaryRec.SHA256,
			Size:          primaryRec.Size,
			Partial:       primaryRec.Partial,
		}
		if vuln, parseErr := pbvuln.ParseAdvisoryDoc(primaryRec.Raw); parseErr == nil {
			s0.Resolution = &triage.AdvisoryResolution{
				Vulnerability: vuln,
				Projection:    triage.AdvisoryProjectionFromVulnerability(*vuln),
				Record:        s0.Advisory,
				Partial:       primaryRec.Partial,
			}
		}
	}
	// The prepared adapter collects the same snapshot materials the ticket
	// path uses. The repository's go.mod is a declaration surface, not a
	// shipped binary; the binder records exactly that basis.
	if collected, cerr := triage.CollectMaterials(ctx, snapshot, triage.SiteConfig{}, nil); cerr == nil {
		s0.Materials = collected
	} else {
		s0.Materials.Limitations = []string{"prepared material collection unavailable"}
	}
	if derr := triage.BindStage0DependencyApplicability(&s0); derr != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("dependency applicability: %w", derr)
	}
	buildTarget, err := triage.ResolveBuildTarget(pc.ProductBInput, s0.Investigation, snapshot)
	if err != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("product build target: %w", err)
	}
	s0.BuildTarget = buildTarget
	s0.Investigation.BuildTarget = buildTarget
	if verr := s0.Investigation.Validate(); verr != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("investigation inputs: %w", verr)
	}
	// Rederive the requirement binding from the pinned bytes before any
	// model role starts. Changed advisory/material bytes, a foreign target
	// or a wrong binding fails admission here.
	binding, berr := triage.DerivePrerequisiteRequirementBinding(triage.RequirementDerivationInput{
		Finding:                       pc.ProductBInput,
		AdvisoryRaw:                   preparedAdvisoryBytes(s0, attempt.InputDir, pc),
		AdvisoryDigest:                s0.Advisory.SHA256,
		SnapshotHash:                  snapshot.ContentHash,
		RequestedTarget:               triage.RequestedRequirementTarget(s0),
		Profile:                       s0.Investigation.Profile,
		AffectedSymbols:               s0.Investigation.AffectedSymbols,
		ReviewedDescriptors:           preparedReviewedDescriptors(s0.Investigation.Requirements),
		SupplementalAdvisoryRelations: s0.Investigation.SupplementalAdvisoryRelations,
		SupplementalAdvisoryRecords:   s0.Investigation.Records,
		Dependency:                    s0.Dependency,
	})
	if berr != nil {
		return agentauto.PinnedCase{}, fmt.Errorf("requirement binding: %w", berr)
	}
	recordedBinding := pc.Investigation.RequirementBinding
	if recordedBinding == nil {
		recordedBinding = s0.Investigation.RequirementBinding
	}
	if recordedBinding != nil && recordedBinding.Hash != binding.Hash {
		return agentauto.PinnedCase{}, fmt.Errorf("requirement binding drift: case records %s, pinned inputs derive %s", recordedBinding.Hash, binding.Hash)
	}
	s0.Investigation.RequirementBinding = &binding
	s0.Investigation.Requirements = append([]triage.PrerequisiteRequirement(nil), binding.Requirements...)
	s0.Investigation.SupplementalAdvisoryRelations = append([]triage.SupplementalAdvisoryRelation(nil), binding.SupplementalAdvisoryRelations...)
	agentIn := triage.Stage0AgentFinding(pc.ProductBInput, s0.AdvisoryVulnerability())
	if buildTarget != nil {
		agentIn.Finding.Target.Build = buildTarget
	}
	materials := triage.BuildAgentMaterials(s0.Materials, s0.Investigation)
	return agentauto.PinnedCase{
		Stage0:      s0,
		Finding:     agentIn,
		Snapshot:    snapshot,
		Materials:   materials,
		BuildTarget: buildTarget,
		Scope: triage.DecisionScope{
			SnapshotHash: snapshot.ContentHash,
			RequestedIDs: append([]string(nil), agentIn.Finding.Vulnerability.IDs...),
		},
	}, nil
}

func preparedAdvisoryBytes(s0 triage.Stage0Result, inputDir string, pc vexbench.PreparedCase) []byte {
	if rec, ok := s0.Investigation.PrimaryCapturedRecord(pc.ProductBInput.Finding.Vulnerability.IDs); ok && len(rec.Raw) > 0 {
		return rec.Raw
	}
	path := pc.AdvisoryFile
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(inputDir, "advisory", filepath.Base(pc.AdvisoryFile))
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return body
}

func preparedReviewedDescriptors(requirements []triage.PrerequisiteRequirement) []triage.PrerequisiteRequirement {
	var out []triage.PrerequisiteRequirement
	for _, requirement := range requirements {
		if requirement.Provenance == triage.PrerequisiteRequirementStructured {
			continue
		}
		out = append(out, requirement)
	}
	return out
}

func (e *agentAutoBenchmarkExecutor) tools(pinned agentauto.PinnedCase, attempt vexTriageAttempt) agentauto.ToolFactory {
	return func(ctx context.Context, req agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
		obsStore := triage.NewObservationStore(0)
		ro := &triage.ReadOnlyTools{
			Snapshot:         pinned.Snapshot,
			Finding:          pinned.Finding,
			Advisory:         pinned.Stage0.AdvisoryProjection(),
			Dependency:       pinned.Stage0.Dependency,
			Investigation:    pinned.Stage0.Investigation,
			ObservationStore: obsStore,
			Budget: triage.ToolBudget{
				MaxToolCalls:   attempt.Limits.MaxToolCalls,
				MaxSourceBytes: attempt.Limits.MaxSourceBytes,
			},
		}
		det, closeDet, err := releaseScopeInventoryTools(ctx, pinned, obsStore,
			req.Role == triage.SessionRoleAcquisition, req.LauncherCensus)
		if err != nil {
			return nil, func() {}, err
		}
		if det == nil {
			return ro, func() {}, nil
		}
		return &triage.ToolSet{
			ObservationStore: obsStore,
			Parts:            []triage.ToolExecutor{ro, det},
		}, closeDet, nil
	}
}

// releaseScopeInventoryTools builds the deterministic evidence surface for
// one benchmark attempt. A release-scoped run gets package-inventory plus the
// AST symbol/call tools bound to the prepared release entrypoint. An
// unscoped source run gets the same AST tools (without a release-only
// inventory mode) so the v7 acquisition phase can still measure a dependency
// module, a token-validation transition or a server-entrypoint census.
func releaseScopeInventoryTools(ctx context.Context, pinned agentauto.PinnedCase, obsStore triage.ObservationStore,
	allowAcquisitionCensus bool, launcherCensus *evidencetools.PreparedLauncherCensus) (*triage.DeterministicTools, func(), error) {
	scope := pinned.Stage0.Investigation.ReleaseScope
	if strings.TrimSpace(pinned.Snapshot.Repository) == "" {
		return nil, func() {}, errors.New("evidence tools: pinned snapshot has no repository root")
	}
	cve := ""
	if len(pinned.Finding.Finding.Vulnerability.IDs) > 0 {
		cve = strings.TrimSpace(pinned.Finding.Finding.Vulnerability.IDs[0])
	}
	if cve == "" {
		cve = strings.TrimSpace(pinned.Stage0.Advisory.ResolvedID)
	}
	tc, tcLimitations := toolchain.Resolve(ctx, pinned.Finding.Finding.Target.Toolchain)
	if tc.Mismatch || strings.TrimSpace(tc.Version) == "" {
		return nil, func() {}, fmt.Errorf("evidence tools: requested toolchain %q is not available (%s)",
			pinned.Finding.Finding.Target.Toolchain, strings.Join(tcLimitations, "; "))
	}
	requestedToolchain := toolchain.Normalize(pinned.Finding.Finding.Target.Toolchain)
	if requestedToolchain != "" && requestedToolchain != toolchain.Normalize(tc.Version) {
		return nil, func() {}, fmt.Errorf("evidence tools: resolved toolchain %q does not match requested %q", tc.Version, requestedToolchain)
	}
	target := pinned.BuildTarget
	if scope != nil {
		bound := scope.Target
		bound.BuildTags = append([]string(nil), scope.Target.BuildTags...)
		target = &bound
	}
	external := strings.TrimSpace(pinned.Snapshot.ResolvedRevision)
	if external == "" {
		external = strings.TrimSpace(pinned.Snapshot.Revision)
	}
	cfg := evidencetools.SessionConfig{
		CVEID:                  cve,
		SnapshotRoot:           pinned.Snapshot.Repository,
		ExternalSHA:            external,
		ToolchainBin:           tc.GoBin,
		ToolchainEnv:           tc.Env,
		ToolchainVer:           tc.Version,
		AllowExec:              false,
		AllowNet:               false,
		AllowAcquisitionCensus: allowAcquisitionCensus,
		Audit:                  evidencetools.NopAudit{},
	}
	if allowAcquisitionCensus && launcherCensus != nil {
		// The acquisition ToolRequest owns this pin; the factory's captured
		// Stage 0 case is never re-derived into authority.
		cfg.LauncherCensus = launcherCensus
	}
	if allowAcquisitionCensus {
		cfg.Strict = true
		cfg.AllowToolchain = true
		cfg.ToolchainEnv = append(append([]string(nil), cfg.ToolchainEnv...), "GOTOOLCHAIN=local")
	}
	if target != nil {
		bound := *target
		bound.BuildTags = append([]string(nil), target.BuildTags...)
		cfg.GOOS = bound.GOOS
		cfg.GOARCH = bound.GOARCH
		cfg.BuildTags = append([]string(nil), bound.BuildTags...)
		cfg.CGOEnabled = bound.CGOEnabled
		cfg.Target = &bound
	}
	if scope != nil {
		cfg.ReleaseScope = scope
	}
	if len(pinned.Stage0.Investigation.Records) > 0 {
		cfg.VulnSource = triage.CapturedAdvisorySource{Inputs: pinned.Stage0.Investigation}
	}
	sess, err := evidencetools.NewSession(cfg)
	if err != nil {
		return nil, func() {}, fmt.Errorf("evidence tool session: %w", err)
	}
	client, err := sess.Connect(ctx)
	if err != nil {
		return nil, func() {}, fmt.Errorf("evidence tool connect: %w", err)
	}
	wanted := map[string]bool{
		"package-inventory": true,
		"find_symbol":       true,
		"find_references":   true,
		"find_callers":      true,
		"find_may_callers":  true,
		"find_dep_callers":  true,
		"trace_call_path":   true,
	}
	if allowAcquisitionCensus && scope != nil {
		wanted[evidencetools.RootedOperationCensusTool] = true
		if launcherCensus != nil {
			// The launcher lane exists only when the acquisition request
			// carries a prepared pin; a role request never does.
			wanted[evidencetools.RootedLauncherCensusTool] = true
		}
	}
	if scope == nil {
		// The v7 acquisition phase also needs source inspection and a
		// server-entrypoint census for symbol-less advisories.
		for _, name := range benchmarkUnscopedEvidenceTools() {
			wanted[name] = true
		}
	}
	var catalog []triage.DetToolInfo
	for _, info := range triage.CatalogFromCheckCatalog(sess.CheckCatalog()) {
		if !wanted[info.Name] {
			continue
		}
		if !info.Available {
			_ = client.Close()
			return nil, func() {}, fmt.Errorf("evidence tool %s unavailable: %s", info.Name, info.UnavailableReason)
		}
		catalog = append(catalog, info)
	}
	if len(catalog) != len(wanted) {
		_ = client.Close()
		return nil, func() {}, fmt.Errorf("evidence tool surface is incomplete: got %d of %d", len(catalog), len(wanted))
	}
	det := &triage.DeterministicTools{
		Caller:           triage.ClientCaller{Client: client},
		Catalog:          catalog,
		ObservationStore: obsStore,
	}
	return det, func() { _ = client.Close() }, nil
}

// benchmarkUnscopedEvidenceTools is the typed read-only surface exposed to
// the v7 acquisition phase on an unscoped source snapshot. The three typed
// prerequisite witnesses are part of the contract: an unavailable capability
// is a named open measurement, never a reason to accept a generic probe.
func benchmarkUnscopedEvidenceTools() []string {
	return []string{
		"module_usage", "read_function", "read_source", "search_source",
		"find_entrypoints", "check_call_site_guard",
		"module_internal_reach", "find_listeners", "field_assignments",
	}
}

func (e *agentAutoBenchmarkExecutor) executeFull(ctx context.Context, attempt vexTriageAttempt, run vexbench.VexTriageRun) (vexbench.VexTriageRun, error) {
	if e.reviewer == nil {
		run.Attempted = true
		run.Status = vexbench.StatusFailed
		run.ErrorClass = triage.ErrClassInternal
		run.Error = "reviewer client is not configured"
		return run, errors.New("reviewer client is not configured")
	}
	pinned, err := e.pin(ctx, attempt)
	if err != nil {
		run.Attempted = true
		run.Status = vexbench.StatusUnavailable
		run.Error = err.Error()
		return run, err
	}
	budget := triage.NewFindingBudgetWithLimits(attempt.Budget)
	writer := triage.ArtifactWriter{
		RunDir:       filepath.Join(attempt.AttemptDir, "run"),
		Model:        attempt.Freeze.Investigator.RequestedModel,
		ToolVersions: map[string]string{"readonly": vexTriageToolRegistryVersion},
	}
	runner := agentauto.Runner{
		Mode:                    attempt.Mode,
		Reviewer:                attempt.Reviewer,
		Budget:                  budget,
		Sessions:                triage.SessionRunner{Budget: budget},
		InvestigatorClient:      e.investigator,
		ReviewerClient:          e.reviewer,
		Tools:                   e.tools(pinned, attempt),
		Verifier:                verify.AssessmentVerifier{Advisory: advisoryFacts(pinned.Stage0)},
		Writer:                  writer,
		OutDir:                  attempt.AttemptDir,
		Limits:                  attempt.Limits,
		DefaultBaselineSeverity: "unknown",
	}
	run.Attempted = true
	result, runErr := runner.Run(ctx, pinned)
	run.Roles = nil
	if result.Investigator != nil {
		run.Roles = append(run.Roles, vexbench.RoleFromSession(result.Investigator.Run))
	}
	if result.Blind != nil {
		run.Roles = append(run.Roles, vexbench.RoleFromSession(result.Blind.Session))
	}
	if result.Challenge != nil {
		run.Roles = append(run.Roles, vexbench.RoleFromSession(result.Challenge.Session))
	}
	run.Outcome = string(result.Outcome)
	run.Verdict = string(result.Decision.Resolution.Verdict)
	run.Action = string(result.Decision.Resolution.Action)
	run.Authority = string(result.Decision.Resolution.Authority)
	run.RunDir = filepath.Join("run")
	if result.RunDir != "" {
		if rel, relErr := filepath.Rel(attempt.AttemptDir, result.RunDir); relErr == nil {
			run.RunDir = rel
		}
	}
	run.ErrorClass = result.ErrorClass
	if runErr != nil {
		run.Error = runErr.Error()
		if run.ErrorClass == "" {
			run.ErrorClass = firstNonEmptyString(result.ErrorClass, triage.ErrClassInternal)
		}
	}
	switch {
	case runErr == nil && result.Outcome != triage.ResolutionOutcomeFailed && result.Outcome != triage.ResolutionOutcomeInputUnavailable:
		run.Status = vexbench.StatusExecuted
		run.Executed = true
	case result.Outcome == triage.ResolutionOutcomeInputUnavailable:
		run.Status = vexbench.StatusUnavailable
	default:
		run.Status = vexbench.StatusFailed
	}
	return run, runErr
}

func (e *agentAutoBenchmarkExecutor) executeSingleAgent(ctx context.Context, attempt vexTriageAttempt, run vexbench.VexTriageRun) (vexbench.VexTriageRun, error) {
	pinnedCase, err := e.pin(ctx, attempt)
	if err != nil {
		run.Attempted = true
		run.Status = vexbench.StatusUnavailable
		run.Error = err.Error()
		return run, err
	}
	tools, closeTools, err := e.tools(pinnedCase, attempt)(ctx, agentauto.ToolRequest{
		Role:  triage.SessionRoleInvestigator,
		Phase: triage.SessionPhaseInvestigation,
	})
	if err != nil {
		run.Attempted = true
		run.Status = vexbench.StatusFailed
		run.Error = err.Error()
		return run, err
	}
	if closeTools != nil {
		defer closeTools()
	}
	run.Attempted = true
	pinned := triage.NewPinnedCase(pinnedCase.Finding, pinnedCase.Snapshot, pinnedCase.Materials)
	session, assessment, validation, runErr := vexbench.RunSingleAgent(ctx, vexbench.SingleAgentInput{
		Finding:   pinnedCase.Finding,
		Snapshot:  pinnedCase.Snapshot,
		Materials: pinnedCase.Materials,
		Pinned:    pinned,
		Tools:     tools,
		Client:    e.investigator,
		Model: triage.SessionModel{
			RequestedModel: attempt.Freeze.Investigator.RequestedModel,
			Family:         attempt.Freeze.Investigator.Family,
		},
		Limits: attempt.Limits,
	})
	if session.SessionID != "" {
		run.Roles = []vexbench.VexTriageRoleRun{vexbench.RoleFromSession(session)}
	}
	run.Outcome = "EVALUATION_ONLY"
	run.Authority = "NONE"
	if assessment.FindingID != "" {
		run.Verdict = string(assessment.Verdict)
		run.Action = string(assessment.ProposedAction.Kind)
	}
	run.ErrorClass = session.ErrorClass
	if runErr != nil {
		run.Error = runErr.Error()
		if run.ErrorClass == "" {
			run.ErrorClass = triage.ErrClassInternal
		}
		run.Status = vexbench.StatusFailed
	}
	if validation.Status == triage.ValidationFailed && run.Status != vexbench.StatusFailed {
		run.Error = "deterministic fact validation failed"
		run.ErrorClass = triage.ErrClassInternal
		run.Status = vexbench.StatusFailed
	}
	// Persist the control-arm transcript outside the full-arm artifact tree.
	artifact := struct {
		SchemaVersion string                    `json:"schema_version"`
		Arm           string                    `json:"arm"`
		Role          vexbench.VexTriageRoleRun `json:"role"`
		Assessment    triage.AgentAssessment    `json:"assessment"`
		Validation    triage.FactValidation     `json:"fact_validation"`
	}{
		SchemaVersion: "single-agent-session.v1",
		Arm:           vexbench.ArmSingleAgent,
		Role: func() vexbench.VexTriageRoleRun {
			if len(run.Roles) > 0 {
				return run.Roles[0]
			}
			return vexbench.VexTriageRoleRun{}
		}(),
		Assessment: assessment,
		Validation: validation,
	}
	data, _ := json.MarshalIndent(artifact, "", "  ")
	if err := writeSnapshotOnce(filepath.Join(attempt.AttemptDir, "single-agent-session.json"), data); err != nil {
		return run, fmt.Errorf("persist single-agent transcript: %w", err)
	}
	if run.Status == "" {
		run.Status = vexbench.StatusExecuted
		run.Executed = true
	}
	return run, runErr
}

func runVexTriageScore(args []string) error {
	fs := flag.NewFlagSet("eval vex-triage score", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, vexTriageUsage) }

	bundleDir := fs.String("bundle", "", "path to prepared cases bundle directory")
	runsDir := fs.String("runs", "", "path to executed runs directory")
	reviewsPath := fs.String("reviews", "", "optional path to blinded review events JSON/JSONL")
	tasksPath := fs.String("tasks", "", "optional path to vex_bench.jsonl for external ground truth")
	humanBaseline := fs.Float64("human-baseline-seconds", 0, "existing/B1-plus-human active seconds per finding (enables the human-time gate)")
	outDir := fs.String("out", "", "output directory for triage-score.json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*bundleDir) == "" || strings.TrimSpace(*runsDir) == "" || strings.TrimSpace(*outDir) == "" {
		return errors.New("eval vex-triage score: --bundle, --runs and --out are required")
	}

	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage score: resolve out dir: %w", err)
	}
	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return fmt.Errorf("eval vex-triage score: create out dir: %w", err)
	}

	manifestPath := filepath.Join(*bundleDir, "prepared-cases-manifest.json")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("eval vex-triage score: read prepared manifest: %w", err)
	}
	var preparedCases []vexbench.PreparedCase
	if err := json.Unmarshal(manifestData, &preparedCases); err != nil {
		return fmt.Errorf("eval vex-triage score: decode manifest: %w", err)
	}

	var reviews []vexbench.TriageReviewEvent
	if *reviewsPath != "" {
		reviews, err = loadTriageReviewEvents(*reviewsPath)
		if err != nil {
			return fmt.Errorf("eval vex-triage score: read reviews: %w", err)
		}
	}

	var tasks []vexbench.Task
	if strings.TrimSpace(*tasksPath) != "" {
		tasks, err = vexbench.LoadGoTasks(*tasksPath)
		if err != nil {
			return fmt.Errorf("eval vex-triage score: load tasks: %w", err)
		}
	}
	controlJoins, err := loadControlJoins(*bundleDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage score: %w", err)
	}
	agentCases, err := loadAgentCaseInputs(*runsDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage score: %w", err)
	}
	expectedFindings := make([]string, 0, len(preparedCases))
	for _, pc := range preparedCases {
		expectedFindings = append(expectedFindings, pc.FindingID)
	}
	expectedRepeats, err := loadExpectedRepeats(*runsDir)
	if err != nil {
		return fmt.Errorf("eval vex-triage score: %w", err)
	}
	var baseline *float64
	if *humanBaseline > 0 {
		baseline = humanBaseline
	}

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		InputBundleHash:                      vexbench.HashInputBundle(manifestData),
		PreparedCases:                        preparedCases,
		Tasks:                                tasks,
		ReviewEvents:                         reviews,
		ControlJoins:                         controlJoins,
		AgentCases:                           agentCases,
		ExpectedFindings:                     expectedFindings,
		ExpectedRepeats:                      expectedRepeats,
		HumanBaselineActiveSecondsPerFinding: baseline,
	})
	if err != nil {
		return fmt.Errorf("eval vex-triage score: compute score: %w", err)
	}

	scoreData, err := json.MarshalIndent(score, "", "  ")
	if err != nil {
		return fmt.Errorf("eval vex-triage score: marshal score: %w", err)
	}

	scorePath := filepath.Join(absOut, "triage-score.json")
	if err := os.WriteFile(scorePath, scoreData, 0o644); err != nil {
		return fmt.Errorf("eval vex-triage score: write triage-score.json: %w", err)
	}

	evals := make([]triage.AgentDecisionEvaluation, 0, len(score.AgentAuto.PerCase))
	for _, c := range score.AgentAuto.PerCase {
		evals = append(evals, c.Evaluation)
	}
	if _, path, err := triage.WriteAgentMetrics(context.Background(), absOut, evals); err != nil {
		return fmt.Errorf("eval vex-triage score: write agent metrics: %w", err)
	} else {
		fmt.Printf("Emitted agent metrics -> %s\n", path)
	}
	for _, gate := range score.ReleaseGates.Results {
		fmt.Printf("Gate %-30s %-12s %s\n", gate.ID, gate.Status, gate.Observed)
	}
	fmt.Printf("Emitted triage score -> %s (release_gates_all_pass=%t)\n", scorePath, score.ReleaseGates.AllPass)
	return nil
}

func loadControlJoins(bundleDir string) ([]vexbench.ControlJoin, error) {
	data, err := os.ReadFile(vexbench.ControlJoinsPath(bundleDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read control joins: %w", err)
	}
	var joins []vexbench.ControlJoin
	if err := json.Unmarshal(data, &joins); err != nil {
		return nil, fmt.Errorf("decode control joins: %w", err)
	}
	return joins, nil
}

func loadExpectedRepeats(runsDir string) (int, error) {
	data, err := os.ReadFile(filepath.Join(runsDir, "freeze.json"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read execution freeze: %w", err)
	}
	var freeze vexbench.ExecutionFreeze
	if err := json.Unmarshal(data, &freeze); err != nil {
		return 0, fmt.Errorf("decode execution freeze: %w", err)
	}
	return freeze.Repeats, nil
}

func loadTriageReviewEvents(path string) ([]vexbench.TriageReviewEvent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var events []vexbench.TriageReviewEvent
	if err := json.Unmarshal(data, &events); err == nil {
		return events, nil
	}
	for lineNo, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var event vexbench.TriageReviewEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo+1, err)
		}
		events = append(events, event)
	}
	return events, nil
}

// loadAgentCaseInputs reads every saved attempt and its decision-package.v5
// evidence. Ground truth is never read here; the offline scorer attaches it
// after execution.
func loadAgentCaseInputs(runsDir string) ([]vexbench.AgentCaseInput, error) {
	attemptsDir := filepath.Join(runsDir, "attempts")
	entries, err := os.ReadDir(attemptsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read attempts dir: %w", err)
	}
	var cases []vexbench.AgentCaseInput
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		attemptDir := filepath.Join(attemptsDir, entry.Name())
		runPath := filepath.Join(attemptDir, "vex-triage-run.json")
		if _, err := os.Stat(runPath); errors.Is(err, os.ErrNotExist) {
			continue
		}
		run, err := vexbench.LoadRun(runPath)
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", runPath, err)
		}
		in := vexbench.AgentCaseInput{Run: run}
		if err := run.Validate(); err != nil {
			in.ArtifactErrors = append(in.ArtifactErrors, err.Error())
		}
		runDir := filepath.Join(attemptDir, run.RunDir)
		if run.RunDir == "" {
			runDir = filepath.Join(attemptDir, "run")
		}
		if err := loadAgentDecision(runDir, &in); err != nil {
			in.PackageError = err.Error()
		}
		if in.Package != nil {
			if workload, err := triage.ReadAgentReviewWorkload(runDir, *in.Package); err == nil {
				in.Workload = &workload
			} else {
				in.WorkloadError = err.Error()
			}
			if decisions, err := triage.ReadAgentHumanDecisions(runDir, *in.Package); err == nil {
				in.HumanDecisions = decisions
			} else {
				in.ArtifactErrors = append(in.ArtifactErrors, err.Error())
			}
		}
		loadAgentSecondaryArtifacts(runDir, &in)
		cases = append(cases, in)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Run.Arm != cases[j].Run.Arm {
			return cases[i].Run.Arm < cases[j].Run.Arm
		}
		if cases[i].Run.Repeat != cases[j].Run.Repeat {
			return cases[i].Run.Repeat < cases[j].Run.Repeat
		}
		return cases[i].Run.FindingID < cases[j].Run.FindingID
	})
	return cases, nil
}

func loadAgentDecision(runDir string, in *vexbench.AgentCaseInput) error {
	data, err := os.ReadFile(filepath.Join(runDir, "decision.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pkg, err := triage.DecodeAgentDecisionPackageJSON(data)
	if err != nil {
		return err
	}
	in.Package = &pkg
	return nil
}

func loadAgentSecondaryArtifacts(runDir string, in *vexbench.AgentCaseInput) {
	if data, err := os.ReadFile(filepath.Join(runDir, triage.AgentInvestigatorFileName)); err == nil {
		var doc triage.AgentRoleAssessmentDocument
		if json.Unmarshal(data, &doc) == nil {
			assessment := doc.Assessment
			in.Investigator = &assessment
		} else {
			in.ArtifactErrors = append(in.ArtifactErrors, "invalid investigator assessment artifact")
		}
	} else if in.Run.Arm == vexbench.ArmSingleAgent {
		// The control persists its assessment outside the full-arm artifact
		// tree; fall back to the compact assessment record.
		if data, err := os.ReadFile(filepath.Join(filepath.Dir(runDir), "single-agent-session.json")); err == nil {
			var control struct {
				Assessment triage.AgentAssessment `json:"assessment"`
			}
			if json.Unmarshal(data, &control) == nil {
				assessment := control.Assessment
				in.Investigator = &assessment
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, triage.AgentBlindAssessmentFileName)); err == nil {
		var doc triage.AgentSealedBlindDocument
		if json.Unmarshal(data, &doc) == nil {
			assessment := doc.Assessment
			in.Blind = &assessment
		} else {
			in.ArtifactErrors = append(in.ArtifactErrors, "invalid blind assessment artifact")
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, triage.AgentReviewFileName)); err == nil {
		var review triage.AdversarialReview
		if json.Unmarshal(data, &review) == nil {
			in.Review = &review
		} else {
			in.ArtifactErrors = append(in.ArtifactErrors, "invalid adversarial review artifact")
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, triage.AgentVerificationFileName)); err == nil {
		var report triage.VerificationReport
		if json.Unmarshal(data, &report) == nil {
			in.Verification = &report
		} else {
			in.ArtifactErrors = append(in.ArtifactErrors, "invalid verification report artifact")
		}
	}
}
