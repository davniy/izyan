package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/vulnerability"
)

const (
	factsProvenanceHops       = 8
	defaultGovulncheckTimeout = 5 * time.Minute
	defaultIndexScanTimeout   = 2 * time.Minute
)

// CollectFactsRequest configures deterministic Step 2 (facts & fast-path).
type CollectFactsRequest struct {
	CaseID                   string
	RepoDir                  string
	Commit                   string
	Component                string
	ContextNote              string
	ContextFile              string
	DeploymentContext        *DeploymentContext
	TargetPackages           []string
	VulnID                   string
	VulnFile                 string
	OSVURL                   string
	GOOS                     string
	GOARCH                   string
	BuildTags                []string
	BinaryPath               string
	DistributionPath         string
	ArtifactURL              string
	DistributionsDir         string
	DownloadInputs           bool
	DistributionClient       *http.Client // optional HTTP client for distribution downloads (tests/TLS)
	GoVersion                string
	SkipGovulncheck          bool
	GovulncheckMemLimit      string
	GovulncheckTimeout       time.Duration
	GovulncheckMaxConcurrent int
	CacheDir                 string
	DownloadModules          bool
	VendorCompareGoModCache  string // optional GOMODCACHE override (primarily for tests)
	// Optional dependency injections for unit tests.
	VulnSource        vulnerability.Source
	AffectedResolver  affected.Resolver
	GovulncheckRunner goanalysis.Runner
}

// CollectFacts runs purely deterministic Go analysis (0 LLM calls) and produces
// a serializable Facts artifact with fast-path closure, L1 call sites, and safety guards.
func CollectFacts(ctx context.Context, req CollectFactsRequest) (Facts, error) {
	repoDir := strings.TrimSpace(req.RepoDir)
	if repoDir == "" {
		return Facts{}, errors.New("harness facts: repo_dir is required")
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return Facts{}, fmt.Errorf("harness facts: resolve repo dir: %w", err)
	}
	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return Facts{}, fmt.Errorf("harness facts: repo dir %s: %w", absRepo, err)
	}

	vuln, err := resolveVulnerability(ctx, req)
	if err != nil {
		return Facts{}, fmt.Errorf("harness facts: load advisory: %w", err)
	}

	// Overlay explicit --context-file or auto-discovered <repo>/.izyan/context.json
	// underneath explicit CollectFactsRequest fields so Go API callers get the same
	// product/deployment context as the CLI.
	reqIn := TriageInput{
		RepoPath:          resolvedRepo,
		Component:         req.Component,
		ContextNote:       req.ContextNote,
		ContextFile:       req.ContextFile,
		DeploymentContext: req.DeploymentContext.Clone(),
		TargetPackages:    append([]string(nil), req.TargetPackages...),
		GOOS:              req.GOOS,
		GOARCH:            req.GOARCH,
		BuildTags:         append([]string(nil), req.BuildTags...),
	}
	if mergedCtx, _, ctxErr := ApplyProductContext(reqIn, req.ContextFile); ctxErr != nil {
		return Facts{}, fmt.Errorf("harness facts: load product context: %w", ctxErr)
	} else {
		req.Component = mergedCtx.Component
		req.ContextNote = mergedCtx.ContextNote
		req.ContextFile = mergedCtx.ContextFile
		req.DeploymentContext = mergedCtx.DeploymentContext.Clone()
		req.TargetPackages = mergedCtx.TargetPackages
		req.GOOS = mergedCtx.GOOS
		req.GOARCH = mergedCtx.GOARCH
		req.BuildTags = mergedCtx.BuildTags
	}

	mainMod := readMainModulePath(resolvedRepo)
	goModVer := readGoModVersion(resolvedRepo, "")
	releaseGo := strings.TrimSpace(req.GoVersion)
	goos := strings.TrimSpace(req.GOOS)
	goarch := strings.TrimSpace(req.GOARCH)
	buildTags := append([]string(nil), req.BuildTags...)
	depCtx := req.DeploymentContext.Clone()
	if goos == "" && depCtx != nil && depCtx.TargetOS != "" {
		goos = depCtx.TargetOS
	}
	cgoEnabled := false

	// Inspect shipped binary or distribution archive (ZIP/dir) via debug/buildinfo.
	// If no local distribution/binary path was supplied directly but ArtifactURL
	// is set, attempt local lookup in DistributionsDir (and optional HTTPS download
	// when DownloadInputs is true). Any acquisition failure is recorded as a
	// non-fatal Limitation so analysis always proceeds on the source snapshot.
	var artifactBins []BinaryRecord
	var artifactTruncated bool
	var artifactNotes []string
	var binaryDepVersion string
	artifactPath := strings.TrimSpace(req.DistributionPath)
	if artifactPath == "" {
		artifactPath = strings.TrimSpace(req.BinaryPath)
	}
	if artifactPath == "" && strings.TrimSpace(req.ArtifactURL) != "" {
		acq := &DistributionAcquirer{
			Dir:      strings.TrimSpace(req.DistributionsDir),
			Download: req.DownloadInputs,
			Client:   req.DistributionClient,
		}
		resolvedDist, _, acqErr := acq.Acquire(ctx, req.ArtifactURL)
		if acqErr != nil {
			artifactNotes = append(artifactNotes, fmt.Sprintf(
				"distribution unavailable (%s: %v); proceeding with source-only analysis",
				distSafeURL(req.ArtifactURL), acqErr,
			))
		} else {
			artifactPath = resolvedDist
		}
	}
	if artifactPath != "" {
		insp, aErr := InspectArtifact(artifactPath)
		if aErr != nil {
			artifactNotes = append(artifactNotes, fmt.Sprintf("artifact inspection failed (%s): %v", filepath.Base(artifactPath), aErr))
		} else {
			artifactTruncated = insp.Truncated
			artifactNotes = append(artifactNotes, insp.Warnings...)
			artifactBins = SelectMatchingBinaries(insp, mainMod)
			if len(artifactBins) == 0 {
				artifactNotes = append(artifactNotes, fmt.Sprintf("no Go binaries with debug/buildinfo found in %s", filepath.Base(artifactPath)))
			} else {
				primary := artifactBins[0]
				if releaseGo == "" && primary.GoVersion != "" {
					releaseGo = primary.GoVersion
				}
				if goos == "" && primary.GOOS != "" {
					goos = primary.GOOS
				}
				if goarch == "" && primary.GOARCH != "" {
					goarch = primary.GOARCH
				}
				if len(buildTags) == 0 && len(primary.BuildTags) > 0 {
					buildTags = append([]string(nil), primary.BuildTags...)
				}
				if primary.CGOEnabled != nil {
					cgoEnabled = *primary.CGOEnabled
				}
				for _, m := range affectedModuleList(vuln) {
					if v, ok := primary.DepVersion(m); ok && v != "" {
						binaryDepVersion = m + "@" + v
						break
					}
				}
			}
		}
	} else if binPath := strings.TrimSpace(req.BinaryPath); binPath != "" {
		if v, bErr := repository.BinaryGoVersion(ctx, binPath); bErr == nil && strings.TrimSpace(v) != "" && releaseGo == "" {
			releaseGo = strings.TrimSpace(v)
		}
	}

	hostGoVersion := detectHostGoVersion(ctx, resolvedRepo)
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	// Keep BinaryPath empty on snapshot when analyzing a source repo so govulncheck
	// runs in source mode with the binary's measured GOOS/GOARCH/BuildTags and yields
	// repo-relative file:line call sites (stripped release binaries omit source lines
	// and may reflect a different dependency patch level than the checked-out commit).
	snapshot := domain.ProductSnapshot{
		Repository:       resolvedRepo,
		Commit:           strings.TrimSpace(req.Commit),
		GoVersion:        hostGoVersion,
		GoModDirective:   goModVer,
		ReleaseGoVersion: releaseGo,
		GOOS:             goos,
		GOARCH:           goarch,
		BuildTags:        buildTags,
		CGOEnabled:       cgoEnabled,
	}

	contextNote := strings.TrimSpace(req.ContextNote)
	if contextNote != "" {
		contextNote = RedactSecrets(truncateText(contextNote, maxContextNoteBytes))
	}

	targetPatterns := NormalizeTargetPackagePatterns(mainMod, req.TargetPackages)
	scanScope := "full_repo"
	if len(targetPatterns) > 0 {
		scanScope = "target_packages"
	} else if binPatterns := ResolveBinaryMainPatterns(resolvedRepo, mainMod, artifactBins); len(binPatterns) > 0 {
		targetPatterns = binPatterns
		scanScope = "binary_main"
	}

	displayGoVer := releaseGo
	if displayGoVer == "" {
		displayGoVer = goModVer
	}
	facts := Facts{
		SchemaVersion:     FactsSchemaVersion,
		CaseID:            strings.TrimSpace(req.CaseID),
		RepoDir:           resolvedRepo,
		ContextNote:       contextNote,
		DeploymentContext: depCtx,
		Advisory:          advisoryBriefFromDomain(vuln),
		Product: ProductBrief{
			MainModule:     mainMod,
			IsLibrary:      isGoLibraryModule(resolvedRepo),
			Component:      strings.TrimSpace(req.Component),
			Commit:         strings.TrimSpace(req.Commit),
			GoVersion:      displayGoVer,
			GOOS:           goos,
			GOARCH:         goarch,
			BuildTags:      buildTags,
			TargetPackages: targetPatterns,
			ScanScope:      scanScope,
		},
		Limitations: artifactNotes,
	}
	if len(targetPatterns) > 0 {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-target-scope",
			Text: fmt.Sprintf("Scoped analysis to target package(s): %s (source: %s)", strings.Join(targetPatterns, ", "), scanScope),
		})
	}
	sourceMatchesBinary := true
	sourceModuleMismatch := false
	if len(artifactBins) > 0 {
		facts.Product.BinaryMember = artifactBins[0].Member
		facts.Product.BinaryGoVersion = artifactBins[0].GoVersion
		facts.Product.BinaryDepsCount = len(artifactBins[0].Deps)
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID: "det-binary",
			Text: fmt.Sprintf(
				"Shipped binary %s: go=%s goos=%s goarch=%s tags=%q deps=%d",
				artifactBins[0].Member,
				orUnknown(artifactBins[0].GoVersion),
				orUnknown(artifactBins[0].GOOS),
				orUnknown(artifactBins[0].GOARCH),
				strings.Join(artifactBins[0].BuildTags, ","),
				len(artifactBins[0].Deps),
			),
		})
		conf, confErr := ConfirmSourceAgainstBinary(resolvedRepo, artifactBins[0])
		facts.Product.SourceConfirmation = &conf
		if confErr != nil {
			sourceMatchesBinary = false
			if errors.Is(confErr, ErrSourceModuleMismatch) || errors.Is(confErr, ErrSourceEntryPathInvalid) {
				sourceModuleMismatch = true
			}
			detail := confErr.Error()
			if len(conf.Conflicts) > 0 {
				shown := conf.Conflicts
				if len(shown) > 5 {
					shown = shown[:5]
				}
				detail += " (" + strings.Join(shown, "; ") + ")"
			}
			facts.Limitations = append(facts.Limitations, "binary-to-source verification failed: "+detail)
		} else {
			facts.Deterministic = append(facts.Deterministic, FactLine{
				ID: "det-source-confirm",
				Text: fmt.Sprintf(
					"Binary-to-source verification confirmed for %s: module=%s deps_matched=%d/%d (vendored=%t)",
					conf.Binary, orUnknown(conf.Module), conf.DepsMatched, conf.DepsChecked, conf.Vendored,
				),
			})
			for _, lim := range conf.Limitations {
				facts.Limitations = append(facts.Limitations, "binary-to-source confirmation note: "+lim)
			}
		}
	}

	// 0. Deterministic binary module-absence fast-path (debug/buildinfo).
	// Closes test-only / unshipped third-party modules (e.g. docker/testcontainers)
	// in milliseconds with 0 LLM calls. Blocked when the binary belongs to a
	// different module than the repository (ErrSourceModuleMismatch).
	if !sourceModuleMismatch {
		if absent, reason := CheckBinaryModuleAbsence(artifactBins, artifactTruncated, vuln); absent {
			facts.Product.ModulePresent = "FALSE"
			facts.FastPathVerdict = VerdictNotAffected
			facts.FastPathBasis = "binary_module_absent"
			facts.FastPathReason = reason
			facts.Deterministic = append(facts.Deterministic, FactLine{
				ID:   "det-binary-absent",
				Text: "NOT_AFFECTED fast-path (binary buildinfo): " + reason,
			})
			return facts, nil
		}
	}

	// 1. Deterministic affectedness chain (go list -m + version ranges + go list -deps).
	resolver := req.AffectedResolver
	if resolver == nil {
		resolver = affected.GoResolver{}
	}
	aff, _, err := resolver.Resolve(ctx, *vuln, snapshot)
	if err != nil {
		return Facts{}, fmt.Errorf("harness facts: affected resolution: %w", err)
	}
	// If host GOOS (e.g. darwin) failed package resolution on a Linux-only repo
	// and neither --goos nor a binary specified the target OS, retry under linux/amd64.
	if strings.TrimSpace(req.GOOS) == "" && (depCtx == nil || depCtx.TargetOS == "") &&
		len(artifactBins) == 0 && snapshot.GOOS != "linux" && shouldRetryLinuxGOOS(aff) {
		linuxSnap := snapshot
		linuxSnap.GOOS = "linux"
		if strings.TrimSpace(req.GOARCH) == "" {
			linuxSnap.GOARCH = "amd64"
		}
		if linuxAff, _, lErr := resolver.Resolve(ctx, *vuln, linuxSnap); lErr == nil &&
			(linuxAff.PackagePresent != domain.ClaimUnknown || linuxAff.BuildRelevant != domain.ClaimUnknown || !hasGoListDepsFailure(linuxAff)) {
			aff = linuxAff
			snapshot = linuxSnap
			facts.Product.GOOS = linuxSnap.GOOS
			facts.Product.GOARCH = linuxSnap.GOARCH
			facts.Limitations = append(facts.Limitations,
				fmt.Sprintf("host GOOS=%s failed package build constraints; retried with GOOS=linux GOARCH=%s", goos, linuxSnap.GOARCH))
		}
	}
	facts.Product.ModulePresent = string(aff.ModulePresent)
	facts.Product.VersionAffected = string(aff.VersionAffected)
	facts.Product.PackagePresent = string(aff.PackagePresent)
	facts.Product.BuildRelevant = string(aff.BuildRelevant)
	if len(aff.SelectedModules) > 0 {
		facts.Product.SelectedModules = append([]string(nil), aff.SelectedModules...)
	} else if strings.TrimSpace(aff.SelectedModule) != "" {
		facts.Product.SelectedModules = []string{strings.TrimSpace(aff.SelectedModule)}
	}
	if aff.SelectedModule != "" && aff.ResolvedVersion != "" {
		facts.Product.DepVersion = aff.SelectedModule + "@" + aff.ResolvedVersion
	} else if vuln.Module != "" && aff.ResolvedVersion != "" {
		facts.Product.DepVersion = vuln.Module + "@" + aff.ResolvedVersion
	} else if fallbackDep := resolveDepVersionFallback(resolvedRepo, vuln, binaryDepVersion); fallbackDep != "" {
		facts.Product.DepVersion = fallbackDep
	}
	if len(artifactBins) > 0 && facts.Product.DepVersion != "" {
		if mod, _, ok := strings.Cut(facts.Product.DepVersion, "@"); ok && mod != "" {
			if isThirdPartyModulePath(mod) {
				if v, present := artifactBins[0].DepVersion(mod); present && v != "" {
					binaryDepVersion = mod + "@" + v
				}
			} else if artifactBins[0].GoVersion != "" {
				binaryDepVersion = mod + "@" + artifactBins[0].GoVersion
			}
		}
	}
	if binaryDepVersion != "" && facts.Product.DepVersion != "" && binaryDepVersion != facts.Product.DepVersion {
		facts.Limitations = append(facts.Limitations, fmt.Sprintf(
			"shipped binary links %s while source snapshot resolves %s",
			binaryDepVersion, facts.Product.DepVersion,
		))
	}
	for _, lim := range aff.Limitations {
		facts.Limitations = append(facts.Limitations, RedactURLCredentials(lim))
	}

	// Detect code-generator plugin packages (e.g. */plugin/* codegen such as
	// gogo/protobuf/plugin/unmarshal): generated output in the repo does not
	// import its generator at runtime, so package/symbol absence in the import
	// graph or govulncheck MUST NOT close the advisory as not_affected.
	if genPaths := generatorPluginPaths(resolvedRepo, vuln, aff); len(genPaths) > 0 {
		facts.Guards.CodeGenerator = true
		facts.Guards.CodeGeneratorNotes = appendUniqueStr(
			facts.Guards.CodeGeneratorNotes,
			fmt.Sprintf("advisory targets code-generator plugin package(s) [%s]; generated files (*.pb.go / Code generated by ...) do not import the generator at runtime, so import-graph or govulncheck absence does NOT prove non-exploitability — inspect generated files directly", strings.Join(genPaths, ", ")),
		)
	}

	vendorOpts := VendorCompareOptions{
		CacheDir:        strings.TrimSpace(req.CacheDir),
		GoModCache:      strings.TrimSpace(req.VendorCompareGoModCache),
		DownloadModules: req.DownloadModules,
	}
	srcGraph, _ := readSourceModuleGraph(resolvedRepo)

	// Fast-Path NOT_AFFECTED: deterministic affected chain closed the case with 0 LLM calls.
	// Safety check (releasecheck): on vendored repos where version_affected == FALSE,
	// if a published copy of the installed release is available and vendored files
	// DIVERGE from upstream (local fork/patch), block the version-only fast-path!
	if reason := fastPathNotAffectedReason(aff, facts.Guards.CodeGenerator); reason != "" {
		releaseBlocked := false
		if aff.VersionAffected == domain.ClaimFalse && srcGraph != nil && srcGraph.Vendored {
			for _, modPath := range affectedModuleList(vuln) {
				if !isThirdPartyModulePath(modPath) {
					continue
				}
				instVer := strings.TrimSpace(srcGraph.Modules[modPath])
				if instVer == "" {
					continue
				}
				rc := CheckVendorReleaseMatch(ctx, resolvedRepo, vuln, modPath, instVer, vendorOpts)
				switch rc.Status {
				case VendorCompareDiffers:
					releaseBlocked = true
					facts.Limitations = append(facts.Limitations,
						"releasecheck blocked version-only NOT_AFFECTED fast-path: "+rc.Note)
				case VendorCompareIdentical:
					facts.Deterministic = append(facts.Deterministic, FactLine{
						ID:   "det-releasecheck",
						Text: "releasecheck confirmed: " + rc.Note,
					})
				}
			}
		}
		if !releaseBlocked {
			facts.FastPathVerdict = VerdictNotAffected
			facts.FastPathBasis = "affected_chain"
			facts.FastPathReason = reason
			facts.Deterministic = append(facts.Deterministic, FactLine{
				ID:   "det-affected",
				Text: "NOT_AFFECTED fast-path: " + reason,
			})
			return facts, nil
		}
	}

	// 1.25. Deterministic vendor fixcheck: on vendored repos where version_affected == TRUE
	// (e.g. pseudo-version or cherry-picked security fix), compare every affected package
	// in vendor/ byte-for-byte against the first published fixed release. If ALL selected
	// affected modules are third-party and byte-identical to their fixed release, close
	// deterministically as NOT_AFFECTED (vendor_fix_identical).
	if aff.VersionAffected == domain.ClaimTrue && !facts.Guards.CodeGenerator &&
		srcGraph != nil && srcGraph.Vendored && len(facts.Product.SelectedModules) > 0 {
		allFixed := true
		var fixedModules []string
		var remainingSelected []string
		for idx, modPath := range facts.Product.SelectedModules {
			if !isThirdPartyModulePath(modPath) {
				allFixed = false
				remainingSelected = append(remainingSelected, modPath)
				continue
			}
			instVer := strings.TrimSpace(srcGraph.Modules[modPath])
			if instVer == "" && len(facts.Product.SelectedModules) == 1 {
				instVer = strings.TrimSpace(aff.ResolvedVersion)
			}
			if instVer == "" {
				allFixed = false
				remainingSelected = append(remainingSelected, modPath)
				continue
			}
			fc := CheckVendorFixIdentical(ctx, resolvedRepo, vuln, modPath, instVer, vendorOpts)
			switch fc.Status {
			case VendorCompareIdentical:
				fixedModules = append(fixedModules, fmt.Sprintf("%s@%s == %s", modPath, instVer, fc.TargetVersion))
				facts.Deterministic = append(facts.Deterministic, FactLine{
					ID:   fmt.Sprintf("det-fixcheck-%d", idx+1),
					Text: "fixcheck verified: " + fc.Note,
				})
			case VendorCompareDiffers:
				allFixed = false
				remainingSelected = append(remainingSelected, modPath)
				facts.Deterministic = append(facts.Deterministic, FactLine{
					ID:   fmt.Sprintf("det-fixcheck-%d", idx+1),
					Text: "fixcheck: " + fc.Note,
				})
			default:
				allFixed = false
				remainingSelected = append(remainingSelected, modPath)
			}
		}
		if allFixed && len(fixedModules) > 0 {
			reason := fmt.Sprintf(
				"vendored affected package(s) are byte-identical to published fixed release(s): %s",
				strings.Join(fixedModules, ", "),
			)
			facts.Product.VersionAffected = "FALSE"
			facts.FastPathVerdict = VerdictNotAffected
			facts.FastPathBasis = "vendor_fix_identical"
			facts.FastPathReason = reason
			facts.Deterministic = append(facts.Deterministic, FactLine{
				ID:   "det-vendor-fix",
				Text: "NOT_AFFECTED fast-path (vendor_fix_identical): " + reason,
			})
			return facts, nil
		}
		if len(fixedModules) > 0 && len(remainingSelected) > 0 {
			facts.Product.SelectedModules = remainingSelected
		}
	}

	// 1.5. Compile-free all_go AST absence falsifier (<5s, <100MB RAM, 0 LLM).
	// Runs BEFORE govulncheck and typed goanalysis so giant monorepos where
	// govulncheck would OOM or hit CGO/test-package load errors can still close
	// safely when every affected package is absent, excluded by pinned GOOS, or
	// every exported package-level entrypoint is unreferenced across the entire
	// dependency graph and all build-tagged product files.
	// When NOT closed, any product CallSites discovered during AST inspection
	// are preserved for Step 3 so the agent starts directly at the call sites
	// even if govulncheck OOMs or typed goanalysis times out.
	explicitGOOS := strings.TrimSpace(req.GOOS) != "" || (depCtx != nil && depCtx.TargetOS != "") || len(artifactBins) > 0
	astRes := CheckAllGoASTAbsenceWithScope(ctx, resolvedRepo, vuln, aff, snapshot, explicitGOOS, targetPatterns)
	if astRes.Closed {
		if astRes.UsedGOOS != "" && astRes.UsedGOOS != facts.Product.GOOS {
			facts.Product.GOOS = astRes.UsedGOOS
			if astRes.UsedGOARCH != "" {
				facts.Product.GOARCH = astRes.UsedGOARCH
			}
			facts.Limitations = append(facts.Limitations,
				fmt.Sprintf("all_go AST retried with GOOS=%s GOARCH=%s after host GOOS=%s build-constraint failure",
					astRes.UsedGOOS, facts.Product.GOARCH, goos))
		}
		facts.FastPathVerdict = astRes.Verdict
		facts.FastPathBasis = astRes.Basis
		facts.FastPathReason = astRes.Reason
		switch astRes.Basis {
		case "all_go_package_absent":
			facts.Product.PackagePresent = "FALSE"
			facts.Product.BuildRelevant = "FALSE"
		case "all_go_os_excluded":
			facts.Product.BuildRelevant = "FALSE"
		default:
			facts.Guards.AllGoASTUnreferenced = true
			facts.Guards.AllGoASTReason = astRes.Reason
		}
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-allgo-ast",
			Text: astRes.Verdict + " fast-path (" + astRes.Basis + "): " + astRes.Reason,
		})
		return facts, nil
	}

	if len(astRes.ExcludedSyms) > 0 {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-os-excluded",
			Text: fmt.Sprintf("Under target GOOS=%s, some advisory symbol(s) live only in build-constraint-excluded files: %s", orUnknown(astRes.UsedGOOS), strings.Join(astRes.ExcludedSyms, "; ")),
		})
	}
	for i, line := range formatAllGoImporters(astRes.ImportersByPkg, astRes.PackageList) {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   fmt.Sprintf("allgo-importers-%d", i+1),
			Text: "all_go dependency graph: " + line,
		})
	}
	if len(astRes.AbsentPackages) > 0 {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID: "allgo-absent-1",
			Text: fmt.Sprintf(
				"all_go dependency graph (%d packages): advisory package(s) ABSENT from compiled graph and all build-tagged product files: %s",
				astRes.PackageList, strings.Join(astRes.AbsentPackages, ", "),
			),
		})
	}

	// Narrow symbols to the affected modules that are actually linked in this build.
	subjects := selectedAffectedSymbols(vuln, aff)
	if len(subjects) == 0 {
		facts.Guards.PackageLevelOnly = true
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-scope",
			Text: "Advisory declares no specific Go symbols (package-level only).",
		})
	}

	// 2. Deterministic govulncheck call-graph measurement.
	siteSeen := map[string]bool{}
	addCallSite := func(cs CallSite) {
		rel := repoRelativeFile(resolvedRepo, cs.File)
		if rel == "" || cs.Line <= 0 {
			return
		}
		cs.File = rel
		key := fmt.Sprintf("%s:%d", cs.File, cs.Line)
		if siteSeen[key] {
			return
		}
		siteSeen[key] = true
		facts.CallSites = append(facts.CallSites, cs)
	}
	for _, cs := range astRes.CallSites {
		addCallSite(cs)
	}

	if !req.SkipGovulncheck {
		gvTimeout := req.GovulncheckTimeout
		if gvTimeout <= 0 {
			gvTimeout = defaultGovulncheckTimeout
		}
		var rawGV []byte
		var pattern string
		var gvErr error
		var gvRes goanalysis.Result
		var parseErr error
		usedBinaryGV := false

		// 2a. Fast binary-mode govulncheck when a single matching, unstripped
		// shipped binary is available and its linked dependency version agrees
		// with the source snapshot. Stripped release binaries (-ldflags -s or
		// post-build strip) cause govulncheck -mode binary to emit synthetic
		// single-frame symbol findings even when packages are unlinked, so we
		// go directly to scoped source-mode govulncheck for call-graph traces.
		if len(artifactBins) == 1 && artifactBins[0].Stripped {
			facts.Limitations = append(facts.Limitations, fmt.Sprintf(
				"shipped binary %s is stripped (no symbol table); using source-mode govulncheck for call-graph analysis",
				artifactBins[0].Member,
			))
		}
		if sourceMatchesBinary && canUseBinaryGovulncheck(artifactPath, artifactBins, binaryDepVersion, facts.Product.DepVersion) {
			binRunner := req.GovulncheckRunner
			useCache := false
			if binRunner == nil {
				binRunner = goanalysis.ExecRunner{
					MemLimit: strings.TrimSpace(req.GovulncheckMemLimit),
					Timeout:  gvTimeout,
				}
				useCache = true
			}
			tmpDir, tmpErr := os.MkdirTemp("", "izyan-bin-gv-*")
			if tmpErr == nil {
				defer os.RemoveAll(tmpDir)
				binFile, extErr := ExtractBinary(artifactPath, artifactBins[0].Member, tmpDir)
				if extErr != nil {
					facts.Limitations = append(facts.Limitations, fmt.Sprintf("govulncheck binary-mode extract failed (%s): %v; falling back to source mode", artifactBins[0].Member, extErr))
				} else {
					binSnap := snapshot
					binSnap.BinaryPath = binFile
					var bRaw []byte
					var bErr error
					if useCache {
						bRaw, _, bErr = runGovulncheckCached(
							ctx, binRunner, resolvedRepo, binSnap, nil,
							strings.TrimSpace(req.CacheDir), strings.TrimSpace(req.GovulncheckMemLimit), req.GovulncheckMaxConcurrent,
						)
					} else {
						bRaw, _, bErr = binRunner.RunGovulncheck(ctx, resolvedRepo, binSnap)
					}
					if bErr != nil {
						facts.Limitations = append(facts.Limitations, fmt.Sprintf("govulncheck binary mode failed (%s): %s; falling back to source mode", artifactBins[0].Member, RedactURLCredentials(bErr.Error())))
					} else {
						bRes, bParseErr := goanalysis.Parse(bRaw)
						if bParseErr != nil {
							facts.Limitations = append(facts.Limitations, fmt.Sprintf("govulncheck binary-mode parse failed (%s): %v; falling back to source mode", artifactBins[0].Member, bParseErr))
						} else if !bRes.IsSymbolLevel() {
							facts.Limitations = append(facts.Limitations, fmt.Sprintf("govulncheck binary mode on %s downgraded to scan_level=%q (stripped binary); falling back to source mode", artifactBins[0].Member, orUnknown(bRes.ScanLevel)))
						} else {
							rawGV = bRaw
							gvRes = bRes
							pattern = "binary:" + artifactBins[0].Member
							usedBinaryGV = true
						}
					}
				}
			}
		}

		// 2b. Source-mode govulncheck (default, or fallback when binary is stripped/unavailable).
		if !usedBinaryGV {
			gvRunner := req.GovulncheckRunner
			useCache := false
			if gvRunner == nil {
				var fallbackPatterns []string
				if len(targetPatterns) == 0 {
					fallbackPatterns = DiscoverMainPackages(resolvedRepo)
				}
				gvRunner = goanalysis.ExecRunner{
					MemLimit:         strings.TrimSpace(req.GovulncheckMemLimit),
					Timeout:          gvTimeout,
					Patterns:         targetPatterns,
					FallbackPatterns: fallbackPatterns,
				}
				useCache = true
			}
			if useCache {
				rawGV, pattern, gvErr = runGovulncheckCached(
					ctx, gvRunner, resolvedRepo, snapshot, targetPatterns,
					strings.TrimSpace(req.CacheDir), strings.TrimSpace(req.GovulncheckMemLimit), req.GovulncheckMaxConcurrent,
				)
			} else {
				rawGV, pattern, gvErr = gvRunner.RunGovulncheck(ctx, resolvedRepo, snapshot)
			}
			if gvErr == nil {
				gvRes, parseErr = goanalysis.Parse(rawGV)
			}
		}

		facts.Product.GovulncheckMode = pattern
		if gvErr != nil {
			redacted := RedactURLCredentials(gvErr.Error())
			facts.Limitations = append(facts.Limitations, fmt.Sprintf("govulncheck failed: %s", redacted))
			facts.Product.GovulncheckNote = fmt.Sprintf("unavailable (%s)", redacted)
		} else if parseErr != nil {
			facts.Limitations = append(facts.Limitations, fmt.Sprintf("parse govulncheck: %v", parseErr))
			facts.Product.GovulncheckNote = fmt.Sprintf("parse error (%v)", parseErr)
		} else {
			facts.Product.GovulncheckCovered = gvRes.Covers(*vuln)
			findings := gvRes.ForVulnerability(*vuln)
			callFindings := 0
			for _, f := range findings {
				if !f.HasCallPath() {
					continue
				}
				callFindings++
				cp := f.CallPath()
				var traceParts []string
				// Record only the boundary product frame (nearest to the vulnerable
				// dependency sink) in required CallSites so large repos do not force
				// the agent to read every boilerplate caller up to cmd/.../main.go.
				// The full call path stays visible in Fact [gv-trace-N].
				boundaryAdded := false
				for _, fr := range cp.Frames {
					sym := fr.Function
					if fr.Receiver != "" {
						sym = fr.Receiver + "." + sym
					}
					traceParts = append(traceParts, fr.Package+"."+sym)
					isProductPkg := facts.Product.MainModule != "" &&
						(fr.Package == facts.Product.MainModule || strings.HasPrefix(fr.Package, facts.Product.MainModule+"/"))
					if !boundaryAdded && isProductPkg && fr.Line > 0 {
						if rel := repoRelativeFile(resolvedRepo, fr.File); rel != "" {
							addCallSite(CallSite{
								File:     rel,
								Line:     fr.Line,
								Function: fr.Function,
								Symbol:   sym,
								Source:   "govulncheck",
							})
							boundaryAdded = true
						}
					}
				}
				if len(traceParts) > 0 {
					facts.Deterministic = append(facts.Deterministic, FactLine{
						ID:   fmt.Sprintf("gv-trace-%d", callFindings),
						Text: "govulncheck call path: " + strings.Join(traceParts, " -> "),
					})
				}
			}
			facts.Product.GovulncheckReachable = callFindings > 0
			switch {
			case callFindings > 0:
				facts.Product.GovulncheckNote = fmt.Sprintf("REACHABLE (%d call-graph finding(s) in %s)", callFindings, pattern)
			case facts.Product.GovulncheckCovered:
				facts.Product.GovulncheckNote = fmt.Sprintf("covered advisory %s in %s: 0 call-graph paths found", vuln.ID, pattern)
			default:
				facts.Product.GovulncheckNote = fmt.Sprintf("advisory %s not in govulncheck DB (%s); silence is not proof", vuln.ID, pattern)
			}
		}
	}

	// 3. Typed Go AST/types index: product call sites, dynamic markers, missing-call guard, constant-input check.
	// Bound the typed scan with a dedicated sub-timeout so giant monorepos never
	// exhaust the case budget before Step 3 investigation runs.
	indexCtx, cancelIndex := context.WithTimeout(ctx, defaultIndexScanTimeout)
	defer cancelIndex()

	ix := &goanalysis.Index{
		Dir:      resolvedRepo,
		Build:    snapshot,
		Patterns: targetPatterns,
	}

	type directCall struct {
		site domain.CallSite
		sym  domain.SymbolRef
	}
	totalProdRefs := 0
	var directCalls []directCall
	anyUnreferenceable := false
	depScanErr := false

	for _, sym := range subjects {
		if indexCtx.Err() != nil {
			depScanErr = true
			facts.Limitations = append(facts.Limitations, fmt.Sprintf("goanalysis typed scan timed out after %s", defaultIndexScanTimeout))
			break
		}
		if !isSymbolReferenceable(sym) {
			anyUnreferenceable = true
		}

		refs, err := ix.SearchSymbol(indexCtx, sym)
		if err != nil {
			depScanErr = true
			facts.Limitations = append(facts.Limitations, fmt.Sprintf("search symbol %s.%s: %v", sym.Package, sym.Symbol, err))
			if indexCtx.Err() != nil {
				break
			}
			continue
		}
		totalProdRefs += len(refs)
		for _, r := range refs {
			addCallSite(CallSite{
				File:     r.File,
				Line:     r.Line,
				Function: r.Function,
				Symbol:   sym.Package + "." + sym.Symbol,
				Source:   "goanalysis",
			})
		}

		callers, cErr := ix.FindCallers(indexCtx, sym)
		if cErr == nil {
			for _, cs := range callers {
				directCalls = append(directCalls, directCall{site: cs, sym: sym})
			}
		}

		markers, mErr := ix.ScanDynamic(indexCtx, sym)
		if mErr != nil {
			depScanErr = true
			facts.Limitations = append(facts.Limitations, fmt.Sprintf("scan dynamic %s.%s: %v", sym.Package, sym.Symbol, mErr))
		} else {
			for _, m := range markers {
				switch m.Kind {
				case "func_value":
					facts.Guards.DynamicEscape = true
					facts.Guards.DynamicEscapeNotes = appendUniqueStr(facts.Guards.DynamicEscapeNotes,
						fmt.Sprintf("func_value reference to %s.%s at %s:%d", sym.Package, sym.Symbol, repoRelativePath(resolvedRepo, m.File), m.Line))
				case "linkname":
					if strings.Contains(m.Detail, sym.Package) {
						facts.Guards.DynamicEscape = true
						facts.Guards.DynamicEscapeNotes = appendUniqueStr(facts.Guards.DynamicEscapeNotes,
							fmt.Sprintf("go:linkname targeting %s at %s:%d", sym.Package, repoRelativePath(resolvedRepo, m.File), m.Line))
					}
				case "plugin":
					facts.Guards.DynamicEscape = true
					facts.Guards.DynamicEscapeNotes = appendUniqueStr(facts.Guards.DynamicEscapeNotes,
						fmt.Sprintf("plugin import at %s:%d widens dynamic dispatch", repoRelativePath(resolvedRepo, m.File), m.Line))
				}
			}
		}

		if len(refs) == 0 {
			depCallers, siblingLive, unbounded, dErr := ix.DepInvocationState(indexCtx, sym)
			if dErr != nil {
				// Package may be absent from build graph (e.g., xDS subpackage not imported in plain gRPC).
				// That is not fatal unless the package was actually present.
				if !strings.Contains(dErr.Error(), "no package") {
					depScanErr = true
					facts.Limitations = append(facts.Limitations, fmt.Sprintf("dep invocation state %s.%s: %v", sym.Package, sym.Symbol, dErr))
				}
			} else {
				if siblingLive {
					facts.Guards.MissingCall = true
					facts.Guards.MissingCallNotes = appendUniqueStr(facts.Guards.MissingCallNotes,
						fmt.Sprintf("%s.%s has 0 calls, but sibling methods on the same receiver run inside the dependency (missing-call shape)", sym.Package, sym.Symbol))
				}
				if depCallers > 0 {
					facts.Guards.DepCallersUnbounded = true
					facts.Guards.DepCallerNotes = appendUniqueStr(facts.Guards.DepCallerNotes,
						fmt.Sprintf("%s.%s has %d live call site(s) inside dependency packages", sym.Package, sym.Symbol, depCallers))
				}
				if unbounded {
					facts.Guards.DepCallersUnbounded = true
					facts.Guards.DepCallerNotes = appendUniqueStr(facts.Guards.DepCallerNotes,
						fmt.Sprintf("%s.%s is imported by other dependency modules (callers unbounded)", sym.Package, sym.Symbol))
				}
			}
		}
	}

	// Deterministic zero-references falsifier (e.g., ssh-keyparse, dns-marshal, unix-stat).
	if len(subjects) > 0 &&
		!depScanErr &&
		totalProdRefs == 0 &&
		!facts.Product.GovulncheckReachable &&
		!facts.Guards.MissingCall &&
		!facts.Guards.DynamicEscape &&
		!facts.Guards.CodeGenerator &&
		!facts.Guards.DepCallersUnbounded &&
		(!anyUnreferenceable || facts.Product.GovulncheckCovered) {
		facts.Guards.ZeroProductRefs = true
		facts.Guards.ZeroRefsReason = fmt.Sprintf(
			"none of %d affected symbol(s) is referenced in product code or live dependency callers (dynamic escapes: 0, missing-call siblings: 0)",
			len(subjects),
		)
		facts.FastPathVerdict = VerdictNoExploitPathFound
		facts.FastPathBasis = "zero_product_refs"
		facts.FastPathReason = facts.Guards.ZeroRefsReason
	}

	// Deterministic constant-input falsifier (e.g., real-yaml-const) — guarded by IngressInventory
	// so protocol-switching / dep-internal external inputs (like real-getter-const) NEVER pass.
	if len(subjects) > 0 &&
		len(directCalls) > 0 &&
		!depScanErr &&
		!facts.Guards.MissingCall &&
		!facts.Guards.DynamicEscape &&
		!facts.Guards.CodeGenerator {
		sites := make([]directCallEntry, len(directCalls))
		for i, dc := range directCalls {
			sites[i] = directCallEntry{site: dc.site, sym: dc.sym}
		}
		if ok, reason := verifyAllConstantInputs(ctx, ix, primarySelectedModule(vuln, aff), subjects, sites); ok {
			facts.Guards.AllConstantInput = true
			facts.Guards.ConstantInputReason = reason
			if facts.FastPathVerdict == "" {
				facts.FastPathVerdict = VerdictNoExploitPathFound
				facts.FastPathBasis = "all_constant_input"
				facts.FastPathReason = reason
			}
		}
	}

	// Surface key deterministic guard facts into the LLM brief so the agent sees them directly.
	for i, note := range facts.Guards.MissingCallNotes {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   fmt.Sprintf("guard-missing-call-%d", i+1),
			Text: "CRITICAL MISSING-CALL GUARD: " + note,
		})
	}
	for i, note := range facts.Guards.DynamicEscapeNotes {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   fmt.Sprintf("guard-dynamic-%d", i+1),
			Text: "DYNAMIC DISPATCH MARKER: " + note,
		})
	}
	for i, note := range facts.Guards.CodeGeneratorNotes {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   fmt.Sprintf("guard-generator-%d", i+1),
			Text: "CODE-GENERATOR PLUGIN GUARD: " + note,
		})
	}
	if facts.Guards.ZeroProductRefs {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-zero-refs",
			Text: "Deterministic zero-refs check: " + facts.Guards.ZeroRefsReason,
		})
	}
	if facts.Guards.AllConstantInput {
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-const-input",
			Text: "Deterministic provenance check: " + facts.Guards.ConstantInputReason,
		})
	}

	sort.Slice(facts.CallSites, func(i, j int) bool {
		if facts.CallSites[i].File != facts.CallSites[j].File {
			return facts.CallSites[i].File < facts.CallSites[j].File
		}
		if facts.CallSites[i].Line != facts.CallSites[j].Line {
			return facts.CallSites[i].Line < facts.CallSites[j].Line
		}
		return facts.CallSites[i].Symbol < facts.CallSites[j].Symbol
	})

	// Cap required CallSites to avoid bloating prompts and deadlocking the step
	// budget on repositories with dozens of boilerplate callers (e.g., REST handlers).
	const maxRequiredCallSites = 12
	if len(facts.CallSites) > maxRequiredCallSites {
		omitted := len(facts.CallSites) - maxRequiredCallSites
		facts.CallSites = facts.CallSites[:maxRequiredCallSites]
		facts.Deterministic = append(facts.Deterministic, FactLine{
			ID:   "det-callsites-cap",
			Text: fmt.Sprintf("Showing first %d product call sites (%d additional call site(s) omitted; use grep if needed).", maxRequiredCallSites, omitted),
		})
	}

	return facts, nil
}

// WriteFacts serializes Facts to path as formatted JSON.
func WriteFacts(path string, f Facts) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// ReadFacts loads a serialized facts.json file.
func ReadFacts(path string) (Facts, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Facts{}, err
	}
	var f Facts
	if err := json.Unmarshal(raw, &f); err != nil {
		return Facts{}, fmt.Errorf("harness: parse facts %s: %w", path, err)
	}
	return f, nil
}

func resolveVulnerability(ctx context.Context, req CollectFactsRequest) (*domain.Vulnerability, error) {
	if req.VulnSource != nil {
		return req.VulnSource.Get(ctx, strings.TrimSpace(req.VulnID))
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	if vf := strings.TrimSpace(req.VulnFile); vf != "" {
		return vulnerability.FileSource{
			Path:       vf,
			BaseURL:    strings.TrimSpace(req.OSVURL),
			HTTPClient: hc,
		}.Get(ctx, strings.TrimSpace(req.VulnID))
	}
	id := strings.TrimSpace(req.VulnID)
	if id == "" {
		return nil, errors.New("either vuln_id or vuln_file is required")
	}
	cacheDir := strings.TrimSpace(req.CacheDir)
	if cacheDir != "" {
		if cached, ok := readCachedAdvisory(cacheDir, id); ok {
			return cached, nil
		}
	}
	v, err := vulnerability.OSVSource{
		BaseURL:    strings.TrimSpace(req.OSVURL),
		HTTPClient: hc,
	}.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cacheDir != "" {
		writeCachedAdvisory(cacheDir, id, v)
	}
	return v, nil
}

func advisoryBriefFromDomain(v *domain.Vulnerability) AdvisoryBrief {
	b := AdvisoryBrief{
		ID:      v.ID,
		Aliases: v.Aliases,
		Summary: v.Summary,
		Details: v.Description,
		Module:  v.Module,
	}
	pkgSeen := map[string]bool{}
	symSeen := map[string]bool{}
	addPkg := func(p string) {
		if p != "" && !pkgSeen[p] {
			pkgSeen[p] = true
			b.Packages = append(b.Packages, p)
		}
	}
	addSym := func(s string) {
		if s != "" && !symSeen[s] {
			symSeen[s] = true
			b.Symbols = append(b.Symbols, s)
		}
	}
	for _, p := range v.AffectedPackages {
		addPkg(p.Path)
	}
	for _, s := range v.AffectedSymbols {
		addPkg(s.Package)
		addSym(s.Symbol)
	}
	for _, m := range v.AffectedModules {
		if b.Module == "" {
			b.Module = m.Module
		}
		for _, p := range m.AffectedPackages {
			addPkg(p.Path)
			for _, s := range p.Symbols {
				addSym(s)
			}
		}
		for _, s := range m.AffectedSymbols {
			addPkg(s.Package)
			addSym(s.Symbol)
		}
	}
	return b
}

func fastPathNotAffectedReason(aff domain.AffectedResult, generatorPlugin bool) string {
	switch {
	case aff.ModulePresent == domain.ClaimFalse:
		return fmt.Sprintf("affected module(s) %s not present in build graph", strings.Join(aff.CheckedModules, ", "))
	case aff.VersionAffected == domain.ClaimFalse:
		return fmt.Sprintf("resolved version %s is outside affected version range", aff.ResolvedVersion)
	case !generatorPlugin && aff.PackagePresent == domain.ClaimFalse:
		return fmt.Sprintf("affected package(s) %s absent from compiled build graph", strings.Join(aff.CheckedPackages, ", "))
	case !generatorPlugin && aff.BuildRelevant == domain.ClaimFalse:
		return "affected package(s) excluded by target GOOS/GOARCH build constraints"
	default:
		return ""
	}
}

func selectedAffectedSymbols(v *domain.Vulnerability, aff domain.AffectedResult) []domain.SymbolRef {
	selectedMods := map[string]bool{}
	for _, m := range aff.SelectedModules {
		selectedMods[m] = true
	}
	if len(selectedMods) == 0 && aff.SelectedModule != "" {
		selectedMods[aff.SelectedModule] = true
	}
	seen := map[domain.SymbolRef]bool{}
	var out []domain.SymbolRef
	add := func(ref domain.SymbolRef) {
		if ref.Package == "" || ref.Symbol == "" || seen[ref] {
			return
		}
		seen[ref] = true
		out = append(out, ref)
	}
	if len(v.AffectedModules) > 0 && len(selectedMods) > 0 {
		for _, m := range v.AffectedModules {
			if !selectedMods[m.Module] {
				continue
			}
			for _, s := range m.AffectedSymbols {
				add(s)
			}
		}
	}
	if len(out) == 0 {
		for _, s := range v.AffectedSymbols {
			add(s)
		}
	}
	return out
}

func primarySelectedModule(v *domain.Vulnerability, aff domain.AffectedResult) string {
	if aff.SelectedModule != "" {
		return aff.SelectedModule
	}
	if len(aff.SelectedModules) > 0 {
		return aff.SelectedModules[0]
	}
	return v.Module
}

type directCallEntry struct {
	site domain.CallSite
	sym  domain.SymbolRef
}

func verifyAllConstantInputs(ctx context.Context, ix *goanalysis.Index, mod string, subjects []domain.SymbolRef, callSites []directCallEntry) (bool, string) {
	if len(callSites) == 0 {
		return false, ""
	}
	// Never apply constant-input fast-path closure to stdlib/toolchain advisories
	// (e.g., net/http Server.ListenAndServeTLS receives remote network traffic even
	// when cert/key paths are compile-time constants) or when module is unknown.
	if !isThirdPartyModulePath(mod) {
		return false, ""
	}
	// 1. Trace the input payload argument (via InputParamIndex when identifiable,
	// otherwise every argument) at every direct product call site.
	traced := 0
	for _, entry := range callSites {
		var flows []domain.DataFlow
		var err error
		if argIdx, _, idxErr := ix.InputParamIndex(entry.sym); idxErr == nil && (argIdx >= 0 || argIdx == domain.ArgReceiver) {
			var f domain.DataFlow
			f, _, err = ix.TraceArgumentBound(ctx, entry.site, argIdx, factsProvenanceHops)
			if err == nil {
				flows = []domain.DataFlow{f}
			}
		} else {
			flows, _, err = ix.TraceAllArgumentsBound(ctx, entry.site, factsProvenanceHops)
		}
		if err != nil || len(flows) == 0 {
			return false, ""
		}
		for _, f := range flows {
			if f.Origin != domain.OriginConstant && f.Origin != domain.OriginGenerated {
				return false, ""
			}
			traced++
		}
	}
	if traced == 0 {
		return false, ""
	}
	// 2. Verify dependency ingress closure was actually loaded and has no hidden
	// external/unbounded inputs (e.g., HTTP response protocol switching in go-getter).
	cl, _, err := ix.IngressInventory(ctx, mod, subjects, factsProvenanceHops)
	if err != nil || !ingressClosureUsable(cl) {
		return false, ""
	}
	for _, it := range cl.Items {
		switch it.Kind {
		case domain.IngressBoundaryArg:
			// Unmarshal/Decode destination output parameters (arg > 0) are populated, not payload input.
			if it.Arg > 0 && isPopulateCallee(it.Callee) {
				continue
			}
			if !domain.SafeOrigin(it.Origin) {
				return false, ""
			}
		case domain.IngressBoundaryReceiver, domain.IngressObjectState:
			if len(it.Reaches) == 0 {
				continue
			}
			if !domain.SafeOrigin(it.Origin) {
				return false, ""
			}
		case domain.IngressIntermediateDep:
			return false, ""
		default:
			// Dependency-internal I/O (e.g., HTTP response / X-Terraform-Get, DB, RPC, config reads)
			// invalidates constant-input closure; internal panic/recover or reflect metadata does not.
			switch it.Origin {
			case domain.OriginExternalUntrusted, domain.OriginExternalAuthenticated,
				domain.OriginConfiguration, domain.OriginDatabase, domain.OriginInternalService:
				return false, ""
			}
		}
	}
	return true, fmt.Sprintf("all %d direct call site(s) (%d traced input arg(s)) pass compile-time constant/generated input with safe ingress boundary", len(callSites), traced)
}

func isThirdPartyModulePath(mod string) bool {
	mod = strings.TrimSpace(mod)
	if mod == "" {
		return false
	}
	switch mod {
	case "std", "stdlib", "toolchain", "cmd":
		return false
	}
	first := mod
	if i := strings.IndexByte(mod, '/'); i >= 0 {
		first = mod[:i]
	}
	return strings.Contains(first, ".")
}

// ingressClosureUsable ensures IngressInventory actually loaded and scanned
// the dependency module; a failed module load leaves cl.Items empty and records
// a load blocker, which must NEVER pass as a safe ingress boundary.
func ingressClosureUsable(cl domain.IngressClosure) bool {
	if len(cl.Items) == 0 {
		return false
	}
	for _, b := range cl.Blockers {
		lb := strings.ToLower(b)
		if strings.Contains(lb, "module source load failed") || strings.Contains(lb, "dependency module map failed") {
			return false
		}
	}
	return true
}

func detectHostGoVersion(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "go", "version")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isPopulateCallee(callee string) bool {
	parts := strings.Split(callee, ".")
	name := parts[len(parts)-1]
	switch name {
	case "Unmarshal", "Decode", "DecodeElement", "UnmarshalStrict", "UnmarshalExact", "DecodeValues", "Read":
		return true
	default:
		return false
	}
}

func isSymbolReferenceable(ref domain.SymbolRef) bool {
	if strings.Contains("/"+ref.Package+"/", "/internal/") {
		return false
	}
	parts := strings.Split(ref.Symbol, ".")
	for _, p := range parts {
		if p == "" || !ast.IsExported(p) {
			return false
		}
	}
	return len(parts) > 0
}

func repoRelativePath(repoRoot, file string) string {
	file = strings.TrimSpace(file)
	if file == "" {
		return ""
	}
	if !filepath.IsAbs(file) {
		return filepath.ToSlash(filepath.Clean(file))
	}
	if resolved, err := filepath.EvalSymlinks(file); err == nil {
		file = resolved
	}
	rel, err := filepath.Rel(repoRoot, file)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	return filepath.ToSlash(rel)
}

// repoRelativeFile returns a repo-relative path ONLY when the file actually exists
// inside repoRoot. This filters out stdlib and module-cache frames emitted by
// govulncheck with relative filenames (e.g. "src/net/http/server.go", "yaml.go").
func repoRelativeFile(repoRoot, file string) string {
	rel := repoRelativePath(repoRoot, file)
	if rel == "" || rel == "." || strings.HasPrefix(rel, "..") {
		return ""
	}
	full := filepath.Join(repoRoot, filepath.FromSlash(rel))
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		return ""
	}
	return rel
}

func readMainModulePath(repoDir string) string {
	raw, err := os.ReadFile(filepath.Join(repoDir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}

// isGoLibraryModule returns true when the root Go module contains at least one
// non-test .go file and zero `package main` files (respecting nested go.mod
// boundaries and skipping vendor/testdata/.git). Used so the sterile critic
// treats exported library APIs as valid entrypoints instead of demanding a
// production `main` server.
func isGoLibraryModule(repoDir string) bool {
	hasGo := false
	hasMain := false
	_ = filepath.WalkDir(repoDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || hasMain {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if skipDirs[name] || name == "testdata" {
				return filepath.SkipDir
			}
			if p != repoDir {
				if _, sErr := os.Stat(filepath.Join(p, "go.mod")); sErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		hasGo = true
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		buf := make([]byte, 4096)
		n, _ := f.Read(buf)
		for _, line := range strings.Split(string(buf[:n]), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			if strings.HasPrefix(trimmed, "package ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 && fields[1] == "main" {
					hasMain = true
				}
				break
			}
		}
		return nil
	})
	return hasGo && !hasMain
}

func readGoModVersion(repoDir, override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	raw, err := os.ReadFile(filepath.Join(repoDir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "go ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "go "))
		}
	}
	return ""
}

func canUseBinaryGovulncheck(artifactPath string, artifactBins []BinaryRecord, binaryDepVersion, sourceDepVersion string) bool {
	if strings.TrimSpace(artifactPath) == "" || len(artifactBins) != 1 {
		return false
	}
	if artifactBins[0].Stripped {
		return false
	}
	if binaryDepVersion != "" && sourceDepVersion != "" && binaryDepVersion != sourceDepVersion {
		return false
	}
	return true
}

func appendUniqueStr(dst []string, v string) []string {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

func shouldRetryLinuxGOOS(aff domain.AffectedResult) bool {
	if aff.ModulePresent != domain.ClaimTrue || aff.VersionAffected == domain.ClaimFalse {
		return false
	}
	if aff.PackagePresent != domain.ClaimUnknown {
		return false
	}
	return hasGoListDepsFailure(aff)
}

func hasGoListDepsFailure(aff domain.AffectedResult) bool {
	for _, lim := range aff.Limitations {
		l := strings.ToLower(lim)
		if strings.Contains(l, "go list -deps failed") ||
			strings.Contains(l, "build constraints exclude") ||
			strings.Contains(l, "can't load test package") ||
			strings.Contains(l, "undefined:") {
			return true
		}
	}
	return false
}

// generatorPluginPaths returns any affected package path under the selected
// module(s) that looks like a code-generator plugin (e.g.
// `github.com/gogo/protobuf/plugin/unmarshal`). Code-generator plugins emit
// source files that do not import the generator at runtime.
func generatorPluginPaths(repoDir string, v *domain.Vulnerability, aff domain.AffectedResult) []string {
	if v == nil {
		return nil
	}
	_, pkgs, _, ok := collectAllGoTargets(v, aff)
	if !ok {
		for _, ap := range v.AffectedPackages {
			pkgs = append(pkgs, ap.Path)
		}
		for _, s := range v.AffectedSymbols {
			pkgs = append(pkgs, s.Package)
		}
	}
	return detectCodeGeneratorPluginPaths(repoDir, pkgs)
}

// detectCodeGeneratorPluginPaths filters package paths that have a `plugin`
// path segment and either look like a Go code generator (importing go/format,
// go/printer, text/template, or go/ast+go/token, or carrying a generator header)
// or whose source cannot be inspected locally (conservative fail-closed).
func detectCodeGeneratorPluginPaths(repoDir string, pkgs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pkgs {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] || !hasPluginPathSegment(p) {
			continue
		}
		if repoDir != "" {
			vendored := filepath.Join(repoDir, "vendor", filepath.FromSlash(p))
			if isDir(vendored) && !dirLooksLikeCodeGenerator(vendored) {
				// Readable ordinary non-generator plugin package: release the veto.
				continue
			}
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func hasPluginPathSegment(pkgPath string) bool {
	for _, seg := range strings.Split(strings.TrimSpace(pkgPath), "/") {
		if seg == "plugin" {
			return true
		}
	}
	return false
}

func dirLooksLikeCodeGenerator(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	inspected := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		raw, err := os.ReadFile(full)
		if err != nil {
			return true
		}
		inspected++
		if strings.Contains(string(raw), "Code generated by") {
			return true
		}
		imps, _, err := parseFileImportsAndLinkname(full, nil)
		if err != nil {
			return true
		}
		impSet := make(map[string]bool, len(imps))
		for _, imp := range imps {
			impSet[imp] = true
		}
		if impSet["go/format"] || impSet["go/printer"] || impSet["text/template"] {
			return true
		}
		if impSet["go/ast"] && impSet["go/token"] {
			return true
		}
		for _, imp := range imps {
			if importLooksLikeCodeGenerator(imp) {
				return true
			}
		}
	}
	return inspected == 0
}

func importLooksLikeCodeGenerator(imp string) bool {
	for _, seg := range strings.Split(strings.ToLower(strings.TrimSpace(imp)), "/") {
		switch seg {
		case "generator", "codegen", "gengo", "protogen":
			return true
		}
		if strings.HasPrefix(seg, "protoc-gen") {
			return true
		}
	}
	return false
}

func formatAllGoImporters(importersByPkg map[string][]string, pkgCount int) []string {
	if len(importersByPkg) == 0 {
		return nil
	}
	pkgs := make([]string, 0, len(importersByPkg))
	for p := range importersByPkg {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	const maxShown = 8
	var lines []string
	for _, p := range pkgs {
		imps := importersByPkg[p]
		if len(imps) == 0 {
			continue
		}
		shown := imps
		suffix := ""
		if len(shown) > maxShown {
			suffix = fmt.Sprintf(" (+%d more)", len(shown)-maxShown)
			shown = shown[:maxShown]
		}
		lines = append(lines, fmt.Sprintf(
			"package %s has %d direct importer(s) across %d graph packages: %s%s",
			p, len(imps), pkgCount, strings.Join(shown, ", "), suffix,
		))
	}
	return lines
}

func affectedModuleList(v *domain.Vulnerability) []string {
	if v == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	for _, am := range v.AffectedModules {
		add(am.Module)
	}
	add(v.Module)
	return out
}

// resolveDepVersionFallback populates Product.DepVersion from go.mod (or
// shipped binary buildinfo) when an advisory has no declared package list
// (e.g. module-level GHSA records) and affected.GoResolver left ResolvedVersion empty.
func resolveDepVersionFallback(repoDir string, v *domain.Vulnerability, binaryDep string) string {
	mods := affectedModuleList(v)
	if len(mods) == 0 {
		return binaryDep
	}
	raw, err := os.ReadFile(filepath.Join(repoDir, "go.mod"))
	if err == nil {
		want := map[string]bool{}
		for _, m := range mods {
			want[m] = true
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			line = strings.TrimPrefix(line, "require ")
			if idx := strings.Index(line, "//"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && want[fields[0]] {
				return fields[0] + "@" + fields[1]
			}
		}
	}
	return binaryDep
}
