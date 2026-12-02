package vexbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/productb/repository"
	"github.com/davniy/izyan/internal/productb/triage"
)

// PreparedCaseSchemaVersion pins the prepared case bundle schema.
const PreparedCaseSchemaVersion = "prepared-case.v1"

// PreparedCase is the shared, blinded input bundle prepared for both Product A and Product B.
// It has NO ground-truth or scorer labels, uses an opaque finding ID, binds exact
// snapshot/commit/content identity, exact advisory/fix/material digests and build selection.
type PreparedCase struct {
	SchemaVersion string                     `json:"schema_version"`
	FindingID     string                     `json:"finding_id"` // opaque hash-based finding ID
	CVEID         string                     `json:"cve_id"`
	RepoPath      string                     `json:"repo_path"`
	CommitSHA     string                     `json:"commit_sha"`
	ContentHash   string                     `json:"content_hash"`
	AdvisoryFile  string                     `json:"advisory_file"`
	AdvisorySHA   string                     `json:"advisory_sha256"`
	AdvisoryCanon string                     `json:"advisory_canonical_sha256"`
	BuildTarget   *domain.ProductTarget      `json:"build_target,omitempty"`
	ProfileDigest string                     `json:"profile_digest,omitempty"`
	ProductAInput AgentInput                 `json:"product_a_input"`
	ProductBInput triage.FindingInput        `json:"product_b_input"`
	Investigation triage.InvestigationInputs `json:"investigation_inputs"`
}

// ControlJoin records the control-plane link between the benchmark TaskID
// and the opaque FindingID used in PreparedCase. It must be stored outside the agent bundle.
type ControlJoin struct {
	TaskID    string `json:"task_id"`
	FindingID string `json:"finding_id"`
	CVEID     string `json:"cve_id"`
	CommitSHA string `json:"commit_sha"`
}

// OpaqueFindingID computes a deterministic, opaque finding ID from CVE and commit SHA.
// Crucially, it never incorporates TaskID or benchmark metadata, preventing label or task-name leaks.
func OpaqueFindingID(cveID, commitSHA string) string {
	h := sha256.New()
	fmt.Fprintf(h, "finding:%s:%s", strings.TrimSpace(strings.ToUpper(cveID)), strings.TrimSpace(strings.ToLower(commitSHA)))
	sum := h.Sum(nil)
	return fmt.Sprintf("vex-%x", sum[:12])
}

// CaptureRawAdvisory fetches/reads the advisory document without Product A usability filtering.
// Product B receives the captured record even for partial/unsupported advisory documents.
func CaptureRawAdvisory(cve string, fetch Fetcher) (id string, aliases []string, body []byte, sha string, canon string, err error) {
	if fetch == nil {
		fetch = FetchOSV
	}
	body, err = fetch(nil, cve)
	if err != nil {
		return "", nil, nil, "", "", fmt.Errorf("fetch %s: %w", cve, err)
	}
	doc, err := parseAdvisory(body)
	if err != nil {
		return "", nil, nil, "", "", fmt.Errorf("parse %s: %w", cve, err)
	}
	if !identityMatches(doc, cve) {
		return "", nil, nil, "", "", fmt.Errorf("document id %q does not match requested %s", doc.ID, cve)
	}
	sum := sha256.Sum256(body)
	sha = hex.EncodeToString(sum[:])
	canon, err = CanonicalSHA256(body)
	if err != nil {
		return "", nil, nil, "", "", fmt.Errorf("canonical sha256 %s: %w", cve, err)
	}
	return doc.ID, doc.Aliases, body, sha, canon, nil
}

// PrepareTriageOptions is the typed preparation surface. It carries the one
// build target, the label-free captured investigation material (including
// reviewed requirement descriptors and, when selected, the one profile
// definition) and the selected profile id. An absent profile is explicit:
// ProfileID and Investigation.Profile are both empty.
type PrepareTriageOptions struct {
	BuildTarget   *domain.ProductTarget
	Investigation triage.InvestigationInputs
	ProfileID     string
}

// PrepareTriageCase prepares an immutable PreparedCase bundle from label-free inputs.
func PrepareTriageCase(
	cveID string,
	repoURL string,
	commitSHA string,
	reposDir string,
	frozenAdvisoryDir string,
	bundleDir string,
	opts PrepareTriageOptions,
) (PreparedCase, error) {
	buildTarget := opts.BuildTarget
	if strings.TrimSpace(cveID) == "" {
		return PreparedCase{}, errors.New("prepare triage case: cve_id is required")
	}
	if strings.TrimSpace(commitSHA) == "" {
		return PreparedCase{}, errors.New("prepare triage case: commit_sha is required")
	}

	// Locate snapshot using the layout: reposDir / owner / repo / commit_sha
	repoPath, err := LocateSnapshotPath(reposDir, repoURL, commitSHA)
	if err != nil {
		return PreparedCase{}, fmt.Errorf("locate snapshot: %w", err)
	}

	contentHash, err := repository.ContentHash(repoPath)
	if err != nil {
		return PreparedCase{}, fmt.Errorf("compute content hash: %w", err)
	}

	// Fetch raw advisory bytes
	fetch := FrozenFetcher(frozenAdvisoryDir)
	docID, aliases, body, sha, canon, err := CaptureRawAdvisory(cveID, fetch)
	if err != nil {
		return PreparedCase{}, fmt.Errorf("capture raw advisory: %w", err)
	}

	findingID := OpaqueFindingID(cveID, commitSHA)
	caseDir := filepath.Join(bundleDir, findingID)
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		return PreparedCase{}, fmt.Errorf("create bundle dir: %w", err)
	}

	// Save advisory file under bundleDir / findingID / advisory / <id>.json
	advisoryDir := filepath.Join(caseDir, "advisory")
	if err := os.MkdirAll(advisoryDir, 0o755); err != nil {
		return PreparedCase{}, fmt.Errorf("create advisory dir: %w", err)
	}
	safeName := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, docID)
	advFile := filepath.Join(advisoryDir, safeName+".json")
	if err := os.WriteFile(advFile, body, 0o644); err != nil {
		return PreparedCase{}, fmt.Errorf("write advisory: %w", err)
	}

	// Construct Product A input: explicit field allowlist
	prodA := AgentInput{
		TaskID:    findingID,
		CVEID:     cveID,
		RepoPath:  repoPath,
		CommitSHA: commitSHA,
	}

	// Extract fixes from the raw advisory (if any)
	fixes := extractAdvisoryFixes(docID, sha, body)

	// Check if advisory is partial for Product A usability
	doc, _ := parseAdvisory(body)
	usableGo, totalGo := usableGoEntries(doc)
	partial := totalGo > 0 && usableGo < totalGo

	// Construct Product B InvestigationInputs. Operator-supplied material
	// (including reviewed descriptors and the selected profile) is retained;
	// the captured advisory is merged by identity rather than replacing it.
	rec := triage.CapturedRecord{
		RecordID: docID,
		Aliases:  aliases,
		SHA256:   sha,
		Size:     int64(len(body)),
		Source:   "frozen_dir:" + docID,
		Partial:  partial,
		Raw:      append([]byte(nil), body...),
	}
	inv := opts.Investigation
	profile, err := preparationProfile(inv, opts.ProfileID)
	if err != nil {
		return PreparedCase{}, fmt.Errorf("prepare triage case: %w", err)
	}
	inv.Profile = profile
	inv.BuildTarget = buildTarget
	inv.Records, err = mergeCapturedRecord(inv.Records, rec)
	if err != nil {
		return PreparedCase{}, err
	}
	inv.Fixes, err = mergeCapturedFixes(inv.Fixes, fixes)
	if err != nil {
		return PreparedCase{}, err
	}

	// Construct Product B FindingInput
	owner, repo, _ := parseRepoURL(repoURL)
	prodB := triage.FindingInput{
		Finding: triage.Finding{
			SchemaVersion: triage.FindingSchemaVersion,
			FindingID:     findingID,
			Vulnerability: triage.Vulnerability{
				IDs: []string{cveID},
			},
			Component: triage.Component{
				Name:      repo,
				Package:   filepath.Join(owner, repo),
				Version:   commitSHA[:min(7, len(commitSHA))],
				Ecosystem: "go",
			},
			Target: triage.Target{
				Repository: repoPath,
				Revision:   commitSHA,
				Build:      buildTarget,
			},
		},
	}
	rawB, err := json.MarshalIndent(prodB.Finding, "", "  ")
	if err != nil {
		return PreparedCase{}, fmt.Errorf("marshal finding input: %w", err)
	}
	prodB.Raw = rawB
	h := sha256.Sum256(rawB)
	prodB.SHA256 = hex.EncodeToString(h[:])

	// Derive the requirement binding after every input is pinned. The case
	// archive is written below so prepared execution never needs the
	// operator manifest or a neighboring case.
	requestedTarget := preparedRequestedTarget(inv, contentHash)
	binding, err := triage.DerivePrerequisiteRequirementBinding(triage.RequirementDerivationInput{
		Finding:                       prodB,
		AdvisoryRaw:                   body,
		AdvisoryDigest:                sha,
		SnapshotHash:                  contentHash,
		RequestedTarget:               requestedTarget,
		Profile:                       inv.Profile,
		AffectedSymbols:               inv.AffectedSymbols,
		ReviewedDescriptors:           reviewedRequirementDescriptors(inv.Requirements),
		SupplementalAdvisoryRelations: inv.SupplementalAdvisoryRelations,
		SupplementalAdvisoryRecords:   inv.Records,
	})
	if err != nil {
		return PreparedCase{}, fmt.Errorf("prepare triage case: derive requirements: %w", err)
	}
	inv.RequirementBinding = &binding
	inv.Requirements = append([]triage.PrerequisiteRequirement(nil), binding.Requirements...)
	if len(inv.SupplementalAdvisoryRelations) == 0 {
		inv.SupplementalAdvisoryRelations = append([]triage.SupplementalAdvisoryRelation(nil),
			binding.SupplementalAdvisoryRelations...)
	}
	if err := inv.Validate(); err != nil {
		return PreparedCase{}, fmt.Errorf("prepare triage case: investigation inputs: %w", err)
	}
	if err := (triage.ArtifactWriter{}).WriteInvestigationInputs(context.Background(), caseDir, inv); err != nil {
		return PreparedCase{}, fmt.Errorf("prepare triage case: archive investigation inputs: %w", err)
	}

	pc := PreparedCase{
		SchemaVersion: PreparedCaseSchemaVersion,
		FindingID:     findingID,
		CVEID:         cveID,
		RepoPath:      repoPath,
		CommitSHA:     commitSHA,
		ContentHash:   contentHash,
		AdvisoryFile:  advFile,
		AdvisorySHA:   sha,
		AdvisoryCanon: canon,
		BuildTarget:   buildTarget,
		ProfileDigest: profileDigestOfInvestigation(inv),
		ProductAInput: prodA,
		ProductBInput: prodB,
		Investigation: inv,
	}

	return pc, nil
}

func preparationProfile(inv triage.InvestigationInputs, profileID string) (*triage.TriageProfile, error) {
	id := strings.TrimSpace(profileID)
	if id == "" {
		if inv.Profile != nil {
			return nil, errors.New("a profile definition requires an explicit --profile selection")
		}
		return nil, nil
	}
	if inv.Profile == nil {
		return nil, fmt.Errorf("selected profile %q has no definition in the investigation material", id)
	}
	if strings.TrimSpace(inv.Profile.ID) != id {
		return nil, fmt.Errorf("selected profile %q does not match the supplied definition %q", id, inv.Profile.ID)
	}
	supplied := *inv.Profile
	recordedDigest := strings.TrimSpace(supplied.SHA256)
	supplied.SHA256 = ""
	sealed := triage.NewTriageProfile(supplied)
	if recordedDigest != "" && recordedDigest != sealed.SHA256 {
		return nil, fmt.Errorf("profile %q digest %s does not match its recomputed identity %s", sealed.ID, recordedDigest, sealed.SHA256)
	}
	if sealed.Kind == triage.TriageProfileDeployment && sealed.Verified {
		return nil, errors.New("an operator-selected profile cannot set deployment verified")
	}
	return &sealed, nil
}

func mergeCapturedRecord(records []triage.CapturedRecord, rec triage.CapturedRecord) ([]triage.CapturedRecord, error) {
	for i := range records {
		if records[i].RecordID != rec.RecordID {
			continue
		}
		if !strings.EqualFold(records[i].SHA256, rec.SHA256) {
			return nil, fmt.Errorf("investigation material declares record %q with a different digest", rec.RecordID)
		}
		return records, nil
	}
	return append(records, rec), nil
}

func mergeCapturedFixes(fixes []triage.CapturedFix, extra []triage.CapturedFix) ([]triage.CapturedFix, error) {
	seen := map[string]string{}
	for _, fix := range fixes {
		seen[fix.RecordID+"\x00"+fix.Locator] = fix.SHA256
	}
	for _, fix := range extra {
		key := fix.RecordID + "\x00" + fix.Locator
		if digest, ok := seen[key]; ok {
			if digest != fix.SHA256 {
				return nil, fmt.Errorf("investigation material declares fix %q with a different digest", fix.Locator)
			}
			continue
		}
		seen[key] = fix.SHA256
		fixes = append(fixes, fix)
	}
	return fixes, nil
}

func reviewedRequirementDescriptors(requirements []triage.PrerequisiteRequirement) []triage.PrerequisiteRequirement {
	var out []triage.PrerequisiteRequirement
	for _, requirement := range requirements {
		if requirement.Provenance == triage.PrerequisiteRequirementStructured {
			continue
		}
		out = append(out, requirement)
	}
	return out
}

func preparedRequestedTarget(inv triage.InvestigationInputs, contentHash string) *triage.TriageTarget {
	if inv.ReleaseScope != nil {
		scope := inv.ReleaseScope
		build := scope.Target
		if scope.IsLibraryRoot() {
			return &triage.TriageTarget{
				Kind: triage.TriageTargetSourceSnapshot, SnapshotHash: contentHash,
				Entrypoint: scope.Entrypoint, Build: &build, ModuleRoot: scope.ModuleRoot,
				Source: "operator-declared", Profile: inv.Profile,
			}
		}
		return &triage.TriageTarget{
			Kind: triage.TriageTargetReleaseBuild, SnapshotHash: contentHash,
			Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
			RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
			ModuleRoot: scope.ModuleRoot, Source: "operator-declared", Profile: inv.Profile,
		}
	}
	return &triage.TriageTarget{
		Kind: triage.TriageTargetSourceSnapshot, SnapshotHash: contentHash, Profile: inv.Profile,
	}
}

func profileDigestOfInvestigation(inv triage.InvestigationInputs) string {
	if inv.Profile != nil {
		return inv.Profile.SHA256
	}
	return ""
}

// VerifyPreparedSnapshotDrift checks if the local repository matches the recorded content hash.
func (p PreparedCase) VerifySnapshotDrift() error {
	current, err := repository.ContentHash(p.RepoPath)
	if err != nil {
		return fmt.Errorf("verify snapshot drift: %w", err)
	}
	if current != p.ContentHash {
		return fmt.Errorf("snapshot drift: recorded content hash %s, repository now hashes %s", p.ContentHash, current)
	}
	return nil
}

// extractAdvisoryFixes pulls genuine fix references from the advisory document.
func extractAdvisoryFixes(docID, recordSHA string, body []byte) []triage.CapturedFix {
	var doc struct {
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	var fixes []triage.CapturedFix
	for _, ref := range doc.References {
		if strings.EqualFold(ref.Type, "FIX") && ref.URL != "" {
			fixes = append(fixes, triage.CapturedFix{
				RecordID:     docID,
				RecordSHA256: recordSHA,
				Locator:      ref.URL,
				Outcome:      triage.CapturedFixUnavailable,
				Source:       "advisory_reference",
			})
		}
	}
	return fixes
}

// Agent case layout. Only CasesDir/<findingID> is case-facing input; control
// joins, ground truth and neighboring cases live outside every agent root.
const (
	AgentCaseBundleSchemaVersion = "agent-case-bundle.v1"
	casesSubdir                  = "cases"
	controlSubdir                = "control"
	controlJoinsFile             = "control-joins.json"
	preparedCaseFile             = "prepared-case.json"
	caseInputSubdir              = "input"
)

// CasesDir returns the per-case bundle root. Each child carries exactly one
// prepared case and nothing control-plane.
func CasesDir(bundleDir string) string { return filepath.Join(bundleDir, casesSubdir) }

// ControlDir returns the control-plane root, outside CasesDir.
func ControlDir(bundleDir string) string { return filepath.Join(bundleDir, controlSubdir) }

// ControlJoinsPath returns the control-plane join file path.
func ControlJoinsPath(bundleDir string) string {
	return filepath.Join(ControlDir(bundleDir), controlJoinsFile)
}

// CasePath returns the persisted prepared-case.json for one finding.
func CasePath(bundleDir, findingID string) string {
	return filepath.Join(CasesDir(bundleDir), findingID, preparedCaseFile)
}

// WriteControlJoins persists the TaskID→FindingID joins outside the agent
// case root. The write is exclusive: re-preparing an existing bundle with a
// different join set is an error, never a silent overwrite.
func WriteControlJoins(bundleDir string, joins []ControlJoin) error {
	path := ControlJoinsPath(bundleDir)
	data, err := json.MarshalIndent(joins, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal control joins: %w", err)
	}
	if err := os.MkdirAll(ControlDir(bundleDir), 0o755); err != nil {
		return fmt.Errorf("create control dir: %w", err)
	}
	return writeExclusiveOrSame(path, data)
}

// MaterializeCaseInput copies exactly one prepared case into an isolated
// agent input root. It refuses any layout where the agent root overlaps the
// bundle (which would expose control joins or neighboring cases) and verifies
// that the written root carries no ground-truth/control/neighbor sentinel.
func MaterializeCaseInput(bundleDir, findingID, agentRoot string) (PreparedCase, string, error) {
	if strings.TrimSpace(findingID) == "" {
		return PreparedCase{}, "", errors.New("materialize case input: finding_id is required")
	}
	if err := EnsureOutside(agentRoot, bundleDir); err != nil {
		return PreparedCase{}, "", err
	}
	casePath := CasePath(bundleDir, findingID)
	data, err := os.ReadFile(casePath)
	if err != nil {
		return PreparedCase{}, "", fmt.Errorf("read prepared case %s: %w", findingID, err)
	}
	var pc PreparedCase
	if err := json.Unmarshal(data, &pc); err != nil {
		return PreparedCase{}, "", fmt.Errorf("decode prepared case %s: %w", findingID, err)
	}
	if pc.FindingID != findingID {
		return PreparedCase{}, "", fmt.Errorf("prepared case %s carries finding_id %q", casePath, pc.FindingID)
	}
	if err := validateNoLabelKeys(data); err != nil {
		return PreparedCase{}, "", fmt.Errorf("prepared case %s: %w", findingID, err)
	}
	inputRoot := filepath.Join(agentRoot, caseInputSubdir)
	if err := os.MkdirAll(inputRoot, 0o755); err != nil {
		return PreparedCase{}, "", fmt.Errorf("create agent input root: %w", err)
	}
	// The prepared case must be executable from its isolated material. Copy
	// the digest-addressed archive, the advisory document and the metadata
	// projection; never the operator manifest path or a neighboring case.
	caseDir := filepath.Dir(casePath)
	for _, name := range []string{"materials", "advisory"} {
		if err := copyCaseMaterialDir(filepath.Join(caseDir, name), filepath.Join(inputRoot, name)); err != nil {
			return PreparedCase{}, "", err
		}
	}
	if err := copyCaseFile(filepath.Join(caseDir, "investigation-inputs.json"), filepath.Join(inputRoot, "investigation-inputs.json")); err != nil {
		return PreparedCase{}, "", err
	}
	target := filepath.Join(inputRoot, preparedCaseFile)
	if err := writeExclusiveOrSame(target, data); err != nil {
		return PreparedCase{}, "", err
	}
	if err := ValidateAgentCaseRoot(agentRoot); err != nil {
		return PreparedCase{}, "", err
	}
	return pc, inputRoot, nil
}

// ValidateAgentCaseRoot is the isolation sentinel. It rejects control joins,
// ground truth, previous-result and neighboring-transcript material anywhere
// in an agent-visible root, and refuses symlinks that resolve outside it.
func ValidateAgentCaseRoot(root string) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("agent case root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("agent case root: %w", err)
	}
	return filepath.WalkDir(resolved, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := strings.ToLower(d.Name())
		for _, forbidden := range []string{
			"control-joins.json", "ground-truth", "ground_truth", "groundtruth",
			"neighbor", "previous-results", "previous_results", "task-joins",
		} {
			if strings.Contains(name, forbidden) {
				return fmt.Errorf("agent case root %s contains forbidden material %q", root, rel)
			}
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			if !pathWithin(resolved, target) {
				return fmt.Errorf("agent case root %s contains symlink %q escaping to %q", root, rel, target)
			}
		}
		return nil
	})
}

// EnsureOutside refuses overlapping agent and control roots in either
// direction. Comparing resolved paths prevents a symlinked parent from hiding
// the overlap.
func EnsureOutside(agentRoot string, forbidden ...string) error {
	agentAbs, err := resolvePath(agentRoot)
	if err != nil {
		return fmt.Errorf("agent root %s: %w", agentRoot, err)
	}
	for _, f := range forbidden {
		if strings.TrimSpace(f) == "" {
			continue
		}
		forAbs, err := resolvePath(f)
		if err != nil {
			return fmt.Errorf("control root %s: %w", f, err)
		}
		if pathWithin(forAbs, agentAbs) || pathWithin(agentAbs, forAbs) {
			return fmt.Errorf("agent root %s overlaps control root %s", agentRoot, f)
		}
	}
	return nil
}

func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	// The path may not exist yet; resolve its nearest existing parent and
	// append the remaining components so an overlap cannot hide behind a
	// not-yet-created directory.
	parent := filepath.Dir(abs)
	base := filepath.Base(abs)
	if parent == abs {
		return abs, nil
	}
	resolvedParent, err := resolvePath(parent)
	if err != nil {
		return abs, nil
	}
	return filepath.Join(resolvedParent, base), nil
}

func pathWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// validateNoLabelKeys rejects any control-plane label or join key in a
// prepared case. PreparedCase has no such fields; this catches a hand-edited
// or wrongly produced bundle before it reaches an agent.
func validateNoLabelKeys(data []byte) error {
	var probe any
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	findingID := ""
	if root, ok := probe.(map[string]any); ok {
		findingID, _ = root["finding_id"].(string)
	}
	var walk func(any) error
	walk = func(v any) error {
		switch typed := v.(type) {
		case map[string]any:
			for key, child := range typed {
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "ground_truth", "ground_truth_category", "pr_url",
					"control_join", "control_joins", "neighbor_transcript", "reference_pr":
					return fmt.Errorf("carries forbidden control-plane key %q", key)
				case "task_id":
					// ProductAInput uses task_id for the opaque finding ID.
					// Any other task identity is a control-plane leak.
					if value, _ := child.(string); value != "" && value != findingID {
						return fmt.Errorf("carries a benchmark task_id %q", value)
					}
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range typed {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(probe)
}

func copyCaseMaterialDir(sourceDir, destDir string) error {
	entries, err := os.ReadDir(sourceDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read case material %s: %w", sourceDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return fmt.Errorf("case material %s contains nested directory %q", sourceDir, entry.Name())
		}
		source := filepath.Join(sourceDir, entry.Name())
		dest := filepath.Join(destDir, entry.Name())
		if err := copyCaseFile(source, dest); err != nil {
			return err
		}
	}
	return nil
}

func copyCaseFile(source, dest string) error {
	info, err := os.Stat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat case file %s: %w", source, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("case file %s is not a regular file", source)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read case file %s: %w", source, err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("create case material dir: %w", err)
	}
	return writeExclusiveOrSame(dest, data)
}

func writeExclusiveOrSame(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err == nil {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("write %s: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close %s: %w", path, err)
		}
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create %s: %w", path, err)
	}
	existing, readErr := os.ReadFile(path)
	if readErr != nil {
		return fmt.Errorf("read existing %s: %w", path, readErr)
	}
	if !bytesEqual(existing, data) {
		return fmt.Errorf("refusing to overwrite %s with different content", path)
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
