// Package triagefixture resolves the pinned external source snapshots and
// captured advisories used by triage integration tests.
//
// It is test support: production packages do not import it. The fixture
// inventory lives in ../testdata/integration-fixtures.json; checkouts are
// located under IZYAN_TRIAGE_FIXTURE_ROOT so no workstation path is compiled
// into a test. IZYAN_TRIAGE_FIXTURES=required turns a missing or drifted
// fixture into a test failure; otherwise the test is skipped with a visible
// reason.
package triagefixture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/toolchain"
)

// TB is the subset of testing.TB the fixture resolver uses. Keeping it local
// avoids linking the testing package into ordinary builds.
type TB interface {
	Helper()
	Logf(format string, args ...any)
	Fatalf(format string, args ...any)
	Skipf(format string, args ...any)
}

// SchemaVersion is the only fixture inventory schema this package accepts.
const SchemaVersion = "triage-integration-fixtures.v1"

// SessionTimeout bounds fixture toolchain and evidence-session setup.
const SessionTimeout = 2 * time.Minute

// CallTimeout bounds one fixture-backed tool or acquisition call.
const CallTimeout = 10 * time.Minute

// Hasher returns the canonical tree hash of a fixture root. Tests pass
// triage.LocalSnapshotBuilder so the fixture pin uses the same identity the
// product records; this package cannot import triage without creating an
// import cycle through the in-package tests.
type Hasher func(root string) (string, error)

// Config is the parsed fixture inventory.
type Config struct {
	SchemaVersion string                 `json:"schema_version"`
	RootEnv       string                 `json:"root_env"`
	RequiredEnv   string                 `json:"required_env"`
	RequiredValue string                 `json:"required_value"`
	MinimumGo     string                 `json:"minimum_go"`
	CacheEnv      string                 `json:"cache_env"`
	Groups        map[string]GroupConfig `json:"groups"`
	dir           string
}

// GroupConfig pins one external source snapshot and its captured inputs.
type GroupConfig struct {
	Description   string `json:"description"`
	Repository    string `json:"repository"`
	CommitSHA     string `json:"commit_sha"`
	Checkout      string `json:"checkout"`
	ContentSHA256 string `json:"content_sha256"`
	FindingID     string `json:"finding_id,omitempty"`
	CVEID         string `json:"cve_id,omitempty"`
	Advisory      string `json:"advisory,omitempty"`
	AdvisorySHA   string `json:"advisory_sha256,omitempty"`
	// SupplementalAdvisory is an explicitly attributed second advisory
	// document. It never replaces the primary advisory; it is available only
	// through a reviewed digest-bound relation.
	SupplementalAdvisory    string `json:"supplemental_advisory,omitempty"`
	SupplementalAdvisorySHA string `json:"supplemental_advisory_sha256,omitempty"`
	Recipe                  string `json:"recipe,omitempty"`
	RecipeSHA               string `json:"recipe_sha256,omitempty"`
}

// Fixture is one resolved and verified fixture group.
type Fixture struct {
	Name          string
	Repository    string
	Root          string
	CommitSHA     string
	ContentSHA256 string
	FindingID     string
	CVEID         string
	AdvisoryPath  string
	AdvisorySHA   string
	// SupplementalAdvisoryPath is empty unless the fixture explicitly names
	// one. Its bytes remain supplemental material, never primary identity.
	SupplementalAdvisoryPath string
	SupplementalAdvisorySHA  string
	RecipePath               string
	RecipeSHA                string
	Toolchain                string
}

// LoadConfig reads and validates a fixture inventory.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read triage fixture inventory: %w", err)
	}
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode triage fixture inventory: %w", err)
	}
	if cfg.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("triage fixture schema = %q, want %q", cfg.SchemaVersion, SchemaVersion)
	}
	if cfg.RootEnv == "" || cfg.RequiredEnv == "" || cfg.RequiredValue == "" {
		return nil, errors.New("triage fixture inventory must name root_env, required_env and required_value")
	}
	if cfg.MinimumGo == "" {
		return nil, errors.New("triage fixture inventory must pin minimum_go")
	}
	if len(cfg.Groups) == 0 {
		return nil, errors.New("triage fixture inventory has no groups")
	}
	for name, group := range cfg.Groups {
		if group.Repository == "" || group.CommitSHA == "" || group.Checkout == "" || group.ContentSHA256 == "" {
			return nil, fmt.Errorf("triage fixture group %q is missing repository/commit/checkout/content_sha256", name)
		}
	}
	cfg.dir = filepath.Dir(path)
	return &cfg, nil
}

// ConfigPath returns the tracked fixture inventory path.
func ConfigPath() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return filepath.Join("testdata", "integration-fixtures.json")
	}
	return filepath.Join(filepath.Dir(file), "..", "testdata", "integration-fixtures.json")
}

// Require resolves one fixture group for a test. A missing, unreadable or
// drifted fixture fails when the required lane is active and skips with a
// logged reason otherwise. The returned fixture hashes the checkout with
// hasher, verifies the commit when git metadata exists, checks every captured
// input digest, and pins the toolchain and module cache.
func Require(tb TB, group string, hasher Hasher) Fixture {
	tb.Helper()
	cfg, err := LoadConfig(ConfigPath())
	if err != nil {
		tb.Fatalf("triage fixture inventory: %v", err)
	}
	required := os.Getenv(cfg.RequiredEnv) == cfg.RequiredValue
	fail := func(format string, args ...any) {
		message := fmt.Sprintf(format, args...)
		if required {
			tb.Fatalf("required triage fixture: %s", message)
		}
		tb.Logf("OPTIONAL SKIP: %s", message)
		tb.Skipf("optional triage fixture unavailable: %s", message)
	}

	spec, ok := cfg.Groups[group]
	if !ok {
		tb.Fatalf("triage fixture group %q is not declared", group)
	}
	rootEnv := os.Getenv(cfg.RootEnv)
	if rootEnv == "" {
		fail("%s is not set", cfg.RootEnv)
	}
	rootEnv, err = filepath.Abs(rootEnv)
	if err != nil {
		tb.Fatalf("triage fixture root: %v", err)
	}
	root := filepath.Join(rootEnv, filepath.FromSlash(spec.Checkout))
	if info, statErr := os.Stat(root); statErr != nil || !info.IsDir() {
		fail("%s checkout not present at %s: %v", group, root, statErr)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		fail("%s checkout has no go.mod at %s: %v", group, root, err)
	}
	if hasher == nil {
		tb.Fatalf("triage fixture %s: no content hasher supplied", group)
	}
	hash, err := hasher(root)
	if err != nil {
		fail("%s content hash: %v", group, err)
	}
	if hash != spec.ContentSHA256 {
		fail("%s checkout drifted: content hash %s, want pinned %s at %s", group, hash, spec.ContentSHA256, root)
	}
	if commit, gitErr := gitHEAD(root); gitErr == nil {
		if commit != spec.CommitSHA {
			fail("%s git HEAD = %s, want pinned commit %s", group, commit, spec.CommitSHA)
		}
	} else {
		tb.Logf("triage fixture %s: no git metadata; commit %s pinned by content hash %s", group, spec.CommitSHA, spec.ContentSHA256)
	}

	advisoryPath := ""
	if spec.Advisory != "" {
		advisoryPath = filepath.Join(cfg.dir, filepath.FromSlash(spec.Advisory))
		if err := verifyFileSHA256(advisoryPath, spec.AdvisorySHA); err != nil {
			fail("%s captured advisory: %v", group, err)
		}
	}
	supplementalAdvisoryPath := ""
	if spec.SupplementalAdvisory != "" {
		supplementalAdvisoryPath = filepath.Join(cfg.dir, filepath.FromSlash(spec.SupplementalAdvisory))
		if err := verifyFileSHA256(supplementalAdvisoryPath, spec.SupplementalAdvisorySHA); err != nil {
			fail("%s supplemental advisory: %v", group, err)
		}
	} else if spec.SupplementalAdvisorySHA != "" {
		fail("%s has a supplemental advisory digest without a path", group)
	}
	recipePath := ""
	if spec.Recipe != "" {
		recipePath = filepath.Join(root, filepath.FromSlash(spec.Recipe))
		if err := verifyFileSHA256(recipePath, spec.RecipeSHA); err != nil {
			fail("%s recipe: %v", group, err)
		}
	}

	tc := verifyToolchain(tb, cfg, fail)
	fixture := Fixture{
		Name:                     group,
		Repository:               spec.Repository,
		Root:                     root,
		CommitSHA:                spec.CommitSHA,
		ContentSHA256:            spec.ContentSHA256,
		FindingID:                spec.FindingID,
		CVEID:                    spec.CVEID,
		AdvisoryPath:             advisoryPath,
		AdvisorySHA:              spec.AdvisorySHA,
		SupplementalAdvisoryPath: supplementalAdvisoryPath,
		SupplementalAdvisorySHA:  spec.SupplementalAdvisorySHA,
		RecipePath:               recipePath,
		RecipeSHA:                spec.RecipeSHA,
		Toolchain:                tc.Version,
	}
	tb.Logf("triage fixture %s: root=%s commit=%s content=%s go=%s", group, root, spec.CommitSHA, spec.ContentSHA256, tc.Version)
	return fixture
}

func verifyToolchain(tb TB, cfg *Config, fail func(string, ...any)) toolchain.Toolchain {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tc, notes := toolchain.Resolve(ctx, "")
	if tc.Version == "" || tc.Mismatch {
		fail("Go toolchain unavailable: version=%q mismatch=%t notes=%v", tc.Version, tc.Mismatch, notes)
	}
	if version.Compare("go"+tc.Version, "go"+cfg.MinimumGo) < 0 {
		fail("Go toolchain %s is older than the fixture minimum %s", tc.Version, cfg.MinimumGo)
	}
	if cfg.CacheEnv != "" {
		want := os.Getenv(cfg.CacheEnv)
		if want == "" {
			fail("%s is not set; run the integration lane through tools/triage-test-lanes", cfg.CacheEnv)
		}
		got, err := goEnv(ctx, tc, "GOMODCACHE")
		if err != nil {
			fail("read GOMODCACHE: %v", err)
		}
		if got != want {
			fail("GOMODCACHE = %s, fixture cache pin = %s", got, want)
		}
	}
	return tc
}

func gitHEAD(root string) (string, error) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func verifyFileSHA256(path, want string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return fmt.Errorf("%s sha256 = %s, want %s", path, got, want)
	}
	return nil
}

func goEnv(ctx context.Context, tc toolchain.Toolchain, key string) (string, error) {
	bin := tc.GoBin
	if bin == "" {
		bin = "go"
	}
	cmd := exec.CommandContext(ctx, bin, "env", key)
	cmd.Env = tc.EnvFor(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
