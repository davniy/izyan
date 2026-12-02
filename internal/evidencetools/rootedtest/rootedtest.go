// Package rootedtest provisions a test-only rooted measurement authority and
// worker. It is not production code: only tests import it, and the key it
// generates is deterministic test material, never an operational identity.
//
// The worker configuration still binds the exact canonical request, checkout,
// module-store and toolchain pins supplied by the caller. This package only
// removes the repeated test boilerplate around the Ed25519 signer and the
// fixture-scale live limits.
package rootedtest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

const (
	// Epoch is the default test-only trust epoch.
	Epoch = "rooted-test-epoch.v1"
	// KeyID is the default test-only signing key identity.
	KeyID = "rooted-test-key.v1"
	// CensusEpoch is the separate test-only census-facts trust epoch.
	CensusEpoch = "rooted-test-census-epoch.v1"
	// CensusKeyID is the separate test-only census-facts signing identity.
	CensusKeyID = "rooted-test-census-key.v1"
)

// TB is the subset of testing.TB this package uses.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	TempDir() string
}

// Authority is one deterministic test signing identity and its independently
// constructed trust policy.
type Authority struct {
	Epoch     string
	KeyID     string
	Private   ed25519.PrivateKey
	PublicHex string
}

// NewAuthority returns a deterministic Ed25519 authority for the default test
// epoch and key id. The seed is derived from the identity labels, so repeated
// runs sign the same bytes without embedding a private key fixture.
func NewAuthority() Authority {
	return NewAuthorityFor(Epoch, KeyID)
}

// NewAuthorityFor returns a deterministic Ed25519 authority for an explicit
// epoch and key id.
func NewAuthorityFor(epoch, keyID string) Authority {
	seed := sha256.Sum256([]byte("izyan-rootedtest-authority.v1\x00" + epoch + "\x00" + keyID))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	return Authority{
		Epoch: epoch, KeyID: keyID,
		Private:   private,
		PublicHex: hex.EncodeToString(public),
	}
}

// NewCensusAuthority returns a deterministic Ed25519 authority for the
// separate census-facts key under the build epoch. The wire requires the
// census statement epoch to equal the pass-one build epoch; only the key and
// statement scope are separate.
func NewCensusAuthority() Authority {
	return NewAuthorityFor(Epoch, CensusKeyID)
}

// Policy returns the trust policy that authorizes this authority for build
// statements. It accepts the pass-two census proof rule so the same policy can
// be handed to the staged acquisition path without a second configuration.
func (a Authority) Policy() rootedproof.TrustPolicy {
	return rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{{
			Epoch:         a.Epoch,
			KeyID:         a.KeyID,
			PublicKey:     a.PublicHex,
			StatementKind: rootedproof.StatementKindBuild,
			Normalization: rootedproof.SelectionSemantics,
		}},
		ProofRules: []string{rootedproof.CensusRules},
	}
}

// PolicyWithCensus extends the build policy with the independently held
// census-facts authority. A proof-rule entry alone does not authorize a
// signer, so census tests use this explicit second epoch.
func (a Authority) PolicyWithCensus(census Authority) rootedproof.TrustPolicy {
	policy := a.Policy()
	policy.Epochs = append(policy.Epochs, rootedproof.TrustEpoch{
		Epoch:         census.Epoch,
		KeyID:         census.KeyID,
		PublicKey:     census.PublicHex,
		StatementKind: rootedproof.StatementKindCensus,
		Normalization: rootedproof.FactsNormalization,
	})
	sort.Slice(policy.Epochs, func(i, j int) bool {
		left, right := policy.Epochs[i], policy.Epochs[j]
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		if left.KeyID != right.KeyID {
			return left.KeyID < right.KeyID
		}
		if left.StatementKind != right.StatementKind {
			return left.StatementKind < right.StatementKind
		}
		if left.Normalization != right.Normalization {
			return left.Normalization < right.Normalization
		}
		return left.PublicKey < right.PublicKey
	})
	return policy
}

// FixtureLimits returns the default worker limits raised to the installed
// ceilings that real fixture module stores need. A pinned checkout's module
// store legitimately contains multi-megabyte archives and extracted trees, so
// the synthetic defaults are not a usable provisioning configuration.
func FixtureLimits() evidencetools.RootedWorkerLimits {
	limits := evidencetools.DefaultRootedWorkerLimits()
	limits.MaxInputManifestEntries = 200000
	limits.MaxInputManifestFileBytes = 64 << 20
	limits.MaxInputManifestTotalBytes = 4 << 30
	limits.MaxInputManifestOutputBytes = 64 << 20
	limits.MaxModuleArchiveBytes = 64 << 20
	limits.MaxInflatedModuleBytes = 512 << 20
	limits.MaxSelectedTotalBytes = 512 << 20
	return limits
}

// WorkerConfig is the exact private identity of the test worker. The caller
// supplies independently provisioned pins; this package does not discover or
// substitute an ambient toolchain, cache or checkout.
type WorkerConfig struct {
	Request     []byte
	Checkout    evidencetools.RootedInputPin
	ModuleStore evidencetools.RootedInputPin
	Toolchain   evidencetools.RootedToolchainPin
	// ScratchRoot is an optional absolute private scratch directory. An empty
	// value creates a temporary directory owned by the test.
	ScratchRoot string
	// GoBinary optionally overrides the go command inside Toolchain.Root.
	GoBinary string
	// Limits optionally overrides FixtureLimits.
	Limits evidencetools.RootedWorkerLimits
	// CensusObservation, CensusCallID, CensusCaseDigest and
	// CensusBatchDigest are the independently provisioned pass-two frame.
	// All four must be set together for a census-capable worker.
	CensusObservation *rootedproof.ObservationIdentity
	CensusCallID      string
	CensusCaseDigest  string
	CensusBatchDigest string
	CensusScopeDigest string
	// CensusAuthority optionally provisions the separate census-facts signer.
	// When nil the census statement would use the build key, which a census
	// policy must explicitly authorize.
	CensusAuthority *Authority
	// LiveCensusBytes optionally enables the private live census answer path.
	// Zero keeps the portable ceiling; a nonzero value must be above the
	// portable ceiling and no greater than rootedproof.RootedCensusLiveBytes.
	LiveCensusBytes int64
}

// NewWorker builds one test worker and its in-process measurement client. The
// worker still refuses a request that is not the exact prepared attempt and
// re-verifies every input pin before running Go.
func NewWorker(tb TB, authority Authority, cfg WorkerConfig) (*evidencetools.RootedBuildWorker, evidencetools.RootedMeasurementClient) {
	tb.Helper()
	request, err := rootedproof.DecodeBuildRequest(cfg.Request)
	if err != nil {
		tb.Fatalf("rootedtest: decode prepared request: %v", err)
	}
	if request.PolicyEpoch != authority.Epoch {
		tb.Fatalf("rootedtest: request policy epoch %q does not match the test authority epoch %q",
			request.PolicyEpoch, authority.Epoch)
	}
	scratch := cfg.ScratchRoot
	if scratch == "" {
		scratch = tb.TempDir()
	}
	if info, statErr := os.Stat(scratch); statErr != nil || !info.IsDir() {
		tb.Fatalf("rootedtest: scratch root %q is not a directory", scratch)
	}
	if abs, absErr := filepath.Abs(scratch); absErr == nil {
		scratch = abs
	}
	limits := cfg.Limits
	if limits == (evidencetools.RootedWorkerLimits{}) {
		limits = FixtureLimits()
	}
	censusKeyID := ""
	var censusPrivate ed25519.PrivateKey
	if cfg.CensusAuthority != nil {
		censusKeyID = cfg.CensusAuthority.KeyID
		censusPrivate = cfg.CensusAuthority.Private
	}
	worker, err := evidencetools.NewRootedBuildWorker(evidencetools.RootedBuildWorkerConfig{
		Attempt:           request.Observation.Attempt,
		ExpectedRequest:   append([]byte(nil), cfg.Request...),
		Checkout:          cfg.Checkout,
		ModuleStore:       cfg.ModuleStore,
		Toolchain:         cfg.Toolchain,
		ScratchRoot:       scratch,
		GoBinary:          cfg.GoBinary,
		TrustEpoch:        authority.Epoch,
		KeyID:             authority.KeyID,
		PrivateKey:        authority.Private,
		Limits:            limits,
		CensusObservation: cfg.CensusObservation,
		CensusCallID:      cfg.CensusCallID,
		CensusCaseDigest:  cfg.CensusCaseDigest,
		CensusBatchDigest: cfg.CensusBatchDigest,
		CensusScopeDigest: cfg.CensusScopeDigest,
		CensusKeyID:       censusKeyID,
		CensusPrivateKey:  censusPrivate,
		LiveCensusBytes:   cfg.LiveCensusBytes,
	})
	if err != nil {
		tb.Fatalf("rootedtest: configure worker: %v", err)
	}
	return worker, evidencetools.NewRootedInProcessClient(worker)
}
