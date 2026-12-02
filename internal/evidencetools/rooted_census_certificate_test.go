package evidencetools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedCensusTestCheckout(t *testing.T) rootedTestEnv {
	t.Helper()
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "main.go", `package main

import "`+rootedFixtureModule+`/launcher"

var enabled = false

// Run is the exported library root exercised by the census fixture.
func Run() {
	if enabled {
		launcher.Start()
	}
}
`)
	rootedTestWriteFile(t, checkout, "launcher/launcher.go", `package launcher

func Start() {}
`)
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	return rootedTestEnv{
		checkout: checkout, moduleStore: t.TempDir(),
		toolchain: toolchainRoot, toolchainVer: toolchainVer,
		limit: DefaultRootedWorkerLimits(),
	}
}

func rootedCensusTestRequest(t *testing.T, env rootedTestEnv) (rootedproof.BuildRequest, []byte) {
	t.Helper()
	request, _ := rootedTestRequest(t, env, rootedTestRequestOptions{tags: []string{}})
	request.Variant = rootedproof.VariantLauncher
	request.Operation = nil
	request.Launcher = &rootedproof.LauncherBuildPins{
		AuthorityDigest: rootedTestDigest("launcher-authority"),
		CatalogueDigest: rootedCensusCatalogueDigest(t, rootedFixtureModule+"/launcher", "Start"),
	}
	raw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatalf("encode census build request: %v", err)
	}
	decoded, err := rootedproof.DecodeBuildRequest(raw)
	if err != nil {
		t.Fatalf("census build request is not valid: %v", err)
	}
	return decoded, raw
}

func rootedCensusCatalogueDigest(t *testing.T, packagePath, member string) string {
	t.Helper()
	digest, err := rootedproof.LauncherCatalogueDigest([]rootedproof.LauncherCatalogueRow{
		{Package: packagePath, Member: member},
	})
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func rootedCensusTestLauncher(request rootedproof.BuildRequest) rootedproof.LauncherCensusInputs {
	return rootedproof.LauncherCensusInputs{
		AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
		Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: rootedFixtureModule + "/launcher", Member: "Start"}},
		AuthorizedBranches: []rootedproof.BranchKey{},
		Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
	}
}

func rootedCensusTestScopeDigest(t *testing.T, request rootedproof.BuildRequest,
	observation rootedproof.ObservationIdentity, caseDigest string,
	batch rootedproof.CensusBatch, launcher rootedproof.LauncherCensusInputs,
) string {
	t.Helper()
	probe := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     rootedTestDigest("scope-build"),
		PassOneObservation:     observation,
		PassOneEnvelopeDigest:  rootedTestDigest("scope-envelope"),
		PassOneStatementDigest: rootedTestDigest("scope-statement"),
		Batch:                  batch, Launcher: &launcher,
	}
	digest, err := rootedproof.CensusScopeDigest(probe)
	if err != nil {
		t.Fatalf("scope digest: %v", err)
	}
	return digest
}

func TestRootedCensusWorker(t *testing.T) {
	env := rootedCensusTestCheckout(t)
	request, requestRaw := rootedCensusTestRequest(t, env)
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-test",
	}
	batch := rootedproof.CensusBatch{
		ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{},
		AffectedIndices: []int{},
	}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-case")
	launcher := rootedCensusTestLauncher(request)
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	censusKeyID := "rooted-census-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runner := &rootedTestRunner{}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.Runner = runner
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatalf("worker: %v", err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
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
		return left.Normalization < right.Normalization
	})
	ctx := context.Background()
	buildEnvelope, err := worker.MeasureRootedBuild(ctx, requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatalf("verify pass one: %v", err)
	}
	if verifiedBuild.Outcome() != rootedproof.BuildComplete {
		attestation, _ := rootedproof.DecodeBuildAttestation(buildEnvelope)
		t.Fatalf("pass one outcome = %s", attestation.Statement.Outcome)
	}
	if runner.calls != 2 {
		t.Fatalf("pass one ran %d go list commands, want 2", runner.calls)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch,
		Launcher:               &launcher,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatalf("encode census request: %v", err)
	}
	call := rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID}
	dispatchCalls := 0
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := AcquireRootedCensusEvidencePreparedWithDispatch(cancelledCtx,
		NewRootedInProcessCensusClient(worker), request, censusRequest, censusRaw,
		verifiedBuild, call, policy, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes, func() error { dispatchCalls++; return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled dispatch error = %v, want context.Canceled", err)
	}
	if dispatchCalls != 0 || runner.calls != 2 {
		t.Fatalf("cancelled dispatch ran callback %d times and worker %d times", dispatchCalls, runner.calls)
	}
	preparedCtx, cancelPrepared := context.WithCancel(ctx)
	rootedCensusPreparedHook = cancelPrepared
	defer func() { rootedCensusPreparedHook = nil }()
	if _, err := AcquireRootedCensusEvidencePreparedWithDispatch(preparedCtx,
		NewRootedInProcessCensusClient(worker), request, censusRequest, censusRaw,
		verifiedBuild, call, policy, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes, func() error { dispatchCalls++; return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("post-preparation cancellation error = %v, want context.Canceled", err)
	}
	if dispatchCalls != 0 || runner.calls != 2 {
		t.Fatalf("post-preparation cancellation ran callback %d times and worker %d times",
			dispatchCalls, runner.calls)
	}
	rootedCensusPreparedHook = nil
	refuse := errors.New("dispatch refused")
	if _, err := AcquireRootedCensusEvidencePreparedWithDispatch(ctx,
		NewRootedInProcessCensusClient(worker), request, censusRequest, censusRaw,
		verifiedBuild, call, policy, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes, func() error { dispatchCalls++; return refuse }); !errors.Is(err, refuse) {
		t.Fatalf("refused dispatch error = %v, want the hook error", err)
	}
	if dispatchCalls != 1 || runner.calls != 2 {
		t.Fatalf("refused dispatch ran callback %d times and worker %d times", dispatchCalls, runner.calls)
	}
	dispatchCalls = 0
	evidence, err := AcquireRootedCensusEvidencePreparedWithDispatch(ctx,
		NewRootedInProcessCensusClient(worker), request, censusRequest, censusRaw,
		verifiedBuild, call, policy, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes, func() error { dispatchCalls++; return nil })
	if err != nil {
		t.Fatalf("pass two: %v", err)
	}
	if dispatchCalls != 1 {
		t.Fatalf("successful dispatch ran callback %d times, want 1", dispatchCalls)
	}
	certBytes := evidence.Envelope
	if runner.calls != 2 {
		t.Fatalf("pass two ran %d go list commands, want 0 extra", runner.calls)
	}
	for _, canary := range []string{"var enabled", "launcher.Start", "package main", env.checkout} {
		if bytes.Contains(certBytes, []byte(canary)) {
			t.Fatalf("census certificate leaked source canary %q", canary)
		}
	}
	if evidence.Result.Status != rootedproof.CensusAllDisabled || !evidence.Result.Coverage.Closed || len(evidence.Result.Sites) != 1 {
		t.Fatalf("result = %+v residuals=%+v", evidence.Result, evidence.Result.Residuals)
	}
	rederived, err := RederiveRootedCensusEvidence(ctx, request, buildEnvelope,
		evidence.CanonicalRequest, evidence.Envelope, call, policy, rootedproof.CensusRuleOptions{})
	if err != nil {
		t.Fatalf("rederive census: %v", err)
	}
	if rederived.Result.Status != evidence.Result.Status ||
		!reflect.DeepEqual(rederived.Result.Coverage, evidence.Result.Coverage) ||
		!reflect.DeepEqual(rederived.Result.Sites, evidence.Result.Sites) ||
		!reflect.DeepEqual(rederived.Result.Subjects, evidence.Result.Subjects) ||
		!reflect.DeepEqual(rederived.Result.Residuals, evidence.Result.Residuals) {
		t.Fatalf("rederived result = %+v, live = %+v", rederived.Result, evidence.Result)
	}
	if _, err := worker.MeasureRootedCensus(ctx, censusRaw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusUnavailable) {
		t.Fatalf("second pass two error = %v, want ErrRootedCensusUnavailable", err)
	}
}

func TestRootedCensusWorkerRefusals(t *testing.T) {
	env := rootedCensusTestCheckout(t)
	request, requestRaw := rootedCensusTestRequest(t, env)
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-test",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = rootedTestDigest("census-case")
	launcher := rootedCensusTestLauncher(request)
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = rootedCensusTestScopeDigest(t, request, observation, cfg.CensusCaseDigest, batch, launcher)
	rootedTestCensusSigner(t, &cfg)
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reused := cfg
	reused.CensusKeyID = "build-key-alias"
	reused.CensusPrivateKey = cfg.PrivateKey
	if _, err := NewRootedBuildWorker(reused); err == nil {
		t.Fatal("worker accepted the build key as the census key")
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: cfg.CensusCaseDigest,
		BuildRequestDigest: rootedTestDigest("foreign-build"),
		PassOneObservation: observation, PassOneEnvelopeDigest: rootedTestDigest("envelope"),
		PassOneStatementDigest: rootedTestDigest("statement"), Batch: batch,
		Launcher: &launcher,
	}
	raw, _ := rootedproof.EncodeCensusCanonical(censusRequest)
	if _, err := worker.MeasureRootedCensus(context.Background(), raw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusUnavailable) {
		t.Fatalf("no-selection error = %v, want ErrRootedCensusUnavailable", err)
	}
	// A build-only worker must refuse the same call without a census identity.
	buildOnly := rootedTestWorkerConfig(t, env, requestRaw)
	buildOnlyWorker, err := NewRootedBuildWorker(buildOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildOnlyWorker.MeasureRootedCensus(context.Background(), raw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusUnavailable) {
		t.Fatalf("build-only error = %v, want ErrRootedCensusUnavailable", err)
	}
}

func TestRootedCensusWorkerSocket(t *testing.T) {
	env := rootedCensusTestCheckout(t)
	request, requestRaw := rootedCensusTestRequest(t, env)
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-socket",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-case")
	launcher := rootedCensusTestLauncher(request)
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	censusKeyID := "rooted-census-socket-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
	sort.Slice(policy.Epochs, func(i, j int) bool {
		left, right := policy.Epochs[i], policy.Epochs[j]
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.KeyID < right.KeyID
	})
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch,
		Launcher: &rootedproof.LauncherCensusInputs{
			AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
			Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: rootedFixtureModule + "/launcher", Member: "Start"}},
			AuthorizedBranches: []rootedproof.BranchKey{},
			Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
		},
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(t.TempDir(), "worker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeRootedMeasurement(ctx, listener, worker) }()
	defer listener.Close()
	client := RootedSocketClient{SocketPath: socketPath, Timeout: 30 * time.Second, MaxRequestBytes: rootedproof.MaxCensusWireBytes}
	certBytes, err := client.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes)
	if err != nil {
		t.Fatalf("socket census: %v", err)
	}
	if _, err := rootedproof.VerifyCensusFacts(censusRequest,
		rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID},
		verifiedBuild, policy, certBytes); err != nil {
		t.Fatalf("verify socket census: %v", err)
	}
	if _, err := client.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusUnavailable) {
		t.Fatalf("socket replay error = %v, want ErrRootedCensusUnavailable", err)
	}
}

func TestRootedCensusWorkerMutation(t *testing.T) {
	env := rootedCensusTestCheckout(t)
	request, requestRaw := rootedCensusTestRequest(t, env)
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-mutation",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = rootedTestDigest("census-case")
	launcher := rootedCensusTestLauncher(request)
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = rootedCensusTestScopeDigest(t, request, observation, cfg.CensusCaseDigest, batch, launcher)
	rootedTestCensusSigner(t, &cfg)
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{{
			Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
			PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
			StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
		}},
		ProofRules: []string{rootedproof.CensusRules},
	}, buildEnvelope)
	if err != nil {
		t.Fatalf("verify pass one: %v", err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: cfg.CensusCaseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch,
		Launcher: &rootedproof.LauncherCensusInputs{
			AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
			Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: rootedFixtureModule + "/launcher", Member: "Start"}},
			AuthorizedBranches: []rootedproof.BranchKey{},
			Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
		},
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the pinned checkout after pass one must not be re-signed as a
	// new fact inventory. The retained row digest refuses the drift.
	if err := os.WriteFile(filepath.Join(env.checkout, "main.go"), []byte(`package main

import "`+rootedFixtureModule+`/launcher"

func Run() {
	launcher.Start()
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusRefused) {
		t.Fatalf("mutated checkout error = %v, want ErrRootedCensusRefused", err)
	}
}

func rootedCensusOperationTestCheckout(t *testing.T) rootedTestEnv {
	t.Helper()
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "main.go", `package main

import "`+rootedFixtureModule+`/operation"

// Run is the exported library root for the operation census.
func Run() {
	var d operation.Dangerer
	d.Danger()
}
`)
	rootedTestWriteFile(t, checkout, "operation/operation.go", `package operation

type Dangerer struct{}

func (Dangerer) Danger() {}
`)
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	return rootedTestEnv{
		checkout: checkout, moduleStore: t.TempDir(),
		toolchain: toolchainRoot, toolchainVer: toolchainVer,
		limit: DefaultRootedWorkerLimits(),
	}
}

func TestRootedCensusWorkerOperation(t *testing.T) {
	env := rootedCensusOperationTestCheckout(t)
	request, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{tags: []string{}})
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-operation",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-operation-case")
	operationInputs := &rootedproof.OperationCensusInputs{
		RequirementHashes: []string{},
		Selectors: []rootedproof.OperationSelector{
			{Package: rootedFixtureModule + "/operation", Receiver: "Dangerer", Member: "Danger"},
		},
	}
	probe := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantOperation,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     rootedTestDigest("scope-build"),
		PassOneObservation:     observation,
		PassOneEnvelopeDigest:  rootedTestDigest("scope-envelope"),
		PassOneStatementDigest: rootedTestDigest("scope-statement"),
		Batch:                  batch, Operation: operationInputs,
	}
	scopeDigest, err := rootedproof.CensusScopeDigest(probe)
	if err != nil {
		t.Fatal(err)
	}
	censusKeyID := "rooted-census-operation-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
	sort.Slice(policy.Epochs, func(i, j int) bool {
		left, right := policy.Epochs[i], policy.Epochs[j]
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.KeyID < right.KeyID
	})
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantOperation,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch, Operation: operationInputs,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	certBytes, err := worker.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes)
	if err != nil {
		t.Fatalf("pass two: %v", err)
	}
	verifiedFacts, err := rootedproof.VerifyCensusFacts(censusRequest,
		rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID},
		verifiedBuild, policy, certBytes)
	if err != nil {
		t.Fatalf("verify census: %v", err)
	}
	result, err := rootedproof.CheckCensus(context.Background(), request, censusRequest, verifiedFacts)
	if err != nil {
		t.Fatalf("check census: %v", err)
	}
	if result.Status != rootedproof.CensusMayInvoke {
		t.Fatalf("result = %+v residuals=%+v", result, result.Residuals)
	}
}

func rootedCensusModuleCheckout(t *testing.T) (rootedTestEnv, rootedproof.Replacement, []rootedproof.LookupKey) {
	t.Helper()
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", `module `+rootedFixtureModule+`

go 1.25.0

require example.com/rootedlocal v0.0.0

replace example.com/rootedlocal => ./local
`)
	rootedTestWriteFile(t, checkout, "main.go", `package main

import "example.com/rootedlocal"

var enabled = false

// Run is the exported library root for the module-owned launcher census.
func Run() {
	if enabled {
		local.Start()
	}
}
`)
	rootedTestWriteFile(t, checkout, "local/go.mod", "module example.com/rootedlocal\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "local/local.go", `package local

// Start is the reviewed launcher target.
func Start() {}
`)
	replacement := rootedproof.Replacement{
		DeclaredPath: "example.com/rootedlocal", DeclaredVersion: "v0.0.0",
		EffectivePath:  "example.com/rootedlocal",
		LocalDirectory: "local", LocalTreeDigest: rootedTestTreeDigest(t, filepath.Join(checkout, "local")),
	}
	extra := []rootedproof.LookupKey{
		{Kind: rootedproof.LookupPackage, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupRootedOwnerDeclared, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupRootedOwnerEffective, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupSelectedFile, Package: "example.com/rootedlocal", Key: "local.go"},
		{Kind: rootedproof.LookupSelectedModule, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupSelectedModulePath, Key: "example.com/rootedlocal"},
	}
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	return rootedTestEnv{
		checkout: checkout, moduleStore: t.TempDir(),
		toolchain: toolchainRoot, toolchainVer: toolchainVer,
		limit: DefaultRootedWorkerLimits(),
	}, replacement, extra
}

func TestRootedCensusWorkerModuleSource(t *testing.T) {
	env, replacement, extra := rootedCensusModuleCheckout(t)
	request, _ := rootedTestRequest(t, env, rootedTestRequestOptions{
		tags: []string{}, replacements: []rootedproof.Replacement{replacement}, extraLookups: extra,
	})
	request.Variant = rootedproof.VariantLauncher
	request.Operation = nil
	request.Launcher = &rootedproof.LauncherBuildPins{
		AuthorityDigest: rootedTestDigest("module-launcher-authority"),
		CatalogueDigest: rootedCensusCatalogueDigest(t, "example.com/rootedlocal", "Start"),
	}
	requestRaw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatal(err)
	}
	request, err = rootedproof.DecodeBuildRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-module",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-module-case")
	launcher := rootedproof.LauncherCensusInputs{
		AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
		Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: "example.com/rootedlocal", Member: "Start"}},
		AuthorizedBranches: []rootedproof.BranchKey{},
		Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
	}
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	censusKeyID := "rooted-census-module-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
	sort.Slice(policy.Epochs, func(i, j int) bool {
		left, right := policy.Epochs[i], policy.Epochs[j]
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.KeyID < right.KeyID
	})
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch, Launcher: &launcher,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	certBytes, err := worker.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes)
	if err != nil {
		t.Fatalf("pass two: %v", err)
	}
	verifiedFacts, err := rootedproof.VerifyCensusFacts(censusRequest,
		rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID},
		verifiedBuild, policy, certBytes)
	if err != nil {
		t.Fatalf("verify census: %v", err)
	}
	result, err := rootedproof.CheckCensus(context.Background(), request, censusRequest, verifiedFacts)
	if err != nil {
		t.Fatalf("check census: %v", err)
	}
	if result.Status != rootedproof.CensusAllDisabled || !result.Coverage.Closed {
		t.Fatalf("result = %+v residuals=%+v", result, result.Residuals)
	}
}

func rootedCensusFuncSpan(t *testing.T, path, body, name string) (rootedproof.SelectedFileBinding, rootedproof.ByteSpan) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, []byte(body), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		sum := sha256.Sum256([]byte(body))
		return rootedproof.SelectedFileBinding{Path: path, Digest: hex.EncodeToString(sum[:])},
			rootedproof.ByteSpan{
				Start: fset.PositionFor(fn.Pos(), false).Offset,
				End:   fset.PositionFor(fn.End(), false).Offset,
			}
	}
	t.Fatalf("function %s not found in %s", name, path)
	return rootedproof.SelectedFileBinding{}, rootedproof.ByteSpan{}
}

func TestRootedCensusWorkerSummary(t *testing.T) {
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	mainBody := `package main

import (
	"` + rootedFixtureModule + `/framework"
	"` + rootedFixtureModule + `/launcher"
)

// Run is the exported library root; its framework call is summarized.
func Run() {
	framework.Run()
}

func launch() {
	launcher.Start()
}
`
	frameworkBody := `package framework

// Run is an installed exact-code summary boundary.
func Run() {}
`
	launcherBody := `package launcher

func Start() {}
`
	rootedTestWriteFile(t, checkout, "main.go", mainBody)
	rootedTestWriteFile(t, checkout, "framework/framework.go", frameworkBody)
	rootedTestWriteFile(t, checkout, "launcher/launcher.go", launcherBody)
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	env := rootedTestEnv{
		checkout: checkout, moduleStore: t.TempDir(),
		toolchain: toolchainRoot, toolchainVer: toolchainVer,
		limit: DefaultRootedWorkerLimits(),
	}
	request, _ := rootedTestRequest(t, env, rootedTestRequestOptions{tags: []string{}})
	request.Variant = rootedproof.VariantLauncher
	request.Operation = nil
	request.Launcher = &rootedproof.LauncherBuildPins{
		AuthorityDigest: rootedTestDigest("summary-launcher-authority"),
		CatalogueDigest: rootedCensusCatalogueDigest(t, rootedFixtureModule+"/launcher", "Start"),
	}
	requestRaw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatal(err)
	}
	request, err = rootedproof.DecodeBuildRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	buildRequestDigest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	frameworkFile, frameworkSpan := rootedCensusFuncSpan(t, "framework/framework.go", frameworkBody, "Run")
	mainFile, launchSpan := rootedCensusFuncSpan(t, "main.go", mainBody, "launch")
	launchUnit := rootedproof.UnitID{
		Kind: rootedproof.UnitFunction, Package: rootedFixtureModule, Owner: rootedFixtureModule,
		File: mainFile, Declaration: rootedproof.DeclarationRef{Symbol: "launch", Span: launchSpan},
		CallKind: rootedproof.CallKindNone,
	}
	frameworkUnit := rootedproof.UnitID{
		Kind: rootedproof.UnitFunction, Package: rootedFixtureModule + "/framework", Owner: rootedFixtureModule,
		File: frameworkFile, Declaration: rootedproof.DeclarationRef{Symbol: "Run", Span: frameworkSpan},
		CallKind: rootedproof.CallKindNone,
	}
	frameworkCommitment, err := rootedproof.CommitUnitEvents(frameworkUnit, []rootedproof.EventRow{{
		Kind: rootedproof.EventUnsupportedTransfer,
		Unsupported: &rootedproof.UnsupportedEvent{
			Reason: rootedproof.UnsupportedUnknownGuard,
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	descriptor := rootedproof.CensusSummaryDescriptor{
		Digest: rootedTestDigest("summary-descriptor"), BuildRequestDigest: buildRequestDigest,
		Code: rootedproof.SelectedCodeRef{
			File: frameworkFile, Span: frameworkSpan, Symbol: "Run",
		},
		Events: frameworkCommitment.Events,
		Effects: rootedproof.SummaryEffects{
			Callbacks: []rootedproof.UnitID{}, Returns: []rootedproof.ValueRef{},
			Writes: []rootedproof.WriteRef{}, Escapes: []rootedproof.ValueRef{},
			SubjectEntries: []rootedproof.UnitID{launchUnit},
		},
	}
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-summary",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-summary-case")
	launcher := rootedproof.LauncherCensusInputs{
		AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
		Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: rootedFixtureModule + "/launcher", Member: "Start"}},
		AuthorizedBranches: []rootedproof.BranchKey{},
		Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
	}
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	censusKeyID := "rooted-census-summary-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	cfg.CensusSummaries = []rootedproof.CensusSummaryDescriptor{descriptor}
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
	sort.Slice(policy.Epochs, func(i, j int) bool {
		left, right := policy.Epochs[i], policy.Epochs[j]
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.KeyID < right.KeyID
	})
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch, Launcher: &launcher,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	certBytes, err := worker.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes)
	if err != nil {
		t.Fatalf("pass two: %v", err)
	}
	verifiedFacts, err := rootedproof.VerifyCensusFacts(censusRequest,
		rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID},
		verifiedBuild, policy, certBytes)
	if err != nil {
		t.Fatalf("verify census: %v", err)
	}
	without, err := rootedproof.CheckCensus(context.Background(), request, censusRequest, verifiedFacts)
	if err != nil {
		t.Fatal(err)
	}
	if without.Status != rootedproof.CensusOpen {
		t.Fatalf("summary without installed descriptor = %+v", without)
	}
	with, err := rootedproof.CheckCensusWithOptions(context.Background(), request, censusRequest, verifiedFacts,
		rootedproof.CensusRuleOptions{Summaries: map[string]rootedproof.CensusSummaryDescriptor{descriptor.Digest: descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	if with.Status != rootedproof.CensusEnabledRoute {
		t.Fatalf("installed summary = %+v residuals=%+v", with, with.Residuals)
	}
}

func TestRootedCensusWorkerModuleMutation(t *testing.T) {
	env, replacement, extra := rootedCensusModuleCheckout(t)
	request, _ := rootedTestRequest(t, env, rootedTestRequestOptions{
		tags: []string{}, replacements: []rootedproof.Replacement{replacement}, extraLookups: extra,
	})
	request.Variant = rootedproof.VariantLauncher
	request.Operation = nil
	request.Launcher = &rootedproof.LauncherBuildPins{
		AuthorityDigest: rootedTestDigest("module-mutation-authority"),
		CatalogueDigest: rootedCensusCatalogueDigest(t, "example.com/rootedlocal", "Start"),
	}
	requestRaw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatal(err)
	}
	request, err = rootedproof.DecodeBuildRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-module-mutation",
	}
	batch := rootedproof.CensusBatch{ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{}, AffectedIndices: []int{}}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-module-mutation-case")
	launcher := rootedproof.LauncherCensusInputs{
		AuthorityDigest: request.Launcher.AuthorityDigest, CatalogueDigest: request.Launcher.CatalogueDigest,
		Catalogue:          []rootedproof.LauncherCatalogueRow{{Package: "example.com/rootedlocal", Member: "Start"}},
		AuthorizedBranches: []rootedproof.BranchKey{},
		Configuration:      rootedproof.LauncherConfiguration{Mode: request.Configuration.Mode, Digest: request.Configuration.Digest},
	}
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	buildEnvelope, err := worker.MeasureRootedBuild(context.Background(), requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{{
			Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
			PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
			StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
		}},
		ProofRules: []string{rootedproof.CensusRules},
	}, buildEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch, Launcher: &launcher,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.checkout, "local/local.go"), []byte(`package local

func Start() { panic("mutated") }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.MeasureRootedCensus(context.Background(), censusRaw, rootedproof.MaxCensusWireBytes); !errors.Is(err, ErrRootedCensusRefused) {
		t.Fatalf("mutated module source error = %v, want ErrRootedCensusRefused", err)
	}
}

func rootedTestCensusSigner(t *testing.T, cfg *RootedBuildWorkerConfig) {
	t.Helper()
	if cfg.CensusKeyID != "" {
		return
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CensusKeyID = "rooted-test-census-key"
	cfg.CensusPrivateKey = key
}

// TestRootedCensusLiveAllowance pins the worker's explicit live gate: the
// portable ceiling never becomes live by accident, and a live allowance needs
// a provisioned live ceiling that it fits.
func TestRootedCensusLiveAllowance(t *testing.T) {
	live := RootedBuildWorkerConfig{LiveCensusBytes: rootedproof.RootedCensusLiveBytes}
	portable, err := rootedCensusLiveAllowance(live, rootedproof.MaxCensusWireBytes)
	if err != nil || portable {
		t.Fatalf("portable allowance classified as live=%v err=%v", portable, err)
	}
	enabled, err := rootedCensusLiveAllowance(live, 2<<20)
	if err != nil || !enabled {
		t.Fatalf("live allowance rejected with a live ceiling: live=%v err=%v", enabled, err)
	}
	if _, err := rootedCensusLiveAllowance(RootedBuildWorkerConfig{}, rootedproof.MaxCensusWireBytes+1); !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("live allowance without provisioning error = %v, want ErrRootedCensusTooLarge", err)
	}
	if _, err := rootedCensusLiveAllowance(RootedBuildWorkerConfig{LiveCensusBytes: rootedproof.MaxCensusWireBytes}, rootedproof.MaxCensusWireBytes+1); !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("live allowance with a portable-sized ceiling error = %v, want ErrRootedCensusTooLarge", err)
	}
	if _, err := rootedCensusLiveAllowance(live, rootedproof.RootedCensusLiveBytes+1); !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("allowance above the live maximum error = %v, want ErrRootedCensusTooLarge", err)
	}
}

// TestRootedCensusLiveConfigValidation rejects an invalid or orphaned live
// ceiling before any worker runs.
func TestRootedCensusLiveConfigValidation(t *testing.T) {
	if err := validateRootedCensusConfig(RootedBuildWorkerConfig{LiveCensusBytes: 2 << 20}, rootedproof.BuildRequest{}); err == nil ||
		!strings.Contains(err.Error(), "requires a census identity") {
		t.Fatalf("orphaned live ceiling error = %v", err)
	}
	for _, invalid := range []int64{rootedproof.MaxCensusWireBytes, rootedproof.RootedCensusLiveBytes + 1} {
		if err := validateRootedCensusConfig(RootedBuildWorkerConfig{LiveCensusBytes: invalid}, rootedproof.BuildRequest{}); err == nil {
			t.Fatalf("live ceiling %d was accepted", invalid)
		}
	}
}

type rootedCensusUnexpectedMeasurement struct{}

func (rootedCensusUnexpectedMeasurement) MeasureRootedCensus(context.Context, []byte, int64) ([]byte, error) {
	return nil, errors.New("unexpected census measurement")
}

// TestRootedCensusEvidenceLiveAllowance pins the evidence seam: the portable
// entry point keeps the 1 MiB allowance, while the live entry point accepts a
// larger allowance up to the private live maximum.
func TestRootedCensusEvidenceLiveAllowance(t *testing.T) {
	client := rootedCensusUnexpectedMeasurement{}
	emptyBuild := rootedproof.VerifiedBuild{}
	_, err := AcquireRootedCensusEvidence(context.Background(), client,
		rootedproof.BuildRequest{}, rootedproof.CensusRequest{}, emptyBuild,
		rootedproof.CallIdentity{}, rootedproof.TrustPolicy{}, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes+1)
	if !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("portable evidence live allowance error = %v, want ErrRootedCensusTooLarge", err)
	}
	_, err = AcquireRootedCensusEvidenceLive(context.Background(), client,
		rootedproof.BuildRequest{}, rootedproof.CensusRequest{}, emptyBuild,
		rootedproof.CallIdentity{}, rootedproof.TrustPolicy{}, rootedproof.CensusRuleOptions{},
		rootedproof.RootedCensusLiveBytes+1)
	if !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("live evidence above the live maximum error = %v, want ErrRootedCensusTooLarge", err)
	}
	_, err = AcquireRootedCensusEvidenceLive(context.Background(), client,
		rootedproof.BuildRequest{}, rootedproof.CensusRequest{}, emptyBuild,
		rootedproof.CallIdentity{}, rootedproof.TrustPolicy{}, rootedproof.CensusRuleOptions{},
		2<<20)
	if err == nil || errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("live evidence allowance was rejected before build verification: %v", err)
	}
}

// TestRootedSocketClientLiveCensusCeiling proves the client never sends a
// live allowance unless it has an explicit live ceiling.
func TestRootedSocketClientLiveCensusCeiling(t *testing.T) {
	client := RootedSocketClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock"), Timeout: time.Second}
	request := []byte("{}")
	if _, err := client.measure(context.Background(), request, rootedproof.MaxCensusWireBytes+1, true); !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("client live allowance without ceiling error = %v, want ErrRootedCensusTooLarge", err)
	}
	client.LiveCensusBytes = rootedproof.RootedCensusLiveBytes
	if _, err := client.measure(context.Background(), request, rootedproof.MaxCensusWireBytes+1, true); !errors.Is(err, ErrRootedWorkerUnavailable) {
		t.Fatalf("client live allowance with ceiling error = %v, want ErrRootedWorkerUnavailable", err)
	}
	if _, err := client.measure(context.Background(), request, rootedproof.RootedCensusLiveBytes+1, true); !errors.Is(err, ErrRootedCensusTooLarge) {
		t.Fatalf("client allowance above the live maximum error = %v, want ErrRootedCensusTooLarge", err)
	}
}

// rootedCensusRunControl runs one minimal launcher census fixture through the
// worker and returns the checked result.
func rootedCensusRunControl(t *testing.T, mainBody, launcherBody string) rootedproof.CensusResult {
	t.Helper()
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "main.go", mainBody)
	rootedTestWriteFile(t, checkout, "launcher/launcher.go", launcherBody)
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	env := rootedTestEnv{
		checkout: checkout, moduleStore: t.TempDir(),
		toolchain: toolchainRoot, toolchainVer: toolchainVer,
		limit: DefaultRootedWorkerLimits(),
	}
	request, requestRaw := rootedCensusTestRequest(t, env)
	observation := rootedproof.ObservationIdentity{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: request.Observation.Role,
		Phase: request.Observation.Phase, Tool: "rooted-census-certificate",
		ObservationID: "rooted-pass-two-control",
	}
	batch := rootedproof.CensusBatch{
		ServicedKeys: []rootedproof.BranchKey{}, LookupKeys: []rootedproof.LookupKey{},
		AffectedIndices: []int{},
	}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	caseDigest := rootedTestDigest("census-control-case")
	launcher := rootedCensusTestLauncher(request)
	scopeDigest := rootedCensusTestScopeDigest(t, request, observation, caseDigest, batch, launcher)
	censusKeyID := "rooted-census-control-key"
	_, censusKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	cfg.CensusObservation = &observation
	cfg.CensusCallID = observation.ObservationID
	cfg.CensusCaseDigest = caseDigest
	cfg.CensusBatchDigest = batch.Digest
	cfg.CensusScopeDigest = scopeDigest
	rootedTestCensusSigner(t, &cfg)
	cfg.CensusKeyID = censusKeyID
	cfg.CensusPrivateKey = censusKey
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatalf("worker: %v", err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: request.PolicyEpoch, KeyID: "rooted-test-key",
				PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
			{
				Epoch: request.PolicyEpoch, KeyID: censusKeyID,
				PublicKey:     hex.EncodeToString(censusKey.Public().(ed25519.PublicKey)),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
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
		return left.Normalization < right.Normalization
	})
	ctx := context.Background()
	buildEnvelope, err := worker.MeasureRootedBuild(ctx, requestRaw, rootedproof.MaxWireBytes)
	if err != nil {
		t.Fatalf("pass one: %v", err)
	}
	verifiedBuild, err := rootedproof.VerifyBuildAttestation(request, policy, buildEnvelope)
	if err != nil {
		t.Fatalf("verify pass one: %v", err)
	}
	if verifiedBuild.Outcome() != rootedproof.BuildComplete {
		attestation, _ := rootedproof.DecodeBuildAttestation(buildEnvelope)
		t.Fatalf("pass one outcome = %s", attestation.Statement.Outcome)
	}
	censusRequest := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: rootedproof.VariantLauncher,
		Observation: observation, CaseDigest: caseDigest,
		BuildRequestDigest:     verifiedBuild.RequestDigest(),
		PassOneObservation:     verifiedBuild.Observation(),
		PassOneEnvelopeDigest:  verifiedBuild.EnvelopeDigest(),
		PassOneStatementDigest: verifiedBuild.StatementDigest(),
		Batch:                  batch,
		Launcher:               &launcher,
	}
	censusRaw, err := rootedproof.EncodeCensusCanonical(censusRequest)
	if err != nil {
		t.Fatalf("encode census request: %v", err)
	}
	call := rootedproof.CallIdentity{Observation: observation, CallID: observation.ObservationID}
	evidence, err := AcquireRootedCensusEvidencePreparedWithDispatch(ctx,
		NewRootedInProcessCensusClient(worker), request, censusRequest, censusRaw,
		verifiedBuild, call, policy, rootedproof.CensusRuleOptions{},
		rootedproof.MaxCensusWireBytes, func() error { return nil })
	if err != nil {
		t.Fatalf("pass two: %v", err)
	}
	return evidence.Result
}

// TestRootedCensusWorkerContinuationControls covers the end-to-end
// continuation boundary: a launcher after a helper/exit/blocking evaluation is
// an open possible site, never a definite enabled route.
func TestRootedCensusWorkerContinuationControls(t *testing.T) {
	launcherBody := "package launcher\n\nfunc Start(...any) {}\n"
	cases := []struct {
		name   string
		main   string
		status rootedproof.CensusStatus
	}{
		{
			name: "panicking helper before launcher",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func die() { panic(1) }

func Run() {
	die()
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "switch arm call before launcher",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func helper() { for {} }

func Run() {
	switch 1 {
	case 1:
		helper()
	}
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "os exit before launcher",
			main: `package main

import (
	"os"

	"` + rootedFixtureModule + `/launcher"
)

func Run() {
	os.Exit(1)
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "log fatal before launcher",
			main: `package main

import (
	"log"

	"` + rootedFixtureModule + `/launcher"
)

func Run() {
	log.Fatal(1)
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "runtime goexit before launcher",
			main: `package main

import (
	"runtime"

	"` + rootedFixtureModule + `/launcher"
)

func Run() {
	runtime.Goexit()
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "blocking channel send before launcher",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func Run() {
	var ch chan int
	ch <- 1
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "blocking channel receive before launcher",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func Run() {
	var ch chan int
	<-ch
	launcher.Start()
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "non-returning launcher argument",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func die() int { for {} }

func Run() {
	launcher.Start(die())
}
`,
			status: rootedproof.CensusOpen,
		},
		{
			name: "direct launcher with simple arguments",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

func Run() {
	launcher.Start(1)
}
`,
			status: rootedproof.CensusEnabledRoute,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result := rootedCensusRunControl(t, test.main, launcherBody)
			if result.Status != test.status {
				t.Fatalf("status = %s, want %s: %+v residuals=%+v", result.Status, test.status, result, result.Residuals)
			}
			if len(result.Sites) != 1 {
				t.Fatalf("site count = %d, want 1: %+v", len(result.Sites), result)
			}
			if test.status == rootedproof.CensusOpen && result.Coverage.Closed {
				t.Fatalf("open control had closed coverage: %+v", result)
			}
			if test.status == rootedproof.CensusEnabledRoute && !result.Coverage.Closed {
				t.Fatalf("direct control had open coverage: %+v", result)
			}
		})
	}
}

// TestRootedCensusWorkerFallbackWrite covers the dropped fallback write:
// without recording the switch assignment as unknown, the guard could resolve
// to its zero default and either prune the launcher branch or prove the wrong
// branch.
func TestRootedCensusWorkerFallbackWrite(t *testing.T) {
	launcherBody := "package launcher\n\nfunc Start() {}\n"
	cases := []struct {
		name string
		main string
	}{
		{
			name: "launcher on else branch",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

var enabled bool

func Run() {
	switch 1 {
	case 1:
		enabled = true
	}
	if enabled {
	} else {
		launcher.Start()
	}
}
`,
		},
		{
			name: "launcher on true branch not pruned",
			main: `package main

import "` + rootedFixtureModule + `/launcher"

var enabled bool

func Run() {
	switch 1 {
	case 1:
		enabled = true
	}
	if enabled {
		launcher.Start()
	} else {
	}
}
`,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result := rootedCensusRunControl(t, test.main, launcherBody)
			if result.Status != rootedproof.CensusOpen {
				t.Fatalf("status = %s, want OPEN: %+v residuals=%+v", result.Status, result, result.Residuals)
			}
			if result.Coverage.Closed || len(result.Sites) != 1 {
				t.Fatalf("possible launcher site was pruned: %+v", result)
			}
		})
	}
}
