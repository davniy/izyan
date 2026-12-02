package triage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

// rootedV5Signer owns one independently provisioned test authority and the
// matching verifier policy.
type rootedV5Signer struct {
	key    ed25519.PrivateKey
	keyID  string
	policy rootedproof.TrustPolicy
}

func newRootedV5Signer(t *testing.T, epoch string) rootedV5Signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := "rooted-test-key"
	return rootedV5Signer{
		key: private, keyID: keyID,
		policy: rootedproof.TrustPolicy{
			Schema: rootedproof.TrustPolicySchema,
			Epochs: []rootedproof.TrustEpoch{{
				Epoch: epoch, KeyID: keyID, PublicKey: hex.EncodeToString(public),
				StatementKind: rootedproof.StatementKindBuild,
				Normalization: rootedproof.SelectionSemantics,
			}},
			ProofRules: []string{},
		},
	}
}

func rootedV5Pins(t *testing.T) RootedCasePins {
	t.Helper()
	pins, err := PrepareRootedCasePins(rootedOperationCase(t, 0))
	if err != nil {
		t.Fatalf("prepare rooted case pins: %v", err)
	}
	return pins
}

func (s rootedV5Signer) gapEnvelope(t *testing.T, request rootedproof.BuildRequest,
	residuals []rootedproof.Residual,
) []byte {
	t.Helper()
	statement := rootedV5GapStatement(t, request, residuals)
	requestDigest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		t.Fatalf("request digest: %v", err)
	}
	statement.RequestDigest = requestDigest
	signingInput, err := rootedproof.BuildStatementSigningInput(statement)
	if err != nil {
		t.Fatalf("signing input: %v", err)
	}
	envelope := rootedproof.BuildAttestation{
		Schema: rootedproof.SchemaBuildAttestation, Variant: request.Variant,
		Statement: statement, Signature: hex.EncodeToString(ed25519.Sign(s.key, signingInput)),
		Openings: []rootedproof.TableOpening{},
	}
	raw, err := rootedproof.EncodeCanonical(envelope)
	if err != nil {
		t.Fatalf("encode gap envelope: %v", err)
	}
	return raw
}

func rootedV5GapStatement(t *testing.T, request rootedproof.BuildRequest,
	residuals []rootedproof.Residual,
) rootedproof.BuildStatement {
	t.Helper()
	return rootedproof.BuildStatement{
		Variant: request.Variant, Observation: request.Observation,
		TrustEpoch: request.PolicyEpoch, KeyID: "rooted-test-key",
		Semantics:           rootedproof.SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             rootedproof.BuildGap,
		Gap:                 &rootedproof.GapSelection{Residuals: residuals},
	}
}

func (s rootedV5Signer) completeEnvelope(t *testing.T, request rootedproof.BuildRequest,
	set rootedproof.BuildTableSet,
) []byte {
	t.Helper()
	tables, err := rootedproof.CommitBuildTables(set)
	if err != nil {
		t.Fatalf("commit build tables: %v", err)
	}
	openings := make([]rootedproof.TableOpening, 0, len(request.Inputs.LookupKeys))
	for _, key := range request.Inputs.LookupKeys {
		opening, err := rootedproof.OpenLookup(set, key)
		if err != nil {
			t.Fatalf("open lookup %s/%s: %v", key.Kind, key.Key, err)
		}
		openings = append(openings, opening)
	}
	sort.Slice(openings, func(i, j int) bool {
		if openings[i].Table != openings[j].Table {
			return openings[i].Table < openings[j].Table
		}
		if openings[i].Key != openings[j].Key {
			return openings[i].Key < openings[j].Key
		}
		return openings[i].Package < openings[j].Package
	})
	digest := hashBytes([]byte("rooted-v5-stdlib"))
	stream := rootedproof.StreamMeasurement{Digest: digest, Size: 1}
	statement := rootedproof.BuildStatement{
		Variant: request.Variant, Observation: request.Observation,
		TrustEpoch: request.PolicyEpoch, KeyID: "rooted-test-key",
		Semantics:           rootedproof.SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             rootedproof.BuildComplete,
		Complete: &rootedproof.CompleteSelection{
			Tables: tables, Stdlib: rootedproof.StdlibSelection{BuildIdentity: digest, Stream: stream},
			PackageStream: stream, ModuleStream: stream,
		},
	}
	requestDigest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		t.Fatalf("request digest: %v", err)
	}
	statement.RequestDigest = requestDigest
	signingInput, err := rootedproof.BuildStatementSigningInput(statement)
	if err != nil {
		t.Fatalf("signing input: %v", err)
	}
	envelope := rootedproof.BuildAttestation{
		Schema: rootedproof.SchemaBuildAttestation, Variant: request.Variant,
		Statement: statement, Signature: hex.EncodeToString(ed25519.Sign(s.key, signingInput)),
		Openings: openings,
	}
	raw, err := rootedproof.EncodeCanonical(envelope)
	if err != nil {
		t.Fatalf("encode complete envelope: %v", err)
	}
	return raw
}

type rootedV5Client struct {
	envelope  []byte
	err       error
	calls     int
	allowance int64
	onMeasure func()
}

func (c *rootedV5Client) MeasureRootedBuild(_ context.Context, _ []byte, maxReturnedBytes int64) ([]byte, error) {
	c.calls++
	c.allowance = maxReturnedBytes
	if c.onMeasure != nil {
		c.onMeasure()
	}
	return append([]byte(nil), c.envelope...), c.err
}

func rootedV5ModuleForEntry(t *testing.T, pins RootedCasePins, index int) string {
	t.Helper()
	for _, entry := range moduleBearingEntryBindings(pins.PlanInput.RequirementBinding) {
		if entry.EntryIndex == index {
			return entry.Module
		}
	}
	t.Fatalf("no module-bearing entry with index %d", index)
	return ""
}

func rootedV5PinsWithRequest(t *testing.T, pins RootedCasePins,
	mutate func(*rootedproof.BuildRequest),
) RootedCasePins {
	t.Helper()
	request := pins.Request
	request.Build.Replacements = append([]rootedproof.Replacement{}, pins.Request.Build.Replacements...)
	request.Build.Tags = append([]string{}, pins.Request.Build.Tags...)
	request.Build.PlatformFeatures = append([]string{}, pins.Request.Build.PlatformFeatures...)
	request.Build.Language.Experiments = append([]string{}, pins.Request.Build.Language.Experiments...)
	request.Build.PackageArgv = append([]string{}, pins.Request.Build.PackageArgv...)
	request.Build.ModuleArgv = append([]string{}, pins.Request.Build.ModuleArgv...)
	request.Inputs.ReviewedMaterialDigests = append([]string{}, pins.Request.Inputs.ReviewedMaterialDigests...)
	request.Inputs.AffectedIndices = append([]int{}, pins.Request.Inputs.AffectedIndices...)
	request.Inputs.BranchUniverse = append([]rootedproof.BranchKey{}, pins.Request.Inputs.BranchUniverse...)
	request.Inputs.ServicedKeys = append([]rootedproof.BranchKey{}, pins.Request.Inputs.ServicedKeys...)
	request.Inputs.LookupKeys = append([]rootedproof.LookupKey{}, pins.Request.Inputs.LookupKeys...)
	if pins.Request.Operation != nil {
		request.Operation = &rootedproof.OperationBuildPins{
			RequirementHashes: append([]string{}, pins.Request.Operation.RequirementHashes...),
		}
	}
	mutate(&request)
	sort.Slice(request.Build.Replacements, func(i, j int) bool {
		a, b := request.Build.Replacements[i], request.Build.Replacements[j]
		left := strings.Join([]string{a.DeclaredPath, a.DeclaredVersion, a.EffectivePath, a.EffectiveVersion, a.LocalDirectory, a.LocalTreeDigest}, "\x00")
		right := strings.Join([]string{b.DeclaredPath, b.DeclaredVersion, b.EffectivePath, b.EffectiveVersion, b.LocalDirectory, b.LocalTreeDigest}, "\x00")
		return left < right
	})
	canonical, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatalf("encode derived rooted request: %v", err)
	}
	digest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		t.Fatalf("digest derived rooted request: %v", err)
	}
	out := pins
	out.Request = request
	out.CanonicalRequest = canonical
	out.RequestDigest = digest
	out.Observation = request.Observation
	return out
}

func rootedV5SortLookupKeys(keys []rootedproof.LookupKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Kind != keys[j].Kind {
			return keys[i].Kind < keys[j].Kind
		}
		if keys[i].Key != keys[j].Key {
			return keys[i].Key < keys[j].Key
		}
		return keys[i].Package < keys[j].Package
	})
}

func rootedV5SelectedModule(t *testing.T, pins RootedCasePins, index int, module string) (rootedproof.SelectedModuleRow, rootedproof.SelectedModulePathRow) {
	t.Helper()
	return rootedproof.SelectedModuleRow{
		PathIndex: index, Path: module, Version: "v1.0.0",
		EffectivePath: module, EffectiveVersion: "v1.0.0",
		GoModDigest: hashBytes([]byte(module + "-mod")),
		ZipDigest:   hashBytes([]byte(module + "-zip")),
	}, rootedproof.SelectedModulePathRow{PathIndex: index, Path: module}
}

func rootedV5OwnerRow(module string, declared bool, pkg string) rootedproof.OwnerIndexRow {
	return rootedproof.OwnerIndexRow{
		ModulePath: module,
		Packages:   []rootedproof.OwnerPackageRef{{ImportPath: pkg, Name: "pkg"}},
		Coordinates: []rootedproof.OwnerCoordinate{{
			Declared: declared, Path: module, Version: "v1.0.0",
		}},
	}
}

func TestRootedAcquisitionAtomicCommit(t *testing.T) {
	pins := rootedV5Pins(t)
	signer := newRootedV5Signer(t, pins.Request.PolicyEpoch)
	module0 := rootedV5ModuleForEntry(t, pins, 0)
	module1 := rootedV5ModuleForEntry(t, pins, 1)
	row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
	row1, path1 := rootedV5SelectedModule(t, pins, 1, module1)
	set := rootedproof.BuildTableSet{
		SelectedModules:     []rootedproof.SelectedModuleRow{row0, row1},
		SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0, path1},
	}
	envelope := signer.completeEnvelope(t, pins.Request, set)
	client := &rootedV5Client{envelope: envelope}
	budget := NewFindingBudget()
	record, archive, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, budget)
	if err != nil {
		t.Fatalf("acquire complete rooted build: %v", err)
	}
	if len(canonicalRootedAuditJSON(t, record, archive)) == 0 {
		t.Fatal("artifact encoding failed")
	}
	if record.StopReason != RootedAcquisitionQualified {
		t.Fatalf("stop reason = %s, want %s", record.StopReason, RootedAcquisitionQualified)
	}
	if record.Selection == nil || record.Selection.Observation != observationKeyFromRooted(pins.Request.Observation) {
		t.Fatal("qualified acquisition carries no verified selection reference")
	}
	if record.Selection.EnvelopeDigest != hashBytes(envelope) || record.Selection.StatementDigest == "" {
		t.Fatal("selection reference does not bind the accepted envelope and statement")
	}
	if client.calls != 1 {
		t.Fatalf("configured client calls = %d, want exactly 1", client.calls)
	}
	if record.Calls != 1 || record.SourceBytes != int64(len(envelope)) {
		t.Fatalf("record calls/bytes = %d/%d, want 1/%d", record.Calls, record.SourceBytes, len(envelope))
	}
	if len(record.ObservationRefs) != 1 || record.ObservationRefs[0].PayloadHash != hashBytes(envelope) {
		t.Fatal("record does not retain the full accepted observation reference")
	}
	if len(record.Passes) != 2 || len(record.Passes[1].Calls) != 0 {
		t.Fatalf("pass two executed calls: %+v", record.Passes[1].Calls)
	}
	if len(record.Findings) == 0 || len(record.Facts) == 0 {
		t.Fatal("expected signed selection facts and entry-exclusion findings")
	}
	usage := budget.Usage()
	if usage.ToolCalls != 1 || usage.SourceBytes != int64(len(envelope)) {
		t.Fatalf("budget usage = %+v, want one call and %d bytes", usage, len(envelope))
	}
	if _, _, _, _, ok := budget.AcquisitionUsage(pins.Request.Observation.SessionID); ok {
		t.Fatal("acquisition reservation was not released")
	}
	if err := archive.Validate(); err != nil {
		t.Fatalf("archive validate: %v", err)
	}
	// The artifact must not smuggle a generic recorded observation, source
	// span, role pool or private worker handle.
	raw := canonicalRootedAuditJSON(t, record, archive)
	for _, forbidden := range []string{`"source_spans"`, `"SourceSpans"`, `"payload":{"id"`, `"role_pool"`, `"scratch"`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("artifact carries forbidden field %s: %s", forbidden, raw)
		}
	}
	staged, err := RederiveRootedBuildFindings(record, archive, pins, signer.policy)
	if err != nil {
		t.Fatalf("rederive complete artifact: %v", err)
	}
	if staged.Selection == nil || staged.Selection.StatementDigest != record.Selection.StatementDigest ||
		staged.Selection.EnvelopeDigest != record.Selection.EnvelopeDigest {
		t.Fatal("rederived selection reference differs from the recorded reference")
	}
	if CanonicalAcquisitionFindingsHash(staged.Findings) != record.FindingsHash {
		t.Fatal("rederived findings differ from the recorded finding hash")
	}
	if len(staged.Facts) != len(record.Facts) {
		t.Fatalf("rederived facts = %d, want %d", len(staged.Facts), len(record.Facts))
	}

	t.Run("cancellation at the commit boundary retains no observation or bytes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rootedAcquisitionCommitBoundaryHook = cancel
		t.Cleanup(func() { rootedAcquisitionCommitBoundaryHook = nil })
		boundaryBudget := NewFindingBudget()
		record, archive, err := AcquireRootedBuild(ctx, &rootedV5Client{envelope: envelope},
			pins, signer.policy, boundaryBudget)
		if err != nil {
			t.Fatalf("boundary cancellation is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionInterrupted || record.SourceBytes != 0 ||
			len(record.ObservationRefs) != 0 || record.Selection != nil || len(archive.Entries) != 0 {
			t.Fatalf("boundary cancellation retained evidence: %+v", record)
		}
		usage := boundaryBudget.Usage()
		if usage.ToolCalls != 1 || usage.SourceBytes != 0 {
			t.Fatalf("boundary cancellation usage = %+v, want one call and zero bytes", usage)
		}
	})

	t.Run("deadline-aware charge refuses an expired deadline under the budget lock", func(t *testing.T) {
		chargeBudget := NewFindingBudget()
		sessionID := pins.Request.Observation.SessionID
		reservation, err := chargeBudget.ReserveAcquisition(sessionID, AcquisitionMaxCalls,
			AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
		if err != nil {
			t.Fatal(err)
		}
		err = chargeBudget.chargeRootedAcquisitionSourceBytes(context.Background(), reservation, 10, time.Now().Add(-time.Second))
		if !errors.Is(err, errRootedAcquisitionDeadline) {
			t.Fatalf("expired boundary charge error = %v", err)
		}
		if used := chargeBudget.Usage(); used.SourceBytes != 0 {
			t.Fatalf("expired boundary charge incremented %d bytes", used.SourceBytes)
		}
	})
}

func canonicalRootedAuditJSON(t *testing.T, record RootedAcquisitionRecord, archive RootedAcquisitionArchive) []byte {
	t.Helper()
	recordRaw, err := EncodeRootedAcquisitionRecord(record)
	if err != nil {
		t.Fatalf("encode record: %v", err)
	}
	archiveRaw, err := EncodeRootedAcquisitionArchive(archive)
	if err != nil {
		t.Fatalf("encode archive: %v", err)
	}
	return append(recordRaw, archiveRaw...)
}

func TestRootedAcquisitionByteBounds(t *testing.T) {
	pins := rootedV5Pins(t)
	signer := newRootedV5Signer(t, pins.Request.PolicyEpoch)

	t.Run("typed exact fit is retained as a signed gap", func(t *testing.T) {
		residuals := rootedV5ExactGapResiduals(t, pins.Request, evidencetools.MaxTypedProofPayloadBytes)
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		client := &rootedV5Client{envelope: envelope}
		budget := NewFindingBudget()
		record, archive, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, budget)
		if err != nil {
			t.Fatalf("exact-fit typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionTypedGap || record.Selection != nil {
			t.Fatalf("typed exact-fit stop/selection = %s/%v", record.StopReason, record.Selection)
		}
		if record.SourceBytes != int64(len(envelope)) || len(record.Residuals) != len(residuals) {
			t.Fatal("verified gap was not retained with its exact bytes and residuals")
		}
		if len(archive.Entries) != 1 || archive.Entries[0].Bytes != int64(len(envelope)) {
			t.Fatal("verified gap was not archived")
		}
	})
	t.Run("typed one byte over is refused before retaining bytes", func(t *testing.T) {
		residuals := rootedV5ExactGapResiduals(t, pins.Request, evidencetools.MaxTypedProofPayloadBytes+1)
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		client := &rootedV5Client{envelope: envelope}
		record, archive, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, NewFindingBudget())
		if err != nil {
			t.Fatalf("typed oversize is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionWireLimit || len(record.ObservationRefs) != 0 ||
			record.SourceBytes != 0 || len(archive.Entries) != 0 {
			t.Fatalf("oversize typed statement retained evidence: %+v", record)
		}
		if client.calls != 1 {
			t.Fatalf("oversize typed statement calls = %d, want 1", client.calls)
		}
	})
	t.Run("envelope exact fit is decoded and refused as corrupt", func(t *testing.T) {
		envelope := bytes.Repeat([]byte("x"), int(rootedproof.MaxWireBytes))
		client := &rootedV5Client{envelope: envelope}
		record, archive, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, NewFindingBudget())
		if !errors.Is(err, ErrRootedAcquisitionIntegrity) {
			t.Fatalf("exact-fit envelope error = %v, want integrity refusal", err)
		}
		if record.StopReason != RootedAcquisitionInvalidCandidate || len(record.ObservationRefs) != 0 ||
			record.SourceBytes != 0 || len(archive.Entries) != 0 {
			t.Fatalf("corrupt exact-fit envelope left state: %+v", record)
		}
	})
	t.Run("envelope one byte over is refused before decoding", func(t *testing.T) {
		envelope := bytes.Repeat([]byte("x"), int(rootedproof.MaxWireBytes)+1)
		client := &rootedV5Client{envelope: envelope}
		record, _, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, NewFindingBudget())
		if err != nil {
			t.Fatalf("oversize envelope is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionWireLimit || record.SourceBytes != 0 {
			t.Fatalf("oversize envelope stop/bytes = %s/%d", record.StopReason, record.SourceBytes)
		}
	})
	t.Run("remaining reservation exact fit is accepted", func(t *testing.T) {
		residuals := []rootedproof.Residual{{
			Reason: rootedproof.ResidualUnsupportedSelection,
			Scope: rootedproof.ResidualScope{Lookup: &rootedproof.LookupKey{
				Kind: rootedproof.LookupPackage, Key: "example.test/reservation",
			}},
			MissingMeasurement: rootedproof.MissingSelection,
		}}
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxSourceBytes: int64(len(envelope))})
		record, _, err := AcquireRootedBuild(context.Background(), &rootedV5Client{envelope: envelope}, pins, signer.policy, budget)
		if err != nil {
			t.Fatalf("exact-fit reservation: %v", err)
		}
		if record.StopReason != RootedAcquisitionTypedGap || record.SourceBytes != int64(len(envelope)) {
			t.Fatalf("exact-fit reservation stop/bytes = %s/%d", record.StopReason, record.SourceBytes)
		}
	})
	t.Run("remaining reservation one byte over is refused", func(t *testing.T) {
		residuals := []rootedproof.Residual{{
			Reason: rootedproof.ResidualUnsupportedSelection,
			Scope: rootedproof.ResidualScope{Lookup: &rootedproof.LookupKey{
				Kind: rootedproof.LookupPackage, Key: "example.test/reservation",
			}},
			MissingMeasurement: rootedproof.MissingSelection,
		}}
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxSourceBytes: int64(len(envelope) - 1)})
		record, archive, err := AcquireRootedBuild(context.Background(), &rootedV5Client{envelope: envelope}, pins, signer.policy, budget)
		if err != nil {
			t.Fatalf("reservation oversize is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionWireLimit || record.SourceBytes != 0 || len(archive.Entries) != 0 {
			t.Fatalf("reservation oversize retained evidence: %+v", record)
		}
	})
	t.Run("worker envelope-too-large keeps its wire or reservation classification", func(t *testing.T) {
		tooLarge := fmt.Errorf("%w: 200000 bytes", evidencetools.ErrRootedEnvelopeTooLarge)
		record, _, err := AcquireRootedBuild(context.Background(),
			&rootedV5Client{err: tooLarge}, pins, signer.policy, NewFindingBudget())
		if err != nil {
			t.Fatalf("worker envelope bound is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionWireLimit || record.SourceBytes != 0 ||
			record.Calls != 1 {
			t.Fatalf("worker wire bound stop/bytes/calls = %s/%d/%d",
				record.StopReason, record.SourceBytes, record.Calls)
		}
		if err := record.Validate(); err != nil {
			t.Fatalf("worker wire-bound record is not serializable: %v", err)
		}
		reserved := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxSourceBytes: 10 << 10})
		record, _, err = AcquireRootedBuild(context.Background(),
			&rootedV5Client{err: tooLarge}, pins, signer.policy, reserved)
		if err != nil {
			t.Fatalf("worker reservation bound is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionBudgetExhausted || record.SourceBytes != 0 {
			t.Fatalf("worker reservation stop/bytes = %s/%d", record.StopReason, record.SourceBytes)
		}
	})
	t.Run("unavailable worker is a typed gap", func(t *testing.T) {
		record, archive, err := AcquireRootedBuild(context.Background(), nil, pins, signer.policy, NewFindingBudget())
		if err != nil {
			t.Fatalf("unavailable worker: %v", err)
		}
		if record.StopReason != RootedAcquisitionUnavailable || record.Calls != 0 ||
			record.SourceBytes != 0 || len(archive.Entries) != 0 {
			t.Fatalf("unavailable worker left state: %+v", record)
		}
	})
	t.Run("zero remaining reservation never invokes the worker", func(t *testing.T) {
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxToolCalls: 1, MaxSourceBytes: 1 << 20})
		reservation, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "prior-session")
		if err != nil {
			t.Fatal(err)
		}
		if err := budget.acquireToolCall(reservation.Role, reservation.Phase, reservation.SessionID); err != nil {
			t.Fatal(err)
		}
		client := &rootedV5Client{envelope: []byte("unused")}
		record, _, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, budget)
		if err != nil {
			t.Fatalf("zero reservation: %v", err)
		}
		if record.StopReason != RootedAcquisitionBudgetExhausted || client.calls != 0 || record.Calls != 0 {
			t.Fatalf("zero reservation stop/calls = %s/%d", record.StopReason, client.calls)
		}
		if err := record.Validate(); err != nil {
			t.Fatalf("zero reservation record is not serializable: %v", err)
		}
	})
	t.Run("cancellation after worker return leaves no committed observation", func(t *testing.T) {
		residuals := []rootedproof.Residual{{
			Reason: rootedproof.ResidualUnsupportedSelection,
			Scope: rootedproof.ResidualScope{Lookup: &rootedproof.LookupKey{
				Kind: rootedproof.LookupPackage, Key: "example.test/cancelled",
			}},
			MissingMeasurement: rootedproof.MissingSelection,
		}}
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		ctx, cancel := context.WithCancel(context.Background())
		client := &rootedV5Client{envelope: envelope, onMeasure: cancel}
		record, archive, err := AcquireRootedBuild(ctx, client, pins, signer.policy, NewFindingBudget())
		if err != nil {
			t.Fatalf("cancellation is a typed gap: %v", err)
		}
		if record.StopReason != RootedAcquisitionInterrupted || record.SourceBytes != 0 ||
			len(record.ObservationRefs) != 0 || len(archive.Entries) != 0 {
			t.Fatalf("cancellation retained evidence: %+v", record)
		}
		if record.Calls != 1 {
			t.Fatalf("consumed call count = %d, want 1", record.Calls)
		}
	})
	t.Run("corrupt candidate charges the call but no bytes", func(t *testing.T) {
		residuals := []rootedproof.Residual{{
			Reason: rootedproof.ResidualUnsupportedSelection,
			Scope: rootedproof.ResidualScope{Lookup: &rootedproof.LookupKey{
				Kind: rootedproof.LookupPackage, Key: "example.test/corrupt",
			}},
			MissingMeasurement: rootedproof.MissingSelection,
		}}
		envelope := signer.gapEnvelope(t, pins.Request, residuals)
		envelope[len(envelope)-2] ^= 0x01
		budget := NewFindingBudget()
		record, archive, err := AcquireRootedBuild(context.Background(), &rootedV5Client{envelope: envelope}, pins, signer.policy, budget)
		if !errors.Is(err, ErrRootedAcquisitionIntegrity) {
			t.Fatalf("corrupt candidate error = %v, want integrity refusal", err)
		}
		if record.StopReason != RootedAcquisitionInvalidCandidate || record.Selection != nil ||
			record.SourceBytes != 0 || len(record.ObservationRefs) != 0 || len(archive.Entries) != 0 {
			t.Fatalf("corrupt candidate left state: %+v", record)
		}
		if err := record.Validate(); err != nil {
			t.Fatalf("corrupt candidate record is not serializable: %v", err)
		}
		usage := budget.Usage()
		if usage.ToolCalls != 1 || usage.SourceBytes != 0 {
			t.Fatalf("corrupt candidate usage = %+v, want one call and zero bytes", usage)
		}
	})
}

// rootedV5ExactGapResiduals builds a signed-gap residual list whose canonical
// statement is exactly the requested typed size.
func rootedV5ExactGapResiduals(t *testing.T, request rootedproof.BuildRequest, want int) []rootedproof.Residual {
	t.Helper()
	const count = 250
	size := func(pad int) int {
		residuals := rootedV5GapResiduals(count, pad)
		statement := rootedV5GapStatement(t, request, residuals)
		digest, err := rootedproof.BuildRequestDigest(request)
		if err != nil {
			t.Fatal(err)
		}
		statement.RequestDigest = digest
		raw, err := rootedproof.EncodeCanonical(statement)
		if err != nil {
			t.Fatalf("encode sized statement: %v", err)
		}
		return len(raw)
	}
	lo, hi := 1, 360
	if size(hi) < want {
		t.Fatalf("cannot reach typed size %d with bounded residual paths (hi size %d)", want, size(hi))
	}
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if size(mid) <= want {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	residuals := rootedV5GapResiduals(count, lo)
	statement := rootedV5GapStatement(t, request, residuals)
	digest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	statement.RequestDigest = digest
	raw, err := rootedproof.EncodeCanonical(statement)
	if err != nil {
		t.Fatal(err)
	}
	delta := want - len(raw)
	if delta < 0 || delta > 2000 {
		t.Fatalf("typed size adjustment delta = %d", delta)
	}
	index := 0
	for delta > 0 {
		key := residuals[index].Scope.Lookup
		path := key.Key
		capacity := 512 - len(path)
		if capacity <= 0 {
			index++
			if index >= len(residuals) {
				t.Fatal("cannot distribute typed-size adjustment")
			}
			continue
		}
		n := delta
		if n > capacity {
			n = capacity
		}
		key.Key = path + strings.Repeat("a", n)
		delta -= n
		index++
		if index >= len(residuals) && delta > 0 {
			t.Fatal("cannot distribute typed-size adjustment")
		}
	}
	statement = rootedV5GapStatement(t, request, residuals)
	statement.RequestDigest = digest
	raw, err = rootedproof.EncodeCanonical(statement)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != want {
		t.Fatalf("adjusted typed size = %d, want %d", len(raw), want)
	}
	return residuals
}

func rootedV5GapResiduals(count, pad int) []rootedproof.Residual {
	out := make([]rootedproof.Residual, count)
	for i := range count {
		key := rootedproof.LookupKey{
			Kind: rootedproof.LookupPackage,
			Key:  fmt.Sprintf("example.test/residual/%04d/", i) + strings.Repeat("a", pad),
		}
		out[i] = rootedproof.Residual{
			Reason:             rootedproof.ResidualUnsupportedSelection,
			Scope:              rootedproof.ResidualScope{Lookup: &key},
			MissingMeasurement: rootedproof.MissingSelection,
		}
	}
	return out
}

func TestRootedAcquisitionArchive(t *testing.T) {
	pins := rootedV5Pins(t)
	signer := newRootedV5Signer(t, pins.Request.PolicyEpoch)
	module0 := rootedV5ModuleForEntry(t, pins, 0)
	module1 := rootedV5ModuleForEntry(t, pins, 1)
	row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
	row1, path1 := rootedV5SelectedModule(t, pins, 1, module1)
	set := rootedproof.BuildTableSet{
		SelectedModules:     []rootedproof.SelectedModuleRow{row0, row1},
		SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0, path1},
	}
	envelope := signer.completeEnvelope(t, pins.Request, set)
	scratch := t.TempDir()
	client := &rootedV5Client{envelope: envelope}
	record, archive, err := AcquireRootedBuild(context.Background(), client, pins, signer.policy, NewFindingBudget())
	if err != nil {
		t.Fatalf("acquire rooted artifact: %v", err)
	}
	recordRaw, err := EncodeRootedAcquisitionRecord(record)
	if err != nil {
		t.Fatalf("encode record: %v", err)
	}
	archiveRaw, err := EncodeRootedAcquisitionArchive(archive)
	if err != nil {
		t.Fatalf("encode archive: %v", err)
	}
	decodedRecord, err := DecodeRootedAcquisitionRecord(recordRaw)
	if err != nil {
		t.Fatalf("decode record: %v", err)
	}
	decodedArchive, err := DecodeRootedAcquisitionArchive(archiveRaw)
	if err != nil {
		t.Fatalf("decode archive: %v", err)
	}
	if err := os.RemoveAll(scratch); err != nil {
		t.Fatal(err)
	}
	rederived, err := RederiveRootedBuildFindings(decodedRecord, decodedArchive, pins, signer.policy)
	if err != nil {
		t.Fatalf("rederive after scratch deletion: %v", err)
	}
	if rederived.Selection == nil || rederived.Selection.EnvelopeDigest != record.Selection.EnvelopeDigest {
		t.Fatal("rederived artifact lost its selection reference")
	}

	t.Run("duplicate JSON members are refused", func(t *testing.T) {
		duplicatedRecord := bytes.Replace(recordRaw, []byte("{"),
			[]byte(`{"policy":"rooted-build-acquisition.v1",`), 1)
		if _, err := DecodeRootedAcquisitionRecord(duplicatedRecord); err == nil {
			t.Fatal("duplicate record member was accepted")
		}
		duplicatedArchive := bytes.Replace(archiveRaw, []byte("{"),
			[]byte(`{"schema_version":"acquisition-observation-archive.v3",`), 1)
		if _, err := DecodeRootedAcquisitionArchive(duplicatedArchive); err == nil {
			t.Fatal("duplicate archive member was accepted")
		}
	})
	t.Run("unicode field-name aliases are refused", func(t *testing.T) {
		// encoding/json folds Unicode simple case, so "entrieſ" can alias
		// "entries" while strings.ToLower keeps them distinct. The v5
		// artifact vocabulary is ASCII-only.
		unicodeArchive := bytes.Replace(archiveRaw, []byte("{"),
			[]byte(`{"entrieſ":[],`), 1)
		if _, err := DecodeRootedAcquisitionArchive(unicodeArchive); err == nil {
			t.Fatal("unicode archive field-name alias was accepted")
		}
		unicodeRecord := bytes.Replace(recordRaw, []byte("{"),
			[]byte(`{"ſchema_version":"evidence-acquisition.v5",`), 1)
		if _, err := DecodeRootedAcquisitionRecord(unicodeRecord); err == nil {
			t.Fatal("unicode record field-name alias was accepted")
		}
	})
	t.Run("duplicate member inside an archived payload is refused", func(t *testing.T) {
		_, tamperedArchive := cloneRootedV5Artifact(record, archive)
		oldDigest := archive.Entries[0].PayloadSHA256
		payload := tamperedArchive.Payloads[oldDigest]
		duplicated := bytes.Replace(payload, []byte("{"),
			[]byte(`{"schema":"rooted-build-attestation.v1",`), 1)
		digest := hashBytes(duplicated)
		tamperedArchive.Payloads = map[string]json.RawMessage{digest: duplicated}
		tamperedArchive.Entries[0].PayloadSHA256 = digest
		tamperedArchive.Entries[0].Bytes = int64(len(duplicated))
		if err := tamperedArchive.Validate(); err == nil {
			t.Fatal("duplicate payload member was accepted")
		}
	})
	t.Run("noncanonical arguments and foreign payloads are refused", func(t *testing.T) {
		_, tamperedArchive := cloneRootedV5Artifact(record, archive)
		tamperedArchive.Entries[0].Arguments = append(
			append(json.RawMessage(nil), tamperedArchive.Entries[0].Arguments...), ' ')
		if err := tamperedArchive.Validate(); err == nil {
			t.Fatal("noncanonical archive arguments were accepted")
		}
		_, tamperedArchive = cloneRootedV5Artifact(record, archive)
		foreign := json.RawMessage(`{"schema":"rooted-build-attestation.v1"}`)
		digest := hashBytes(foreign)
		tamperedArchive.Payloads = map[string]json.RawMessage{digest: foreign}
		tamperedArchive.Entries[0].PayloadSHA256 = digest
		tamperedArchive.Entries[0].Bytes = int64(len(foreign))
		if err := tamperedArchive.Validate(); err == nil {
			t.Fatal("foreign archived payload was accepted")
		}
	})
	t.Run("rederivation clears stale in-memory projections", func(t *testing.T) {
		stale := record
		stale.Facts = []ReachabilityFact{{Kind: ReachabilityFactUnresolved, FindingID: "stale"}}
		stale.Selection = &RootedBuildSelectionReference{
			Observation:     observationKeyFromRooted(pins.Request.Observation),
			EnvelopeDigest:  hashBytes([]byte("stale-envelope")),
			StatementDigest: hashBytes([]byte("stale-statement")),
		}
		rederived, err := RederiveRootedBuildFindings(stale, newRootedAcquisitionArchive(), pins, signer.policy)
		if err == nil {
			t.Fatal("stale record with a foreign archive was accepted")
		}
		if rederived.Facts != nil || rederived.Selection != nil {
			t.Fatal("failed rederivation returned stale facts or selection")
		}
	})
	t.Run("rehashed payload tamper fails independent verification", func(t *testing.T) {
		tamperedRecord, tamperedArchive := cloneRootedV5Artifact(record, archive)
		attestation, err := rootedproof.DecodeBuildAttestation(tamperedArchive.Payloads[record.Passes[0].Calls[0].DataSHA256])
		if err != nil {
			t.Fatal(err)
		}
		attestation.Statement.MeasuredBuildDigest = hashBytes([]byte("tampered-build"))
		tampered, err := rootedproof.EncodeCanonical(attestation)
		if err != nil {
			t.Fatal(err)
		}
		rehashRootedV5Artifact(t, &tamperedRecord, &tamperedArchive, tampered)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, tamperedArchive, pins, signer.policy); !errors.Is(err, ErrRootedAcquisitionIntegrity) {
			t.Fatalf("rehashed tamper error = %v, want integrity refusal", err)
		}
	})
	t.Run("unreferenced payload is refused", func(t *testing.T) {
		_, tamperedArchive := cloneRootedV5Artifact(record, archive)
		digest := hashBytes([]byte("unreferenced"))
		tamperedArchive.Payloads[digest] = json.RawMessage(`{}`)
		if _, err := RederiveRootedBuildFindings(record, tamperedArchive, pins, signer.policy); err == nil {
			t.Fatal("unreferenced archive payload was accepted")
		}
	})
	t.Run("extra archive material is refused", func(t *testing.T) {
		_, tamperedArchive := cloneRootedV5Artifact(record, archive)
		tamperedArchive.Entries = append(tamperedArchive.Entries, tamperedArchive.Entries[0])
		if _, err := RederiveRootedBuildFindings(record, tamperedArchive, pins, signer.policy); err == nil {
			t.Fatal("extra archive entry was accepted")
		}
	})
	t.Run("unsupported archive schema is refused", func(t *testing.T) {
		_, tamperedArchive := cloneRootedV5Artifact(record, archive)
		tamperedArchive.SchemaVersion = "acquisition-observation-archive.v2"
		if _, err := RederiveRootedBuildFindings(record, tamperedArchive, pins, signer.policy); err == nil {
			t.Fatal("unsupported archive schema was accepted")
		}
	})
	t.Run("missing successful call is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		tamperedRecord.Passes[0].Calls[0].Executed = false
		tamperedRecord.Calls = 0
		tamperedRecord.SourceBytes = 0
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("record without its producing call was accepted")
		}
	})
	t.Run("orphan success without an archive entry is refused", func(t *testing.T) {
		tamperedRecord, emptyArchive := cloneRootedV5Artifact(record, archive)
		emptyArchive = newRootedAcquisitionArchive()
		tamperedRecord.ArchiveHash = CanonicalRootedAcquisitionArchiveHash(emptyArchive)
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, emptyArchive, pins, signer.policy); err == nil {
			t.Fatal("orphan successful call without its archive payload was accepted")
		}
	})
	t.Run("foreign successful call is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		foreign := observationKeyFromRooted(pins.Request.Observation)
		foreign.ObservationID = "foreign-observation"
		tamperedRecord.Passes[0].Calls[0].ObservationID = foreign.ObservationID
		tamperedRecord.Passes[0].Calls[0].ObservationKey = &foreign
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("foreign producing call was accepted")
		}
	})
	t.Run("bad byte count is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		tamperedRecord.Passes[0].Calls[0].Bytes++
		tamperedRecord.SourceBytes++
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("bad byte count was accepted")
		}
	})
	t.Run("serviced key drift is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		if len(tamperedRecord.Passes[0].Calls[0].Keys) == 0 {
			t.Fatal("fixture has no serviced keys")
		}
		tamperedRecord.Passes[0].Calls[0].Keys[0].Subject = "example.test/foreign-subject"
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("drifted serviced keys were accepted")
		}
	})
	t.Run("extra unexecuted call is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		extra := tamperedRecord.Passes[0].Calls[0]
		extra.Executed = false
		extra.Status = ""
		tamperedRecord.Passes[0].Calls = append(tamperedRecord.Passes[0].Calls, extra)
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("extra unexecuted call was accepted")
		}
	})
	t.Run("free-form call error or refusal is refused", func(t *testing.T) {
		for _, mutate := range []func(*AcquisitionCall){
			func(call *AcquisitionCall) { call.Error = "worker stderr" },
			func(call *AcquisitionCall) { call.Refused = "budget" },
			func(call *AcquisitionCall) { call.Duplicate = true },
		} {
			tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
			mutate(&tamperedRecord.Passes[0].Calls[0])
			tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
			if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
				t.Fatal("free-form call state was accepted")
			}
		}
	})
	t.Run("pass-two call is refused", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		call := tamperedRecord.Passes[0].Calls[0]
		call.Pass = 2
		call.Executed = false
		call.Status = ""
		tamperedRecord.Passes[1].Calls = []AcquisitionCall{call}
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		if _, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy); err == nil {
			t.Fatal("pass-two call was accepted")
		}
	})
	t.Run("copied serialized exclusion without a valid opening does not block", func(t *testing.T) {
		tamperedRecord, _ := cloneRootedV5Artifact(record, archive)
		index := 0
		forged := AcquisitionFinding{
			Kind: AcquisitionFindingEntryModuleExcluded, Subject: "example.test/dep",
			AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
			CoveredBranches: []string{"forged-branch"}, Qualified: true,
			Coverage: evidencetools.CompletenessComplete,
			Detail:   "copied serialized exclusion",
		}
		tamperedRecord.Findings = CanonicalAcquisitionFindings([]AcquisitionFinding{forged})
		tamperedRecord.FindingsHash = CanonicalAcquisitionFindingsHash(tamperedRecord.Findings)
		tamperedRecord.Hash = CanonicalRootedAcquisitionRecordHash(tamperedRecord)
		rederived, err := RederiveRootedBuildFindings(tamperedRecord, archive, pins, signer.policy)
		if err == nil {
			t.Fatal("copied serialized exclusion was accepted without its opening")
		}
		if rederived.Facts != nil || rederived.Selection != nil {
			t.Fatal("refused copied exclusion left admitted facts or a selection")
		}
	})
}

func cloneRootedV5Artifact(record RootedAcquisitionRecord,
	archive RootedAcquisitionArchive,
) (RootedAcquisitionRecord, RootedAcquisitionArchive) {
	outRecord := record
	outRecord.Passes = append([]AcquisitionPass(nil), record.Passes...)
	for i := range outRecord.Passes {
		outRecord.Passes[i].Calls = append([]AcquisitionCall(nil), record.Passes[i].Calls...)
		for j := range outRecord.Passes[i].Calls {
			if record.Passes[i].Calls[j].ObservationKey != nil {
				key := *record.Passes[i].Calls[j].ObservationKey
				outRecord.Passes[i].Calls[j].ObservationKey = &key
			}
		}
	}
	outRecord.Findings = append([]AcquisitionFinding(nil), record.Findings...)
	outRecord.Residuals = append([]rootedproof.Residual(nil), record.Residuals...)
	outRecord.ObservationRefs = append([]ReachabilityObservationRef(nil), record.ObservationRefs...)
	outRecord.Facts = nil
	outRecord.Selection = nil
	outArchive := archive
	outArchive.Entries = append([]RootedAcquisitionArchiveEntry(nil), archive.Entries...)
	outArchive.Payloads = make(map[string]json.RawMessage, len(archive.Payloads))
	for digest, payload := range archive.Payloads {
		outArchive.Payloads[digest] = append(json.RawMessage(nil), payload...)
	}
	return outRecord, outArchive
}

func rehashRootedV5Artifact(t *testing.T, record *RootedAcquisitionRecord,
	archive *RootedAcquisitionArchive, envelope []byte,
) {
	t.Helper()
	digest := hashBytes(envelope)
	call := &record.Passes[0].Calls[0]
	oldDigest := call.DataSHA256
	call.DataSHA256 = digest
	call.Bytes = int64(len(envelope))
	record.SourceBytes = int64(len(envelope))
	if len(record.ObservationRefs) == 1 {
		record.ObservationRefs[0].PayloadHash = digest
	}
	archive.Entries[0].PayloadSHA256 = digest
	archive.Entries[0].Bytes = int64(len(envelope))
	delete(archive.Payloads, oldDigest)
	archive.Payloads[digest] = append(json.RawMessage(nil), envelope...)
	record.ArchiveHash = CanonicalRootedAcquisitionArchiveHash(*archive)
	record.Hash = CanonicalRootedAcquisitionRecordHash(*record)
}
