package rootedproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type buildTrustFixture struct {
	request     BuildRequest
	set         BuildTableSet
	signer      testSigner
	policy      TrustPolicy
	attestation BuildAttestation
}

type testSigner struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	keyID   string
}

func newTestSigner(t *testing.T, keyID string) testSigner {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return testSigner{private: private, public: public, keyID: keyID}
}

func (s testSigner) publicHex() string { return hex.EncodeToString(s.public) }

func trustEpochFor(epoch string, signer testSigner, kind, normalization string) TrustEpoch {
	return TrustEpoch{
		Epoch:         epoch,
		KeyID:         signer.keyID,
		PublicKey:     signer.publicHex(),
		StatementKind: kind,
		Normalization: normalization,
	}
}

func buildTrustPolicy(t *testing.T, rules []string, epochs ...TrustEpoch) TrustPolicy {
	t.Helper()
	if rules == nil {
		rules = []string{}
	}
	sort.Slice(epochs, func(i, j int) bool { return trustEpochLess(epochs[i], epochs[j]) })
	policy := TrustPolicy{Schema: TrustPolicySchema, Epochs: epochs, ProofRules: rules}
	if err := policy.validate(); err != nil {
		t.Fatalf("test trust policy is invalid: %v", err)
	}
	return policy
}

func TestRootedBuildTrust(t *testing.T) {
	operation := newBuildTrustFixture(t, VariantOperation)
	launcher := newBuildTrustFixture(t, VariantLauncher)

	t.Run("valid operation and launcher attestations", func(t *testing.T) {
		for _, fixture := range []buildTrustFixture{operation, launcher} {
			verified := verifyFixture(t, fixture)
			if verified.Outcome() != BuildComplete {
				t.Fatalf("%s outcome = %q, want complete", fixture.request.Variant, verified.Outcome())
			}
			if !verified.Valid() {
				t.Fatal("verified build is not marked valid")
			}
			if verified.Variant() != fixture.request.Variant {
				t.Fatalf("variant = %q, want %q", verified.Variant(), fixture.request.Variant)
			}
			if verified.Observation() != fixture.request.Observation {
				t.Fatal("verified observation differs from the expected observation")
			}
			if verified.TrustEpoch() != fixture.request.PolicyEpoch {
				t.Fatalf("trust epoch = %q, want %q", verified.TrustEpoch(), fixture.request.PolicyEpoch)
			}
			if verified.KeyID() != fixture.signer.keyID {
				t.Fatalf("key ID = %q, want %q", verified.KeyID(), fixture.signer.keyID)
			}
			tables, ok := verified.Tables()
			if !ok {
				t.Fatal("complete verified build exposes no tables")
			}
			committed, err := CommitBuildTables(fixture.set)
			if err != nil {
				t.Fatal(err)
			}
			if tables != committed {
				t.Fatal("verified table commitments differ from the independently committed tables")
			}
			complete, ok := verified.CompleteSelection()
			if !ok {
				t.Fatal("complete verified build exposes no complete selection")
			}
			if complete.Tables != committed {
				t.Fatal("complete selection tables differ from the commitments")
			}
			for _, key := range fixture.request.Inputs.LookupKeys {
				result, err := verified.Lookup(key)
				if err != nil {
					t.Fatalf("lookup %q: %v", lookupKeySortKey(key), err)
				}
				if result.Membership == nil || result.Nonmembership != nil {
					t.Fatalf("lookup %q is not a verified membership: %+v", lookupKeySortKey(key), result)
				}
			}
			if len(verified.Lookups()) != len(fixture.request.Inputs.LookupKeys) {
				t.Fatalf("verified lookups = %d, want %d", len(verified.Lookups()), len(fixture.request.Inputs.LookupKeys))
			}
			unrequested := LookupKey{Kind: LookupSelectedModulePath, Key: "example.com/unrequested"}
			if _, err := verified.Lookup(unrequested); err == nil {
				t.Fatal("unrequested lookup key was accepted")
			}
		}
	})

	t.Run("digest and envelope bindings", func(t *testing.T) {
		fixture := operation
		raw := mustCanonical(t, fixture.attestation)
		verified := verifyFixture(t, fixture)
		requestDigest, err := BuildRequestDigest(fixture.request)
		if err != nil {
			t.Fatal(err)
		}
		if verified.RequestDigest() != requestDigest {
			t.Fatal("verified request digest differs from the independently derived digest")
		}
		if verified.EnvelopeDigest() != BuildEnvelopeDigest(raw) {
			t.Fatal("verified envelope digest is not the plain SHA-256 transport join")
		}
		statementInput, err := BuildStatementSigningInput(fixture.attestation.Statement)
		if err != nil {
			t.Fatal(err)
		}
		statementDigest := sha256.Sum256(statementInput)
		if verified.StatementDigest() != hex.EncodeToString(statementDigest[:]) {
			t.Fatal("verified statement digest differs from the signed bytes digest")
		}
		proofIdentity, err := BuildProofIdentity(fixture.attestation.Openings)
		if err != nil {
			t.Fatal(err)
		}
		if verified.ProofIdentity() != proofIdentity {
			t.Fatal("verified proof identity differs from the opening digest")
		}
		if !bytes.HasPrefix(statementInput, []byte(DomainBuildStatement+"\x00")) {
			t.Fatal("statement signing input lacks the ASCII domain label and NUL separator")
		}
	})

	t.Run("rejects untrusted and self appointed keys", func(t *testing.T) {
		fixture := operation
		attacker := newTestSigner(t, "attacker-key")
		bundled := testBuildAttestation(t, fixture.request, fixture.set, attacker, fixture.request.PolicyEpoch)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, bundled)); err == nil {
			t.Fatal("a bundled key was accepted as a trust anchor")
		}

		selfAppointed := cloneAttestation(fixture.attestation)
		selfAppointed.Statement.KeyID = fixture.signer.keyID
		selfAppointed.Signature = signUncheckedStatement(t, attacker, selfAppointed.Statement)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, selfAppointed)); err == nil {
			t.Fatal("a signature under a self-appointed key was accepted")
		}

		attackerPolicy := buildTrustPolicy(t, nil, trustEpochFor(fixture.request.PolicyEpoch, attacker, StatementKindBuild, SelectionSemantics))
		if _, err := VerifyBuildAttestation(fixture.request, attackerPolicy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("a policy that does not contain the signer accepted the attestation")
		}
	})

	t.Run("rejects wrong epoch statement kind and normalization", func(t *testing.T) {
		fixture := operation
		otherEpoch := "trust-other-epoch"
		otherRequest := fixture.request
		otherRequest.PolicyEpoch = otherEpoch
		otherAttestation := testBuildAttestation(t, otherRequest, fixture.set, fixture.signer, otherEpoch)
		if _, err := VerifyBuildAttestation(otherRequest, fixture.policy, mustCanonical(t, otherAttestation)); err == nil {
			t.Fatal("a key authorized only for another epoch was accepted")
		}

		censusPolicy := buildTrustPolicy(t, []string{CensusRules}, trustEpochFor(
			fixture.request.PolicyEpoch, fixture.signer, StatementKindCensus, FactsNormalization,
		))
		if _, err := VerifyBuildAttestation(fixture.request, censusPolicy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("a key authorized only for the census statement kind was accepted")
		}

		bothEpochs := buildTrustPolicy(t, nil,
			trustEpochFor(fixture.request.PolicyEpoch, fixture.signer, StatementKindBuild, SelectionSemantics),
			trustEpochFor(otherEpoch, fixture.signer, StatementKindBuild, SelectionSemantics),
		)
		signedOtherEpoch := testBuildAttestation(t, fixture.request, fixture.set, fixture.signer, otherEpoch)
		if _, err := VerifyBuildAttestation(fixture.request, bothEpochs, mustCanonical(t, signedOtherEpoch)); err == nil {
			t.Fatal("a statement signed under another epoch was accepted for the expected request epoch")
		}
	})

	t.Run("rejects unknown semantics and schemas after re-encoding", func(t *testing.T) {
		fixture := operation
		unknown := cloneAttestation(fixture.attestation)
		unknown.Statement.Semantics = "go-rooted-selection.v2"
		unknown.Signature = signUncheckedStatement(t, fixture.signer, unknown.Statement)
		raw := mustCanonical(t, unknown)
		_ = BuildEnvelopeDigest(raw)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, raw); err == nil {
			t.Fatal("an unknown selection semantics version was accepted")
		}

		badSchema := cloneAttestation(fixture.attestation)
		badSchema.Schema = "rooted-build-attestation.v2"
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, badSchema)); err == nil {
			t.Fatal("an unknown attestation schema was accepted")
		}

		badPolicy := fixture.policy
		badPolicy.Schema = "rooted-measurement-trust.v2"
		if _, err := VerifyBuildAttestation(fixture.request, badPolicy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("an unknown trust policy schema was accepted")
		}
	})

	t.Run("rejects cross build session and attempt substitution", func(t *testing.T) {
		fixture := operation
		otherBuild := fixture.request
		otherBuild.Case.InputDigest = testDigest("other-input")
		if _, err := VerifyBuildAttestation(otherBuild, fixture.policy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("an attestation for another build input was accepted")
		}
		otherContent := fixture.request
		otherContent.Case.ContentDigest = testDigest("other-content")
		if _, err := VerifyBuildAttestation(otherContent, fixture.policy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("an attestation for another content digest was accepted")
		}
		otherObservation := fixture.request
		otherObservation.Observation.SessionID = "other-session"
		if _, err := VerifyBuildAttestation(otherObservation, fixture.policy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("an attestation for another session was accepted")
		}
		otherAttempt := fixture.request
		otherAttempt.Observation.Attempt = 2
		if _, err := VerifyBuildAttestation(otherAttempt, fixture.policy, mustCanonical(t, fixture.attestation)); err == nil {
			t.Fatal("an attestation for another attempt was accepted")
		}

		swappedObservation := cloneAttestation(fixture.attestation)
		swappedObservation.Statement.Observation.SessionID = "other-session"
		swappedObservation.Signature = signUncheckedStatement(t, fixture.signer, swappedObservation.Statement)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, swappedObservation)); err == nil {
			t.Fatal("a re-signed statement with a foreign observation was accepted")
		}

		swappedRequest := cloneAttestation(fixture.attestation)
		swappedRequest.Statement.RequestDigest = testDigest("other-request")
		swappedRequest.Signature = signUncheckedStatement(t, fixture.signer, swappedRequest.Statement)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, swappedRequest)); err == nil {
			t.Fatal("a re-signed statement binding another request digest was accepted")
		}

		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, launcher.attestation)); err == nil {
			t.Fatal("an attestation for another variant was accepted")
		}
	})

	t.Run("rejects altered openings and query coverage drift", func(t *testing.T) {
		fixture := operation
		altered := cloneAttestation(fixture.attestation)
		alteredRow := *altered.Openings[0].Leaves[0].Package
		alteredRow.Name = "altered"
		altered.Openings[0].Leaves[0].Package = &alteredRow
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, altered)); err == nil {
			t.Fatal("an altered opening row was accepted after re-encoding the envelope")
		}

		missing := cloneAttestation(fixture.attestation)
		missing.Openings = missing.Openings[1:]
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, missing)); err == nil {
			t.Fatal("a missing lookup query was accepted")
		}

		extra := cloneAttestation(fixture.attestation)
		extraOpening := mustOpenLookup(t, fixture.set, LookupKey{
			Kind: LookupSelectedModulePath, Key: "github.com/dgrijalva/jwt-go/v4",
		})
		extra.Openings = append(extra.Openings, extraOpening)
		sort.Slice(extra.Openings, func(i, j int) bool {
			return tableOpeningLess(extra.Openings[i], extra.Openings[j])
		})
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, extra)); err == nil {
			t.Fatal("an additional lookup query was accepted")
		}

		wrongTable := cloneAttestation(fixture.attestation)
		modulePathOpening := mustOpenLookup(t, fixture.set, LookupKey{
			Kind: LookupSelectedModulePath, Key: "github.com/dgrijalva/jwt-go/v4",
		})
		for i, opening := range wrongTable.Openings {
			key, err := lookupKeyForOpening(opening)
			if err != nil {
				t.Fatal(err)
			}
			if key.Kind == LookupSelectedModule {
				wrongTable.Openings[i] = modulePathOpening
				break
			}
		}
		sort.Slice(wrongTable.Openings, func(i, j int) bool {
			return tableOpeningLess(wrongTable.Openings[i], wrongTable.Openings[j])
		})
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, wrongTable)); err == nil {
			t.Fatal("a lookup opening from the wrong table was accepted")
		}

		tamperedSignature := cloneAttestation(fixture.attestation)
		signature := []byte(tamperedSignature.Signature)
		if signature[len(signature)-1] == '0' {
			signature[len(signature)-1] = '1'
		} else {
			signature[len(signature)-1] = '0'
		}
		tamperedSignature.Signature = string(signature)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, tamperedSignature)); err == nil {
			t.Fatal("a tampered signature was accepted")
		}
	})

	t.Run("rejects statement binding tamper even with a valid signature", func(t *testing.T) {
		fixture := operation
		cases := map[string]func(*BuildStatement){
			"measured build": func(s *BuildStatement) { s.MeasuredBuildDigest = testDigest("other-measured") },
			"input digest":   func(s *BuildStatement) { s.InputDigest = testDigest("other-input") },
			"semantics":      func(s *BuildStatement) { s.Semantics = "go-rooted-selection.v2" },
		}
		for name, mutate := range cases {
			attestation := cloneAttestation(fixture.attestation)
			mutate(&attestation.Statement)
			attestation.Signature = signUncheckedStatement(t, fixture.signer, attestation.Statement)
			if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, attestation)); err == nil {
				t.Fatalf("%s tamper was accepted", name)
			}
		}
	})

	t.Run("rejects unreasonable table counts before signature", func(t *testing.T) {
		fixture := operation
		overLimit := cloneAttestation(fixture.attestation)
		overLimit.Statement.Complete.Tables.Packages.Count = maxTableLeaves + 1
		overLimit.Openings = []TableOpening{}
		if _, err := DecodeBuildAttestation(mustCanonical(t, overLimit)); err == nil || !strings.Contains(err.Error(), "count") {
			t.Fatalf("over-limit table count decode error = %v, want a count rejection", err)
		}

		huge := cloneAttestation(fixture.attestation)
		huge.Statement.Complete.Tables.Packages.Count = 1 << 62
		huge.Openings = []TableOpening{}
		huge.Signature = strings.Repeat("0", 128)
		_, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, huge))
		if err == nil || !strings.Contains(err.Error(), "count") {
			t.Fatalf("unreasonable signed table count error = %v, want a count rejection before signature", err)
		}
	})

	t.Run("rejects invalid roots for unqueried empty tables", func(t *testing.T) {
		fixture := operation
		badRoot := cloneAttestation(fixture.attestation)
		badRoot.Statement.Complete.Tables.RootedOwnersDeclared.Root = testDigest("not-the-empty-root")
		badRoot.Signature = signUncheckedStatement(t, fixture.signer, badRoot.Statement)
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, badRoot)); err == nil {
			t.Fatal("an invalid root for an unqueried empty table was accepted")
		}
	})

	t.Run("verified lookups and residuals are detached", func(t *testing.T) {
		fixture := operation
		verified := verifyFixture(t, fixture)
		ownerKey := LookupKey{Kind: LookupRootedOwnerEffective, Key: "github.com/dgrijalva/jwt-go/v4"}
		ownerResult, err := verified.Lookup(ownerKey)
		if err != nil {
			t.Fatal(err)
		}
		if ownerResult.Membership == nil || ownerResult.Membership.Row.Owner == nil || len(ownerResult.Membership.Row.Owner.Packages) != 1 {
			t.Fatalf("unexpected owner result: %+v", ownerResult)
		}
		ownerResult.Membership.Row.Owner.Packages[0].Name = "mutated"
		ownerResult.Membership.Row.Owner.Coordinates[0].Version = "v9.9.9"
		freshOwner, err := verified.Lookup(ownerKey)
		if err != nil {
			t.Fatal(err)
		}
		if freshOwner.Membership.Row.Owner.Packages[0].Name == "mutated" ||
			freshOwner.Membership.Row.Owner.Coordinates[0].Version == "v9.9.9" {
			t.Fatal("mutating a Lookup result changed the verified owner row")
		}

		moduleKey := LookupKey{Kind: LookupSelectedModule, Key: "github.com/dgrijalva/jwt-go/v4"}
		moduleResult, err := verified.Lookup(moduleKey)
		if err != nil {
			t.Fatal(err)
		}
		moduleResult.Membership.Row.Module.GoModDigest = testDigest("mutated")
		freshModule, err := verified.Lookup(moduleKey)
		if err != nil {
			t.Fatal(err)
		}
		if freshModule.Membership.Row.Module.GoModDigest == testDigest("mutated") {
			t.Fatal("mutating a Lookup result changed the verified module row")
		}

		launcherVerified := verifyFixture(t, newBuildTrustFixture(t, VariantLauncher))
		emptyOwnerResult, err := launcherVerified.Lookup(LookupKey{
			Kind: LookupRootedOwnerDeclared,
			Key:  "github.com/spf13/cobra",
		})
		if err != nil {
			t.Fatal(err)
		}
		if emptyOwnerResult.Membership == nil || emptyOwnerResult.Membership.Row.Owner == nil {
			t.Fatalf("unexpected launcher owner result: %+v", emptyOwnerResult)
		}
		if emptyOwnerResult.Membership.Row.Owner.Packages == nil {
			t.Fatal("detached owner clone changed a non-nil empty packages array to null")
		}
		if len(emptyOwnerResult.Membership.Row.Owner.Packages) != 0 {
			t.Fatalf("launcher owner packages = %+v, want an explicit empty array", emptyOwnerResult.Membership.Row.Owner.Packages)
		}

		for _, result := range verified.Lookups() {
			if result.Membership != nil && result.Membership.Row.Package != nil {
				result.Membership.Row.Package.Name = "mutated"
			}
		}
		for _, result := range verified.Lookups() {
			if result.Membership != nil && result.Membership.Row.Package != nil && result.Membership.Row.Package.Name == "mutated" {
				t.Fatal("mutating a Lookups result changed the verified package row")
			}
		}

		missingRequest := operationBuildRequest()
		missingRequest.Inputs.LookupKeys = append(missingRequest.Inputs.LookupKeys, LookupKey{
			Kind: LookupPackage,
			Key:  "example.com/missing",
		})
		sort.Slice(missingRequest.Inputs.LookupKeys, func(i, j int) bool {
			return lookupKeyLess(missingRequest.Inputs.LookupKeys[i], missingRequest.Inputs.LookupKeys[j])
		})
		missingAttestation := testBuildAttestation(t, missingRequest, fixture.set, fixture.signer, missingRequest.PolicyEpoch)
		missingVerified := verifyFixtureWith(t, missingRequest, fixture.policy, missingAttestation)
		missingResult, err := missingVerified.Lookup(LookupKey{Kind: LookupPackage, Key: "example.com/missing"})
		if err != nil {
			t.Fatal(err)
		}
		if missingResult.Nonmembership == nil || missingResult.Nonmembership.After == nil {
			t.Fatalf("expected a boundary nonmembership: %+v", missingResult)
		}
		missingResult.Nonmembership.After.Package.Name = "mutated"
		missingResult.Nonmembership.After.Position = 99
		freshMissing, err := missingVerified.Lookup(LookupKey{Kind: LookupPackage, Key: "example.com/missing"})
		if err != nil {
			t.Fatal(err)
		}
		if freshMissing.Nonmembership.After.Package.Name == "mutated" || freshMissing.Nonmembership.After.Position == 99 {
			t.Fatal("mutating a nonmembership result changed the verified boundary")
		}

		residual := Residual{
			Reason:             ResidualIncompletePackageStream,
			Scope:              ResidualScope{Lookup: &LookupKey{Kind: LookupPackage, Key: "example.com/missing"}},
			MissingMeasurement: MissingPackageStream,
		}
		gap := testGapAttestation(t, fixture.request, fixture.signer, fixture.request.PolicyEpoch, residual)
		gapVerified := verifyFixtureWith(t, fixture.request, fixture.policy, gap)
		residuals := gapVerified.Residuals()
		if len(residuals) != 1 || residuals[0].Scope.Lookup == nil {
			t.Fatalf("unexpected residuals: %+v", residuals)
		}
		residuals[0].Scope.Lookup.Key = "mutated"
		freshResiduals := gapVerified.Residuals()
		if freshResiduals[0].Scope.Lookup.Key == "mutated" {
			t.Fatal("mutating a Residual changed the verified gap scope")
		}
	})

	t.Run("signed gap verifies as a gap", func(t *testing.T) {
		fixture := operation
		residual := Residual{
			Reason: ResidualIncompletePackageStream,
			Scope: ResidualScope{Lookup: &LookupKey{
				Kind: LookupPackage,
				Key:  "example.com/missing",
			}},
			MissingMeasurement: MissingPackageStream,
		}
		gap := testGapAttestation(t, fixture.request, fixture.signer, fixture.request.PolicyEpoch, residual)
		verified := verifyFixtureWith(t, fixture.request, fixture.policy, gap)
		if verified.Outcome() != BuildGap {
			t.Fatalf("outcome = %q, want gap", verified.Outcome())
		}
		if _, ok := verified.CompleteSelection(); ok {
			t.Fatal("gap exposes a complete selection")
		}
		if _, ok := verified.Tables(); ok {
			t.Fatal("gap exposes table commitments")
		}
		residuals := verified.Residuals()
		if len(residuals) != 1 || residuals[0].Reason != residual.Reason || residuals[0].MissingMeasurement != residual.MissingMeasurement {
			t.Fatalf("gap residuals = %+v", residuals)
		}
		if residuals[0].Scope.Lookup == nil || *residuals[0].Scope.Lookup != *residual.Scope.Lookup {
			t.Fatalf("gap residual scope = %+v", residuals[0].Scope)
		}
		if _, err := verified.Lookup(fixture.request.Inputs.LookupKeys[0]); err == nil {
			t.Fatal("gap exposed a linkage lookup")
		}

		withOpening := cloneAttestation(gap)
		withOpening.Openings = []TableOpening{mustOpenLookup(t, fixture.set, fixture.request.Inputs.LookupKeys[0])}
		if _, err := VerifyBuildAttestation(fixture.request, fixture.policy, mustCanonical(t, withOpening)); err == nil {
			t.Fatal("gap with openings was accepted")
		}
	})

	t.Run("trust policy decoding is closed", func(t *testing.T) {
		fixture := operation
		policy := fixture.policy
		raw := mustCanonical(t, policy)
		decoded, err := DecodeTrustPolicy(raw)
		if err != nil {
			t.Fatalf("decode valid policy: %v", err)
		}
		if decoded.Schema != TrustPolicySchema || len(decoded.Epochs) != 1 {
			t.Fatalf("decoded policy = %+v", decoded)
		}
		if !decoded.AcceptsProofRule(CensusRules) {
			t.Fatal("valid policy does not accept its configured proof rule")
		}
		if decoded.AcceptsProofRule("rooted-census-rules.v2") {
			t.Fatal("policy accepted an unconfigured proof rule")
		}

		bad := []struct {
			name string
			raw  []byte
		}{
			{"unknown field", mutateCanonical(t, raw, func(m map[string]any) { m["extra"] = 1 })},
			{"trailing bytes", append(append([]byte(nil), raw...), ' ')},
			{"duplicate member", injectDuplicate(raw, `"schema":`, `"schema":"rooted-measurement-trust.v1","schema":`)},
			{"wrong schema", mutateCanonical(t, raw, func(m map[string]any) { m["schema"] = "rooted-measurement-trust.v2" })},
			{"no epochs", mutateCanonical(t, raw, func(m map[string]any) { m["epochs"] = []any{} })},
			{"uppercase public key", mutateCanonical(t, raw, func(m map[string]any) {
				epochs := array(t, m["epochs"])
				object(t, epochs[0])["public_key"] = strings.ToUpper(fixture.signer.publicHex())
			})},
			{"unknown statement kind", mutateCanonical(t, raw, func(m map[string]any) {
				epochs := array(t, m["epochs"])
				object(t, epochs[0])["statement_kind"] = "verdict"
			})},
			{"unsorted proof rules", mutateCanonical(t, raw, func(m map[string]any) {
				m["proof_rules"] = []any{"rooted-census-rules.v2", CensusRules}
			})},
			{"build epoch census normalization", mutateCanonical(t, raw, func(m map[string]any) {
				epochs := array(t, m["epochs"])
				object(t, epochs[0])["normalization"] = FactsNormalization
			})},
			{"unknown proof rule", mutateCanonical(t, raw, func(m map[string]any) {
				m["proof_rules"] = []any{"rooted-census-rules.v2"}
			})},
		}
		for _, test := range bad {
			if _, err := DecodeTrustPolicy(test.raw); err == nil {
				t.Fatalf("%s policy was accepted", test.name)
			}
		}

		censusWithoutRule := TrustPolicy{
			Schema: TrustPolicySchema,
			Epochs: []TrustEpoch{trustEpochFor(
				fixture.request.PolicyEpoch, fixture.signer, StatementKindCensus, FactsNormalization,
			)},
			ProofRules: []string{},
		}
		if _, err := DecodeTrustPolicy(mustCanonical(t, censusWithoutRule)); err == nil {
			t.Fatal("census epoch without an accepted proof rule was accepted")
		}

		unsortedEpochs := policy
		second := trustEpochFor("trust-other", fixture.signer, StatementKindCensus, FactsNormalization)
		unsortedEpochs.Epochs = []TrustEpoch{second, policy.Epochs[0]}
		if _, err := DecodeTrustPolicy(mustCanonical(t, unsortedEpochs)); err == nil {
			t.Fatal("unsorted trust epochs were accepted")
		}

		differentKeys := policy
		differentKeys.Epochs = []TrustEpoch{
			policy.Epochs[0],
			trustEpochFor(policy.Epochs[0].Epoch, newTestSigner(t, policy.Epochs[0].KeyID), StatementKindCensus, FactsNormalization),
		}
		sort.Slice(differentKeys.Epochs, func(i, j int) bool {
			return trustEpochLess(differentKeys.Epochs[i], differentKeys.Epochs[j])
		})
		if _, err := DecodeTrustPolicy(mustCanonical(t, differentKeys)); err == nil {
			t.Fatal("one key ID bound to two public keys was accepted")
		}
	})
}

func TestRootedBuildSignedVectors(t *testing.T) {
	type expectedVariant struct {
		RequestDigest   string `json:"request_digest"`
		StatementDigest string `json:"statement_digest"`
		EnvelopeDigest  string `json:"envelope_digest"`
		ProofIdentity   string `json:"proof_identity"`
	}
	var expected struct {
		PublicKey string          `json:"public_key"`
		Operation expectedVariant `json:"operation"`
		Launcher  expectedVariant `json:"launcher"`
	}
	expectedRaw, err := os.ReadFile(filepath.Join("testdata", "signed_expected.json"))
	if err != nil {
		t.Fatalf("read signed expected metadata: %v", err)
	}
	if err := json.Unmarshal(expectedRaw, &expected); err != nil {
		t.Fatalf("decode signed expected metadata: %v", err)
	}
	policyRaw, err := os.ReadFile(filepath.Join("testdata", "signed_trust_policy.json"))
	if err != nil {
		t.Fatalf("read signed trust policy: %v", err)
	}
	policy, err := DecodeTrustPolicy(policyRaw)
	if err != nil {
		t.Fatalf("decode signed trust policy: %v", err)
	}
	if len(policy.Epochs) != 1 || policy.Epochs[0].PublicKey != expected.PublicKey {
		t.Fatalf("fixed trust policy public key = %+v, want %s", policy.Epochs, expected.PublicKey)
	}

	tests := []struct {
		name            string
		requestFile     string
		attestationFile string
		want            expectedVariant
	}{
		{"operation", "signed_request_operation.json", "signed_attestation_operation.json", expected.Operation},
		{"launcher", "signed_request_launcher.json", "signed_attestation_launcher.json", expected.Launcher},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			requestRaw, err := os.ReadFile(filepath.Join("testdata", test.requestFile))
			if err != nil {
				t.Fatalf("read request vector: %v", err)
			}
			request, err := DecodeBuildRequest(requestRaw)
			if err != nil {
				t.Fatalf("decode request vector: %v", err)
			}
			attestationRaw, err := os.ReadFile(filepath.Join("testdata", test.attestationFile))
			if err != nil {
				t.Fatalf("read attestation vector: %v", err)
			}
			verified, err := VerifyBuildAttestation(request, policy, attestationRaw)
			if err != nil {
				t.Fatalf("verify fixed signed vector: %v", err)
			}
			if verified.RequestDigest() != test.want.RequestDigest {
				t.Fatalf("request digest = %s, want %s", verified.RequestDigest(), test.want.RequestDigest)
			}
			if verified.StatementDigest() != test.want.StatementDigest {
				t.Fatalf("statement digest = %s, want %s", verified.StatementDigest(), test.want.StatementDigest)
			}
			if verified.EnvelopeDigest() != test.want.EnvelopeDigest {
				t.Fatalf("envelope digest = %s, want %s", verified.EnvelopeDigest(), test.want.EnvelopeDigest)
			}
			if verified.ProofIdentity() != test.want.ProofIdentity {
				t.Fatalf("proof identity = %s, want %s", verified.ProofIdentity(), test.want.ProofIdentity)
			}
			if got := BuildEnvelopeDigest(attestationRaw); got != test.want.EnvelopeDigest {
				t.Fatalf("raw envelope digest = %s, want %s", got, test.want.EnvelopeDigest)
			}
			for _, key := range request.Inputs.LookupKeys {
				result, err := verified.Lookup(key)
				if err != nil {
					t.Fatalf("fixed vector lookup %q: %v", lookupKeySortKey(key), err)
				}
				if result.Membership == nil {
					t.Fatalf("fixed vector lookup %q is not a membership", lookupKeySortKey(key))
				}
			}
		})
	}
}

func TestRootedBuildRepinnedTamper(t *testing.T) {
	baseRequest := operationBuildRequest()
	set := operationTrustSet()
	oldEpoch := "trust-2026-11"
	newEpoch := "trust-2026-12"
	oldRequest := baseRequest
	oldRequest.PolicyEpoch = oldEpoch
	newRequest := baseRequest
	newRequest.PolicyEpoch = newEpoch

	oldSigner := newTestSigner(t, "measurement-key-old")
	newSigner := newTestSigner(t, "measurement-key-new")
	oldPolicy := buildTrustPolicy(t, nil,
		trustEpochFor(oldEpoch, oldSigner, StatementKindBuild, SelectionSemantics),
	)
	newPolicy := buildTrustPolicy(t, nil,
		trustEpochFor(newEpoch, newSigner, StatementKindBuild, SelectionSemantics),
	)
	oldAttestation := testBuildAttestation(t, oldRequest, set, oldSigner, oldEpoch)
	oldRaw := mustCanonical(t, oldAttestation)
	if _, err := VerifyBuildAttestation(oldRequest, oldPolicy, oldRaw); err != nil {
		t.Fatalf("old pinned attestation rejected: %v", err)
	}

	if _, err := VerifyBuildAttestation(oldRequest, newPolicy, oldRaw); err == nil {
		t.Fatal("re-pinned policy accepted an attestation from the removed epoch and key")
	}
	newAttestation := testBuildAttestation(t, newRequest, set, newSigner, newEpoch)
	newRaw := mustCanonical(t, newAttestation)
	if _, err := VerifyBuildAttestation(newRequest, newPolicy, newRaw); err != nil {
		t.Fatalf("new pinned attestation rejected: %v", err)
	}
	if _, err := VerifyBuildAttestation(newRequest, newPolicy, oldRaw); err == nil {
		t.Fatal("old attestation was accepted for the new pinned request")
	}

	// Rotating the public key under the same key ID must not let the old
	// signature survive; the verifier uses the policy key, never a key carried
	// by the receipt.
	rotatedPolicy := buildTrustPolicy(t, nil, TrustEpoch{
		Epoch:         oldEpoch,
		KeyID:         oldSigner.keyID,
		PublicKey:     newSigner.publicHex(),
		StatementKind: StatementKindBuild,
		Normalization: SelectionSemantics,
	})
	if _, err := VerifyBuildAttestation(oldRequest, rotatedPolicy, oldRaw); err == nil {
		t.Fatal("old signature survived a same-key-ID public key repin")
	}

	// A re-signed statement that moved to the new epoch but kept the old
	// request binding is still rejected against the old request.
	movedEpoch := cloneAttestation(oldAttestation)
	movedEpoch.Statement.TrustEpoch = newEpoch
	movedEpoch.Statement.KeyID = newSigner.keyID
	movedEpoch.Signature = signUncheckedStatement(t, newSigner, movedEpoch.Statement)
	if _, err := VerifyBuildAttestation(oldRequest, newPolicy, mustCanonical(t, movedEpoch)); err == nil {
		t.Fatal("a statement moved to another epoch was accepted for the old request")
	}

	// An old attestation that relabels its key ID is rejected even after the
	// envelope and record hashes are recomputed.
	relabelled := cloneAttestation(oldAttestation)
	relabelled.Statement.KeyID = newSigner.keyID
	if _, err := VerifyBuildAttestation(oldRequest, newPolicy, mustCanonical(t, relabelled)); err == nil {
		t.Fatal("a relabelled key ID was accepted")
	}

	// Explicit historical epochs remain usable until the policy removes them.
	historical := buildTrustPolicy(t, nil,
		trustEpochFor(oldEpoch, oldSigner, StatementKindBuild, SelectionSemantics),
		trustEpochFor(newEpoch, newSigner, StatementKindBuild, SelectionSemantics),
	)
	if _, err := VerifyBuildAttestation(oldRequest, historical, oldRaw); err != nil {
		t.Fatalf("explicit historical epoch rejected: %v", err)
	}
	if _, err := VerifyBuildAttestation(newRequest, historical, newRaw); err != nil {
		t.Fatalf("new epoch rejected alongside a historical epoch: %v", err)
	}

	// Recomputing every transport-level digest does not repair an unknown
	// semantics version.
	unknown := cloneAttestation(oldAttestation)
	unknown.Statement.Semantics = "go-rooted-selection.v9"
	unknown.Signature = signUncheckedStatement(t, newSigner, unknown.Statement)
	unknownRaw := mustCanonical(t, unknown)
	if _, err := BuildProofIdentity(unknown.Openings); err != nil {
		t.Fatalf("proof identity: %v", err)
	}
	_ = BuildEnvelopeDigest(unknownRaw)
	if _, err := VerifyBuildAttestation(newRequest, historical, unknownRaw); err == nil {
		t.Fatal("unknown semantics survived full transport rehashing")
	}
}

func newBuildTrustFixture(t *testing.T, variant Variant) buildTrustFixture {
	t.Helper()
	var request BuildRequest
	var set BuildTableSet
	if variant == VariantOperation {
		request = operationBuildRequest()
		set = operationTrustSet()
	} else {
		request = launcherBuildRequest()
		set = launcherTrustSet()
	}
	signer := newTestSigner(t, "rooted-trusted-key")
	policy := buildTrustPolicy(t, []string{CensusRules},
		trustEpochFor(request.PolicyEpoch, signer, StatementKindBuild, SelectionSemantics),
	)
	return buildTrustFixture{
		request:     request,
		set:         set,
		signer:      signer,
		policy:      policy,
		attestation: testBuildAttestation(t, request, set, signer, request.PolicyEpoch),
	}
}

func operationTrustSet() BuildTableSet {
	const modulePath = "github.com/dgrijalva/jwt-go/v4"
	return BuildTableSet{
		SelectedModules: []SelectedModuleRow{{
			PathIndex:        0,
			Path:             modulePath,
			Version:          "v4.0.0",
			EffectivePath:    modulePath,
			EffectiveVersion: "v4.0.0",
			GoModDigest:      testDigest("jwt-go-mod"),
			ZipDigest:        testDigest("jwt-zip"),
		}},
		SelectedModulePaths: []SelectedModulePathRow{{PathIndex: 0, Path: modulePath}},
		Packages: []PackageRow{{
			ImportPath: modulePath,
			Owner:      modulePath,
			Name:       "jwt",
		}},
		RootedOwnersEffective: []OwnerIndexRow{{
			ModulePath:  modulePath,
			Packages:    []OwnerPackageRef{{ImportPath: modulePath, Name: "jwt"}},
			Coordinates: []OwnerCoordinate{{Path: modulePath, Version: "v4.0.0"}},
		}},
	}
}

func launcherTrustSet() BuildTableSet {
	const modulePath = "github.com/spf13/cobra"
	return BuildTableSet{
		SelectedModules: []SelectedModuleRow{{
			PathIndex:        0,
			Path:             modulePath,
			Version:          "v1.9.1",
			EffectivePath:    modulePath,
			EffectiveVersion: "v1.9.1",
			GoModDigest:      testDigest("cobra-go-mod"),
			ZipDigest:        testDigest("cobra-zip"),
		}},
		SelectedModulePaths: []SelectedModulePathRow{{PathIndex: 0, Path: modulePath}},
		RootedOwnersDeclared: []OwnerIndexRow{{
			ModulePath:  modulePath,
			Packages:    []OwnerPackageRef{},
			Coordinates: []OwnerCoordinate{{Declared: true, Path: modulePath, Version: "v1.9.1"}},
		}},
		RootedOwnersEffective: []OwnerIndexRow{{
			ModulePath:  modulePath,
			Packages:    []OwnerPackageRef{},
			Coordinates: []OwnerCoordinate{{Path: modulePath, Version: "v1.9.1"}},
		}},
	}
}

func testBuildAttestation(t *testing.T, request BuildRequest, set BuildTableSet, signer testSigner, epoch string) BuildAttestation {
	t.Helper()
	tables, err := CommitBuildTables(set)
	if err != nil {
		t.Fatalf("commit tables: %v", err)
	}
	openings := make([]TableOpening, 0, len(request.Inputs.LookupKeys))
	for _, key := range request.Inputs.LookupKeys {
		openings = append(openings, mustOpenLookup(t, set, key))
	}
	sort.Slice(openings, func(i, j int) bool { return tableOpeningLess(openings[i], openings[j]) })
	requestDigest, err := BuildRequestDigest(request)
	if err != nil {
		t.Fatalf("request digest: %v", err)
	}
	statement := BuildStatement{
		Variant:             request.Variant,
		RequestDigest:       requestDigest,
		Observation:         request.Observation,
		TrustEpoch:          epoch,
		KeyID:               signer.keyID,
		Semantics:           SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             BuildComplete,
		Complete: &CompleteSelection{
			Tables:        tables,
			Stdlib:        StdlibSelection{BuildIdentity: testDigest("stdlib"), Stream: StreamMeasurement{Digest: testDigest("stdlib-stream"), Size: 0}},
			PackageStream: StreamMeasurement{Digest: testDigest("package-stream"), Size: 0},
			ModuleStream:  StreamMeasurement{Digest: testDigest("module-stream"), Size: 0},
		},
	}
	attestation := BuildAttestation{
		Schema:    SchemaBuildAttestation,
		Variant:   request.Variant,
		Statement: statement,
		Signature: signStatement(t, signer, statement),
		Openings:  openings,
	}
	if err := attestation.validate(); err != nil {
		t.Fatalf("test attestation is invalid: %v", err)
	}
	return attestation
}

func testGapAttestation(t *testing.T, request BuildRequest, signer testSigner, epoch string, residual Residual) BuildAttestation {
	t.Helper()
	requestDigest, err := BuildRequestDigest(request)
	if err != nil {
		t.Fatalf("request digest: %v", err)
	}
	statement := BuildStatement{
		Variant:             request.Variant,
		RequestDigest:       requestDigest,
		Observation:         request.Observation,
		TrustEpoch:          epoch,
		KeyID:               signer.keyID,
		Semantics:           SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             BuildGap,
		Gap:                 &GapSelection{Residuals: []Residual{residual}},
	}
	attestation := BuildAttestation{
		Schema:    SchemaBuildAttestation,
		Variant:   request.Variant,
		Statement: statement,
		Signature: signStatement(t, signer, statement),
		Openings:  []TableOpening{},
	}
	if err := attestation.validate(); err != nil {
		t.Fatalf("test gap attestation is invalid: %v", err)
	}
	return attestation
}

func signStatement(t *testing.T, signer testSigner, statement BuildStatement) string {
	t.Helper()
	input, err := BuildStatementSigningInput(statement)
	if err != nil {
		t.Fatalf("statement signing input: %v", err)
	}
	return hex.EncodeToString(ed25519.Sign(signer.private, input))
}

func signUncheckedStatement(t *testing.T, signer testSigner, statement BuildStatement) string {
	t.Helper()
	raw, err := EncodeCanonical(statement)
	if err != nil {
		t.Fatalf("encode unchecked statement: %v", err)
	}
	return hex.EncodeToString(ed25519.Sign(signer.private, domainInput(DomainBuildStatement, raw)))
}

func verifyFixture(t *testing.T, fixture buildTrustFixture) VerifiedBuild {
	t.Helper()
	return verifyFixtureWith(t, fixture.request, fixture.policy, fixture.attestation)
}

func verifyFixtureWith(t *testing.T, request BuildRequest, policy TrustPolicy, attestation BuildAttestation) VerifiedBuild {
	t.Helper()
	verified, err := VerifyBuildAttestation(request, policy, mustCanonical(t, attestation))
	if err != nil {
		t.Fatalf("verify build attestation: %v", err)
	}
	return verified
}

func cloneAttestation(attestation BuildAttestation) BuildAttestation {
	out := attestation
	out.Openings = make([]TableOpening, len(attestation.Openings))
	for i, opening := range attestation.Openings {
		opened := opening
		opened.Leaves = append([]OpeningLeaf(nil), opening.Leaves...)
		paths := opening.Paths
		opened.Paths = make([][]string, len(paths))
		for j := range paths {
			if paths[j] == nil {
				opened.Paths[j] = nil
				continue
			}
			opened.Paths[j] = append([]string{}, paths[j]...)
		}
		out.Openings[i] = opened
	}
	if attestation.Statement.Complete != nil {
		complete := *attestation.Statement.Complete
		out.Statement.Complete = &complete
	}
	if attestation.Statement.Gap != nil {
		gap := *attestation.Statement.Gap
		gap.Residuals = append([]Residual(nil), attestation.Statement.Gap.Residuals...)
		out.Statement.Gap = &gap
	}
	return out
}
