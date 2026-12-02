package rootedproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"testing"
)

const (
	censusOperationPackage = "github.com/labstack/echo/v4/middleware"
	censusOperationOwner   = "github.com/labstack/echo/v4"
	censusOperationFile    = "middleware/jwt.go"
	censusLauncherPackage  = "github.com/zricethezav/gitleaks/v8/cmd"
	censusLauncherOwner    = "github.com/zricethezav/gitleaks/v8"
	censusLauncherFile     = "cmd/root.go"
)

type censusFactsFixture struct {
	variant      Variant
	buildRequest BuildRequest
	buildSigner  testSigner
	censusSigner testSigner
	policy       TrustPolicy
	build        VerifiedBuild
	request      CensusRequest
	call         CallIdentity
	certificate  CensusCertificate
	envelope     []byte
	siteUnit     UnitID
	emptyUnit    UnitID
}

func newCensusFactsFixture(t *testing.T, variant Variant) *censusFactsFixture {
	t.Helper()
	return newCensusFactsFixtureWith(t, variant, "", "")
}

// newCensusFactsFixtureWith builds one fully valid, independently signed
// census fixture. censusFileDigest and censusOwner optionally replace the
// signed census-side identities while the pass-one lookup tables keep the
// canonical values; the result is internally consistent but disagreeing with
// the independently verified selection.
func newCensusFactsFixtureWith(t *testing.T, variant Variant, censusFileDigest, censusOwner string) *censusFactsFixture {
	t.Helper()
	buildRequest, buildSet, packagePath, packageOwner, filePath, passOneFileDigest := censusBuildFixture(t, variant)
	return newCensusFactsFixtureFor(t, variant, buildRequest, buildSet, packagePath, packageOwner, filePath, passOneFileDigest, censusFileDigest, censusOwner)
}

func newCensusFactsFixtureFor(t *testing.T, variant Variant, buildRequest BuildRequest, buildSet BuildTableSet, packagePath, packageOwner, filePath, passOneFileDigest, censusFileDigest, censusOwner string) *censusFactsFixture {
	t.Helper()
	buildSigner := newTestSigner(t, "census-build-"+string(variant))
	censusSigner := newTestSigner(t, "census-facts-"+string(variant))
	policy := buildTrustPolicy(t, []string{CensusRules},
		trustEpochFor(buildRequest.PolicyEpoch, buildSigner, StatementKindBuild, SelectionSemantics),
		trustEpochFor(buildRequest.PolicyEpoch, censusSigner, StatementKindCensus, FactsNormalization),
	)
	buildAttestation := testBuildAttestation(t, buildRequest, buildSet, buildSigner, buildRequest.PolicyEpoch)
	build, err := VerifyBuildAttestation(buildRequest, policy, mustCanonical(t, buildAttestation))
	if err != nil {
		t.Fatalf("verify build fixture: %v", err)
	}

	fileDigest := passOneFileDigest
	if censusFileDigest != "" {
		fileDigest = censusFileDigest
	}
	unitOwner := packageOwner
	if censusOwner != "" {
		unitOwner = censusOwner
	}
	file := SelectedFileBinding{Path: filePath, Digest: fileDigest}

	var rootKind RootEntryKind
	var rootSymbol, functionSymbol, emptySymbol, entrypoint string
	var callee SymbolRef
	switch variant {
	case VariantOperation:
		rootKind, rootSymbol, functionSymbol, emptySymbol = RootAPI, "JWT", "JWT", "NoEvents"
		entrypoint = "./middleware"
		callee = SymbolRef{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Pointer: true, Member: "VerifyAudience"}
	case VariantLauncher:
		rootKind, rootSymbol, functionSymbol, emptySymbol = RootEntry, "main", "RunE", "NoLauncherEvents"
		entrypoint = "."
		callee = SymbolRef{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: true, Member: "Execute"}
	default:
		t.Fatalf("unsupported variant %q", variant)
	}

	root := RootIdentity{
		Kind:            rootKind,
		Package:         packagePath,
		Symbol:          rootSymbol,
		Entrypoint:      entrypoint,
		File:            file,
		DeclarationSpan: ByteSpan{Start: 100, End: 400},
	}
	function := UnitID{
		Kind:        UnitFunction,
		Package:     packagePath,
		Owner:       unitOwner,
		File:        file,
		Declaration: DeclarationRef{Symbol: functionSymbol, Span: ByteSpan{Start: 100, End: 400}},
		CallKind:    CallKindNone,
	}
	siteSpan := ByteSpan{Start: 120, End: 160}
	site := UnitID{
		Kind:        UnitSite,
		Package:     packagePath,
		Owner:       unitOwner,
		File:        file,
		Declaration: DeclarationRef{Symbol: functionSymbol, Span: ByteSpan{Start: 100, End: 400}},
		SiteSpan:    &siteSpan,
		CallKind:    CallKindStatic,
	}
	emptyUnit := UnitID{
		Kind:        UnitFunction,
		Package:     packagePath,
		Owner:       unitOwner,
		File:        file,
		Declaration: DeclarationRef{Symbol: emptySymbol, Span: ByteSpan{Start: 500, End: 540}},
		CallKind:    CallKindNone,
	}

	rootEvents := []EventRow{{
		Index: 0,
		Kind:  EventRootInitializer,
		Root:  &RootEvent{Root: root, Initialization: []ValueTransfer{}},
	}}
	functionEvents := []EventRow{{
		Index: 0,
		Kind:  EventCall,
		Call: &CallEvent{
			Callee:      callee,
			ReturnTo:    function,
			Kind:        CallKindStatic,
			Arguments:   []ValueRef{},
			FormalSlots: []FormalSlot{},
		},
	}}
	emptyUnitEvents := []EventRow{}
	siteEvents := []EventRow{
		{
			Index:     0,
			Kind:      EventControlFlowSuccessor,
			Successor: &SuccessorEvent{To: function, Edge: EdgeUnconditional},
		},
		{
			Index:     1,
			Kind:      EventControlFlowSuccessor,
			Successor: &SuccessorEvent{To: emptyUnit, Edge: EdgeDefer},
		},
		{
			Index: 2,
			Kind:  EventWrite,
			Write: &WriteEvent{
				Target: ValueRef{Unit: function, Symbol: "enabled"},
				Kind:   WriteDirect,
				Value: ValueSource{
					Kind:    ValueSourceLiteral,
					Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: censusBool(false)},
				},
			},
		},
	}

	call := CallIdentity{
		Observation: testObservation(string(variant), "pass-two", "rooted-census-certificate", "obs-census-"+string(variant)),
		CallID:      "call-" + string(variant),
	}
	request := CensusRequest{
		Schema:                 SchemaCensusRequest,
		Variant:                variant,
		Observation:            call.Observation,
		BuildRequestDigest:     build.RequestDigest(),
		CaseDigest:             testDigest("census-case-" + string(variant)),
		PassOneObservation:     build.Observation(),
		PassOneEnvelopeDigest:  build.EnvelopeDigest(),
		PassOneStatementDigest: build.StatementDigest(),
		Batch: CensusBatch{
			Digest:          testDigest("census-batch-" + string(variant)),
			ServicedKeys:    append([]BranchKey(nil), buildRequest.Inputs.ServicedKeys...),
			LookupKeys:      append([]LookupKey(nil), buildRequest.Inputs.LookupKeys...),
			AffectedIndices: append([]int(nil), buildRequest.Inputs.AffectedIndices...),
		},
	}
	switch variant {
	case VariantOperation:
		request.Operation = &OperationCensusInputs{
			RequirementHashes: append([]string(nil), buildRequest.Operation.RequirementHashes...),
			Selectors: []OperationSelector{
				{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Pointer: false, Member: "VerifyAudience"},
				{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Pointer: true, Member: "Valid"},
			},
		}
	case VariantLauncher:
		request.Launcher = &LauncherCensusInputs{
			AuthorityDigest: buildRequest.Launcher.AuthorityDigest,
			CatalogueDigest: buildRequest.Launcher.CatalogueDigest,
			Catalogue: []LauncherCatalogueRow{
				{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: false, Member: "ExecuteC"},
				{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: true, Member: "Execute"},
			},
			AuthorizedBranches: append([]BranchKey(nil), request.Batch.ServicedKeys...),
			Configuration: LauncherConfiguration{
				Mode:   buildRequest.Configuration.Mode,
				Digest: buildRequest.Configuration.Digest,
			},
		}
	}
	requestDigest, err := CensusRequestDigest(request)
	if err != nil {
		t.Fatalf("census request digest: %v", err)
	}
	statement := CensusFactStatement{
		Variant:                variant,
		RequestDigest:          requestDigest,
		PassOneStatementDigest: build.StatementDigest(),
		PassOneEnvelopeDigest:  build.EnvelopeDigest(),
		ProducingCall:          call,
		TrustEpoch:             build.TrustEpoch(),
		KeyID:                  censusSigner.keyID,
		Normalization:          FactsNormalization,
		Roots: []RootCommitment{{
			Root:   root,
			Events: mustCommitCensusBucket(t, TableRootEvents, rootEvents),
		}},
		Units: []UnitCommitment{
			{Unit: function, Events: mustCommitCensusBucket(t, TableUnitEvents, functionEvents)},
			{Unit: site, Events: mustCommitCensusBucket(t, TableUnitEvents, siteEvents)},
			{Unit: emptyUnit, Events: mustCommitCensusBucket(t, TableUnitEvents, emptyUnitEvents)},
		},
		SelectedFiles: []SelectedFileBinding{file},
	}
	openings := []TableOpening{
		{Table: TableRootEvents, Root: censusRootPtr(root), Kind: OpeningComplete, Leaves: censusLeaves(rootEvents)},
		{Table: TableUnitEvents, Unit: censusUnitPtr(function), Kind: OpeningComplete, Leaves: censusLeaves(functionEvents)},
		{Table: TableUnitEvents, Unit: censusUnitPtr(site), Kind: OpeningComplete, Leaves: censusLeaves(siteEvents)},
		{Table: TableUnitEvents, Unit: censusUnitPtr(emptyUnit), Kind: OpeningComplete, Leaves: []OpeningLeaf{}},
	}
	certificate := CensusCertificate{
		Schema:  SchemaCensusCertificate,
		Variant: variant,
		FactStatement: SignedFactStatement{
			Statement: statement,
		},
		Openings:  openings,
		Proof:     CensusProof{Rules: CensusRules, Steps: []ProofStep{}},
		Residuals: []Residual{},
	}
	sortCensusCertificate(t, &certificate)
	certificate.FactStatement.Signature = signCensusFacts(t, censusSigner, certificate.FactStatement.Statement)
	return &censusFactsFixture{
		variant:      variant,
		buildRequest: buildRequest,
		buildSigner:  buildSigner,
		censusSigner: censusSigner,
		policy:       policy,
		build:        build,
		request:      request,
		call:         call,
		certificate:  certificate,
		envelope:     mustCanonical(t, certificate),
		siteUnit:     site,
		emptyUnit:    emptyUnit,
	}
}

func censusBuildFixture(t *testing.T, variant Variant) (BuildRequest, BuildTableSet, string, string, string, string) {
	t.Helper()
	var request BuildRequest
	var set BuildTableSet
	var packagePath, owner, filePath, packageName string
	switch variant {
	case VariantOperation:
		request, set = operationBuildRequest(), operationTrustSet()
		packagePath, owner, filePath, packageName = censusOperationPackage, censusOperationOwner, censusOperationFile, "middleware"
	case VariantLauncher:
		request, set = launcherBuildRequest(), launcherTrustSet()
		packagePath, owner, filePath, packageName = censusLauncherPackage, censusLauncherOwner, censusLauncherFile, "cmd"
	default:
		t.Fatalf("unsupported variant %q", variant)
	}
	fileDigest := testDigest("census-file-" + string(variant))
	set.Packages = append(set.Packages, PackageRow{ImportPath: packagePath, Owner: owner, Name: packageName})
	set.SelectedFiles = append(set.SelectedFiles, SelectedFileRow{
		Package: packagePath,
		Origin:  FileOriginModule,
		Path:    filePath,
		Digest:  fileDigest,
		Size:    4096,
	})
	ownerPackages := []OwnerPackageRef{{ImportPath: packagePath, Name: packageName}}
	set.RootedOwnersDeclared = append(set.RootedOwnersDeclared, OwnerIndexRow{
		ModulePath:  owner,
		Packages:    ownerPackages,
		Coordinates: []OwnerCoordinate{{Declared: true, Path: owner}},
	})
	set.RootedOwnersEffective = append(set.RootedOwnersEffective, OwnerIndexRow{
		ModulePath:  owner,
		Packages:    ownerPackages,
		Coordinates: []OwnerCoordinate{{Path: owner}},
	})
	request.Inputs.LookupKeys = append(request.Inputs.LookupKeys,
		LookupKey{Kind: LookupPackage, Key: packagePath},
		LookupKey{Kind: LookupRootedOwnerDeclared, Key: owner},
		LookupKey{Kind: LookupRootedOwnerEffective, Key: owner},
		LookupKey{Kind: LookupSelectedFile, Key: filePath, Package: packagePath},
	)
	sort.Slice(request.Inputs.LookupKeys, func(i, j int) bool {
		return lookupKeyLess(request.Inputs.LookupKeys[i], request.Inputs.LookupKeys[j])
	})
	return request, set, packagePath, owner, filePath, fileDigest
}

// newCensusReplacementFixture models a valid replacement build: package P is
// declared under module A and selected effectively from module B, while B also
// declares an unrelated package Q. The declared index for B legitimately omits
// P, so only the effective-owner index asserts P's effective ownership.
func newCensusReplacementFixture(t *testing.T) *censusFactsFixture {
	t.Helper()
	buildRequest, buildSet, packagePath, effectiveOwner, filePath, fileDigest := censusBuildFixture(t, VariantOperation)
	declaredOwner := "example.com/declared-echo"
	extraPackage := "github.com/labstack/echo/v4/extra"
	extraRef := OwnerPackageRef{ImportPath: extraPackage, Name: "extra"}
	replacedRef := OwnerPackageRef{ImportPath: packagePath, Name: "middleware"}
	for i := range buildSet.RootedOwnersDeclared {
		if buildSet.RootedOwnersDeclared[i].ModulePath == effectiveOwner {
			buildSet.RootedOwnersDeclared[i].Packages = []OwnerPackageRef{extraRef}
		}
	}
	buildSet.RootedOwnersDeclared = append(buildSet.RootedOwnersDeclared, OwnerIndexRow{
		ModulePath:  declaredOwner,
		Packages:    []OwnerPackageRef{replacedRef},
		Coordinates: []OwnerCoordinate{{Declared: true, Path: declaredOwner}},
	})
	for i := range buildSet.RootedOwnersEffective {
		if buildSet.RootedOwnersEffective[i].ModulePath == effectiveOwner {
			buildSet.RootedOwnersEffective[i].Packages = []OwnerPackageRef{extraRef, replacedRef}
		}
	}
	buildSet.Packages = append(buildSet.Packages, PackageRow{
		ImportPath: extraPackage,
		Owner:      effectiveOwner,
		Name:       "extra",
	})
	buildRequest.Inputs.LookupKeys = append(buildRequest.Inputs.LookupKeys,
		LookupKey{Kind: LookupRootedOwnerDeclared, Key: declaredOwner},
	)
	sort.Slice(buildRequest.Inputs.LookupKeys, func(i, j int) bool {
		return lookupKeyLess(buildRequest.Inputs.LookupKeys[i], buildRequest.Inputs.LookupKeys[j])
	})
	return newCensusFactsFixtureFor(t, VariantOperation, buildRequest, buildSet, packagePath, effectiveOwner, filePath, fileDigest, "", "")
}

func censusBool(value bool) *bool { return &value }

func censusRootPtr(root RootIdentity) *RootIdentity {
	out := root
	return &out
}

func censusUnitPtr(unit UnitID) *UnitID {
	out := cloneUnitID(unit)
	return &out
}

func censusLeaves(events []EventRow) []OpeningLeaf {
	leaves := make([]OpeningLeaf, len(events))
	for i := range events {
		leaves[i] = OpeningLeaf{Position: i, Event: &events[i]}
	}
	return leaves
}

func mustCommitCensusBucket(t *testing.T, table TableKind, events []EventRow) TableCommitment {
	t.Helper()
	commitment, err := CommitEventBucket(table, events)
	if err != nil {
		t.Fatalf("commit %s bucket: %v", table, err)
	}
	return commitment
}

func signCensusFacts(t *testing.T, signer testSigner, statement CensusFactStatement) string {
	t.Helper()
	input, err := CensusFactSigningInput(statement)
	if err != nil {
		t.Fatalf("census fact signing input: %v", err)
	}
	return hex.EncodeToString(ed25519.Sign(signer.private, input))
}

func sealCensusEnvelope(t *testing.T, signer testSigner, certificate CensusCertificate) []byte {
	t.Helper()
	sortCensusCertificate(t, &certificate)
	certificate.FactStatement.Signature = signCensusFacts(t, signer, certificate.FactStatement.Statement)
	return mustCanonical(t, certificate)
}

func sortCensusCertificate(t *testing.T, certificate *CensusCertificate) {
	t.Helper()
	statement := &certificate.FactStatement.Statement
	sort.Slice(statement.Roots, func(i, j int) bool {
		return rootIdentityKey(statement.Roots[i].Root) < rootIdentityKey(statement.Roots[j].Root)
	})
	sort.Slice(statement.Units, func(i, j int) bool {
		return unitIDLess(statement.Units[i].Unit, statement.Units[j].Unit)
	})
	sort.Slice(statement.SelectedFiles, func(i, j int) bool {
		return selectedFileBindingKey(statement.SelectedFiles[i]) < selectedFileBindingKey(statement.SelectedFiles[j])
	})
	sort.Slice(certificate.Openings, func(i, j int) bool {
		return tableOpeningLess(certificate.Openings[i], certificate.Openings[j])
	})
}

func cloneCensusCertificate(t *testing.T, envelope []byte) CensusCertificate {
	t.Helper()
	certificate, err := DecodeCensusCertificate(envelope)
	if err != nil {
		t.Fatalf("decode census fixture: %v", err)
	}
	return certificate
}

func verifyCensusFixture(t *testing.T, fixture *censusFactsFixture) VerifiedCensusFacts {
	t.Helper()
	verified, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, fixture.envelope)
	if err != nil {
		t.Fatalf("verify census fixture: %v", err)
	}
	return verified
}

func mustCensusRequestDigest(t *testing.T, request CensusRequest) string {
	t.Helper()
	digest, err := CensusRequestDigest(request)
	if err != nil {
		t.Fatalf("census request digest: %v", err)
	}
	return digest
}

func TestCensusRequestDigestFromCanonical(t *testing.T) {
	fixture := newCensusFactsFixture(t, VariantOperation)
	canonical, err := EncodeCensusCanonical(fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CensusRequestDigestFromCanonical(fixture.request, canonical)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustCensusRequestDigest(t, fixture.request); got != want {
		t.Fatalf("canonical digest = %s, want %s", got, want)
	}
	if _, err := CensusRequestDigestFromCanonical(fixture.request, nil); err == nil {
		t.Fatal("empty canonical request was accepted")
	}
}

func TestRootedCensusFactsTrust(t *testing.T) {
	fixtures := []*censusFactsFixture{
		newCensusFactsFixture(t, VariantOperation),
		newCensusFactsFixture(t, VariantLauncher),
	}

	t.Run("valid independently signed fixtures", func(t *testing.T) {
		for _, fixture := range fixtures {
			fixture := fixture
			t.Run(string(fixture.variant), func(t *testing.T) {
				verified := verifyCensusFixture(t, fixture)
				if !verified.Valid() {
					t.Fatal("verified census facts are not marked valid")
				}
				if verified.Variant() != fixture.variant {
					t.Fatalf("variant = %q, want %q", verified.Variant(), fixture.variant)
				}
				if verified.Observation() != fixture.call.Observation {
					t.Fatalf("observation = %+v, want %+v", verified.Observation(), fixture.call.Observation)
				}
				if verified.TrustEpoch() != fixture.build.TrustEpoch() {
					t.Fatalf("trust epoch = %q, want %q", verified.TrustEpoch(), fixture.build.TrustEpoch())
				}
				if verified.KeyID() != fixture.censusSigner.keyID {
					t.Fatalf("key id = %q, want %q", verified.KeyID(), fixture.censusSigner.keyID)
				}
				if verified.RequestDigest() != fixture.certificate.FactStatement.Statement.RequestDigest {
					t.Fatal("request digest does not match the signed request digest")
				}
				if verified.EnvelopeDigest() != BuildEnvelopeDigest(fixture.envelope) {
					t.Fatal("envelope digest does not match the accepted envelope bytes")
				}
				statement := verified.Statement()
				input, err := CensusFactSigningInput(statement)
				if err != nil {
					t.Fatalf("signing input: %v", err)
				}
				sum := sha256.Sum256(input)
				if verified.StatementDigest() != hex.EncodeToString(sum[:]) {
					t.Fatal("statement digest is not the domain-separated signing-input digest")
				}
				requestDigest, err := CensusRequestDigest(fixture.request)
				if err != nil {
					t.Fatalf("request digest: %v", err)
				}
				domain := domainDigest(DomainCensusRequest, mustCanonical(t, fixture.request))
				if requestDigest != hex.EncodeToString(domain[:]) {
					t.Fatal("census request digest does not use the rooted-census-request.v1 label")
				}
				if !bytes.Equal(input, domainInput(DomainCensusFacts, mustCanonical(t, statement))) {
					t.Fatal("census signing input does not use the rooted-census-facts.v1 label")
				}
				if len(statement.Roots) != 1 || len(statement.Units) != 3 || len(statement.SelectedFiles) != 1 {
					t.Fatalf("inventory = %d roots, %d units, %d files", len(statement.Roots), len(statement.Units), len(statement.SelectedFiles))
				}
				for _, root := range statement.Roots {
					events, ok := verified.RootEvents(root.Root)
					if !ok || len(events) != root.Events.Count {
						t.Fatalf("root bucket is not the authenticated complete bucket")
					}
				}
				for _, unit := range statement.Units {
					events, ok := verified.UnitEvents(unit.Unit)
					if !ok || len(events) != unit.Events.Count {
						t.Fatalf("unit bucket is not the authenticated complete bucket")
					}
				}

				// Detached results cannot mutate the authenticated inventory.
				roots := verified.Statement()
				roots.Roots[0].Root.File.Digest = testDigest("mutated-root-file")
				units := verified.Statement()
				units.Units[0].Unit.File.Digest = testDigest("mutated-unit-file")
				site := units.Units[0].Unit
				for _, unit := range units.Units {
					if unit.Unit.SiteSpan != nil {
						site = unit.Unit
						break
					}
				}
				if site.SiteSpan != nil {
					site.SiteSpan.Start = 0
				}
				units.SelectedFiles[0].Digest = testDigest("mutated-selected-file")
				events, ok := verified.UnitEvents(fixture.siteUnit)
				if !ok {
					t.Fatal("site bucket is not open")
				}
				events[0].Kind = EventEscape
				again := verified.Statement()
				if again.Roots[0].Root.File.Digest == testDigest("mutated-root-file") ||
					again.Units[0].Unit.File.Digest == testDigest("mutated-unit-file") ||
					again.SelectedFiles[0].Digest == testDigest("mutated-selected-file") {
					t.Fatal("mutating a detached statement changed the authenticated inventory")
				}
				for _, unit := range again.Units {
					if unit.Unit.SiteSpan != nil && unit.Unit.SiteSpan.Start == 0 {
						t.Fatal("mutating a detached site span changed the authenticated inventory")
					}
				}
				events, ok = verified.UnitEvents(fixture.siteUnit)
				if !ok || events[0].Kind != EventControlFlowSuccessor {
					t.Fatal("mutating a detached event bucket changed the authenticated events")
				}
			})
		}
	})

	t.Run("replacement build with declared and effective owners", func(t *testing.T) {
		// A package declared under module A but selected from replacement B is
		// valid even when B's declared-owner row omits A's package. Only the
		// effective-owner index may assert that package identity.
		fixture := newCensusReplacementFixture(t)
		verified := verifyCensusFixture(t, fixture)
		if verified.Variant() != VariantOperation {
			t.Fatalf("variant = %q, want operation", verified.Variant())
		}
	})

	type rejectCase struct {
		name string
		want string
		run  func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte)
	}
	cases := []rejectCase{
		{
			name: "build-only trust policy",
			want: "authorize key",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				policy := buildTrustPolicy(t, []string{CensusRules},
					trustEpochFor(fixture.buildRequest.PolicyEpoch, fixture.buildSigner, StatementKindBuild, SelectionSemantics))
				return fixture.request, fixture.call, fixture.build, policy, fixture.envelope
			},
		},
		{
			name: "statement signed by the build key",
			want: "signature does not verify",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Signature = signCensusFacts(t, fixture.buildSigner, certificate.FactStatement.Statement)
				return fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate)
			},
		},
		{
			name: "trust epoch differs from the verified build",
			want: "epoch",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.TrustEpoch = "trust-other"
				policy := buildTrustPolicy(t, []string{CensusRules},
					trustEpochFor(fixture.buildRequest.PolicyEpoch, fixture.buildSigner, StatementKindBuild, SelectionSemantics),
					trustEpochFor("trust-other", fixture.censusSigner, StatementKindCensus, FactsNormalization))
				return fixture.request, fixture.call, fixture.build, policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "unsupported proof rules",
			want: "rules",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.Proof.Rules = CensusRules + "2"
				return fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate)
			},
		},
		{
			name: "wrong certificate variant",
			want: "variant",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				other := VariantOperation
				if fixture.variant == VariantOperation {
					other = VariantLauncher
				}
				certificate.Variant = other
				certificate.FactStatement.Statement.Variant = other
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "wrong producing call attempt",
			want: "producing call",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.ProducingCall.Observation.Attempt++
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "wrong producing call session",
			want: "producing call",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.ProducingCall.Observation.SessionID = "other-session"
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "wrong producing call tool",
			want: "producing call",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.ProducingCall.Observation.Tool = "other-tool"
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "wrong expected pass-two observation",
			want: "observation",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				request := fixture.request
				request.Observation.Attempt++
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.RequestDigest = mustCensusRequestDigest(t, request)
				return request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "wrong call identity",
			want: "producing call",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				call := fixture.call
				call.CallID = "call-other"
				return fixture.request, call, fixture.build, fixture.policy, fixture.envelope
			},
		},
		{
			name: "mismatched pass-one envelope",
			want: "pass-one envelope",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.PassOneEnvelopeDigest = testDigest("other-envelope")
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "mismatched pass-one statement",
			want: "pass-one statement",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.PassOneStatementDigest = testDigest("other-statement")
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "mismatched pass-one request",
			want: "build request",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				request := fixture.request
				request.BuildRequestDigest = testDigest("other-build-request")
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.RequestDigest = mustCensusRequestDigest(t, request)
				return request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "mismatched pass-one observation",
			want: "pass-one observation",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				request := fixture.request
				request.PassOneObservation.SessionID = "other-session"
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.RequestDigest = mustCensusRequestDigest(t, request)
				return request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "unverified build",
			want: "not authenticated",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				return fixture.request, fixture.call, VerifiedBuild{}, fixture.policy, fixture.envelope
			},
		},
		{
			name: "gap build",
			want: "complete",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				gap := testGapAttestation(t, fixture.buildRequest, fixture.buildSigner, fixture.buildRequest.PolicyEpoch, Residual{
					Reason:             ResidualIncompletePackageStream,
					Scope:              ResidualScope{Lookup: &LookupKey{Kind: LookupPackage, Key: "example.com/missing"}},
					MissingMeasurement: MissingPackageStream,
				})
				verified, err := VerifyBuildAttestation(fixture.buildRequest, fixture.policy, mustCanonical(t, gap))
				if err != nil {
					t.Fatalf("verify gap build: %v", err)
				}
				return fixture.request, fixture.call, verified, fixture.policy, fixture.envelope
			},
		},
		{
			name: "foreign census selected-file facts",
			want: "selected-file",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				alternate := newCensusFactsFixtureWith(t, fixture.variant, testDigest("foreign-census-file"), "")
				return alternate.request, alternate.call, alternate.build, alternate.policy, alternate.envelope
			},
		},
		{
			name: "foreign census owner",
			want: "owner",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				alternate := newCensusFactsFixtureWith(t, fixture.variant, "", "example.com/foreign-owner")
				return alternate.request, alternate.call, alternate.build, alternate.policy, alternate.envelope
			},
		},
		{
			name: "fact file outside the signed selection",
			want: "selected-file",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.SelectedFiles = []SelectedFileBinding{}
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "contradictory package owners inside the facts",
			want: "owner",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				statement := &certificate.FactStatement.Statement
				old := statement.Units[0].Unit
				updated := old
				updated.Owner = "example.com/foreign-owner"
				for i := range certificate.Openings {
					if certificate.Openings[i].Unit != nil && unitIDKey(*certificate.Openings[i].Unit) == unitIDKey(old) {
						unit := updated
						certificate.Openings[i].Unit = &unit
					}
				}
				statement.Units[0].Unit = updated
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "invalid signed event commitment",
			want: "empty root",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				units := certificate.FactStatement.Statement.Units
				for i := range units {
					if units[i].Events.Count == 0 {
						continue
					}
					units[i].Events = TableCommitment{
						Table: TableUnitEvents,
						Root:  emptyTableRootHex(TableUnitEvents),
						Count: units[i].Events.Count,
					}
					break
				}
				return fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate)
			},
		},
		{
			name: "signature tamper",
			want: "signature",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				signature := []byte(certificate.FactStatement.Signature)
				if signature[0] == '0' {
					signature[0] = '1'
				} else {
					signature[0] = '0'
				}
				certificate.FactStatement.Signature = string(signature)
				return fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate)
			},
		},
		{
			name: "wrong facts normalization",
			want: "normalization",
			run: func(t *testing.T, fixture *censusFactsFixture) (CensusRequest, CallIdentity, VerifiedBuild, TrustPolicy, []byte) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				certificate.FactStatement.Statement.Normalization = SelectionSemantics
				return fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate)
			},
		},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		for _, test := range cases {
			test := test
			t.Run(string(fixture.variant)+"/"+test.name, func(t *testing.T) {
				request, call, build, policy, envelope := test.run(t, fixture)
				_, err := VerifyCensusFacts(request, call, build, policy, envelope)
				if err == nil {
					t.Fatalf("census verifier accepted %s", test.name)
				}
				if !strings.Contains(err.Error(), test.want) {
					t.Fatalf("error %q does not mention %q", err, test.want)
				}
			})
		}
	}
}

func TestRootedCensusFactsOpenings(t *testing.T) {
	fixtures := []*censusFactsFixture{
		newCensusFactsFixture(t, VariantOperation),
		newCensusFactsFixture(t, VariantLauncher),
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(string(fixture.variant), func(t *testing.T) {
			t.Run("valid complete buckets", func(t *testing.T) {
				verified := verifyCensusFixture(t, fixture)
				statement := verified.Statement()
				for _, root := range statement.Roots {
					events, ok := verified.RootEvents(root.Root)
					if !ok || len(events) != root.Events.Count {
						t.Fatalf("root bucket %q is not the authenticated complete bucket", root.Root.Symbol)
					}
				}
				for _, unit := range statement.Units {
					events, ok := verified.UnitEvents(unit.Unit)
					if !ok || len(events) != unit.Events.Count {
						t.Fatalf("unit bucket %q is not the authenticated complete bucket", unit.Unit.Declaration.Symbol)
					}
				}
				events, ok := verified.UnitEvents(fixture.emptyUnit)
				if !ok || len(events) != 0 {
					t.Fatal("explicit empty bucket is not exposed as an opened empty bucket")
				}
			})

			t.Run("exact supplied Merkle paths", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				setCensusExactPaths(t, &certificate)
				verified, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err != nil {
					t.Fatalf("exact complete-bucket paths were rejected: %v", err)
				}
				if events, ok := verified.UnitEvents(fixture.siteUnit); !ok || len(events) != 3 {
					t.Fatal("site bucket is not exposed after supplied-path verification")
				}
			})

			t.Run("changed event", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				opening.Leaves[2].Event.Write.Target.Symbol = "changed"
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "event bucket") {
					t.Fatalf("changed event was accepted: %v", err)
				}
			})

			t.Run("partial bucket", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				opening.Leaves = opening.Leaves[:2]
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "every committed event") {
					t.Fatalf("partial complete bucket was accepted: %v", err)
				}
			})

			t.Run("uncommitted bucket", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				unit := cloneUnitID(*opening.Unit)
				unit.Declaration.Symbol = "Uncommitted"
				opening.Unit = &unit
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "signed event commitment") {
					t.Fatalf("uncommitted bucket was accepted: %v", err)
				}
			})

			t.Run("invalid supplied path digest", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				setCensusExactPaths(t, &certificate)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				opening.Paths[0][0] = testDigest("bogus-sibling")
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "leaf-to-root path") {
					t.Fatalf("invalid supplied path was accepted: %v", err)
				}
			})

			t.Run("wrong-length supplied path", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				setCensusExactPaths(t, &certificate)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				opening.Paths[0] = opening.Paths[0][:len(opening.Paths[0])-1]
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "path") {
					t.Fatalf("wrong-length supplied path was accepted: %v", err)
				}
			})

			t.Run("reordered supplied paths", func(t *testing.T) {
				certificate := cloneCensusCertificate(t, fixture.envelope)
				setCensusExactPaths(t, &certificate)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				opening.Paths[0], opening.Paths[1] = opening.Paths[1], opening.Paths[0]
				_, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, mustCanonical(t, certificate))
				if err == nil || !strings.Contains(err.Error(), "leaf-to-root path") {
					t.Fatalf("reordered supplied paths were accepted: %v", err)
				}
			})

			t.Run("event identity contradicts the inventory", func(t *testing.T) {
				// The bucket is re-committed and re-signed, so only the
				// embedded-identity check can catch this: a successor target
				// names the authenticated package and path with a foreign digest.
				certificate := cloneCensusCertificate(t, fixture.envelope)
				opening := censusBucketWithLeaves(t, &certificate, 3)
				target := opening.Leaves[0].Event.Successor.To
				target.File.Digest = testDigest("foreign-event-file")
				opening.Leaves[0].Event.Successor.To = target
				events := make([]EventRow, len(opening.Leaves))
				for i := range opening.Leaves {
					events[i] = *opening.Leaves[i].Event
				}
				commitment, err := CommitEventBucket(TableUnitEvents, events)
				if err != nil {
					t.Fatalf("commit mutated bucket: %v", err)
				}
				statement := &certificate.FactStatement.Statement
				siteKey := unitIDKey(*opening.Unit)
				for i := range statement.Units {
					if unitIDKey(statement.Units[i].Unit) == siteKey {
						statement.Units[i].Events = commitment
					}
				}
				_, err = VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, sealCensusEnvelope(t, fixture.censusSigner, certificate))
				if err == nil || !strings.Contains(err.Error(), "selected-file") {
					t.Fatalf("event identity contradicting the inventory was accepted: %v", err)
				}
			})
		})
	}
}

func censusBucketWithLeaves(t *testing.T, certificate *CensusCertificate, count int) *TableOpening {
	t.Helper()
	for i := range certificate.Openings {
		if certificate.Openings[i].Table == TableUnitEvents && len(certificate.Openings[i].Leaves) == count {
			return &certificate.Openings[i]
		}
	}
	t.Fatalf("no unit event bucket with %d leaves", count)
	return nil
}

// TestRootedCensusLiveVerification proves the portable/live split at the
// verification boundary: the portable verifier keeps the 960 KiB statement
// hard limit and the 1 MiB certificate ceiling, while the explicitly live
// verifier accepts the same signed facts over the private ceiling.
func TestRootedCensusLiveVerification(t *testing.T) {
	fixture := newCensusFactsFixture(t, VariantOperation)
	portableInput, err := CensusFactSigningInput(fixture.certificate.FactStatement.Statement)
	if err != nil {
		t.Fatalf("portable signing input: %v", err)
	}
	liveInput, err := CensusFactSigningInputLive(fixture.certificate.FactStatement.Statement)
	if err != nil {
		t.Fatalf("live signing input: %v", err)
	}
	if !bytes.Equal(portableInput, liveInput) {
		t.Fatalf("portable and live signing inputs differ within the portable ceiling")
	}

	certificate := fixture.certificate
	certificate.FactStatement.Statement.Units = append(
		[]UnitCommitment(nil), certificate.FactStatement.Statement.Units...)
	file := certificate.FactStatement.Statement.SelectedFiles[0]
	empty := mustCommitCensusBucket(t, TableUnitEvents, []EventRow{})
	next := 0
	addUnits := func(count int) {
		for range count {
			unit := UnitID{
				Kind:    UnitFunction,
				Package: censusOperationPackage,
				Owner:   censusOperationOwner,
				File:    file,
				Declaration: DeclarationRef{
					Symbol: fmt.Sprintf("LiveUnit%05d", next),
					Span:   ByteSpan{Start: 10000 + next*2, End: 10001 + next*2},
				},
				CallKind: CallKindNone,
			}
			certificate.FactStatement.Statement.Units = append(certificate.FactStatement.Statement.Units,
				UnitCommitment{Unit: unit, Events: empty})
			next++
		}
	}
	statementSize := func() int {
		raw, err := EncodeCensusCanonicalLive(certificate.FactStatement.Statement)
		if err != nil {
			t.Fatalf("live statement encoding: %v", err)
		}
		return len(raw)
	}
	seal := func() []byte {
		sortCensusCertificate(t, &certificate)
		input, err := CensusFactSigningInputLive(certificate.FactStatement.Statement)
		if err != nil {
			t.Fatalf("live signing input: %v", err)
		}
		certificate.FactStatement.Signature = hex.EncodeToString(ed25519.Sign(fixture.censusSigner.private, input))
		raw, err := EncodeCensusCanonicalLive(certificate)
		if err != nil {
			t.Fatalf("live certificate encoding: %v", err)
		}
		return raw
	}
	verifyLive := func(envelope []byte) VerifiedCensusFacts {
		t.Helper()
		verified, err := VerifyCensusFactsLive(fixture.request, fixture.call, fixture.build, fixture.policy, envelope)
		if err != nil {
			t.Fatalf("live census verification: %v", err)
		}
		if verified.StatementDigest() == "" {
			t.Fatalf("live census verification produced no statement digest")
		}
		return verified
	}

	// Stage one: a statement just over 960 KiB but still under the 1 MiB
	// certificate ceiling. Only the statement hard limit rejects it.
	for statementSize() <= int(RootedCensusStatementHardBytes) {
		addUnits(20)
	}
	if statementSize() >= MaxCensusWireBytes {
		t.Fatalf("statement crossed the 1 MiB ceiling before the 960 KiB hard limit")
	}
	envelope := seal()
	if len(envelope) > MaxCensusWireBytes {
		t.Fatalf("sealed statement-stage certificate is %d bytes, above the portable ceiling", len(envelope))
	}
	if _, err := DecodeCensusCertificate(envelope); err != nil {
		t.Fatalf("portable decode of a sub-1 MiB certificate failed: %v", err)
	}
	if _, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, envelope); err == nil ||
		!strings.Contains(err.Error(), "hard limit") {
		t.Fatalf("portable verifier accepted an oversized statement: %v", err)
	}
	verifyLive(envelope)

	// Stage two: the certificate itself exceeds the portable 1 MiB ceiling.
	for statementSize() <= MaxCensusWireBytes {
		addUnits(100)
	}
	envelope = seal()
	if len(envelope) <= MaxCensusWireBytes {
		t.Fatalf("live-stage certificate is %d bytes, not above the portable ceiling", len(envelope))
	}
	if _, err := DecodeCensusCertificate(envelope); err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("portable decoder accepted a live-sized certificate: %v", err)
	}
	if _, err := VerifyCensusFacts(fixture.request, fixture.call, fixture.build, fixture.policy, envelope); err == nil {
		t.Fatalf("portable verifier accepted a live-sized certificate")
	}
	verifyLive(envelope)
}

func setCensusExactPaths(t *testing.T, certificate *CensusCertificate) {
	t.Helper()
	for i := range certificate.Openings {
		opening := &certificate.Openings[i]
		if len(opening.Leaves) == 0 {
			opening.Paths = nil
			continue
		}
		leaves := make([][sha256.Size]byte, len(opening.Leaves))
		for j := range opening.Leaves {
			leaf, err := tableLeafHash(opening.Table, j, opening.Leaves[j])
			if err != nil {
				t.Fatalf("event leaf hash: %v", err)
			}
			leaves[j] = leaf
		}
		tree := &tableTree{table: opening.Table, leaves: leaves, cache: make(map[[2]int][sha256.Size]byte)}
		paths := make([][]string, len(opening.Leaves))
		for j := range opening.Leaves {
			path, err := tree.path(j)
			if err != nil {
				t.Fatalf("event path: %v", err)
			}
			paths[j] = path
		}
		opening.Paths = paths
	}
}
