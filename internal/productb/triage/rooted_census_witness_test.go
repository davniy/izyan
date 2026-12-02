package triage

import (
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedCensusProjectionFixture(t *testing.T, pins RootedCasePins) (rootedproof.CensusRequest, ReachabilityObservationRef, ReachabilityObservationRef) {
	t.Helper()
	passTwo := rootedproof.ObservationIdentity{
		RunID: pins.Request.Observation.RunID, Attempt: pins.Request.Observation.Attempt,
		SessionID: pins.Request.Observation.SessionID, Role: pins.Request.Observation.Role,
		Phase: pins.Request.Observation.Phase, Tool: RootedCensusCertificateTool,
		ObservationID: "rooted-pass-two-test",
	}
	batch := rootedproof.CensusBatch{
		ServicedKeys:    append([]rootedproof.BranchKey(nil), pins.Batch.ServicedKeys...),
		LookupKeys:      append([]rootedproof.LookupKey(nil), pins.Batch.LookupKeys...),
		AffectedIndices: append([]int(nil), pins.Batch.AffectedIndices...),
	}
	batch.Digest, _ = rootedproof.CensusBatchDigest(batch)
	request := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: pins.Variant,
		Observation: passTwo, BuildRequestDigest: pins.RequestDigest,
		CaseDigest: pins.CaseDigest, PassOneObservation: pins.Request.Observation,
		PassOneEnvelopeDigest:  hashBytes([]byte("pass-one-envelope")),
		PassOneStatementDigest: hashBytes([]byte("pass-one-statement")),
		Batch:                  batch,
	}
	switch pins.Variant {
	case rootedproof.VariantOperation:
		selectors := make([]rootedproof.OperationSelector, len(pins.Batch.OperationSelectors))
		for i, selector := range pins.Batch.OperationSelectors {
			selectors[i] = rootedproof.OperationSelector{
				Package: selector.Package, Receiver: selector.Receiver,
				Pointer: selector.Pointer, Member: selector.Member,
			}
		}
		request.Operation = &rootedproof.OperationCensusInputs{
			RequirementHashes: append([]string(nil), pins.Batch.RequirementHashes...),
			Selectors:         selectors,
		}
	case rootedproof.VariantLauncher:
		request.Launcher = &rootedproof.LauncherCensusInputs{
			AuthorityDigest: pins.Batch.AuthorityDigest, CatalogueDigest: pins.Batch.CatalogueDigest,
			Catalogue:          append([]rootedproof.LauncherCatalogueRow(nil), pins.Batch.Catalogue...),
			AuthorizedBranches: append([]rootedproof.BranchKey(nil), pins.Batch.ServicedKeys...),
			Configuration: rootedproof.LauncherConfiguration{
				Mode: pins.Batch.Configuration.Mode, Digest: pins.Batch.Configuration.Digest,
				CommandDigest: pins.Batch.CommandDigest,
			},
		}
	}
	passOne := pins.Request.Observation
	build := ReachabilityObservationRef{
		ID: passOne.ObservationID, Tool: RootedBuildAttestationTool, Owner: VerificationRoleAcquisition,
		SessionID: passOne.SessionID, RunID: passOne.RunID, Attempt: passOne.Attempt,
		SessionRole: SessionRole(passOne.Role), Phase: SessionPhase(passOne.Phase),
		PayloadHash: hashBytes([]byte("build-envelope")), Status: string(ToolStatusOK),
	}
	build.PayloadHash = request.PassOneEnvelopeDigest
	census := build
	census.ID = passTwo.ObservationID
	census.Tool = passTwo.Tool
	census.PayloadHash = hashBytes([]byte("census-certificate"))
	return request, build, census
}

func TestRootedCensusWitnessLauncher(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedLauncherCase(t))
	if err != nil {
		t.Fatal(err)
	}
	request, buildRef, censusRef := rootedCensusProjectionFixture(t, pins)
	closed := rootedproof.CensusResult{
		Variant: rootedproof.VariantLauncher, Status: rootedproof.CensusAllDisabled,
		Coverage: rootedproof.CensusCoverage{Closed: true, Roots: 1, Units: 2},
		Sites:    []rootedproof.SymbolRef{{Package: "net/http", Member: "ListenAndServe"}},
	}
	projection, err := ProjectRootedCensusFindings(pins, request, closed, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Findings) != len(pins.Batch.ServicedKeys) ||
		len(projection.Admissions) != len(pins.Batch.ServicedKeys) {
		t.Fatalf("projection = %+v", projection)
	}
	for _, finding := range projection.Findings {
		if finding.Kind != AcquisitionFindingCommonBlocker ||
			finding.Basis != AcquisitionBasisRootedLauncherCensus ||
			!finding.Qualified || len(finding.ObservationRefs) != 2 {
			t.Fatalf("blocker = %+v", finding)
		}
	}

	enabled := closed
	enabled.Status = rootedproof.CensusEnabledRoute
	projection, err = ProjectRootedCensusFindings(pins, request, enabled, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Admissions) != 0 {
		t.Fatalf("enabled route minted admissions: %+v", projection.Admissions)
	}
	for _, finding := range projection.Findings {
		if finding.Kind != AcquisitionFindingLauncherCensusUnresolved {
			t.Fatalf("enabled finding = %+v", finding)
		}
	}

	open := closed
	open.Residuals = []rootedproof.Residual{{
		Reason: rootedproof.ResidualUnknownGuards, MissingMeasurement: rootedproof.MissingGuard,
	}}
	projection, err = ProjectRootedCensusFindings(pins, request, open, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Admissions) != 0 {
		t.Fatalf("open census minted admissions: %+v", projection.Admissions)
	}

	if _, err := ProjectRootedCensusFindings(pins, request, closed, buildRef, ReachabilityObservationRef{}); err == nil {
		t.Fatal("missing census reference was accepted")
	}
	failed := censusRef
	failed.Status = string(ToolStatusError)
	if _, err := ProjectRootedCensusFindings(pins, request, closed, buildRef, failed); err == nil {
		t.Fatal("failed census reference was accepted")
	}
	foreign := censusRef
	foreign.ID = "rooted-pass-two-foreign"
	if _, err := ProjectRootedCensusFindings(pins, request, closed, buildRef, foreign); err == nil {
		t.Fatal("foreign census observation was accepted")
	}
	unhashed := censusRef
	unhashed.PayloadHash = ""
	if _, err := ProjectRootedCensusFindings(pins, request, closed, buildRef, unhashed); err == nil {
		t.Fatal("census reference without a payload hash was accepted")
	}
	noSites := closed
	noSites.Sites = nil
	if _, err := ProjectRootedCensusFindings(pins, request, noSites, buildRef, censusRef); err == nil {
		t.Fatal("ALL_DISABLED without inventoried sites was accepted")
	}
	withSites := closed
	withSites.Status = rootedproof.CensusCompleteEmpty
	if _, err := ProjectRootedCensusFindings(pins, request, withSites, buildRef, censusRef); err == nil {
		t.Fatal("COMPLETE_EMPTY with inventoried sites was accepted")
	}
}

func TestRootedCensusWitnessOperation(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedOperationCase(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.Batch.OperationRequirements) == 0 {
		t.Fatal("operation pins carry no requirement")
	}
	request, buildRef, censusRef := rootedCensusProjectionFixture(t, pins)
	selector := pins.Batch.OperationRequirements[0].Selector
	subject := rootedproof.CensusSubjectResult{
		Operation: &rootedproof.OperationSelector{
			Package: selector.Package, Receiver: selector.Receiver,
			Pointer: selector.Pointer, Member: selector.Member,
		},
		Invoked: false,
	}
	result := rootedproof.CensusResult{
		Variant: rootedproof.VariantOperation, Status: rootedproof.CensusNoInvocationRoute,
		Coverage: rootedproof.CensusCoverage{Closed: true, Roots: 1, Units: 2},
		Subjects: []rootedproof.CensusSubjectResult{subject},
	}
	projection, err := ProjectRootedCensusFindings(pins, request, result, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Findings) == 0 || len(projection.Admissions) != len(projection.Findings) {
		t.Fatalf("projection = %+v", projection)
	}
	for _, finding := range projection.Findings {
		if finding.Kind != AcquisitionFindingDefectOperationAbsent ||
			finding.Basis != AcquisitionBasisRootedNoInvocation ||
			!finding.Qualified || len(finding.ObservationRefs) != 2 {
			t.Fatalf("operation finding = %+v", finding)
		}
	}

	invoked := result
	invoked.Subjects[0].Invoked = true
	projection, err = ProjectRootedCensusFindings(pins, request, invoked, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Admissions) != 0 {
		t.Fatalf("invoked operation minted admissions: %+v", projection.Admissions)
	}
	for _, finding := range projection.Findings {
		if finding.Kind != AcquisitionFindingUnresolved {
			t.Fatalf("invoked finding = %+v", finding)
		}
	}
}
