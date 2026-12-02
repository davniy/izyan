package triage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
)

func TestPrerequisiteInventoryRequiresExactSiblingDischarge(t *testing.T) {
	const raw = `{"affected":[{"package":{"name":"example.com/dep","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":["Read"]}]}},{"package":{"name":"example.com/dep/v4","ecosystem":"Go"}}]}`
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		FindingID: "sibling", SnapshotHash: "snapshot", AdvisoryRaw: []byte(raw),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(binding.Requirements) != 1 || binding.Requirements[0].Kind != PrerequisiteRequirementReachability {
		t.Fatalf("module name invented a mechanism: %+v", binding.Requirements)
	}
	in := PrerequisiteInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash, AdvisoryDigest: binding.PrimaryAdvisoryDigest,
		RequirementBinding: &binding, EffectiveBuildHash: "analysis-target", MeasuredBuildHash: "analysis-build",
		Facts: []ReachabilityFact{{Kind: ReachabilityFactStaticPathAbsent, Qualified: true,
			SnapshotHash: binding.SnapshotHash, BuildContextHash: "analysis-target", EffectiveBuildHash: "analysis-build",
			Subject: "example.com/dep.Read", Coverage: evidencetools.CompletenessComplete}},
	}
	in.Dependency = &DependencyApplicability{
		AdvisoryDigest: in.AdvisoryDigest, SnapshotHash: in.SnapshotHash, BuildHash: in.MeasuredBuildHash,
		ModulePath: "example.com/dep", AffectedEntry: "affected[0].ranges[type=SEMVER]",
		VersionBasis: DependencyBasisResolvedBuild, Result: DependencyRangeOutOfRange,
	}
	if eval := EvaluatePrerequisites(in); eval.Justified() || !hasInventoryObligation(eval.Obligations, "affected[1]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("parent closed sibling: %+v", eval)
	}
	plan := PlanAcquisitionPass(in.planInput(), 1, nil)
	if len(plan.Requests) != 1 || plan.Requests[0].Tool != "package-inventory" || plan.Requests[0].Keys[0].AffectedEntry != "affected[1]" {
		t.Fatalf("sibling did not reach acquisition: %+v", plan)
	}
	in.Dependency.ModulePath = "example.com/dep/v4"
	in.Dependency.AffectedEntry = "affected[1].ranges[type=SEMVER]"
	foreign := *in.Dependency
	foreign.BuildHash = in.EffectiveBuildHash
	in.Dependency = &foreign
	if eval := EvaluatePrerequisites(in); eval.Justified() {
		t.Fatalf("target digest substituted for the measured build: %+v", eval)
	}
	foreign.BuildHash = in.MeasuredBuildHash
	if eval := EvaluatePrerequisites(in); eval.Status != PrerequisiteBlocked || hasInventoryObligation(eval.Obligations, "affected[1]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("exact sibling did not discharge: %+v", eval)
	}
}

func hasInventoryObligation(obligations []PrerequisiteObligation, entry, kind string) bool {
	for _, obligation := range obligations {
		if obligation.AffectedEntry == entry && obligation.Kind == kind {
			return true
		}
	}
	return false
}

func TestPrerequisiteInventoryReviewedPremisesCannotBeBypassed(t *testing.T) {
	const raw = `{"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.com/dep/internal","symbols":["Reader.Read","parse"]}]}}]}`
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		FindingID: "reviewed", AdvisoryRaw: []byte(raw),
		ReviewedDescriptors: []PrerequisiteRequirement{{Kind: PrerequisiteRequirementLauncherCensus, Subject: "server-role", AffectedEntry: "affected[0]"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := PrerequisitePlanInput{
		FindingID: binding.FindingID, AdvisoryDigest: binding.PrimaryAdvisoryDigest, RequirementBinding: &binding,
		AdvisorySymbols: []string{"example.com/dep/internal.Reader.Read"},
		Facts: []ReachabilityFact{{Kind: ReachabilityFactStaticPathObserved, Qualified: true,
			PathKind: ReachabilityPathResolvedEntrypoint, Subject: "example.com/dep/internal.Reader.Read"}},
	}
	plan := BuildPrerequisitePlan(in)
	if len(plan.Branches) != 2 || len(plan.Keys) != 4 {
		t.Fatalf("reviewed census must refine both mechanisms: %+v", plan)
	}
	if eval := evaluatePrerequisitesPlan(in); eval.Justified() || len(eval.Obligations) < 2 {
		t.Fatalf("symbol bypassed census: %+v", eval)
	} else {
		for _, obligation := range eval.Obligations {
			if obligation.Kind != "OPEN_PREMISE" || obligation.Premise == "" || obligation.AffectedEntry != "affected[0]" {
				t.Fatalf("generic obligation: %+v", obligation)
			}
		}
	}
	in.Facts = nil
	acquisition := PlanAcquisitionPass(in, 1, nil)
	for _, request := range acquisition.Requests {
		if len(request.Keys) != 2 {
			t.Fatalf("request lost premise keys: %+v", request)
		}
		if request.Tool == "trace_call_path" && !strings.Contains(string(request.Arguments), `"symbols":["Reader.Read","parse"]`) {
			t.Fatalf("receiver was split into package: %s", request.Arguments)
		}
	}
	if len(acquisition.Requests) != 2 {
		t.Fatalf("duplicate requests: %+v", acquisition.Requests)
	}
}

func TestPrerequisiteInventoryOriginalIndexAndFullKeyDedup(t *testing.T) {
	first, second := 0, 2
	a := PrerequisiteRequirement{AffectedEntryIndex: &first, Branch: "same", Kind: PrerequisiteRequirementServerRole, Subject: "example.com/dep", Package: "example.com/dep"}
	b := a
	b.AffectedEntryIndex = &second
	in := PrerequisitePlanInput{AdvisoryDigest: "digest", Requirements: []PrerequisiteRequirement{a, b, a}}
	plan := BuildPrerequisitePlan(in)
	if len(plan.Branches) != 2 || len(plan.Keys) != 2 || plan.Keys[0].String() == plan.Keys[1].String() {
		t.Fatalf("duplicate or pooled identity: %+v", plan)
	}
	request := PlanAcquisitionPass(in, 1, nil)
	if len(request.Requests) != 1 || len(request.Requests[0].Keys) != 2 {
		t.Fatalf("identical request did not union keys: %+v", request)
	}
	finding := AcquisitionFinding{Subject: a.Subject, AffectedEntry: "affected[0]", AffectedEntryIndex: &first}
	if !subjectMatchesFinding(plan.Keys[0], finding) || subjectMatchesFinding(plan.Keys[1], finding) {
		t.Fatalf("finding was not scoped to its original entry: %+v", plan.Keys)
	}
	finding.AffectedEntryIndex = &second
	if subjectMatchesFinding(plan.Keys[0], finding) || subjectMatchesFinding(plan.Keys[1], finding) {
		t.Fatal("inconsistent entry selector/index was admitted")
	}
}

func TestAdvisoryModuleCoordinateDoesNotUsePackagePrefix(t *testing.T) {
	graph := ModuleGraph{Modules: []ModuleVersion{{Path: "example.com/dep", Version: "v3.2.0+incompatible"}}}
	entries := []rawAdvisoryEntry{{Index: 0, Module: "example.com/dep", SEMVER: true, Ranges: []rawAdvisoryRange{{Type: "SEMVER"}}}, {Index: 1, Module: "example.com/dep/v4"}}
	if entry, reason := selectAffectedEntry(entries, &graph); reason != "" || entry.Index != 0 {
		t.Fatalf("select affected index = %d, %s", entry.Index, reason)
	}
	if _, ok := graph.moduleAt("example.com/dep/v4"); ok {
		t.Fatal("parent module matched sibling coordinate")
	}
	if _, ok := graph.ModulePath("example.com/dep/subpackage"); !ok {
		t.Fatal("package ownership lost parent-prefix lookup")
	}
}

func TestV4LegacyLocatorsCannotIssueBlockers(t *testing.T) {
	state := acquisitionState{acq: EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4}, listenerCensusComplete: true}
	state.analyzeModuleInternalReachObservation(RecordedObservation{
		Tool: "module_internal_reach", Status: "OK", Payload: json.RawMessage(`{"tool_status":"OK","data":{"complete":true,"unreached_subjects":["example.com/dep.Read"]}}`),
	})
	state.analyzeLauncherCensus()
	if len(state.findings) != 0 {
		t.Fatalf("legacy locators issued v4 findings: %+v", state.findings)
	}
}

func TestV4CaddyServerRoleRequiresReviewedExactSite(t *testing.T) {
	const module = "github.com/quic-go/quic-go"
	const callee = module + "/http3.Server.ServeListener"
	const advisory = `{"affected":[{"package":{"name":"` + module + `","ecosystem":"Go"}}]}`
	for _, test := range []struct {
		name, callee, owner string
		reviewed, wantYes   bool
	}{
		{"reviewed", callee, module, true, true},
		{"no descriptor", callee, module, false, false},
		{"same suffix", "example.com/other.Server.ServeListener", module, true, false},
		{"sibling owner", callee, module + "/v2", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RequirementDerivationInput{FindingID: "caddy-role", AdvisoryRaw: []byte(advisory)}
			if test.reviewed {
				input.ReviewedDescriptors = []PrerequisiteRequirement{{Kind: PrerequisiteRequirementServerRole,
					Package: module, AffectedEntry: "affected[0]", EntrySubjects: []string{callee}}}
			}
			binding, err := DerivePrerequisiteRequirementBinding(input)
			if err != nil {
				t.Fatal(err)
			}
			in := PrerequisitePlanInput{FindingID: input.FindingID, AdvisoryDigest: binding.PrimaryAdvisoryDigest, RequirementBinding: &binding}
			scope := prerequisiteScopeFor(in)
			acq := EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4, FindingID: input.FindingID,
				RunID: "run", AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "session", AdvisoryDigest: in.AdvisoryDigest,
				RequirementSetHash: binding.RequirementsHash, Requirements: binding.Requirements, Scope: &scope}
			state := acquisitionState{in: AcquisitionInput{RequirementBinding: &binding}, acq: acq}
			payload := `{"tool":"module_usage","tool_status":"OK","data":{"call_sites":[{"file":"server.go","line":10,"callee":"` + test.callee + `","module_owner":"` + test.owner + `"}]}}`
			state.analyzeBoundModuleUsage(RecordedObservation{ID: "obs", Tool: "module_usage", Status: "OK", Payload: json.RawMessage(payload)})
			acq.Findings = state.findings
			in.Acquisition = &acq
			evaluation := evaluatePrerequisitesPlan(in)
			if test.wantYes && (evaluation.Status != PrerequisiteEstablished || evaluation.EvidenceClass != TriageEvidenceInferred) || !test.wantYes && evaluation.Justified() {
				t.Fatalf("Caddy assessment: %+v", evaluation)
			}
		})
	}
}

func TestHeadscaleInventoryNeedsAllFourReleaseGraphs(t *testing.T) {
	const pkg = "golang.org/x/net/html"
	release := &ReleasePackageScope{Entrypoint: "./cmd/headscale"}
	input := RequirementDerivationInput{FindingID: "headscale-release",
		AdvisoryRaw: []byte(`{"affected":[{"package":{"name":"` + pkg + `","ecosystem":"Go"}}]}`)}
	var facts []ReachabilityFact
	for _, symbol := range []string{"Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions"} {
		input.AffectedSymbols = append(input.AffectedSymbols, AffectedSymbol{Package: pkg, Symbol: symbol})
		facts = append(facts, ReachabilityFact{
			Kind: ReachabilityFactStaticPathAbsent, Qualified: true, Subject: pkg + "." + symbol,
			ReleaseBound: true, ReleaseScopeHash: hashCanonical(*release), EffectiveBuildHash: "release-build",
			Coverage: evidencetools.CompletenessComplete,
		})
	}
	binding, err := DerivePrerequisiteRequirementBinding(input)
	if err != nil {
		t.Fatal(err)
	}
	in := PrerequisiteInput{FindingID: input.FindingID, AdvisoryDigest: binding.PrimaryAdvisoryDigest,
		RequirementBinding: &binding, ReleaseScope: release, Facts: facts[:3]}
	if eval := EvaluatePrerequisites(in); eval.Justified() {
		t.Fatalf("partial release graphs justified an answer: %+v", eval)
	}
	in.Facts = facts
	if eval := EvaluatePrerequisites(in); eval.Status != PrerequisiteBlocked || eval.EvidenceClass != TriageEvidenceSupported {
		t.Fatalf("four exact release graphs did not close: %+v", eval)
	}
}

func TestReviewedOperationKeepsOtherMandatoryPremises(t *testing.T) {
	const module = "example.com/lib"
	const entry = "affected[0]"
	const subject = module + ".Parse"
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		FindingID:   "operation-refinement",
		AdvisoryRaw: []byte(`{"affected":[{"package":{"name":"` + module + `","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"` + module + `","symbols":["Parse"]}]}}]}`),
		ReviewedDescriptors: []PrerequisiteRequirement{
			{Kind: PrerequisiteRequirementProductUse, AffectedEntry: entry, Branch: "reviewed", Package: module},
			{Kind: PrerequisiteRequirementOperation, AffectedEntry: entry, Branch: "reviewed", Subject: module + ".Verify", EntrySubjects: []string{subject}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := PrerequisitePlanInput{FindingID: binding.FindingID, AdvisoryDigest: binding.PrimaryAdvisoryDigest,
		RequirementBinding: &binding, AdvisorySymbols: []string{subject}}
	plan := BuildPrerequisitePlan(in)
	if len(plan.Branches) != 1 || len(plan.Branches[0].Keys) != 3 {
		t.Fatalf("reviewed conjunction left an independent alternative: %+v", plan)
	}
}

func TestV4ClosedAbsenceCannotLoseItsScopeDuringConversion(t *testing.T) {
	const subject = "example.com/dep.Read"
	in := PrerequisitePlanInput{FindingID: "finding", SnapshotHash: "snapshot", AdvisoryDigest: "record",
		EffectiveBuildHash: "target", MeasuredBuildHash: "build", AdvisorySymbols: []string{subject}}
	scope := prerequisiteScopeFor(in)
	acq := EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4, Scope: &scope,
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash, AdvisoryDigest: in.AdvisoryDigest,
		RunID: "run", AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "session",
		EffectiveBuildHash: in.EffectiveBuildHash, RequirementSetHash: CanonicalPrerequisiteRequirementsHash(nil)}
	good := ReachabilityFact{Kind: ReachabilityFactStaticPathAbsent, TargetProvenance: ReachabilityTargetAdvisoryDefined,
		Qualified: true, Subject: subject, Coverage: evidencetools.CompletenessComplete,
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash, AdvisoryDigest: in.AdvisoryDigest,
		BuildContextHash: in.EffectiveBuildHash, EffectiveBuildHash: in.MeasuredBuildHash}
	for _, mutate := range []func(*ReachabilityFact){
		func(f *ReachabilityFact) { f.SnapshotHash = "foreign snapshot" },
		func(f *ReachabilityFact) { f.BuildContextHash = "foreign target" },
		func(f *ReachabilityFact) { f.EffectiveBuildHash = "foreign build" },
		func(f *ReachabilityFact) { f.EffectiveBuildHash = "" },
	} {
		fact := good
		mutate(&fact)
		state := acquisitionState{acq: acq, traceClosed: map[string]bool{}}
		state.ingestFacts([]ReachabilityFact{fact}, true)
		if len(state.findings) != 0 {
			t.Fatalf("foreign fact converted into a finding: %+v", state.findings)
		}
		foreign := reachabilityFactScope(fact)
		acq.Findings = []AcquisitionFinding{{Kind: AcquisitionFindingClosedAbsence, Subject: subject, Qualified: true,
			Coverage: evidencetools.CompletenessComplete, ClosedAbsenceScope: &foreign}}
		in.Acquisition = &acq
		if eval := evaluatePrerequisitesPlan(in); eval.Justified() {
			t.Fatalf("foreign persisted scope justified an answer: %+v", eval)
		}
	}
	state := acquisitionState{acq: acq, traceClosed: map[string]bool{}}
	state.ingestFacts([]ReachabilityFact{good}, true)
	if len(state.findings) != 1 || state.findings[0].ClosedAbsenceScope == nil {
		t.Fatalf("same-scope absence did not retain its binding: %+v", state.findings)
	}
	acq.Findings = state.findings
	if eval := evaluatePrerequisitesPlan(in); eval.Status != PrerequisiteBlocked {
		t.Fatalf("same-scope absence did not block: %+v", eval)
	}
}

func TestMixedImportNeedsItsOwnPackageClosure(t *testing.T) {
	const raw = `{"affected":[{"package":{"name":"example.com/dep","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":["Read"]},{"path":"example.com/dep/sub"}]}}]}`
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{FindingID: "mixed", AdvisoryRaw: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	release := &ReleasePackageScope{Entrypoint: "./cmd/product"}
	symbol := ReachabilityFact{Kind: ReachabilityFactStaticPathAbsent, Subject: "example.com/dep.Read", Qualified: true,
		Coverage: evidencetools.CompletenessComplete, ReleaseBound: true,
		ReleaseScopeHash: hashCanonical(*release), EffectiveBuildHash: "build"}
	in := PrerequisiteInput{FindingID: "mixed", AdvisoryDigest: binding.PrimaryAdvisoryDigest,
		RequirementBinding: &binding, ReleaseScope: release, Facts: []ReachabilityFact{symbol}}
	if eval := EvaluatePrerequisites(in); eval.Justified() || !hasInventoryObligation(eval.Obligations, "affected[0]", "PACKAGE_IMPORT_OPEN") {
		t.Fatalf("symbol closure erased separate package obligation: %+v", eval)
	}
	closure := symbol
	closure.Kind = ReachabilityFactPrerequisiteAbsent
	closure.Subject, closure.Package = "example.com/dep/sub", "example.com/dep/sub"
	in.Facts = append(in.Facts, closure)
	if eval := EvaluatePrerequisites(in); eval.Status != PrerequisiteBlocked {
		t.Fatalf("exact package closure did not discharge the residual: %+v", eval)
	}
}

func TestV4ModuleUsageCannotDistinguishDuplicateModuleEntries(t *testing.T) {
	const module = "example.com/dep"
	const callee = module + ".Server.Serve"
	const entry = `{"package":{"name":"` + module + `","ecosystem":"Go"}}`
	for _, bothReviewed := range []bool{false, true} {
		reviewed := []PrerequisiteRequirement{{Kind: PrerequisiteRequirementServerRole, AffectedEntry: "affected[0]", Package: module, EntrySubjects: []string{callee}}}
		if bothReviewed {
			sibling := reviewed[0]
			sibling.AffectedEntry = "affected[1]"
			reviewed = append(reviewed, sibling)
		}
		binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{FindingID: "ambiguous",
			AdvisoryRaw: []byte(`{"affected":[` + entry + `,` + entry + `]}`), ReviewedDescriptors: reviewed})
		if err != nil {
			t.Fatal(err)
		}
		state := acquisitionState{in: AcquisitionInput{RequirementBinding: &binding},
			acq: EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4, Requirements: binding.Requirements}}
		payload := `{"tool":"module_usage","tool_status":"OK","data":{"call_sites":[{"file":"server.go","line":10,"callee":"` + callee + `","module_owner":"` + module + `"}]}}`
		state.analyzeBoundModuleUsage(RecordedObservation{ID: "site", Tool: "module_usage", Status: "OK", Payload: json.RawMessage(payload)})
		if len(state.findings) > 0 {
			t.Fatalf("shared module usage acquired original entry authority: %+v", state.findings)
		}
	}
}

func TestV2ReplayDoesNotSubstituteRequirementBindingAdvisory(t *testing.T) {
	const subject = "example.com/vuln.Parse"
	const legacyDigest = "legacy-advisory"
	const positive = `{"resolved":true,"target":{"package":"example.com/vuln","symbol":"Parse"},"path":{"complete":true,"entrypoint_qualified":true,"source":{"package":"example.com/app","symbol":"main","product":true,"entrypoint":true},"edges":[{"completeness":"COMPLETE"}]}}`
	obs := reachabilityObservation(t, "trace", "trace_call_path", "COMPLETE", subject, positive)
	record := AgentRunRecord{Investigator: &AgentSessionArtifact{Observations: []RecordedObservation{obs}}}
	pkg := AgentDecisionPackage{FindingID: "historical", Scope: DecisionScope{SnapshotHash: reachabilityTestSnapshot},
		Acquisition: &EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV2, FindingID: "historical",
			AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "acquisition", AdvisoryDigest: legacyDigest}}
	dependency := &DependencyApplicability{AdvisoryDigest: legacyDigest}
	baseline, err := rebuildV7AnswerFromRecord(record, pkg, reachabilityTestSnapshot, dependency, []string{subject}, nil, nil, nil, nil, nil, nil, nil, "", nil, nil, nil)
	if err != nil || baseline.Status != TriageStatusAnswered {
		t.Fatalf("legacy scope did not admit the positive control: %+v (%v)", baseline, err)
	}
	replayed, err := rebuildV7AnswerFromRecord(record, pkg, reachabilityTestSnapshot, dependency, []string{subject}, nil, nil, nil, nil, nil,
		&PrerequisiteRequirementBinding{PrimaryAdvisoryDigest: "foreign-advisory"}, nil, "foreign-build", nil, nil, nil)
	if err != nil || hashCanonical(replayed) != hashCanonical(baseline) {
		t.Fatalf("legacy replay substituted post-v2 binding: %+v (%v)", replayed, err)
	}
}
