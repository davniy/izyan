package rootedproof

import (
	"strings"
	"testing"
)

func censusRuleUnit(symbol string) UnitID {
	return UnitID{
		Kind: UnitFunction, Package: "example.test/app", Owner: "example.test/app",
		File:        SelectedFileBinding{Path: "app.go", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Declaration: DeclarationRef{Symbol: symbol, Span: ByteSpan{Start: 1, End: 10}},
		CallKind:    CallKindNone,
	}
}

func censusRuleSite(symbol string, start, end int) UnitID {
	return UnitID{
		Kind: UnitSite, Package: "example.test/app", Owner: "example.test/app",
		File:        SelectedFileBinding{Path: "app.go", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Declaration: DeclarationRef{Symbol: symbol, Span: ByteSpan{Start: 1, End: 10}},
		SiteSpan:    &ByteSpan{Start: start, End: end},
		CallKind:    CallKindStatic,
	}
}

func censusRuleCall(target SymbolRef, returnTo UnitID, kind CallKind) EventRow {
	return EventRow{Kind: EventCall, Call: &CallEvent{
		Callee: target, ReturnTo: returnTo, Kind: kind,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}
}

func censusRulesFacts(t *testing.T, variant Variant, root RootIdentity, rootEvents []EventRow,
	units []UnitID, unitEvents map[UnitID][]EventRow, unopened map[UnitID]bool, proof CensusProof,
) VerifiedCensusFacts {
	t.Helper()
	return censusRulesFactsCommitted(t, variant, root, rootEvents, units, unitEvents, unopened, nil, proof)
}

func censusRulesFactsCommitted(t *testing.T, variant Variant, root RootIdentity, rootEvents []EventRow,
	units []UnitID, unitEvents map[UnitID][]EventRow, unopened map[UnitID]bool,
	commitments map[UnitID]TableCommitment, proof CensusProof,
) VerifiedCensusFacts {
	t.Helper()
	statement := CensusFactStatement{
		Variant:                variant,
		RequestDigest:          "1111111111111111111111111111111111111111111111111111111111111111",
		PassOneStatementDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		PassOneEnvelopeDigest:  "3333333333333333333333333333333333333333333333333333333333333333",
		Roots:                  []RootCommitment{{Root: root}},
	}
	indexRows := func(events []EventRow) []EventRow {
		out := make([]EventRow, len(events))
		for i := range events {
			out[i] = events[i]
			out[i].Index = i
		}
		return out
	}
	rootEvents = indexRows(rootEvents)
	rootOnly := make([]EventRow, 0, len(rootEvents))
	body := make([]EventRow, 0, len(rootEvents))
	for _, event := range rootEvents {
		if event.Kind == EventRootInitializer {
			rootOnly = append(rootOnly, event)
		} else {
			body = append(body, event)
		}
	}
	opened := map[string][]EventRow{}
	for _, unit := range units {
		statement.Units = append(statement.Units, UnitCommitment{Unit: unit, Events: commitments[unit]})
		if unopened[unit] {
			continue
		}
		events, ok := unitEvents[unit]
		if !ok && censusRootMatchesUnit(root, unit) {
			events = body
		}
		opened[unitIDKey(unit)] = indexRows(events)
	}
	return VerifiedCensusFacts{
		verified: true, statement: statement, requestDigest: statement.RequestDigest,
		rootEvents: map[string][]EventRow{rootIdentityKey(root): rootOnly},
		unitEvents: opened, proof: proof,
	}
}

func censusRuleRequest(variant Variant, facts VerifiedCensusFacts) CensusRequest {
	return censusTestRequest(variant, facts.Statement())
}

func censusRuleHasResidual(result CensusResult, reason ResidualReason, missing MissingMeasurement) bool {
	for _, residual := range result.Residuals {
		if residual.Reason == reason && residual.MissingMeasurement == missing {
			return true
		}
	}
	return false
}

func TestRootedCensusRulesOperation(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	handler := censusRuleUnit("Handler")
	operation := OperationSelector{Package: "example.test/dep", Member: "Danger"}
	callee := targetSymbol("example.test/dep", "Danger")
	requestFor := func(t *testing.T, facts VerifiedCensusFacts) CensusRequest {
		request := censusRuleRequest(VariantOperation, facts)
		request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{operation}}
		return request
	}

	t.Run("closed no invocation", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantOperation, root, nil, []UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusNoInvocationRoute || !result.Coverage.Closed {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("direct call ignored result", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{censusRuleCall(callee, rootUnit, CallKindStatic)},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke || !result.Subjects[0].Invoked {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("dispatch target", func(t *testing.T) {
		events := []EventRow{{Kind: EventDispatch, Dispatch: &DispatchEvent{
			Method: "Danger", Targets: []SymbolRef{callee},
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantOperation, root, events, []UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("callback execution", func(t *testing.T) {
		handlerEvents := []EventRow{censusRuleCall(callee, handler, CallKindStatic)}
		rootEvents := []EventRow{{Kind: EventCallbackExecution, Callback: &CallbackEvent{
			Registration: rootUnit, Value: ValueRef{Unit: rootUnit, Symbol: "cb"}, Target: handler,
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantOperation, root, rootEvents,
			[]UnitID{rootUnit, handler}, map[UnitID][]EventRow{handler: handlerEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("two selectors", func(t *testing.T) {
		second := OperationSelector{Package: "example.test/dep", Member: "Other"}
		secondTarget := targetSymbol("example.test/dep", "Other")
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{censusRuleCall(callee, rootUnit, CallKindStatic), censusRuleCall(secondTarget, rootUnit, CallKindStatic)},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		request := censusRuleRequest(VariantOperation, facts)
		request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{operation, second}}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke || !result.Subjects[0].Invoked || !result.Subjects[1].Invoked {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("recursive self call", func(t *testing.T) {
		self := SymbolRef{Package: "example.test/app", Member: "Run"}
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{censusRuleCall(self, rootUnit, CallKindStatic), censusRuleCall(callee, rootUnit, CallKindStatic)},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke {
			t.Fatalf("result = %+v", result)
		}
	})
}

func TestRootedCensusRulesLauncher(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	handler := censusRuleUnit("Handler")
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	secondLauncher := SymbolRef{Package: "net/http", Member: "Serve"}
	siteUnit := censusRuleSite("Run", 20, 40)
	requestFor := func(t *testing.T, facts VerifiedCensusFacts, catalogue []LauncherCatalogueRow) CensusRequest {
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: catalogue}
		return request
	}
	catalogue := []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}

	t.Run("complete empty", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantLauncher, root, nil, []UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, nil), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusCompleteEmpty || !result.Coverage.Closed {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("shared site two routes", func(t *testing.T) {
		events := []EventRow{
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{To: siteUnit, Edge: EdgeBranchTrue,
				Predicate: &ValueOperand{Value: ValueRef{Unit: rootUnit, Symbol: "enabled"}}}},
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{To: siteUnit, Edge: EdgeBranchFalse,
				Predicate: &ValueOperand{Value: ValueRef{Unit: rootUnit, Symbol: "enabled"}}}},
		}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
		facts := censusRulesFacts(t, VariantLauncher, root, events,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 1 {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("second site", func(t *testing.T) {
		siteTwo := censusRuleSite("Run", 50, 70)
		rootEvents := []EventRow{censusRuleCall(launcher, rootUnit, CallKindStatic), censusRuleCall(secondLauncher, rootUnit, CallKindStatic)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit, siteTwo}, nil, nil, CensusProof{})
		catalogue := []LauncherCatalogueRow{
			{Package: launcher.Package, Member: launcher.Member},
			{Package: secondLauncher.Package, Member: secondLauncher.Member},
		}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 2 {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("inverted polarity does not cut", func(t *testing.T) {
		value := ValueRef{Unit: rootUnit, Symbol: "enabled"}
		disabled := false
		rootEvents := []EventRow{
			{Kind: EventRootInitializer, Root: &RootEvent{Root: root, Initialization: []ValueTransfer{{
				Target: value, Source: ValueSource{Kind: ValueSourceLiteral,
					Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &disabled}},
			}}}},
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
				To: siteUnit, Edge: EdgeBranchFalse, Predicate: &ValueOperand{Value: value},
			}},
		}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchFalse},
				Value: value, Initialization: value,
				ReachingWrites: []WriteRef{}, Aliases: []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("callback registration only is possible", func(t *testing.T) {
		handlerEvents := []EventRow{censusRuleCall(launcher, handler, CallKindStatic)}
		rootEvents := []EventRow{{Kind: EventCallbackRegistration, Callback: &CallbackEvent{
			Registration: rootUnit, Value: ValueRef{Unit: rootUnit, Symbol: "cb"}, Target: handler,
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, handler}, map[UnitID][]EventRow{handler: handlerEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("dynamic invocation from a definite node stays possible", func(t *testing.T) {
		for _, kind := range []CallKind{
			CallKindInterface, CallKindFunctionValue, CallKindReflect, CallKindCallback, CallKindUnknown,
		} {
			t.Run(string(kind), func(t *testing.T) {
				facts := censusRulesFacts(t, VariantLauncher, root,
					[]EventRow{censusRuleCall(launcher, rootUnit, kind)},
					[]UnitID{rootUnit}, nil, nil, CensusProof{})
				result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
				if err != nil {
					t.Fatal(err)
				}
				if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
					t.Fatalf("%s invocation = %+v", kind, result)
				}
			})
		}
	})

	t.Run("dispatch invocation stays possible", func(t *testing.T) {
		rootEvents := []EventRow{{Kind: EventDispatch, Dispatch: &DispatchEvent{
			Method: "ListenAndServe", Targets: []SymbolRef{launcher},
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
			t.Fatalf("dispatch invocation = %+v", result)
		}
	})

	t.Run("callback execution is definite", func(t *testing.T) {
		handlerEvents := []EventRow{censusRuleCall(launcher, handler, CallKindStatic)}
		rootEvents := []EventRow{{Kind: EventCallbackExecution, Callback: &CallbackEvent{
			Registration: rootUnit, Value: ValueRef{Unit: rootUnit, Symbol: "cb"}, Target: handler,
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, handler}, map[UnitID][]EventRow{handler: handlerEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 1 {
			t.Fatalf("callback execution = %+v", result)
		}
	})

	t.Run("unopened start bucket is open", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit}, nil, map[UnitID]bool{rootUnit: true}, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts, catalogue), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnavailableCensus, MissingCensus) {
			t.Fatalf("result = %+v", result)
		}
	})
}

// TestRootedCensusRulesGuardedHelperCall covers the P0-2 checker boundary: a
// call signed under an unmodeled guard is possible even when the callee
// contains a static launcher call. The unguarded static call to the same
// helper remains a definite route.
func TestRootedCensusRulesGuardedHelperCall(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	helper := censusRuleUnit("directStaticLauncher")
	siteUnit := censusRuleSite("directStaticLauncher", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	helperCall := SymbolRef{Package: "example.test/app", Member: "directStaticLauncher"}
	helperEvents := []EventRow{{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: siteUnit, Edge: EdgeUnconditional,
	}}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}

	for _, test := range []struct {
		name    string
		kind    CallKind
		guarded bool
		want    CensusStatus
	}{
		{name: "guarded helper is open", kind: CallKindUnknown, guarded: true, want: CensusOpen},
		{name: "unguarded helper is definite", kind: CallKindStatic, want: CensusEnabledRoute},
	} {
		t.Run(test.name, func(t *testing.T) {
			rootEvents := []EventRow{censusRuleCall(helperCall, rootUnit, test.kind)}
			if test.guarded {
				rootEvents = append(rootEvents, EventRow{
					Kind:        EventUnsupportedTransfer,
					Unsupported: &UnsupportedEvent{Reason: UnsupportedUnknownGuard},
				})
			}
			facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
				[]UnitID{rootUnit, helper, siteUnit},
				map[UnitID][]EventRow{helper: helperEvents, siteUnit: siteEvents}, nil, CensusProof{})
			request := censusRuleRequest(VariantLauncher, facts)
			request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{
				Package: launcher.Package, Member: launcher.Member,
			}}}
			result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != test.want {
				t.Fatalf("result = %+v, want %s", result, test.want)
			}
			if len(result.Sites) != 1 {
				t.Fatalf("launcher site was not inventoried: %+v", result)
			}
		})
	}
}

func TestRootedCensusRulesOmission(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	handler := censusRuleUnit("Handler")
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	operation := OperationSelector{Package: "example.test/dep", Member: "Danger"}
	callee := targetSymbol("example.test/dep", "Danger")
	operationRequest := func(t *testing.T, facts VerifiedCensusFacts) CensusRequest {
		request := censusRuleRequest(VariantOperation, facts)
		request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{operation}}
		return request
	}

	t.Run("unknown call target", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{censusRuleCall(targetSymbol("example.test/foreign", "Call"), rootUnit, CallKindStatic)},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, operationRequest(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownDispatch, MissingDispatch) {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("unsupported transfer", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{{Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection}}},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, operationRequest(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnsupportedTransfer, MissingTransfer) {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("schedule traverses go and defer", func(t *testing.T) {
		for _, mode := range []ScheduleMode{ScheduleGo, ScheduleDefer} {
			siteUnit := censusRuleSite("Run", 20, 40)
			rootEvents := []EventRow{{Kind: EventSchedule, Schedule: &ScheduleEvent{
				Mode: mode, Call: siteUnit, CapturedReads: []ValueRef{}, LaterReads: []ValueRef{},
			}}}
			siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
			facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
				[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
			request := censusRuleRequest(VariantLauncher, facts)
			request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
			result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
			if err != nil {
				t.Fatal(err)
			}
			want := CensusEnabledRoute
			if mode == ScheduleDefer {
				want = CensusOpen
			}
			if result.Status != want {
				t.Fatalf("mode %s result = %+v, want %s", mode, result, want)
			}
		}
	})

	t.Run("callable binding alone is not invocation", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantOperation, root,
			[]EventRow{{Kind: EventCallableBinding, Callable: &CallableEvent{
				Value: ValueRef{Unit: rootUnit, Symbol: "fn"}, Target: callee,
			}}},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, operationRequest(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusNoInvocationRoute {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("callback execution traverses target", func(t *testing.T) {
		handlerEvents := []EventRow{censusRuleCall(callee, handler, CallKindStatic)}
		rootEvents := []EventRow{{Kind: EventCallbackExecution, Callback: &CallbackEvent{
			Registration: rootUnit, Value: ValueRef{Unit: rootUnit, Symbol: "cb"}, Target: handler,
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
		facts := censusRulesFacts(t, VariantOperation, root, rootEvents,
			[]UnitID{rootUnit, handler}, map[UnitID][]EventRow{handler: handlerEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, operationRequest(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke {
			t.Fatalf("result = %+v", result)
		}
	})
}

func TestRootedCensusRulesProofIntegrity(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	siteUnit := censusRuleSite("Run", 20, 40)
	value := ValueRef{Unit: rootUnit, Symbol: "pkg_enabled"}
	falseValue := false

	t.Run("forged successor", func(t *testing.T) {
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofSuccessor, Successor: &SuccessorStep{
				From: rootUnit, To: siteUnit, Edge: EdgeUnconditional,
			},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, siteUnit}, nil, nil, proof)
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
		if _, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts); err == nil {
			t.Fatal("forged successor proof was accepted")
		}
	})

	t.Run("ambiguous negation edges", func(t *testing.T) {
		siteTwo := censusRuleSite("Run", 50, 70)
		rootEvents := []EventRow{
			{Kind: EventRootInitializer, Root: &RootEvent{Root: root, Initialization: []ValueTransfer{{
				Target: value, Source: ValueSource{Kind: ValueSourceLiteral,
					Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &falseValue}},
			}}}},
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
				To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
			}},
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
				To: siteTwo, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
			}},
		}
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value: value, Initialization: value,
				ReachingWrites: []WriteRef{}, Aliases: []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: strings.Repeat("0", 64),
			},
		}}}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit, siteTwo}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
		// The two branch_true edges have the same source/destination/predicate
		// value but different destinations, so the cut names a unique edge.
		// A duplicate edge to the same destination with opposite negation is
		// the ambiguous case.
		rootEvents = append(rootEvents, EventRow{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
			To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value, Negated: true},
		}})
		facts = censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit, siteTwo}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		if _, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts); err == nil {
			t.Fatal("ambiguous cut accepted")
		}
	})
}

func TestRootedCensusRulesTransfer(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: rootUnit, Symbol: "local_enabled"}
	catalogue := []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}
	requestFor := func(t *testing.T, facts VerifiedCensusFacts) CensusRequest {
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: catalogue}
		return request
	}
	write := func(target ValueRef, truth bool, site UnitID) EventRow {
		return EventRow{Kind: EventWrite, Write: &WriteEvent{
			Target: target, Kind: WriteDirect,
			Value: ValueSource{Kind: ValueSourceLiteral,
				Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &truth}},
		}}
	}
	successor := EventRow{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
	}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}

	t.Run("dominating write allows cut", func(t *testing.T) {
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value: value, Initialization: value,
				ReachingWrites: []WriteRef{{Value: value, Site: rootUnit}},
				Aliases:        []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: strings.Repeat("0", 64),
			},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, siteUnit},
			map[UnitID][]EventRow{
				rootUnit: {write(value, false, rootUnit), successor},
				siteUnit: siteEvents,
			}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusAllDisabled {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("conflicting write keeps route enabled", func(t *testing.T) {
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value: value, Initialization: value,
				ReachingWrites: []WriteRef{{Value: value, Site: rootUnit}},
				Aliases:        []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: strings.Repeat("0", 64),
			},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, siteUnit},
			map[UnitID][]EventRow{
				rootUnit: {write(value, true, rootUnit), successor},
				siteUnit: siteEvents,
			}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("write in another unit has no dominance", func(t *testing.T) {
		other := censusRuleUnit("Other")
		proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value: value, Initialization: value,
				ReachingWrites: []WriteRef{{Value: value, Site: other}},
				Aliases:        []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: strings.Repeat("0", 64),
			},
		}}}
		facts := censusRulesFacts(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, other, siteUnit},
			map[UnitID][]EventRow{
				rootUnit: {successor},
				other:    {write(value, false, other)},
				siteUnit: siteEvents,
			}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen {
			t.Fatalf("result = %+v", result)
		}
	})
}

func TestRootedCensusRulesSummary(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	frameworkFile := SelectedFileBinding{Path: "framework.go", Digest: testDigest("framework-file")}
	frameworkUnit := UnitID{
		Kind: UnitFunction, Package: "example.test/framework", Owner: "example.test/framework",
		File:        frameworkFile,
		Declaration: DeclarationRef{Symbol: "Func", Span: ByteSpan{Start: 1, End: 10}},
		CallKind:    CallKindNone,
	}
	frameworkCall := EventRow{Kind: EventCall, Call: &CallEvent{
		Callee:   SymbolRef{Package: "example.test/framework", Member: "Func"},
		ReturnTo: rootUnit, Kind: CallKindStatic,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	effects := SummaryEffects{
		Callbacks: []UnitID{}, Returns: []ValueRef{}, Writes: []WriteRef{},
		Escapes: []ValueRef{}, SubjectEntries: []UnitID{siteUnit},
	}
	build := launcherBuildRequest()
	buildDigest, err := BuildRequestDigest(build)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := CensusSummaryDescriptor{
		Digest: testDigest("summary-digest"), BuildRequestDigest: buildDigest,
		Code: SelectedCodeRef{
			File: frameworkFile, Span: frameworkUnit.Declaration.Span, Symbol: "Func",
		},
		Effects: effects,
	}
	summaryStep := ProofStep{Kind: ProofSummary, Summary: &SummaryStep{
		Rule: SummaryExactCode, SummaryDigest: descriptor.Digest,
		Code: descriptor.Code, Effects: effects,
	}}
	proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{summaryStep}}
	facts := censusRulesFacts(t, VariantLauncher, root, nil,
		[]UnitID{rootUnit, frameworkUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit: {frameworkCall},
			siteUnit: siteEvents,
		}, map[UnitID]bool{frameworkUnit: true}, proof)
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}

	without, err := CheckCensus(t.Context(), build, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if without.Status != CensusOpen {
		t.Fatalf("uninstalled summary result = %+v", without)
	}
	with, err := CheckCensusWithOptions(t.Context(), build, request, facts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{descriptor.Digest: descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	if with.Status != CensusEnabledRoute || !with.Coverage.Closed {
		t.Fatalf("installed summary result = %+v residuals=%+v", with, with.Residuals)
	}

	openedFacts := censusRulesFacts(t, VariantLauncher, root, nil,
		[]UnitID{rootUnit, frameworkUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit:      {frameworkCall},
			frameworkUnit: {},
			siteUnit:      siteEvents,
		}, nil, proof)
	opened, err := CheckCensusWithOptions(t.Context(), build, request, openedFacts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{descriptor.Digest: descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	if opened.Status != CensusEnabledRoute {
		t.Fatalf("empty opened summary bucket discarded the descriptor: %+v", opened)
	}

	markerFacts := censusRulesFacts(t, VariantLauncher, root, nil,
		[]UnitID{rootUnit, frameworkUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit:      {frameworkCall},
			frameworkUnit: {{Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedUnknownGuard}}},
			siteUnit:      siteEvents,
		}, nil, CensusProof{})
	markerResult, err := CheckCensus(t.Context(), build, request, markerFacts)
	if err != nil {
		t.Fatal(err)
	}
	if markerResult.Status != CensusOpen || !censusRuleHasResidual(markerResult, ResidualUnsupportedTransfer, MissingTransfer) {
		t.Fatalf("summary deletion bypassed the signed unsupported marker: %+v", markerResult)
	}

	returnEffects := effects
	returnEffects.Returns = []ValueRef{{Unit: rootUnit, Symbol: "local_result"}}
	returnDescriptor := descriptor
	returnDescriptor.Effects = returnEffects
	returnProof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{Kind: ProofSummary, Summary: &SummaryStep{
		Rule: SummaryExactCode, SummaryDigest: returnDescriptor.Digest,
		Code: returnDescriptor.Code, Effects: returnEffects,
	}}}}
	returnFacts := censusRulesFacts(t, VariantLauncher, root, nil,
		[]UnitID{rootUnit, frameworkUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit: {frameworkCall},
			siteUnit: siteEvents,
		}, map[UnitID]bool{frameworkUnit: true}, returnProof)
	_, err = CheckCensusWithOptions(t.Context(), build, request, returnFacts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{returnDescriptor.Digest: returnDescriptor}})
	if err == nil || !strings.Contains(err.Error(), "not representable") {
		t.Fatalf("nonempty summary returns = %v", err)
	}

	mismatched := descriptor
	mismatched.Effects = SummaryEffects{
		Callbacks: []UnitID{}, Returns: []ValueRef{}, Writes: []WriteRef{},
		Escapes: []ValueRef{}, SubjectEntries: []UnitID{},
	}
	if _, err := CheckCensusWithOptions(t.Context(), build, request, facts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{mismatched.Digest: mismatched}}); err == nil {
		t.Fatal("summary step with truncated effects was accepted")
	}

	foreign := descriptor
	foreign.BuildRequestDigest = testDigest("foreign-build-request")
	if _, err := CheckCensusWithOptions(t.Context(), build, request, facts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{foreign.Digest: foreign}}); err == nil {
		t.Fatal("summary descriptor bound to a foreign build request was accepted")
	}
}

// TestRootedCensusRulesSummaryBodyCommitment covers the summary-body
// commitment boundary: a descriptor that does not commit to the exact signed
// unit bucket may contribute only possible approved effects and can never
// replace the body opening. Removing the marker opening therefore keeps the
// same OPEN obligation instead of yielding COMPLETE_EMPTY or ALL_DISABLED.
func TestRootedCensusRulesSummaryBodyCommitment(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	frameworkFile := SelectedFileBinding{Path: "framework.go", Digest: testDigest("framework-file")}
	frameworkUnit := UnitID{
		Kind: UnitFunction, Package: "example.test/framework", Owner: "example.test/framework",
		File:        frameworkFile,
		Declaration: DeclarationRef{Symbol: "Func", Span: ByteSpan{Start: 1, End: 10}},
		CallKind:    CallKindNone,
	}
	frameworkCall := EventRow{Kind: EventCall, Call: &CallEvent{
		Callee:   SymbolRef{Package: "example.test/framework", Member: "Func"},
		ReturnTo: rootUnit, Kind: CallKindStatic,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	marker := EventRow{Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedUnknownGuard}}
	signedCommitment, err := CommitUnitEvents(frameworkUnit, []EventRow{marker})
	if err != nil {
		t.Fatal(err)
	}
	emptyCommitment, err := CommitUnitEvents(frameworkUnit, []EventRow{})
	if err != nil {
		t.Fatal(err)
	}
	effects := SummaryEffects{
		Callbacks: []UnitID{}, Returns: []ValueRef{}, Writes: []WriteRef{},
		Escapes: []ValueRef{}, SubjectEntries: []UnitID{siteUnit},
	}
	build := launcherBuildRequest()
	buildDigest, err := BuildRequestDigest(build)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := CensusSummaryDescriptor{
		Digest: testDigest("body-summary"), BuildRequestDigest: buildDigest,
		Code: SelectedCodeRef{
			File: frameworkFile, Span: frameworkUnit.Declaration.Span, Symbol: "Func",
		},
		Effects: effects,
	}
	proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
		Kind: ProofSummary, Summary: &SummaryStep{
			Rule: SummaryExactCode, SummaryDigest: descriptor.Digest,
			Code: descriptor.Code, Effects: effects,
		},
	}}}
	request := censusRuleRequest(VariantLauncher, func() VerifiedCensusFacts {
		return censusRulesFactsCommitted(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, frameworkUnit, siteUnit},
			map[UnitID][]EventRow{
				rootUnit: {frameworkCall},
				siteUnit: siteEvents,
			}, map[UnitID]bool{frameworkUnit: true},
			map[UnitID]TableCommitment{frameworkUnit: signedCommitment.Events}, proof)
	}())
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	options := func(commitment TableCommitment) CensusRuleOptions {
		installed := descriptor
		installed.Events = commitment
		return CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{installed.Digest: installed}}
	}

	// The signed commitment is nonempty. A descriptor without a matching
	// commitment (zero/absent or a different valid commitment) cannot close
	// the body, whether or not the marker opening is present.
	for _, test := range []struct {
		name       string
		commitment TableCommitment
		opened     bool
	}{
		{name: "absent commitment unopened", commitment: TableCommitment{}},
		{name: "absent commitment opened", commitment: TableCommitment{}, opened: true},
		{name: "mismatched commitment unopened", commitment: emptyCommitment.Events},
		{name: "mismatched commitment opened", commitment: emptyCommitment.Events, opened: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			unopened := map[UnitID]bool{}
			events := map[UnitID][]EventRow{
				rootUnit: {frameworkCall},
				siteUnit: siteEvents,
			}
			if test.opened {
				events[frameworkUnit] = []EventRow{marker}
			} else {
				unopened[frameworkUnit] = true
			}
			facts := censusRulesFactsCommitted(t, VariantLauncher, root, nil,
				[]UnitID{rootUnit, frameworkUnit, siteUnit}, events, unopened,
				map[UnitID]TableCommitment{frameworkUnit: signedCommitment.Events}, proof)
			result, err := CheckCensusWithOptions(t.Context(), build, request, facts, options(test.commitment))
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != CensusOpen || result.Coverage.Closed {
				t.Fatalf("partial summary result = %+v residuals=%+v", result, result.Residuals)
			}
			if len(result.Sites) != 1 {
				t.Fatalf("approved summary edge was not retained: %+v", result)
			}
			if test.opened {
				if !censusRuleHasResidual(result, ResidualUnsupportedTransfer, MissingTransfer) {
					t.Fatalf("opened marker was not an open obligation: %+v", result.Residuals)
				}
			} else if !censusRuleHasResidual(result, ResidualUnavailableCensus, MissingCensus) {
				t.Fatalf("missing body opening was not an open obligation: %+v", result.Residuals)
			}
		})
	}

	t.Run("matching commitment replaces unopened body", func(t *testing.T) {
		facts := censusRulesFactsCommitted(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, frameworkUnit, siteUnit},
			map[UnitID][]EventRow{rootUnit: {frameworkCall}, siteUnit: siteEvents},
			map[UnitID]bool{frameworkUnit: true},
			map[UnitID]TableCommitment{frameworkUnit: signedCommitment.Events}, proof)
		result, err := CheckCensusWithOptions(t.Context(), build, request, facts,
			options(signedCommitment.Events))
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || !result.Coverage.Closed || len(result.Sites) != 1 {
			t.Fatalf("matching summary result = %+v residuals=%+v", result, result.Residuals)
		}
	})

	t.Run("matching commitment cannot hide an opened marker", func(t *testing.T) {
		facts := censusRulesFactsCommitted(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, frameworkUnit, siteUnit},
			map[UnitID][]EventRow{
				rootUnit:      {frameworkCall},
				frameworkUnit: {marker},
				siteUnit:      siteEvents,
			}, nil,
			map[UnitID]TableCommitment{frameworkUnit: signedCommitment.Events}, proof)
		result, err := CheckCensusWithOptions(t.Context(), build, request, facts,
			options(signedCommitment.Events))
		if err != nil {
			t.Fatal(err)
		}
		if result.Status == CensusCompleteEmpty || result.Status == CensusAllDisabled || result.Coverage.Closed || len(result.Sites) != 1 {
			t.Fatalf("opened marker was hidden by a matching summary: %+v residuals=%+v", result, result.Residuals)
		}
		if !censusRuleHasResidual(result, ResidualUnsupportedTransfer, MissingTransfer) {
			t.Fatalf("opened marker obligation was lost: %+v", result.Residuals)
		}
	})

	t.Run("malformed commitment refuses the descriptor", func(t *testing.T) {
		facts := censusRulesFactsCommitted(t, VariantLauncher, root, nil,
			[]UnitID{rootUnit, frameworkUnit, siteUnit},
			map[UnitID][]EventRow{rootUnit: {frameworkCall}, siteUnit: siteEvents},
			map[UnitID]bool{frameworkUnit: true},
			map[UnitID]TableCommitment{frameworkUnit: signedCommitment.Events}, proof)
		malformed := TableCommitment{Table: TableUnitEvents, Root: "not-a-digest", Count: 1}
		if _, err := CheckCensusWithOptions(t.Context(), build, request, facts, options(malformed)); err == nil {
			t.Fatal("malformed summary event commitment was accepted")
		}
	})
}

// TestRootedCensusRulesSummaryCallbacksStayPossible covers the P0-1 shortcut:
// a summary Callbacks effect transfers possible reach to a signed unit. It is
// not an invocation, so a static launcher inside that unit remains a possible
// site and the census stays OPEN instead of upgrading to ENABLED_ROUTE.
func TestRootedCensusRulesSummaryCallbacksStayPossible(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	callbackUnit := censusRuleUnit("Callback")
	siteUnit := censusRuleSite("Callback", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	frameworkFile := SelectedFileBinding{Path: "framework.go", Digest: testDigest("framework-file")}
	frameworkUnit := UnitID{
		Kind: UnitFunction, Package: "example.test/framework", Owner: "example.test/framework",
		File:        frameworkFile,
		Declaration: DeclarationRef{Symbol: "Func", Span: ByteSpan{Start: 1, End: 10}},
		CallKind:    CallKindNone,
	}
	frameworkCall := censusRuleCall(
		SymbolRef{Package: frameworkUnit.Package, Member: frameworkUnit.Declaration.Symbol}, rootUnit, CallKindStatic)
	callbackEvents := []EventRow{{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: siteUnit, Edge: EdgeUnconditional,
	}}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	effects := SummaryEffects{
		Callbacks: []UnitID{callbackUnit}, Returns: []ValueRef{}, Writes: []WriteRef{},
		Escapes: []ValueRef{}, SubjectEntries: []UnitID{},
	}
	build := launcherBuildRequest()
	buildDigest, err := BuildRequestDigest(build)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := CensusSummaryDescriptor{
		Digest: testDigest("callback-summary"), BuildRequestDigest: buildDigest,
		Code: SelectedCodeRef{
			File: frameworkFile, Span: frameworkUnit.Declaration.Span, Symbol: "Func",
		},
		Effects: effects,
	}
	proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
		Kind: ProofSummary, Summary: &SummaryStep{
			Rule: SummaryExactCode, SummaryDigest: descriptor.Digest,
			Code: descriptor.Code, Effects: effects,
		},
	}}}
	facts := censusRulesFacts(t, VariantLauncher, root, []EventRow{frameworkCall},
		[]UnitID{rootUnit, frameworkUnit, callbackUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit:     {frameworkCall},
			callbackUnit: callbackEvents,
			siteUnit:     siteEvents,
		}, map[UnitID]bool{frameworkUnit: true}, proof)
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{
		Package: launcher.Package, Member: launcher.Member,
	}}}
	result, err := CheckCensusWithOptions(t.Context(), build, request, facts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{descriptor.Digest: descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
		t.Fatalf("summary Callbacks upgraded a possible site: %+v residuals=%+v", result, result.Residuals)
	}
	if len(result.Sites) != 1 {
		t.Fatalf("launcher site was not inventoried: %+v", result)
	}
}

func TestRootedCensusRulesSiteTargetIsolation(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	helper := censusRuleUnit("helper")
	site := censusRuleSite("helper", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: helper, Symbol: "local_enabled"}
	rootEvents := []EventRow{censusRuleCall(
		SymbolRef{Package: "example.test/app", Member: "helper"}, rootUnit, CallKindStatic)}
	helperEvents := []EventRow{{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: site, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
	}}}
	siteEvents := []EventRow{censusRuleCall(launcher, site, CallKindStatic)}
	facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
		[]UnitID{rootUnit, helper, site},
		map[UnitID][]EventRow{rootUnit: rootEvents, helper: helperEvents, site: siteEvents}, nil, CensusProof{})
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusAllDisabled {
		t.Fatalf("call target bypassed the helper branch: %+v", result)
	}
}

func TestRootedCensusRulesShortCircuitAndSchedules(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	requestFor := func(t *testing.T, facts VerifiedCensusFacts) CensusRequest {
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{
			Package: launcher.Package, Member: launcher.Member,
		}}}
		return request
	}

	t.Run("short-circuit right operand is possible", func(t *testing.T) {
		// The producer links a condition call from the enclosing unit but
		// signs the right operand of &&/|| as CallKindUnknown.
		rootEvents := []EventRow{{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
			To: siteUnit, Edge: EdgeUnconditional,
		}}}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindUnknown)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
			t.Fatalf("short-circuit invocation = %+v", result)
		}
	})

	t.Run("unmodeled guard invocation is possible", func(t *testing.T) {
		// This is the signed shape of a launcher in an untaken switch case or
		// an if arm with a comparison/call/field predicate: the producer keeps
		// the guard marker and signs the invocation as possible.
		rootEvents := []EventRow{
			{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
				To: siteUnit, Edge: EdgeUnconditional,
			}},
			{Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{
				Reason: UnsupportedUnknownGuard,
			}},
		}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindUnknown)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
			t.Fatalf("unmodeled guard invocation = %+v", result)
		}
	})

	t.Run("deferred invocation is possible", func(t *testing.T) {
		// A deferred call is reached only by its possible schedule edge.
		rootEvents := []EventRow{{Kind: EventSchedule, Schedule: &ScheduleEvent{
			Mode: ScheduleDefer, Call: siteUnit, CapturedReads: []ValueRef{}, LaterReads: []ValueRef{},
		}}}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindUnknown)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
			t.Fatalf("deferred invocation = %+v", result)
		}
	})

	t.Run("goroutine invocation is definite", func(t *testing.T) {
		// go starts the call unconditionally; a direct scheduled static call
		// stays a definite launcher route.
		rootEvents := []EventRow{{Kind: EventSchedule, Schedule: &ScheduleEvent{
			Mode: ScheduleGo, Call: siteUnit, CapturedReads: []ValueRef{}, LaterReads: []ValueRef{},
		}}}
		siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
		facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 1 {
			t.Fatalf("goroutine invocation = %+v", result)
		}
	})

	t.Run("direct invocation is definite", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantLauncher, root,
			[]EventRow{censusRuleCall(launcher, rootUnit, CallKindStatic)},
			[]UnitID{rootUnit}, nil, nil, CensusProof{})
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 1 {
			t.Fatalf("direct invocation = %+v", result)
		}
	})
}

func TestRootedCensusRulesFieldPredicateIsOpen(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	// A field identity has no object or exact transfer in v1. Even a signed
	// literal transfer for the selector must not zero-default the guard.
	value := ValueRef{Unit: rootUnit, Symbol: "local_c_Enabled", Field: "Enabled"}
	disabled := false
	rootEvents := []EventRow{
		{Kind: EventRootInitializer, Root: &RootEvent{Root: root, Initialization: []ValueTransfer{{
			Target: value,
			Source: ValueSource{Kind: ValueSourceLiteral,
				Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &disabled}},
		}}}},
		{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
			To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
		}},
	}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
		[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusOpen || !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
		t.Fatalf("field predicate = %+v", result)
	}
}

func TestRootedCensusRulesRequestSchema(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	facts := censusRulesFacts(t, VariantOperation, root, nil, []UnitID{rootUnit}, nil, nil, CensusProof{})
	request := censusRuleRequest(VariantOperation, facts)
	request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{{Package: "example.test/dep", Member: "Danger"}}}
	request.Observation.ObservationID = "foreign-observation"
	if _, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, request, facts); err == nil {
		t.Fatal("schemaless request with a wire identity was accepted")
	}
}

func TestRootedCensusRulesNegatedZeroGuard(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: rootUnit, Symbol: "local_flag"}
	rootEvents := []EventRow{{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value, Negated: true},
	}}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	facts := censusRulesFacts(t, VariantLauncher, root, rootEvents,
		[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, CensusProof{})
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusEnabledRoute {
		t.Fatalf("negated zero guard = %+v", result)
	}
}

// TestRootedCensusRulesUnknownWriterInvalidatesBranches covers fallback writes:
// an unknown write or an explicit unknown-writer obligation must make value
// proofs and checked cuts refuse, so a possible launcher branch is never
// pruned as disabled.
func TestRootedCensusRulesUnknownWriterInvalidatesBranches(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: rootUnit, Symbol: "pkg_enabled"}
	falseValue := false
	initializer := EventRow{Kind: EventRootInitializer, Root: &RootEvent{Root: root, Initialization: []ValueTransfer{{
		Target: value, Source: ValueSource{Kind: ValueSourceLiteral,
			Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &falseValue}},
	}}}}
	successor := EventRow{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
		To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
	}}
	proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
		Kind: ProofFalseCut, Cut: &FalseCutStep{
			Rule: FalseCutConstantValue, Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
			Value: value, Initialization: value,
			ReachingWrites: []WriteRef{}, Aliases: []ValueRef{}, Invalidations: []ValueRef{},
			ProfileDigest: strings.Repeat("0", 64),
		},
	}}}
	siteEvents := []EventRow{censusRuleCall(launcher, siteUnit, CallKindStatic)}
	requestFor := func(t *testing.T, facts VerifiedCensusFacts) CensusRequest {
		request := censusRuleRequest(VariantLauncher, facts)
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
		return request
	}

	t.Run("baseline cut disables branch", func(t *testing.T) {
		facts := censusRulesFacts(t, VariantLauncher, root, []EventRow{initializer, successor},
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusAllDisabled {
			t.Fatalf("baseline result = %+v residuals=%+v", result, result.Residuals)
		}
	})

	t.Run("unknown exact write blocks the cut", func(t *testing.T) {
		unknownWrite := EventRow{Kind: EventWrite, Write: &WriteEvent{
			Target: value, Kind: WriteDirect,
			Value: ValueSource{Kind: ValueSourceUnknown},
		}}
		facts := censusRulesFacts(t, VariantLauncher, root, []EventRow{initializer, unknownWrite, successor},
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || len(result.Sites) != 1 {
			t.Fatalf("unknown write pruned the possible launcher: %+v residuals=%+v", result, result.Residuals)
		}
		if !censusRuleHasResidual(result, ResidualUnknownWriters, MissingWriter) {
			t.Fatalf("unknown write was not retained as an open writer obligation: %+v", result.Residuals)
		}
	})

	t.Run("unknown writer obligation keeps the branch open", func(t *testing.T) {
		marker := EventRow{Kind: EventUnsupportedTransfer,
			Unsupported: &UnsupportedEvent{Reason: UnsupportedUnknownWriter}}
		facts := censusRulesFacts(t, VariantLauncher, root, []EventRow{initializer, marker, successor},
			[]UnitID{rootUnit, siteUnit}, map[UnitID][]EventRow{siteUnit: siteEvents}, nil, proof)
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, requestFor(t, facts), facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusOpen || result.Coverage.Closed || len(result.Sites) != 1 {
			t.Fatalf("unknown writer result = %+v residuals=%+v", result, result.Residuals)
		}
	})
}

// TestRootedCensusRulesSummaryDoesNotUpgradePossibleIncoming covers the
// monotonicity boundary: matching summary subject entries are definite only
// relative to the summarized unit's own incoming reach. A possible call into
// that unit cannot become a definite launcher route merely because the
// descriptor is installed.
func TestRootedCensusRulesSummaryDoesNotUpgradePossibleIncoming(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := censusRuleUnit("Run")
	siteUnit := censusRuleSite("Run", 20, 40)
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	frameworkFile := SelectedFileBinding{Path: "framework.go", Digest: testDigest("framework-file")}
	frameworkUnit := UnitID{
		Kind: UnitFunction, Package: "example.test/framework", Owner: "example.test/framework",
		File:        frameworkFile,
		Declaration: DeclarationRef{Symbol: "Func", Span: ByteSpan{Start: 1, End: 10}},
		CallKind:    CallKindNone,
	}
	// A possible invocation enters the summarized function body.
	frameworkCall := EventRow{Kind: EventCall, Call: &CallEvent{
		Callee:   SymbolRef{Package: "example.test/framework", Member: "Func"},
		ReturnTo: rootUnit, Kind: CallKindUnknown,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}
	effects := SummaryEffects{
		Callbacks: []UnitID{}, Returns: []ValueRef{}, Writes: []WriteRef{},
		Escapes: []ValueRef{}, SubjectEntries: []UnitID{siteUnit},
	}
	build := launcherBuildRequest()
	buildDigest, err := BuildRequestDigest(build)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := CensusSummaryDescriptor{
		Digest: testDigest("possible-incoming-summary"), BuildRequestDigest: buildDigest,
		Code: SelectedCodeRef{
			File: frameworkFile, Span: frameworkUnit.Declaration.Span, Symbol: "Func",
		},
		Effects: effects,
	}
	proof := CensusProof{Rules: CensusRules, Steps: []ProofStep{{
		Kind: ProofSummary, Summary: &SummaryStep{
			Rule: SummaryExactCode, SummaryDigest: descriptor.Digest,
			Code: descriptor.Code, Effects: effects,
		},
	}}}
	facts := censusRulesFactsCommitted(t, VariantLauncher, root, nil,
		[]UnitID{rootUnit, frameworkUnit, siteUnit},
		map[UnitID][]EventRow{
			rootUnit: {frameworkCall},
			siteUnit: {censusRuleCall(launcher, rootUnit, CallKindStatic)},
		}, map[UnitID]bool{frameworkUnit: true}, nil, proof)
	request := censusRuleRequest(VariantLauncher, facts)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensusWithOptions(t.Context(), build, request, facts,
		CensusRuleOptions{Summaries: map[string]CensusSummaryDescriptor{descriptor.Digest: descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusOpen || len(result.Sites) != 1 {
		t.Fatalf("possible incoming summary reach = %+v residuals=%+v", result, result.Residuals)
	}
	if !censusRuleHasResidual(result, ResidualUnknownGuards, MissingGuard) {
		t.Fatalf("possible summary route was not retained as open: %+v", result.Residuals)
	}
}
