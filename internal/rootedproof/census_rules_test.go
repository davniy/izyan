package rootedproof

import "testing"

func censusTestFacts(t *testing.T, variant Variant, root RootIdentity, unit UnitID, events []EventRow) VerifiedCensusFacts {
	t.Helper()
	statement := CensusFactStatement{
		Variant:                variant,
		RequestDigest:          "1111111111111111111111111111111111111111111111111111111111111111",
		PassOneStatementDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		PassOneEnvelopeDigest:  "3333333333333333333333333333333333333333333333333333333333333333",
		Roots:                  []RootCommitment{{Root: root}},
		Units:                  []UnitCommitment{{Unit: unit}},
	}
	return VerifiedCensusFacts{
		verified:      true,
		statement:     statement,
		requestDigest: statement.RequestDigest,
		rootEvents:    map[string][]EventRow{rootIdentityKey(root): events},
		unitEvents:    map[string][]EventRow{unitIDKey(unit): events},
	}
}

func censusTestRequest(variant Variant, statement CensusFactStatement) CensusRequest {
	request := CensusRequest{
		Variant:                variant,
		BuildRequestDigest:     statement.RequestDigest,
		PassOneEnvelopeDigest:  statement.PassOneEnvelopeDigest,
		PassOneStatementDigest: statement.PassOneStatementDigest,
	}
	return request
}

func TestRootedCensusRulesMinimal(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	unit := UnitID{Package: "example.test/app", Receiver: "", Declaration: DeclarationRef{Symbol: "Run"}}
	call := func(target SymbolRef) []EventRow {
		return []EventRow{{Kind: EventCall, Call: &CallEvent{
			Callee: target, ReturnTo: unit, Kind: CallKindStatic,
			Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
		}}}
	}
	operation := OperationSelector{Package: "example.test/dep", Member: "Danger"}
	operationFunc := targetSymbol("example.test/dep", "Danger")

	t.Run("operation no invocation", func(t *testing.T) {
		facts := censusTestFacts(t, VariantOperation, root, unit, nil)
		request := censusTestRequest(VariantOperation, facts.Statement())
		request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{operation}}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusNoInvocationRoute || !result.Coverage.Closed {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("operation direct call", func(t *testing.T) {
		facts := censusTestFacts(t, VariantOperation, root, unit, call(operationFunc))
		request := censusTestRequest(VariantOperation, facts.Statement())
		request.Operation = &OperationCensusInputs{Selectors: []OperationSelector{operation}}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantOperation}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusMayInvoke {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("launcher empty", func(t *testing.T) {
		facts := censusTestFacts(t, VariantLauncher, root, unit, nil)
		request := censusTestRequest(VariantLauncher, facts.Statement())
		request.Launcher = &LauncherCensusInputs{}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusCompleteEmpty {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("launcher definite route wins unrelated open", func(t *testing.T) {
		launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
		events := append(call(launcher), EventRow{
			Kind:        EventUnsupportedTransfer,
			Unsupported: &UnsupportedEvent{Reason: UnsupportedUnknownGuard},
		})
		facts := censusTestFacts(t, VariantLauncher, root, unit, events)
		request := censusTestRequest(VariantLauncher, facts.Statement())
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("launcher site open", func(t *testing.T) {
		launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
		facts := censusTestFacts(t, VariantLauncher, root, unit, call(launcher))
		request := censusTestRequest(VariantLauncher, facts.Statement())
		request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
		result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != CensusEnabledRoute || len(result.Sites) != 1 {
			t.Fatalf("result = %+v", result)
		}
	})
}

func targetSymbol(pkg, member string) SymbolRef {
	return SymbolRef{Package: pkg, Member: member}
}

func TestRootedCensusRulesConstantFalseCut(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := UnitID{Package: "example.test/app", Declaration: DeclarationRef{Symbol: "Run"}}
	siteUnit := UnitID{Package: "example.test/app", Declaration: DeclarationRef{Symbol: "Launch"}}
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: rootUnit, Symbol: "enabled"}
	disabled := false
	rootEvents := []EventRow{
		{Kind: EventRootInitializer, Root: &RootEvent{Root: root, Initialization: []ValueTransfer{{
			Target: value, Source: ValueSource{Kind: ValueSourceLiteral, Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &disabled}},
		}}}},
		{Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
			To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
		}},
	}
	siteEvents := []EventRow{{Kind: EventCall, Call: &CallEvent{
		Callee: launcher, ReturnTo: siteUnit, Kind: CallKindStatic,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}}
	statement := CensusFactStatement{
		Variant: VariantLauncher, RequestDigest: "1111111111111111111111111111111111111111111111111111111111111111",
		PassOneStatementDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		PassOneEnvelopeDigest:  "3333333333333333333333333333333333333333333333333333333333333333",
		Roots:                  []RootCommitment{{Root: root}}, Units: []UnitCommitment{{Unit: rootUnit}, {Unit: siteUnit}},
	}
	facts := VerifiedCensusFacts{
		verified: true, statement: statement, requestDigest: statement.RequestDigest,
		rootEvents: map[string][]EventRow{rootIdentityKey(root): rootEvents},
		unitEvents: map[string][]EventRow{unitIDKey(rootUnit): rootEvents, unitIDKey(siteUnit): siteEvents},
		proof: CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule:   FalseCutConstantValue,
				Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value:  value, Initialization: value,
				ReachingWrites: []WriteRef{}, Aliases: []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		}}},
	}
	request := censusTestRequest(VariantLauncher, statement)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusAllDisabled {
		t.Fatalf("result = %+v", result)
	}
}

func TestRootedCensusRulesNoReachingWrite(t *testing.T) {
	root := RootIdentity{Package: "example.test/app", Symbol: "Run"}
	rootUnit := UnitID{Package: "example.test/app", Declaration: DeclarationRef{Symbol: "Run"}}
	siteUnit := UnitID{Package: "example.test/app", Declaration: DeclarationRef{Symbol: "Launch"}}
	launcher := SymbolRef{Package: "net/http", Member: "ListenAndServe"}
	value := ValueRef{Unit: rootUnit, Symbol: "enabled"}
	rootEvents := []EventRow{{
		Kind: EventControlFlowSuccessor, Successor: &SuccessorEvent{
			To: siteUnit, Edge: EdgeBranchTrue, Predicate: &ValueOperand{Value: value},
		},
	}}
	siteEvents := []EventRow{{Kind: EventCall, Call: &CallEvent{
		Callee: launcher, ReturnTo: siteUnit, Kind: CallKindStatic,
		Arguments: []ValueRef{}, FormalSlots: []FormalSlot{},
	}}}
	statement := CensusFactStatement{
		Variant: VariantLauncher, RequestDigest: "1111111111111111111111111111111111111111111111111111111111111111",
		PassOneStatementDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		PassOneEnvelopeDigest:  "3333333333333333333333333333333333333333333333333333333333333333",
		Roots:                  []RootCommitment{{Root: root}}, Units: []UnitCommitment{{Unit: rootUnit}, {Unit: siteUnit}},
	}
	facts := VerifiedCensusFacts{
		verified: true, statement: statement, requestDigest: statement.RequestDigest,
		rootEvents: map[string][]EventRow{rootIdentityKey(root): rootEvents},
		unitEvents: map[string][]EventRow{unitIDKey(rootUnit): rootEvents, unitIDKey(siteUnit): siteEvents},
		proof: CensusProof{Rules: CensusRules, Steps: []ProofStep{{
			Kind: ProofFalseCut, Cut: &FalseCutStep{
				Rule:   FalseCutNoReachingWrite,
				Branch: EdgeRef{From: rootUnit, To: siteUnit, Kind: EdgeBranchTrue},
				Value:  value, Initialization: value,
				ReachingWrites: []WriteRef{}, Aliases: []ValueRef{}, Invalidations: []ValueRef{},
				ProfileDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		}}},
	}
	request := censusTestRequest(VariantLauncher, statement)
	request.Launcher = &LauncherCensusInputs{Catalogue: []LauncherCatalogueRow{{Package: launcher.Package, Member: launcher.Member}}}
	result, err := CheckCensus(t.Context(), BuildRequest{Variant: VariantLauncher}, request, facts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CensusAllDisabled {
		t.Fatalf("result = %+v", result)
	}
}
