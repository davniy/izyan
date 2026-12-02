package rootedproof

import (
	"context"
	"fmt"
	"reflect"
	"sort"
)

// CensusStatus is the derived result vocabulary. It is never supplied by a
// certificate.
type CensusStatus string

const (
	CensusNoInvocationRoute CensusStatus = "NO_INVOCATION_ROUTE"
	CensusCompleteEmpty     CensusStatus = "COMPLETE_EMPTY"
	CensusAllDisabled       CensusStatus = "ALL_DISABLED"
	CensusEnabledRoute      CensusStatus = "ENABLED_ROUTE"
	CensusMayInvoke         CensusStatus = "MAY_INVOKE"
	CensusOpen              CensusStatus = "OPEN"
)

const (
	censusMaxUnits      = 1 << 18
	censusMaxEvents     = 1 << 21
	censusMaxValueDepth = 64
	censusRootNode      = "root\x00"
	censusUnitNode      = "unit\x00"
)

// CensusCoverage reports the authenticated frontier the kernel traversed.
type CensusCoverage struct {
	Closed bool `json:"closed"`
	Roots  int  `json:"roots"`
	Units  int  `json:"units"`
	Opaque int  `json:"opaque"`
}

// CensusSubjectResult is the exact result for one selector or launcher row.
type CensusSubjectResult struct {
	Operation *OperationSelector `json:"operation,omitempty"`
	Launcher  *SymbolRef         `json:"launcher,omitempty"`
	Invoked   bool               `json:"invoked,omitempty"`
	Site      *UnitID            `json:"site,omitempty"`
}

// CensusResult is the derived census result. Findings are admitted by triage,
// never by this package.
type CensusResult struct {
	Variant   Variant               `json:"variant"`
	Status    CensusStatus          `json:"status"`
	Coverage  CensusCoverage        `json:"coverage"`
	Residuals []Residual            `json:"residuals,omitempty"`
	Subjects  []CensusSubjectResult `json:"subjects,omitempty"`
	Sites     []SymbolRef           `json:"sites,omitempty"`
}

type censusReach uint8

const (
	censusReachNone censusReach = iota
	censusReachPossible
	censusReachDefinite
)

type censusEdge struct {
	From       string
	To         string
	Kind       EdgeKind
	Predicate  *ValueOperand
	Confidence censusReach
	Index      int
}

type censusBranchContext struct {
	Node  string
	Index int
}

type censusWriteSource struct {
	Value  ValueRef
	Source ValueSource
	Node   string
	Site   UnitID
	Index  int
}

type censusInvocation struct {
	Node string
	Unit UnitID
	// Confidence is the calibrated invocation confidence. A dynamic or
	// registration event can never turn a reached node into a definite
	// launcher site; the site reach is the minimum of node reach and this
	// value.
	Confidence censusReach
	Target     SymbolRef
	Kind       CallKind
}

type censusNode struct {
	Key    string
	Unit   *UnitID
	Root   *RootIdentity
	Opened bool
	Events []EventRow
}

type censusValueFact struct {
	Known bool
	Zero  bool
	Value TypedValue
}

type censusGraph struct {
	facts     VerifiedCensusFacts
	statement CensusFactStatement
	request   CensusRequest
	build     BuildRequest

	nodes        map[string]*censusNode
	edges        map[string][]censusEdge
	starts       []string
	unitByKey    map[string]UnitID
	unitBySymbol map[string][]UnitID

	initializations    []ValueTransfer
	formalDestinations map[string]bool
	formalSources      map[string][]ValueRef
	writes             map[string]bool
	writeSources       map[string][]censusWriteSource
	invalidations      map[string]bool
	escapes            map[string]bool
	unknownWriter      bool
	unresolved         bool
	summaries          map[string]SummaryEffects
	summaryBodies      map[string]bool
	noStarts           bool
	invocations        []censusInvocation

	allEvents []EventRow
}

// CensusSummaryDescriptor is immutable verifier data for one approved
// exact-code boundary. A certificate may reference it by digest; it can never
// install or alter one.
type CensusSummaryDescriptor struct {
	Digest string
	// BuildRequestDigest binds the approved summary to one exact pass-one
	// build selection. Selection drift outside the summarized function
	// invalidates the descriptor.
	BuildRequestDigest string
	// Events is the approved complete event-bucket commitment for the
	// summarized unit. A descriptor may replace an unopened body only when
	// this equals the signed UnitCommitment.Events; a zero value is the
	// explicit portable-test commitment for a zero signed bucket. A partial
	// or mismatched commitment cannot close the body obligation.
	Events  TableCommitment
	Code    SelectedCodeRef
	Effects SummaryEffects
}

// CensusRuleOptions carries installed verifier data for the accepted census
// rule version. It is supplied by the independent caller, never by a
// certificate.
type CensusRuleOptions struct {
	Summaries map[string]CensusSummaryDescriptor
}

// CheckCensus runs a conservative, monotone traversal over the authenticated
// fact inventory. It never trusts proof steps as facts. Unmodeled guards,
// summaries, effects and callbacks stay open; only a closed signed graph can
// earn NO_INVOCATION_ROUTE, COMPLETE_EMPTY or ALL_DISABLED.
func CheckCensus(ctx context.Context, build BuildRequest, request CensusRequest, facts VerifiedCensusFacts) (CensusResult, error) {
	return CheckCensusWithOptions(ctx, build, request, facts, CensusRuleOptions{})
}

// CheckCensusWithOptions is CheckCensus with independently installed exact-code
// summary descriptors. A summary can replace one unopened body opening; it
// cannot shrink the signed inventory or supply a verdict.
func CheckCensusWithOptions(ctx context.Context, build BuildRequest, request CensusRequest, facts VerifiedCensusFacts, options CensusRuleOptions) (CensusResult, error) {
	out := CensusResult{Variant: request.Variant, Status: CensusOpen}
	if err := facts.requireVerified(); err != nil {
		return out, err
	}
	if build.Variant != request.Variant || facts.Variant() != request.Variant {
		return out, fmt.Errorf("census variant does not match the build/request")
	}
	statement := facts.Statement()
	if request.BuildRequestDigest == "" {
		return out, fmt.Errorf("census request is missing its build request digest")
	}
	if request.Schema != SchemaCensusRequest &&
		(request.Observation.ObservationID != "" || request.CaseDigest != "" || request.Batch.Digest != "") {
		return out, fmt.Errorf("census request carries an unsupported schema")
	}
	if request.Schema == SchemaCensusRequest {
		// A wire-valid request must hash to the exact signed digest and bind
		// the same pass-one build the request names. This prevents both a
		// swapped catalogue/selector set and a foreign BuildRequest from
		// reusing installed summaries.
		buildDigest, err := BuildRequestDigest(build)
		if err != nil {
			return out, fmt.Errorf("census build request does not validate: %w", err)
		}
		if buildDigest != request.BuildRequestDigest {
			return out, fmt.Errorf("census build request does not match the signed request")
		}
		digest, err := CensusRequestDigest(request)
		if err != nil {
			return out, fmt.Errorf("census request does not validate: %w", err)
		}
		if digest != facts.RequestDigest() {
			return out, fmt.Errorf("census request does not match the signed facts")
		}
	} else if statement.RequestDigest != facts.RequestDigest() {
		return out, fmt.Errorf("census request digest does not match the signed facts")
	}
	if request.PassOneEnvelopeDigest != statement.PassOneEnvelopeDigest ||
		request.PassOneStatementDigest != statement.PassOneStatementDigest {
		return out, fmt.Errorf("census pass-one identity does not match the signed facts")
	}

	graph, err := newCensusGraph(build, request, facts, options)
	if err != nil {
		return out, err
	}
	if err := graph.validateProofSteps(); err != nil {
		return out, err
	}
	if graph.noStarts {
		out.Residuals = censusNormalizeResiduals([]Residual{
			graph.frontierResidual(ResidualUnavailableCensus, MissingCensus),
		})
		out.Coverage = censusCoverage(statement, nil, true)
		return out, nil
	}
	potential, potentialOpen, potentialResiduals := graph.reach(nil)
	open := potentialOpen
	residuals := append([]Residual(nil), potentialResiduals...)
	inventory := graph.inventoryReach()

	disabled, cutErr := graph.checkedCutEdges(potential)
	if cutErr != nil {
		return out, cutErr
	}
	actual, actualOpen, actualResiduals := graph.reach(disabled)
	open = open || actualOpen
	residuals = append(residuals, actualResiduals...)

	out.Residuals = censusNormalizeResiduals(residuals)
	out.Coverage = censusCoverage(statement, actual, open)
	out.Subjects, out.Sites = graph.derive(inventory, actual)

	switch request.Variant {
	case VariantOperation:
		any := false
		for _, subject := range out.Subjects {
			if subject.Invoked {
				any = true
			}
		}
		if any {
			out.Status = CensusMayInvoke
			return out, nil
		}
		if open {
			out.Status = CensusOpen
			return out, nil
		}
		out.Status = CensusNoInvocationRoute
	case VariantLauncher:
		definiteSite := false
		possibleSite := false
		for _, site := range graph.sites(inventory) {
			// A possible or dynamic invocation from a definitely reached
			// node never upgrades to a definite launcher site.
			switch censusSiteReach(actual, site) {
			case censusReachDefinite:
				definiteSite = true
			case censusReachPossible:
				possibleSite = true
			}
		}
		if len(graph.sites(inventory)) == 0 && !open {
			out.Status = CensusCompleteEmpty
			return out, nil
		}
		if definiteSite {
			// A checked definite route exists even if some unrelated branch
			// remains open. The open branch is not allowed to erase it.
			out.Status = CensusEnabledRoute
			return out, nil
		}
		if open {
			out.Status = CensusOpen
			if possibleSite {
				out.Residuals = censusNormalizeResiduals(append(out.Residuals,
					graph.frontierResidual(ResidualUnknownGuards, MissingGuard)))
			}
			return out, nil
		}
		switch {
		case possibleSite:
			out.Status = CensusOpen
			out.Residuals = censusNormalizeResiduals(append(out.Residuals,
				graph.frontierResidual(ResidualUnknownGuards, MissingGuard)))
		default:
			out.Status = CensusAllDisabled
		}
	}
	return out, nil
}

func newCensusGraph(build BuildRequest, request CensusRequest, facts VerifiedCensusFacts, options CensusRuleOptions) (*censusGraph, error) {
	g := &censusGraph{
		facts:              facts,
		statement:          facts.Statement(),
		request:            request,
		build:              build,
		nodes:              map[string]*censusNode{},
		edges:              map[string][]censusEdge{},
		unitByKey:          map[string]UnitID{},
		unitBySymbol:       map[string][]UnitID{},
		formalDestinations: map[string]bool{},
		formalSources:      map[string][]ValueRef{},
		writes:             map[string]bool{},
		writeSources:       map[string][]censusWriteSource{},
		summaries:          map[string]SummaryEffects{},
		summaryBodies:      map[string]bool{},
		invalidations:      map[string]bool{},
		escapes:            map[string]bool{},
	}
	for _, commitment := range g.statement.Units {
		unit := commitment.Unit
		key := censusUnitNode + unitIDKey(unit)
		g.unitByKey[unitIDKey(unit)] = unit
		if unit.Kind == UnitFunction {
			// Only a declared function is a call target. A site unit shares
			// its enclosing declaration symbol; indexing it would let a call
			// enter an inner call site and bypass the function's branches.
			key := censusSymbolKey(SymbolRef{Package: unit.Package, Receiver: unit.Receiver, Member: unit.Declaration.Symbol})
			g.unitBySymbol[key] = append(g.unitBySymbol[key], unit)
		}
		node := &censusNode{Key: key, Unit: &unit}
		if events, ok := facts.UnitEvents(unit); ok {
			node.Opened = true
			node.Events = events
		}
		g.nodes[key] = node
	}
	for _, commitment := range g.statement.Roots {
		root := commitment.Root
		key := censusRootNode + rootIdentityKey(root)
		node := &censusNode{Key: key, Root: &root}
		if events, ok := facts.RootEvents(root); ok {
			node.Opened = true
			node.Events = events
		}
		g.nodes[key] = node
		// Every signed root bucket is a required frontier slice. A matching
		// declared function body is traversed as its own start; the root
		// bucket still contributes real initialization or initializer edges.
		g.starts = append(g.starts, key)
		for _, unit := range g.statement.Units {
			if censusRootMatchesUnit(root, unit.Unit) {
				g.starts = append(g.starts, censusUnitNode+unitIDKey(unit.Unit))
			}
		}
	}
	sort.Strings(g.starts)
	g.starts = uniqueStrings(g.starts)
	if len(g.starts) == 0 {
		g.noStarts = true
		return g, nil
	}

	for _, key := range censusSortedNodeKeys(g.nodes) {
		node := g.nodes[key]
		if !node.Opened {
			continue
		}
		g.allEvents = append(g.allEvents, node.Events...)
		g.indexEvents(node)
	}
	if err := g.applySummaries(options); err != nil {
		return nil, err
	}
	return g, nil
}

func censusSortedNodeKeys(nodes map[string]*censusNode) []string {
	out := make([]string, 0, len(nodes))
	for key := range nodes {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := in[:1]
	for _, value := range in[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func censusRootMatchesUnit(root RootIdentity, unit UnitID) bool {
	if unit.Kind != UnitFunction && unit.Kind != "" {
		return false
	}
	if root.Package != unit.Package || root.Symbol != unit.Declaration.Symbol || root.Receiver != unit.Receiver {
		return false
	}
	if !censusFileBindingCompatible(root.File, unit.File) {
		return false
	}
	if root.DeclarationSpan.Start != 0 || root.DeclarationSpan.End != 0 {
		if root.DeclarationSpan != unit.Declaration.Span {
			return false
		}
	}
	return true
}

func censusFileBindingCompatible(left, right SelectedFileBinding) bool {
	if left.Path == "" || right.Path == "" {
		return true
	}
	return left == right
}

func censusSymbolKey(symbol SymbolRef) string {
	return symbol.Package + "\x00" + symbol.Receiver + "\x00" + symbol.Member
}

func (g *censusGraph) indexEvents(node *censusNode) {
	from := node.Key
	for _, event := range node.Events {
		switch event.Kind {
		case EventRootInitializer:
			if event.Root != nil {
				for _, transfer := range event.Root.Initialization {
					g.initializations = append(g.initializations, transfer)
				}
			}
		case EventControlFlowSuccessor:
			if event.Successor == nil {
				continue
			}
			g.addSuccessor(from, node, event.Index, *event.Successor)
		case EventCall:
			if event.Call == nil {
				continue
			}
			g.addCall(from, node, *event.Call)
		case EventDispatch:
			if event.Dispatch == nil {
				continue
			}
			g.addDispatch(from, node, *event.Dispatch)
		case EventCallableBinding:
			// A binding is not an invocation. A resolved call event carries
			// its own callee symbol.
		case EventCallbackRegistration, EventCallbackExecution:
			if event.Callback == nil {
				continue
			}
			g.addCallback(from, node, event.Kind, *event.Callback)
		case EventSchedule:
			if event.Schedule == nil {
				continue
			}
			scheduleConfidence := censusReachDefinite
			if event.Schedule.Mode == ScheduleDefer {
				// A deferred body runs only if the function returns normally.
				scheduleConfidence = censusReachPossible
			}
			g.addUnitEdge(from, event.Schedule.Call, scheduleConfidence, nil)
		case EventWrite:
			if event.Write == nil {
				continue
			}
			g.writes[valueRefKey(event.Write.Target)] = true
			if event.Write.Kind == WriteUnknown || event.Write.Value.Kind == ValueSourceUnknown {
				g.unknownWriter = true
			}
			if node.Unit != nil && event.Write.Kind != WriteUnknown && event.Write.Value.Kind != ValueSourceUnknown {
				g.writeSources[valueRefKey(event.Write.Target)] = append(g.writeSources[valueRefKey(event.Write.Target)], censusWriteSource{
					Value: event.Write.Target, Source: event.Write.Value, Node: node.Key, Site: *node.Unit, Index: event.Index,
				})
			}
		case EventEscape:
			if event.Escape == nil {
				continue
			}
			g.escapes[valueRefKey(event.Escape.Value)] = true
		case EventInvalidation:
			if event.Invalidation == nil {
				continue
			}
			g.invalidations[valueRefKey(event.Invalidation.Value)] = true
		case EventUnsupportedTransfer:
			// Recorded as an open obligation by the reachability pass. An
			// unknown writer also defeats every value proof: the exact value
			// may have changed outside the modeled writes.
			if event.Unsupported != nil && event.Unsupported.Reason == UnsupportedUnknownWriter {
				g.unknownWriter = true
			}
		}
	}
}

func (g *censusGraph) indexValueSource(source ValueSource) {
	if source.Source == nil {
		return
	}
	g.formalSources[valueRefKey(*source.Source)] = append(g.formalSources[valueRefKey(*source.Source)], *source.Source)
}

func (g *censusGraph) addSuccessor(from string, node *censusNode, index int, successor SuccessorEvent) {
	if _, ok := g.nodes[censusUnitNode+unitIDKey(successor.To)]; !ok {
		g.unresolved = true
		return
	}
	confidence := censusReachDefinite
	if successor.Edge == EdgeBranchTrue || successor.Edge == EdgeBranchFalse {
		// A guarded edge is only possible until a checked cut proves the
		// sibling infeasible. An unproved predicate therefore stays OPEN.
		confidence = censusReachPossible
	}
	g.edges[from] = append(g.edges[from], censusEdge{
		From: from, To: censusUnitNode + unitIDKey(successor.To), Kind: successor.Edge,
		Predicate: successor.Predicate, Confidence: confidence, Index: index,
	})
}

// censusInvocationConfidence maps the signed call kind to the confidence of
// the invocation itself. Only a statically resolved direct call or method call
// is definite; every dynamic, reflective, callback or guarded call is possible
// until a descriptor or proof establishes the exact target and execution.
func censusInvocationConfidence(kind CallKind) censusReach {
	switch kind {
	case CallKindStatic, CallKindMethod:
		return censusReachDefinite
	default:
		return censusReachPossible
	}
}

func (g *censusGraph) addCall(from string, node *censusNode, call CallEvent) {
	confidence := censusInvocationConfidence(call.Kind)
	targets := g.unitsForSymbol(call.Callee)
	if len(targets) == 0 {
		if !g.targetKnown(call.Callee) {
			g.addOpenTarget(from, node, call.Callee)
		}
	} else {
		for _, unit := range targets {
			g.edges[from] = append(g.edges[from], censusEdge{
				From: from, To: censusUnitNode + unitIDKey(unit), Kind: EdgeUnconditional, Confidence: confidence,
			})
		}
	}
	// A call return is not guaranteed: the callee may panic or exit. The
	// continuation is therefore a possible route until a Task 4 summary
	// establishes its return contract.
	g.addUnitEdge(from, call.ReturnTo, censusReachPossible, nil)
	for _, slot := range call.FormalSlots {
		g.formalDestinations[valueRefKey(slot.Destination)] = true
		g.formalSources[valueRefKey(slot.Destination)] = append(g.formalSources[valueRefKey(slot.Destination)], slot.Source)
	}
	for _, argument := range call.Arguments {
		_ = argument
	}
	unit := rootedproofZeroUnit()
	if node != nil && node.Unit != nil {
		unit = *node.Unit
	}
	g.recordInvocation(from, unit, call.Callee, call.Kind, confidence)
}

func (g *censusGraph) addDispatch(from string, node *censusNode, dispatch DispatchEvent) {
	for _, target := range dispatch.Targets {
		units := g.unitsForSymbol(target)
		if len(units) == 0 {
			if !g.targetKnown(target) {
				g.addOpenTarget(from, node, target)
			}
		} else {
			for _, unit := range units {
				g.edges[from] = append(g.edges[from], censusEdge{
					From: from, To: censusUnitNode + unitIDKey(unit), Kind: EdgeUnconditional, Confidence: censusReachPossible,
				})
			}
		}
		unit := rootedproofZeroUnit()
		if node != nil && node.Unit != nil {
			unit = *node.Unit
		}
		// An interface dispatch names possible implementations; it is never a
		// definite invocation of one of them.
		g.recordInvocation(from, unit, target, CallKindInterface, censusReachPossible)
	}
	for _, slot := range dispatch.FormalSlots {
		g.formalDestinations[valueRefKey(slot.Destination)] = true
		g.formalSources[valueRefKey(slot.Destination)] = append(g.formalSources[valueRefKey(slot.Destination)], slot.Source)
	}
}

func (g *censusGraph) addCallback(from string, node *censusNode, kind EventKind, callback CallbackEvent) {
	confidence := censusReachDefinite
	if kind == EventCallbackRegistration {
		confidence = censusReachPossible
	}
	g.addUnitEdge(from, callback.Target, confidence, nil)
	if callback.Target.Receiver != "" {
		// UnitID does not carry the pointer/value form of a callback
		// receiver, so a pointer-receiver operation selector cannot be
		// matched exactly.
		g.unresolved = true
	}
	unit := rootedproofZeroUnit()
	if node != nil && node.Unit != nil {
		unit = *node.Unit
	}
	target := SymbolRef{
		Package: callback.Target.Package, Receiver: callback.Target.Receiver,
		Member: callback.Target.Declaration.Symbol,
	}
	// A registration only makes the target reachable; an execution event is a
	// definite invocation.
	g.recordInvocation(from, unit, target, CallKindCallback, confidence)
	for _, slot := range callback.FormalSlots {
		g.formalDestinations[valueRefKey(slot.Destination)] = true
		g.formalSources[valueRefKey(slot.Destination)] = append(g.formalSources[valueRefKey(slot.Destination)], slot.Source)
	}
}

func (g *censusGraph) addUnitEdge(from string, unit UnitID, confidence censusReach, predicate *ValueOperand) {
	target := censusUnitNode + unitIDKey(unit)
	if _, ok := g.nodes[target]; !ok {
		g.unresolved = true
		return
	}
	g.edges[from] = append(g.edges[from], censusEdge{
		From: from, To: target, Kind: EdgeUnconditional, Predicate: predicate, Confidence: confidence,
	})
}

func (g *censusGraph) addOpenTarget(from string, node *censusNode, target SymbolRef) {
	// The open obligation is represented by an unreachable sentinel edge; the
	// reachability pass reports it as an exact unknown-dispatch residual.
	g.edges[from] = append(g.edges[from], censusEdge{
		From: from, To: "open\x00" + censusSymbolKey(target), Confidence: censusReachPossible,
	})
	_ = node
}

func (g *censusGraph) unitsForSymbol(symbol SymbolRef) []UnitID {
	units := g.unitBySymbol[censusSymbolKey(symbol)]
	if len(units) <= 1 {
		return units
	}
	out := append([]UnitID(nil), units...)
	sort.Slice(out, func(i, j int) bool { return unitIDLess(out[i], out[j]) })
	return out
}

func (g *censusGraph) targetKnown(target SymbolRef) bool {
	if len(g.unitsForSymbol(target)) > 0 {
		return true
	}
	if g.request.Operation != nil {
		for _, selector := range g.request.Operation.Selectors {
			if symbolMatchesOperation(target, selector) {
				return true
			}
		}
	}
	if g.request.Launcher != nil {
		for _, row := range g.request.Launcher.Catalogue {
			if symbolRef(row) == target {
				return true
			}
		}
	}
	return false
}

func (g *censusGraph) recordInvocation(node string, unit UnitID, target SymbolRef, kind CallKind, confidence censusReach) {
	g.invocations = append(g.invocations, censusInvocation{
		Node: node, Unit: unit, Target: target, Kind: kind, Confidence: confidence,
	})
}

// siteReach is the effective reach of one launcher site: a reached node is
// only enough when the invocation itself is definite.
func censusSiteReach(reach map[string]censusReach, invocation censusInvocation) censusReach {
	node := reach[invocation.Node]
	if node < invocation.Confidence {
		return node
	}
	return invocation.Confidence
}

func (g *censusGraph) sites(reach map[string]censusReach) []censusInvocation {
	if g.request.Launcher == nil {
		return nil
	}
	var out []censusInvocation
	for _, invocation := range g.invocations {
		if censusSiteReach(reach, invocation) == censusReachNone {
			continue
		}
		for _, row := range g.request.Launcher.Catalogue {
			if invocation.Target == symbolRef(row) {
				out = append(out, invocation)
				break
			}
		}
	}
	return out
}

func (g *censusGraph) derive(potential, actual map[string]censusReach) ([]CensusSubjectResult, []SymbolRef) {
	subjects := censusSubjects(g.build, g.request)
	var siteSymbols []SymbolRef
	for _, invocation := range g.invocations {
		// Use the same node/invocation minimum as sites(): a dynamic or
		// registration invocation can never be classified as a definite
		// operation invocation merely because its node is reachable.
		if censusSiteReach(potential, invocation) == censusReachNone {
			continue
		}
		if g.request.Launcher != nil && isLauncher(invocation.Target, g.request) {
			siteSymbols = append(siteSymbols, invocation.Target)
		}
		for i := range subjects {
			if subjects[i].Operation != nil && symbolMatchesOperation(invocation.Target, *subjects[i].Operation) &&
				censusSiteReach(actual, invocation) != censusReachNone {
				subjects[i].Invoked = true
				if invocation.Unit.Kind != "" {
					site := invocation.Unit
					subjects[i].Site = &site
				}
			}
		}
	}
	return subjects, uniqueSymbols(siteSymbols)
}

// inventoryReach records every node a signed edge can reach before any cut
// or branch-truth pruning. Launcher sites are inventoried from this set, so a
// checked cut can disable a route but never erase the site itself.
func (g *censusGraph) inventoryReach() map[string]censusReach {
	out := map[string]censusReach{}
	queue := append([]string(nil), g.starts...)
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if out[key] == censusReachDefinite {
			continue
		}
		out[key] = censusReachDefinite
		for _, edge := range g.edges[key] {
			if out[edge.To] != censusReachDefinite {
				queue = append(queue, edge.To)
			}
		}
	}
	return out
}

func (g *censusGraph) reach(disabled map[string]bool) (map[string]censusReach, bool, []Residual) {
	out := map[string]censusReach{}
	open := false
	var residuals []Residual
	queue := make([]struct {
		key   string
		reach censusReach
	}, 0, len(g.starts))
	for _, start := range g.starts {
		queue = append(queue, struct {
			key   string
			reach censusReach
		}{start, censusReachDefinite})
	}
	visited := map[string]bool{}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if item.reach <= out[item.key] {
			continue
		}
		out[item.key] = item.reach
		node := g.nodes[item.key]
		if node == nil {
			continue
		}
		if !node.Opened {
			if !g.summaryBodies[item.key] {
				open = true
				residuals = append(residuals, censusNodeResidual(ResidualUnavailableCensus, node, MissingCensus))
				if _, hasEffects := g.summaries[item.key]; !hasEffects {
					continue
				}
			}
		}
		for _, event := range node.Events {
			if event.Kind == EventUnsupportedTransfer {
				open = true
				residuals = append(residuals, censusNodeResidual(ResidualUnsupportedTransfer, node, MissingTransfer))
			}
			if event.Write != nil && event.Write.Kind == WriteUnknown {
				open = true
				residuals = append(residuals, censusNodeResidual(ResidualUnknownWriters, node, MissingWriter))
			}
		}
		if len(visited) >= censusMaxUnits {
			open = true
			residuals = append(residuals, censusNodeResidual(ResidualLiveLimit, node, MissingCompletion))
			continue
		}
		visited[item.key] = true
		for _, edge := range g.edges[item.key] {
			if disabled != nil {
				if disabled[censusEdgeKey(edge)] {
					continue
				}
			}
			if edge.To == "" || len(edge.To) >= 5 && edge.To[:5] == "open\x00" {
				open = true
				residuals = append(residuals, censusNodeResidual(ResidualUnknownDispatch, node, MissingDispatch))
				continue
			}
			next := edge.Confidence
			if edge.Kind == EdgeBranchTrue || edge.Kind == EdgeBranchFalse {
				if truth, ok := g.branchTruth(edge.Predicate, item.key, edge.Index); ok {
					feasible := EdgeBranchFalse
					if truth {
						feasible = EdgeBranchTrue
					}
					if edge.Kind != feasible {
						continue
					}
					next = censusReachDefinite
				} else if disabled != nil && censusBranchSiblingDisabled(g.edges[item.key], edge, disabled) {
					next = censusReachDefinite
				}
			}
			if item.reach == censusReachPossible {
				next = censusReachPossible
			}
			if next > out[edge.To] {
				queue = append(queue, struct {
					key   string
					reach censusReach
				}{edge.To, next})
			}
		}
	}
	if len(g.allEvents) > censusMaxEvents {
		open = true
		residuals = append(residuals, g.frontierResidual(ResidualLiveLimit, MissingCompletion))
	}
	if g.unknownWriter {
		open = true
		residuals = append(residuals, g.frontierResidual(ResidualUnknownWriters, MissingWriter))
	}
	if g.unresolved {
		open = true
		residuals = append(residuals, g.frontierResidual(ResidualUnknownDispatch, MissingDispatch))
	}
	return out, open, residuals
}

func censusNodeResidual(reason ResidualReason, node *censusNode, missing MissingMeasurement) Residual {
	scope := ResidualScope{}
	switch {
	case node != nil && node.Root != nil:
		root := *node.Root
		scope.Root = &root
	case node != nil && node.Unit != nil:
		unit := cloneUnitID(*node.Unit)
		if unit.Kind == UnitSite {
			scope.Site = &unit
		} else {
			scope.Unit = &unit
		}
	default:
		return Residual{Reason: reason, MissingMeasurement: missing}
	}
	return Residual{Reason: reason, Scope: scope, MissingMeasurement: missing}
}

// frontierResidual names a valid signed frontier identity for an obligation
// that is not local to one unit. The wire requires every residual to name an
// exact scope.
func (g *censusGraph) frontierResidual(reason ResidualReason, missing MissingMeasurement) Residual {
	if len(g.statement.Roots) > 0 {
		root := g.statement.Roots[0].Root
		candidate := Residual{Reason: reason, Scope: ResidualScope{Root: &root}, MissingMeasurement: missing}
		if candidate.validate() == nil {
			return candidate
		}
	}
	if len(g.statement.Units) > 0 {
		unit := cloneUnitID(g.statement.Units[0].Unit)
		candidate := Residual{Reason: reason, Scope: ResidualScope{Unit: &unit}, MissingMeasurement: missing}
		if candidate.validate() == nil {
			return candidate
		}
	}
	return Residual{Reason: reason, MissingMeasurement: missing}
}

func censusEdgeKey(edge censusEdge) string {
	predicate := ""
	if edge.Predicate != nil {
		predicate = valueRefKey(edge.Predicate.Value)
		if edge.Predicate.Negated {
			predicate += "\x00negated"
		}
	}
	return edge.From + "\x00" + edge.To + "\x00" + string(edge.Kind) + "\x00" + predicate
}

// branchTruth returns the authenticated boolean consumed by a branch. A zero
// candidate is Go's false zero value only when the normalizer signed the
// declaring package variable and did not sign a parameter/write.
func (g *censusGraph) branchTruth(predicate *ValueOperand, node string, index int) (bool, bool) {
	if predicate == nil || g.unknownWriter {
		// An unmodeled writer may have changed the consumed value; a value
		// proof cannot decide either branch.
		return false, false
	}
	fact := g.resolveValue(predicate.Value, 0, map[string]bool{}, &censusBranchContext{Node: node, Index: index})
	truth := false
	switch {
	case fact.Zero:
	case fact.Known:
		var ok bool
		truth, ok = typedBool(fact.Value)
		if !ok {
			return false, false
		}
	default:
		return false, false
	}
	if predicate.Negated {
		truth = !truth
	}
	return truth, true
}

func (g *censusGraph) applySummaries(options CensusRuleOptions) error {
	if len(options.Summaries) == 0 {
		return nil
	}
	byCode := make(map[string]UnitID)
	commitmentByCode := make(map[string]TableCommitment)
	for _, unit := range g.statement.Units {
		if unit.Unit.Kind != UnitFunction {
			continue
		}
		key := censusSummaryCodeKey(unit.Unit.File, unit.Unit.Declaration.Span, unit.Unit.Declaration.Symbol)
		if _, exists := byCode[key]; exists {
			// Two signed units cannot share one exact selected code boundary.
			return fmt.Errorf("census summary code is ambiguous in the signed inventory")
		}
		byCode[key] = unit.Unit
		commitmentByCode[key] = unit.Events
	}
	buildDigest, err := BuildRequestDigest(g.build)
	if err != nil {
		return fmt.Errorf("census summary build request: %w", err)
	}
	for digest, descriptor := range options.Summaries {
		if descriptor.Digest != digest || validDigest("summary digest", descriptor.Digest) != nil {
			return fmt.Errorf("census summary descriptor has an invalid digest identity")
		}
		if validDigest("summary build request digest", descriptor.BuildRequestDigest) != nil ||
			descriptor.BuildRequestDigest != buildDigest {
			return fmt.Errorf("census summary descriptor belongs to a foreign build request")
		}
		if err := descriptor.Code.validate(); err != nil {
			return fmt.Errorf("census summary descriptor code: %w", err)
		}
		if err := descriptor.Effects.validate(); err != nil {
			return fmt.Errorf("census summary descriptor effects: %w", err)
		}
		if descriptor.Events != (TableCommitment{}) {
			if err := descriptor.Events.ValidateUnitEvents(); err != nil {
				return fmt.Errorf("census summary descriptor events: %w", err)
			}
		}
	}
	for _, step := range g.facts.UntrustedProof().Steps {
		if step.Kind != ProofSummary || step.Summary == nil {
			continue
		}
		summary := *step.Summary
		descriptor, installed := options.Summaries[summary.SummaryDigest]
		if !installed {
			// An uninstalled summary cannot close an obligation.
			continue
		}
		if descriptor.Digest != summary.SummaryDigest || descriptor.Code != summary.Code ||
			!reflect.DeepEqual(descriptor.Effects, summary.Effects) {
			return fmt.Errorf("census summary step contradicts the installed descriptor")
		}
		codeKey := censusSummaryCodeKey(summary.Code.File, summary.Code.Span, summary.Code.Symbol)
		unit, ok := byCode[codeKey]
		if !ok {
			return fmt.Errorf("census summary step names no signed selected code")
		}
		unitKey := censusUnitNode + unitIDKey(unit)
		node := g.nodes[unitKey]
		if node == nil {
			return fmt.Errorf("census summary step names no signed unit")
		}
		// The approved descriptor may replace the unopened body only when it
		// commits to the exact signed unit bucket. A partial or mismatched
		// commitment still contributes its approved effects, but only as
		// possible reach, and the body's open obligation remains. This keeps
		// an omitted opening from hiding a signed nonempty marker.
		bodyCovered := descriptor.Events == commitmentByCode[codeKey]
		// Apply the installed effects even when an empty bucket was opened: an
		// opening is untrusted and must not be able to discard a signed
		// summary step. A non-empty body is traversed independently, so the
		// union remains conservative.
		g.summaries[unitKey] = summary.Effects
		if bodyCovered {
			g.summaryBodies[unitKey] = true
		}
		for _, callback := range summary.Effects.Callbacks {
			g.addUnitEdge(unitKey, callback, censusReachPossible, nil)
		}
		entriesConfidence := censusReachPossible
		if bodyCovered {
			entriesConfidence = censusReachDefinite
		}
		for _, entry := range summary.Effects.SubjectEntries {
			g.addUnitEdge(unitKey, entry, entriesConfidence, nil)
		}
		for _, write := range summary.Effects.Writes {
			// SummaryEffects carries no written value source, so the written
			// value is unknown until a richer descriptor is installed.
			g.writes[valueRefKey(write.Value)] = true
		}
		for _, escape := range summary.Effects.Escapes {
			g.escapes[valueRefKey(escape)] = true
		}
		if len(summary.Effects.Returns) > 0 {
			// v1 has no return-value transfer encoding that would let the
			// kernel apply a summary return soundly.
			return fmt.Errorf("census summary return effects are not representable")
		}
	}
	return nil
}

func censusSummaryCodeKey(file SelectedFileBinding, span ByteSpan, symbol string) string {
	return selectedFileBindingKey(file) + "\x00" + fmt.Sprintf("%d:%d", span.Start, span.End) + "\x00" + symbol
}

// validateProofSteps rejects proof rows that contradict authenticated signed
// facts. A row in an unopened bucket is unverifiable and stays an open
// obligation instead of an integrity error; summary rows remain deferred to
// the installed-descriptor slice.
func (g *censusGraph) validateProofSteps() error {
	signedRoots := make(map[string]bool, len(g.statement.Roots))
	for _, root := range g.statement.Roots {
		signedRoots[rootIdentityKey(root.Root)] = true
	}
	signedUnits := make(map[string]bool, len(g.statement.Units))
	for _, unit := range g.statement.Units {
		signedUnits[censusUnitNode+unitIDKey(unit.Unit)] = true
	}
	for _, step := range g.facts.UntrustedProof().Steps {
		switch step.Kind {
		case ProofRootState:
			if step.Root == nil || !signedRoots[rootIdentityKey(step.Root.Root)] {
				return fmt.Errorf("census proof root state names no signed root")
			}
		case ProofSuccessor:
			if step.Successor == nil {
				continue
			}
			from := censusUnitNode + unitIDKey(step.Successor.From)
			if !signedUnits[from] {
				return fmt.Errorf("census proof successor names no signed source unit")
			}
			if node := g.nodes[from]; node == nil || !node.Opened {
				continue
			}
			found := false
			for _, edge := range g.edges[from] {
				if edge.To == censusUnitNode+unitIDKey(step.Successor.To) && edge.Kind == step.Successor.Edge {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("census proof successor matches no authenticated edge")
			}
		case ProofCall:
			if step.Call == nil {
				continue
			}
			if !signedUnits[censusUnitNode+unitIDKey(step.Call.Site)] {
				return fmt.Errorf("census proof call names no signed site unit")
			}
			if !g.hasAuthenticatedCall(*step.Call) {
				return fmt.Errorf("census proof call matches no authenticated call event")
			}
		case ProofJoin:
			if step.Join == nil {
				continue
			}
			if !signedUnits[censusUnitNode+unitIDKey(step.Join.Unit)] {
				return fmt.Errorf("census proof join names no signed unit")
			}
			for _, incoming := range step.Join.Incoming {
				if !signedUnits[censusUnitNode+unitIDKey(incoming.From)] {
					return fmt.Errorf("census proof join names no signed incoming unit")
				}
			}
		case ProofSummary:
			// Exact-code summaries are installed verifier data in the value
			// slice; an uninstalled summary cannot close an obligation.
		}
	}
	return nil
}

func (g *censusGraph) hasAuthenticatedCall(step CallStep) bool {
	for _, node := range g.nodes {
		if !node.Opened {
			continue
		}
		for _, event := range node.Events {
			if event.Call == nil {
				continue
			}
			if event.Call.Callee == step.Callee && event.Call.ReturnTo == step.ReturnTo && event.Call.Kind == step.Kind {
				return true
			}
		}
	}
	return false
}

func rootedproofZeroUnit() UnitID { return UnitID{} }

func censusBranchSiblingDisabled(edges []censusEdge, edge censusEdge, disabled map[string]bool) bool {
	if edge.Predicate == nil {
		return false
	}
	for _, other := range edges {
		if other.Kind == edge.Kind || other.Predicate == nil {
			continue
		}
		if other.Kind != EdgeBranchTrue && other.Kind != EdgeBranchFalse {
			continue
		}
		if other.Predicate.Value != edge.Predicate.Value || other.Predicate.Negated != edge.Predicate.Negated {
			continue
		}
		if disabled[censusEdgeKey(other)] {
			return true
		}
	}
	return false
}

// authenticatedReachingWrite returns the latest dominating write to value in
// the branch's own bucket. A cut may list exactly this write; a write in
// another unit has no checked dominance relation and is never accepted.
func (g *censusGraph) authenticatedReachingWrite(value ValueRef, ctx *censusBranchContext) (WriteRef, bool) {
	key := valueRefKey(value)
	var latest *censusWriteSource
	for i := range g.writeSources[key] {
		write := &g.writeSources[key][i]
		if write.Node != ctx.Node || write.Index >= ctx.Index {
			continue
		}
		if latest == nil || write.Index > latest.Index {
			latest = write
		}
	}
	if latest == nil {
		return WriteRef{}, false
	}
	for i := range g.writeSources[key] {
		write := &g.writeSources[key][i]
		if write.Node != ctx.Node {
			return WriteRef{}, false
		}
	}
	return WriteRef{Value: latest.Value, Site: latest.Site}, true
}

func (g *censusGraph) checkedCutEdges(potential map[string]censusReach) (map[string]bool, error) {
	disabled := map[string]bool{}
	if g.unknownWriter {
		return disabled, nil
	}
	for _, step := range g.facts.UntrustedProof().Steps {
		if step.Kind != ProofFalseCut || step.Cut == nil {
			continue
		}
		cut := *step.Cut
		switch cut.Rule {
		case FalseCutConstantValue, FalseCutNoReachingWrite, FalseCutProfileDisabled:
		case FalseCutInvalidatedValue, FalseCutCheckedJoin:
			continue
		default:
			continue
		}
		from := censusUnitNode + unitIDKey(cut.Branch.From)
		if node := g.nodes[from]; node == nil || !node.Opened {
			continue
		}
		var matches []*censusEdge
		for i := range g.edges[from] {
			candidate := &g.edges[from][i]
			if candidate.To != censusUnitNode+unitIDKey(cut.Branch.To) || candidate.Kind != cut.Branch.Kind {
				continue
			}
			if candidate.Predicate == nil || candidate.Predicate.Value != cut.Value {
				continue
			}
			matches = append(matches, candidate)
		}
		if len(matches) == 0 {
			return disabled, fmt.Errorf("census proof cut does not match an authenticated branch edge")
		}
		if len(matches) > 1 {
			return disabled, fmt.Errorf("census proof cut matches more than one authenticated branch edge")
		}
		edge := matches[0]
		if len(cut.Aliases) != 0 || len(cut.Invalidations) != 0 {
			continue
		}
		if cut.Rule == FalseCutNoReachingWrite && len(cut.ReachingWrites) != 0 {
			continue
		}
		branchContext := &censusBranchContext{Node: from, Index: edge.Index}
		if len(cut.ReachingWrites) != 0 {
			authenticated, ok := g.authenticatedReachingWrite(cut.Value, branchContext)
			if !ok || len(cut.ReachingWrites) != 1 || cut.ReachingWrites[0] != authenticated {
				continue
			}
		}
		if cut.Initialization != cut.Value && !g.provenanceContains(cut.Value, cut.Initialization, 0, map[string]bool{}) {
			return disabled, fmt.Errorf("census proof cut names an initialization outside the consumed value provenance")
		}
		if cut.Rule == FalseCutProfileDisabled && cut.ProfileDigest != g.build.Case.ProfileDigest {
			continue
		}
		fact := g.resolveValue(cut.Value, 0, map[string]bool{}, branchContext)
		value := false
		switch cut.Rule {
		case FalseCutNoReachingWrite:
			if !fact.Zero {
				continue
			}
		default:
			if !fact.Known {
				continue
			}
			truth, ok := typedBool(fact.Value)
			if !ok {
				continue
			}
			value = truth
		}
		if edge.Predicate.Negated {
			value = !value
		}
		expected := EdgeBranchTrue
		if value {
			expected = EdgeBranchFalse
		}
		if cut.Branch.Kind != expected {
			continue
		}
		disabled[censusEdgeKey(*edge)] = true
	}
	return disabled, nil
}

func (g *censusGraph) provenanceContains(value, target ValueRef, depth int, seen map[string]bool) bool {
	if valueRefKey(value) == valueRefKey(target) {
		return true
	}
	if depth > censusMaxValueDepth {
		return false
	}
	key := valueRefKey(value)
	if seen[key] {
		return false
	}
	seen[key] = true
	for _, transfer := range g.initializations {
		if transfer.Target == value && transfer.Source.Source != nil {
			if g.provenanceContains(*transfer.Source.Source, target, depth+1, seen) {
				return true
			}
		}
	}
	for _, source := range g.formalSources[valueRefKey(value)] {
		if g.provenanceContains(source, target, depth+1, seen) {
			return true
		}
	}
	return false
}

func (g *censusGraph) resolveValue(value ValueRef, depth int, seen map[string]bool, ctx *censusBranchContext) censusValueFact {
	if value.Field != "" {
		// v1 has no object identity or exact field transfer: a selector read
		// must never zero-default into a closed branch.
		return censusValueFact{}
	}
	key := valueRefKey(value)
	if depth > censusMaxValueDepth || seen[key] {
		return censusValueFact{}
	}
	if g.invalidations[key] || g.escapes[key] {
		return censusValueFact{}
	}
	seen[key] = true
	defer delete(seen, key)
	var fact censusValueFact
	known := false
	merge := func(source censusValueFact) bool {
		if !known {
			fact = source
			known = true
			return true
		}
		return censusValueFactEqual(source, fact)
	}
	for _, transfer := range g.initializations {
		if transfer.Target != value {
			continue
		}
		source, ok := g.resolveSource(transfer.Source, depth+1, seen, ctx)
		if !ok || !merge(source) {
			return censusValueFact{}
		}
	}
	for _, source := range g.formalSources[key] {
		resolved := g.resolveValue(source, depth+1, seen, ctx)
		if !resolved.Known || !merge(resolved) {
			return censusValueFact{}
		}
	}
	if g.writes[key] {
		if ctx == nil {
			return censusValueFact{}
		}
		var latest *censusWriteSource
		for i := range g.writeSources[key] {
			write := &g.writeSources[key][i]
			if write.Node != ctx.Node {
				// A write in another unit has no checked dominance relation
				// to this branch.
				return censusValueFact{}
			}
			if write.Index >= ctx.Index {
				continue
			}
			if latest == nil || write.Index > latest.Index {
				latest = write
			}
		}
		if latest == nil {
			return censusValueFact{}
		}
		source, ok := g.resolveSource(latest.Source, depth+1, seen, ctx)
		if !ok || !merge(source) {
			return censusValueFact{}
		}
	}
	if known {
		return fact
	}
	if g.formalDestinations[key] {
		return censusValueFact{}
	}
	return censusValueFact{Zero: true}
}

func censusValueFactEqual(left, right censusValueFact) bool {
	if left.Known != right.Known || left.Zero != right.Zero || left.Value.Kind != right.Value.Kind {
		return false
	}
	if !left.Known {
		return true
	}
	switch left.Value.Kind {
	case TypedValueBoolean:
		if left.Value.Boolean == nil || right.Value.Boolean == nil {
			return false
		}
		return *left.Value.Boolean == *right.Value.Boolean
	case TypedValueInteger:
		if left.Value.Integer == nil || right.Value.Integer == nil {
			return false
		}
		return *left.Value.Integer == *right.Value.Integer
	case TypedValueString:
		return left.Value.StringDigest == right.Value.StringDigest
	}
	return false
}

func (g *censusGraph) resolveSource(source ValueSource, depth int, seen map[string]bool, ctx *censusBranchContext) (censusValueFact, bool) {
	switch source.Kind {
	case ValueSourceLiteral:
		if source.Literal == nil {
			return censusValueFact{}, false
		}
		return censusValueFact{Known: true, Value: *source.Literal}, true
	case ValueSourceUnknown:
		return censusValueFact{}, false
	case ValueSourceCopy, ValueSourceNegate:
		if source.Source == nil {
			return censusValueFact{}, false
		}
		fact := g.resolveValue(*source.Source, depth+1, seen, ctx)
		if !fact.Known {
			return censusValueFact{}, false
		}
		if source.Kind == ValueSourceNegate {
			truth, ok := typedBool(fact.Value)
			if !ok {
				return censusValueFact{}, false
			}
			fact.Value.Boolean = censusBooleanPtr(!truth)
		}
		return fact, true
	default:
		return censusValueFact{}, false
	}
}

func typedBool(value TypedValue) (bool, bool) {
	if value.Kind != TypedValueBoolean || value.Boolean == nil {
		return false, false
	}
	return *value.Boolean, true
}

func censusBooleanPtr(value bool) *bool { return &value }

func censusSubjects(build BuildRequest, request CensusRequest) []CensusSubjectResult {
	if request.Operation != nil {
		out := make([]CensusSubjectResult, 0, len(request.Operation.Selectors))
		for _, selector := range request.Operation.Selectors {
			selector := selector
			out = append(out, CensusSubjectResult{Operation: &selector})
		}
		return out
	}
	if request.Launcher != nil {
		out := make([]CensusSubjectResult, 0, len(request.Launcher.Catalogue))
		for _, row := range request.Launcher.Catalogue {
			target := symbolRef(row)
			out = append(out, CensusSubjectResult{Launcher: &target})
		}
		return out
	}
	return nil
}

func isLauncher(target SymbolRef, request CensusRequest) bool {
	if request.Launcher == nil {
		return false
	}
	for _, row := range request.Launcher.Catalogue {
		if symbolRef(row) == target {
			return true
		}
	}
	return false
}

func symbolMatchesOperation(target SymbolRef, selector OperationSelector) bool {
	return target.Package == selector.Package && target.Receiver == selector.Receiver &&
		target.Pointer == selector.Pointer && target.Member == selector.Member
}

func censusResidual(reason ResidualReason, unit *UnitID, missing MissingMeasurement) Residual {
	return censusNodeResidual(reason, &censusNode{Unit: unit}, missing)
}

func censusCoverage(statement CensusFactStatement, seen map[string]censusReach, open bool) CensusCoverage {
	units := 0
	for key := range seen {
		if len(key) >= 5 && key[:5] == censusUnitNode {
			units++
		}
	}
	return CensusCoverage{Closed: !open, Roots: len(statement.Roots), Units: units, Opaque: boolInt(open)}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func uniqueSymbols(in []SymbolRef) []SymbolRef {
	if len(in) == 0 {
		return nil
	}
	sort.Slice(in, func(i, j int) bool { return symbolRefLess(in[i], in[j]) })
	out := in[:1]
	for _, value := range in[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func censusNormalizeResiduals(in []Residual) []Residual {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]Residual, 0, len(in))
	for _, residual := range in {
		if err := residual.validate(); err != nil {
			continue
		}
		key := string(residual.Reason) + "\x00" + residualScopeKey(residual.Scope) + "\x00" + string(residual.MissingMeasurement)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, residual)
	}
	sort.Slice(out, func(i, j int) bool { return residualLess(out[i], out[j]) })
	return out
}
