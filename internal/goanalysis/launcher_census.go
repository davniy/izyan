package goanalysis

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"github.com/davniy/izyan/internal/affected"
)

const (
	// LauncherCensusSchema versions the public certificate. The private graph
	// keeps its own schema because graph rows and route proofs are admitted
	// separately.
	LauncherCensusSchema = "rooted-launcher-census.v1"

	// LauncherCensusSourceProfile names the bounded value/guard policy used to
	// measure route polarity. Changing the modeled mechanisms requires a new
	// profile version because a replayed certificate must reproduce the same
	// cut evidence.
	LauncherCensusSourceProfile = "rooted-launcher-source-profile.v1"

	launcherRouteMaxDepth = 64
	launcherRouteMaxWork  = 8192
	launcherRouteMaxRows  = 4096
)

// LauncherCensusStatus is the only aggregate vocabulary of a rooted launcher
// census. COMPLETE_EMPTY and ALL_DISABLED are negative; ENABLED_ROUTE is a
// measured positive route; OPEN means coverage or polarity is incomplete.
type LauncherCensusStatus string

const (
	LauncherCensusCompleteEmpty LauncherCensusStatus = "COMPLETE_EMPTY"
	LauncherCensusAllDisabled   LauncherCensusStatus = "ALL_DISABLED"
	LauncherCensusEnabledRoute  LauncherCensusStatus = "ENABLED_ROUTE"
	LauncherCensusOpen          LauncherCensusStatus = "OPEN"
)

// LauncherProofValue is the measured truth of one guard edge or one retained
// route. UNKNOWN never participates in a negative certificate.
type LauncherProofValue string

const (
	LauncherProofTrue    LauncherProofValue = "PROVED_TRUE"
	LauncherProofFalse   LauncherProofValue = "PROVED_FALSE"
	LauncherProofUnknown LauncherProofValue = "UNKNOWN"
)

const (
	launcherEdgeValueTrue        = "true"
	launcherEdgeValueFalse       = "false"
	launcherEdgeValueUnreachable = "unreachable"
	launcherEdgeValueShort       = "short-circuit"
	launcherEdgeValueUnsupported = "unsupported"
	launcherEdgeValueLoop        = "loop"
)

const (
	launcherCensusResidualAdmission      = "ADMISSION"
	launcherCensusResidualGraphLimit     = "GRAPH_LIMIT"
	launcherCensusResidualUncoveredSite  = "UNCOVERED_SITE"
	launcherCensusResidualUncoveredRoute = "UNCOVERED_ROUTE"
	launcherCensusResidualUncoveredEdge  = "UNCOVERED_EDGE"
	launcherCensusResidualUnlistedRoute  = "UNLISTED_ROUTE"
	launcherCensusResidualRecursion      = "RECURSION"
	launcherCensusResidualRouteBudget    = "ROUTE_BUDGET"
	launcherCensusResidualOutputLimit    = "OUTPUT_LIMIT"
	launcherCensusResidualInterrupted    = "INTERRUPTED"
)

// LauncherCensusCoverage records the admitted graph extent and the bounded
// route-state work spent measuring it. Closed reports inventory closure: no
// graph/analysis residual, uncovered site, uncovered route, or limit. Route
// polarity can still be UNKNOWN; Complete additionally requires every retained
// route to be measured with a definite edge value.
type LauncherCensusCoverage struct {
	GraphSchema      string `json:"graph_schema"`
	Roots            int    `json:"roots"`
	SurveyedUnits    int    `json:"surveyed_units"`
	CallEdges        int    `json:"call_edges"`
	CatalogueSites   int    `json:"catalogue_sites"`
	ExcludedPackages int    `json:"excluded_packages"`
	GraphResiduals   int    `json:"graph_residuals"`
	RouteStates      int    `json:"route_states"`
	Closed           bool   `json:"closed"`
}

// LauncherWriteProof records one ordered reaching write used by a guard. An
// empty Field names a whole-object write.
type LauncherWriteProof struct {
	Object string              `json:"object"`
	Field  string              `json:"field,omitempty"`
	Site   OperationCensusSite `json:"site"`
	Value  string              `json:"value"`
}

// LauncherGuardProof measures the branch edge actually taken by one predicate
// on one route. Consumed names the local object or value-struct field; Defaults
// names its source default; Writes lists the ordered reaching assignments.
type LauncherGuardProof struct {
	Predicate OperationCensusSite  `json:"predicate"`
	Edge      string               `json:"edge"`
	Consumed  []string             `json:"consumed,omitempty"`
	Defaults  []string             `json:"defaults,omitempty"`
	Writes    []LauncherWriteProof `json:"writes,omitempty"`
	Value     LauncherProofValue   `json:"value"`
	Reason    string               `json:"reason,omitempty"`
}

// LauncherRouteStep is one call site between the pinned roots and a launch.
type LauncherRouteStep struct {
	CallerPackage string              `json:"caller_package"`
	CallerUnit    string              `json:"caller_unit"`
	Site          OperationCensusSite `json:"site"`
	Edge          string              `json:"edge"`
}

// LauncherCertificateRoute is one retained route to one launcher call site.
// It records every measured guard edge on the path; Value is the conjunction
// of those edges. Scheduled marks a path whose capture happened at a go/defer
// statement; it does not claim execution or completion timing.
type LauncherCertificateRoute struct {
	Path      []LauncherRouteStep  `json:"path"`
	Site      OperationCensusSite  `json:"site"`
	Edge      string               `json:"edge"`
	Guards    []LauncherGuardProof `json:"guards,omitempty"`
	Value     LauncherProofValue   `json:"value"`
	Scheduled bool                 `json:"scheduled,omitempty"`
	Reason    string               `json:"reason,omitempty"`
}

// LauncherCertificateCallSite is one exact launch call location, keyed by
// caller scope, call-file digest and span, and exact declared callee. Routes
// remain attached to the declaration sites so distinct paths to this same
// span stay separate.
type LauncherCertificateCallSite struct {
	Symbol        LauncherSymbol       `json:"symbol"`
	Declaration   OperationDeclaration `json:"declaration"`
	CallerPackage string               `json:"caller_package"`
	CallerUnit    string               `json:"caller_unit"`
	Site          OperationCensusSite  `json:"site"`
	Edge          string               `json:"edge"`
	Routes        int                  `json:"routes"`
}

// LauncherCertificateSite is one deduplicated launcher declaration. Routes
// remain separate because one disabled caller cannot cover another route.
type LauncherCertificateSite struct {
	Symbol      LauncherSymbol             `json:"symbol"`
	Declaration OperationDeclaration       `json:"declaration"`
	Routes      []LauncherCertificateRoute `json:"routes"`
}

// LauncherCensusRoot is one exact pinned execution root retained by the
// certificate.
type LauncherCensusRoot struct {
	Package   string `json:"package"`
	Unit      string `json:"unit"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
}

// LauncherCensusUnit is one exact unit surveyed under the admitted roots.
type LauncherCensusUnit struct {
	Package   string `json:"package"`
	Unit      string `json:"unit"`
	Name      string `json:"name"`
	Root      bool   `json:"root"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
}

// LauncherCensusExclusion is one catalogue package the admitted import
// closure proves unlinked. It is never inferred from a missing call.
type LauncherCensusExclusion struct {
	Symbol  LauncherSymbol `json:"symbol"`
	Package string         `json:"package"`
	Reason  string         `json:"reason"`
}

// LauncherCensusResidual is one typed open obligation. It is copied from the
// private graph or produced by route measurement.
type LauncherCensusResidual struct {
	Kind   string              `json:"kind"`
	Unit   string              `json:"unit,omitempty"`
	Site   OperationCensusSite `json:"site"`
	Callee string              `json:"callee,omitempty"`
	Reason string              `json:"reason"`
}

// RootedLauncherCensus is a replayable certificate, not a finding. A caller
// must not derive a negative from a stored Complete flag or stored rows:
// replay recomputes the certificate from pins and archived bytes.
type RootedLauncherCensus struct {
	Schema             string                        `json:"schema"`
	ScopeHash          string                        `json:"scope_hash"`
	InventoryReference string                        `json:"inventory_reference"`
	ContentHash        string                        `json:"content_hash"`
	SnapshotRoot       string                        `json:"snapshot_root"`
	CatalogueDigest    string                        `json:"catalogue_digest"`
	SourceProfile      string                        `json:"source_profile"`
	Coverage           LauncherCensusCoverage        `json:"coverage"`
	Complete           bool                          `json:"complete"`
	Status             LauncherCensusStatus          `json:"status"`
	Reason             string                        `json:"reason,omitempty"`
	Roots              []LauncherCensusRoot          `json:"roots"`
	Surveyed           []LauncherCensusUnit          `json:"surveyed"`
	Exclusions         []LauncherCensusExclusion     `json:"exclusions"`
	CallSites          []LauncherCertificateCallSite `json:"call_sites"`
	Sites              []LauncherCertificateSite     `json:"sites"`
	Residuals          []LauncherCensusResidual      `json:"residuals"`
}

// DeriveRootedLauncherCensus replays one admitted release entrypoint, its
// byte-anchored source bundle and the exact launcher catalogue. The private
// launcher graph inventories sites and routes before this function measures
// guard polarity; no stored certificate row or graph verdict is trusted.
func DeriveRootedLauncherCensus(
	ctx context.Context,
	pins LauncherCensusPins,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
) (RootedLauncherCensus, error) {
	out := RootedLauncherCensus{
		Schema:             LauncherCensusSchema,
		ScopeHash:          pins.Binding.ScopeHash,
		InventoryReference: inventory.RawReference,
		ContentHash:        pins.Binding.Build.ContentHash,
		SnapshotRoot:       pins.Binding.Build.Repository,
		SourceProfile:      LauncherCensusSourceProfile,
		Status:             LauncherCensusOpen,
	}
	if err := ctx.Err(); err != nil {
		out.Reason = fmt.Sprintf("rooted launcher census canceled: %v", err)
		out.Residuals = []LauncherCensusResidual{{Kind: launcherCensusResidualInterrupted, Reason: out.Reason}}
		return out, fmt.Errorf("rooted launcher census canceled: %w", err)
	}

	graph, graphErr := buildLauncherGraph(ctx, pins, inventory, bundle)
	if graph != nil {
		out.ScopeHash = graph.ScopeHash
		out.InventoryReference = graph.InventoryReference
		out.ContentHash = graph.ContentHash
		out.SnapshotRoot = graph.SnapshotRoot
		out.CatalogueDigest = graph.CatalogueDigest
		out.Coverage = LauncherCensusCoverage{
			GraphSchema:      graph.Schema,
			Roots:            len(graph.Roots),
			SurveyedUnits:    len(graph.Surveyed),
			CallEdges:        len(graph.Edges),
			CatalogueSites:   len(graph.Sites),
			ExcludedPackages: len(graph.Exclusions),
			GraphResiduals:   len(graph.Residuals),
		}
		out.Residuals = launcherGraphResiduals(graph)
		out.Roots = launcherCertificateRoots(graph.Roots)
		out.Surveyed = launcherCertificateUnits(graph.Surveyed)
		out.Exclusions = launcherCertificateExclusions(graph.Exclusions)
	}
	if graph == nil {
		if graphErr == nil {
			graphErr = fmt.Errorf("rooted launcher census produced no graph")
		}
		out.Reason = graphErr.Error()
		kind := launcherCensusResidualAdmission
		if ctxErr := ctx.Err(); ctxErr != nil {
			kind = launcherCensusResidualInterrupted
		} else if launcherLimitError(graphErr) {
			kind = string(launcherResidualBudget)
		}
		out.Residuals = append(out.Residuals, LauncherCensusResidual{
			Kind: kind, Reason: graphErr.Error(),
		})
		out.Coverage.Closed = false
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, fmt.Errorf("rooted launcher census canceled: %w", ctxErr)
		}
		if kind == string(launcherResidualBudget) {
			// A source/unit budget keeps the certificate open but is not an
			// admission rejection of the pins.
			return out, nil
		}
		return out, graphErr
	}
	if graphErr != nil {
		out.Reason = graphErr.Error()
		if len(out.Residuals) == 0 {
			out.Residuals = append(out.Residuals, LauncherCensusResidual{
				Kind: launcherCensusResidualGraphLimit, Reason: graphErr.Error(),
			})
		}
		out.Coverage.Closed = false
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, fmt.Errorf("rooted launcher census canceled: %w", ctxErr)
		}
		// A graph limit is an open residual, not a truncated certificate.
		return out, nil
	}
	if graph.source == nil {
		err := fmt.Errorf("rooted launcher census graph lost its admitted source")
		out.Reason = err.Error()
		out.Residuals = append(out.Residuals, LauncherCensusResidual{
			Kind: launcherCensusResidualAdmission, Reason: err.Error(),
		})
		return out, err
	}

	analysis := newLauncherAnalyzer(graph)
	analysis.run()
	sites, analysisResiduals, closed := analysis.certificates(graph)
	out.Sites = sites
	out.CallSites = launcherCertificateCallSites(sites)
	out.Residuals = append(out.Residuals, analysisResiduals...)
	launcherSortResiduals(out.Residuals)
	out.Coverage.RouteStates = analysis.work
	out.Coverage.Closed = closed && len(out.Residuals) == 0
	out.Complete = out.Coverage.Closed && launcherRoutesMeasured(out.Sites)
	out.Status, out.Reason = launcherCensusAggregate(out.Sites, out.Coverage.Closed, out.Residuals)

	if ctxErr := ctx.Err(); ctxErr != nil {
		out.Status = LauncherCensusOpen
		out.Complete = false
		out.Coverage.Closed = false
		out.Reason = fmt.Sprintf("rooted launcher census canceled: %v", ctxErr)
		out.Residuals = append(out.Residuals, LauncherCensusResidual{
			Kind: launcherCensusResidualInterrupted, Reason: out.Reason,
		})
		return out, fmt.Errorf("rooted launcher census canceled: %w", ctxErr)
	}

	capped, _ := launcherCensusEncode(out)
	return capped, nil
}

func launcherLimitError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "budget") || strings.Contains(text, "limit")
}

func launcherCertificateRoots(roots []launcherRoot) []LauncherCensusRoot {
	if len(roots) == 0 {
		return nil
	}
	out := make([]LauncherCensusRoot, 0, len(roots))
	for _, root := range roots {
		out = append(out, LauncherCensusRoot{
			Package: root.Package, Unit: root.Unit, Name: root.Name, Kind: root.Kind,
			File: root.File, Digest: root.Digest, ByteStart: root.ByteStart, ByteEnd: root.ByteEnd,
		})
	}
	return out
}

func launcherCertificateUnits(units []launcherSurveyedUnit) []LauncherCensusUnit {
	if len(units) == 0 {
		return nil
	}
	out := make([]LauncherCensusUnit, 0, len(units))
	for _, unit := range units {
		out = append(out, LauncherCensusUnit{
			Package: unit.Package, Unit: unit.Unit, Name: unit.Name, Root: unit.Root,
			File: unit.File, Digest: unit.Digest, ByteStart: unit.ByteStart, ByteEnd: unit.ByteEnd,
		})
	}
	return out
}

func launcherCertificateExclusions(exclusions []launcherExclusion) []LauncherCensusExclusion {
	if len(exclusions) == 0 {
		return nil
	}
	out := make([]LauncherCensusExclusion, 0, len(exclusions))
	for _, exclusion := range exclusions {
		out = append(out, LauncherCensusExclusion{
			Symbol: exclusion.Symbol, Package: exclusion.Package, Reason: exclusion.Reason,
		})
	}
	return out
}

func launcherGraphResiduals(graph *launcherGraph) []LauncherCensusResidual {
	if graph == nil || len(graph.Residuals) == 0 {
		return nil
	}
	out := make([]LauncherCensusResidual, 0, len(graph.Residuals))
	for _, residual := range graph.Residuals {
		out = append(out, LauncherCensusResidual{
			Kind: string(residual.Kind), Unit: residual.Unit, Site: residual.Site,
			Callee: residual.Callee, Reason: residual.Reason,
		})
	}
	return out
}

func launcherSortResiduals(residuals []LauncherCensusResidual) {
	sort.SliceStable(residuals, func(i, j int) bool {
		left, right := residuals[i], residuals[j]
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		if left.Site.File != right.Site.File {
			return left.Site.File < right.Site.File
		}
		if left.Site.Digest != right.Site.Digest {
			return left.Site.Digest < right.Site.Digest
		}
		if left.Site.ByteStart != right.Site.ByteStart {
			return left.Site.ByteStart < right.Site.ByteStart
		}
		if left.Site.ByteEnd != right.Site.ByteEnd {
			return left.Site.ByteEnd < right.Site.ByteEnd
		}
		if left.Site.Package != right.Site.Package {
			return left.Site.Package < right.Site.Package
		}
		if left.Site.Unit != right.Site.Unit {
			return left.Site.Unit < right.Site.Unit
		}
		if left.Unit != right.Unit {
			return left.Unit < right.Unit
		}
		if left.Callee != right.Callee {
			return left.Callee < right.Callee
		}
		return left.Reason < right.Reason
	})
}

func launcherRoutesMeasured(sites []LauncherCertificateSite) bool {
	for _, site := range sites {
		for _, route := range site.Routes {
			if route.Value == LauncherProofUnknown {
				return false
			}
		}
	}
	return true
}

func launcherCensusAggregate(sites []LauncherCertificateSite, closed bool, residuals []LauncherCensusResidual) (LauncherCensusStatus, string) {
	if !closed {
		if len(residuals) > 0 {
			return LauncherCensusOpen, residuals[0].Reason
		}
		return LauncherCensusOpen, "rooted launcher coverage is not closed"
	}
	if len(sites) == 0 {
		return LauncherCensusCompleteEmpty, "closed rooted coverage retains no launcher site"
	}
	allFalse := true
	anyTrue := false
	routeCount := 0
	var firstUnknown string
	for _, site := range sites {
		for _, route := range site.Routes {
			routeCount++
			switch route.Value {
			case LauncherProofFalse:
			case LauncherProofTrue:
				allFalse = false
				if !anyTrue {
					anyTrue = true
				}
			default:
				allFalse = false
				if firstUnknown == "" {
					firstUnknown = route.Reason
				}
			}
		}
	}
	if routeCount > 0 && allFalse {
		return LauncherCensusAllDisabled, "every retained launcher route has a measured false cut"
	}
	if anyTrue {
		for _, site := range sites {
			for _, route := range site.Routes {
				if route.Value == LauncherProofTrue {
					return LauncherCensusEnabledRoute, fmt.Sprintf(
						"route to %s at %s:%d is measured enabled", site.Symbol.String(),
						route.Site.File, route.Site.ByteStart)
				}
			}
		}
	}
	if firstUnknown != "" {
		return LauncherCensusOpen, firstUnknown
	}
	return LauncherCensusOpen, "at least one launcher route remains unmeasured"
}

// launcherCensusEncode applies the existing serialized observation cap. An
// over-budget certificate is replaced by a compact OPEN residual; partial
// proof rows are never surfaced as a truncated certificate.
func launcherCensusEncode(out RootedLauncherCensus) (RootedLauncherCensus, bool) {
	writer := &operationCensusOutputWriter{remaining: operationCensusMaxOutputBytes}
	if err := json.NewEncoder(writer).Encode(out); err == nil {
		return out, false
	} else if !writer.limited {
		reason := fmt.Sprintf("rooted launcher census output: %v", err)
		out.Status = LauncherCensusOpen
		out.Complete = false
		out.Coverage.Closed = false
		out.Reason = reason
		out.Roots = nil
		out.Surveyed = nil
		out.Exclusions = nil
		out.CallSites = nil
		out.Sites = nil
		out.Residuals = []LauncherCensusResidual{{Kind: launcherCensusResidualOutputLimit, Reason: reason}}
		return out, true
	}
	reason := fmt.Sprintf("launcher census budget exceeded: output exceeds %d bytes", operationCensusMaxOutputBytes)
	out.Status = LauncherCensusOpen
	out.Complete = false
	out.Coverage.Closed = false
	out.Reason = reason
	out.Roots = nil
	out.Surveyed = nil
	out.Exclusions = nil
	out.CallSites = nil
	out.Sites = nil
	out.Residuals = []LauncherCensusResidual{{Kind: launcherCensusResidualOutputLimit, Reason: reason}}
	return out, true
}

// -- bounded route/guard analysis -------------------------------------------

type launcherAbstractKind uint8

const (
	launcherAbstractUnknown launcherAbstractKind = iota
	launcherAbstractBool
	launcherAbstractString
	launcherAbstractStruct
)

type launcherAbstract struct {
	kind    launcherAbstractKind
	boolean bool
	text    string
	fields  map[string]launcherAbstract
}

func launcherValueUnknown() launcherAbstract { return launcherAbstract{} }

func launcherValueBool(value bool) launcherAbstract {
	return launcherAbstract{kind: launcherAbstractBool, boolean: value}
}

func launcherValueString(value string) launcherAbstract {
	return launcherAbstract{kind: launcherAbstractString, text: value}
}

func launcherValueStruct(fields map[string]launcherAbstract) launcherAbstract {
	return launcherAbstract{kind: launcherAbstractStruct, fields: fields}
}

func (v launcherAbstract) clone() launcherAbstract {
	if v.kind != launcherAbstractStruct || v.fields == nil {
		return v
	}
	fields := make(map[string]launcherAbstract, len(v.fields))
	for name, field := range v.fields {
		fields[name] = field.clone()
	}
	v.fields = fields
	return v
}

func (v launcherAbstract) truth() (bool, bool) {
	if v.kind == launcherAbstractBool {
		return v.boolean, true
	}
	return false, false
}

func (v launcherAbstract) known() bool { return v.kind != launcherAbstractUnknown }

func (v launcherAbstract) render() string {
	switch v.kind {
	case launcherAbstractBool:
		if v.boolean {
			return "true"
		}
		return "false"
	case launcherAbstractString:
		return strconv.Quote(v.text)
	case launcherAbstractStruct:
		names := make([]string, 0, len(v.fields))
		for name := range v.fields {
			names = append(names, name)
		}
		sort.Strings(names)
		var out strings.Builder
		out.WriteString("struct{")
		for index, name := range names {
			if index > 0 {
				out.WriteString(", ")
			}
			out.WriteString(name)
			out.WriteString(":")
			out.WriteString(v.fields[name].render())
		}
		out.WriteString("}")
		return out.String()
	default:
		return "unknown"
	}
}

func launcherZeroType(t types.Type) launcherAbstract {
	if t == nil {
		return launcherValueUnknown()
	}
	t = types.Unalias(t)
	switch underlying := t.Underlying().(type) {
	case *types.Basic:
		if underlying.Info()&types.IsBoolean != 0 {
			return launcherValueBool(false)
		}
		if underlying.Info()&types.IsString != 0 {
			return launcherValueString("")
		}
	case *types.Struct:
		fields := make(map[string]launcherAbstract, underlying.NumFields())
		for index := range underlying.NumFields() {
			field := underlying.Field(index)
			fields[field.Name()] = launcherZeroType(field.Type())
		}
		return launcherValueStruct(fields)
	}
	return launcherValueUnknown()
}

// launcherTypeScopedValue keeps dynamic-type identity for interface values.
// A concrete bool stored in an interface is not equal to a bool of a named
// dynamic type even when both underlying values look the same.
func launcherTypeScopedValue(t types.Type, value launcherAbstract) launcherAbstract {
	if t == nil {
		return launcherValueUnknown()
	}
	t = types.Unalias(t)
	if _, ok := t.(*types.TypeParam); ok {
		return launcherValueUnknown()
	}
	if _, ok := t.Underlying().(*types.Interface); ok {
		return launcherValueUnknown()
	}
	return value
}

func launcherStructFieldType(structure *types.Struct, name string) types.Type {
	if structure == nil {
		return nil
	}
	for index := 0; index < structure.NumFields(); index++ {
		field := structure.Field(index)
		if field.Name() == name {
			return field.Type()
		}
	}
	return nil
}

func launcherFieldType(t types.Type, path string) types.Type {
	current := t
	for _, name := range strings.Split(path, ".") {
		if current == nil {
			return nil
		}
		current = types.Unalias(current)
		if pointer, ok := current.(*types.Pointer); ok {
			current = types.Unalias(pointer.Elem())
		}
		structure, ok := current.Underlying().(*types.Struct)
		if !ok {
			return nil
		}
		current = launcherStructFieldType(structure, name)
	}
	return current
}

func launcherFieldValue(value launcherAbstract, path string) launcherAbstract {
	if path == "" {
		return value
	}
	current := value
	for _, name := range strings.Split(path, ".") {
		if current.kind != launcherAbstractStruct {
			return launcherValueUnknown()
		}
		next, ok := current.fields[name]
		if !ok {
			return launcherValueUnknown()
		}
		current = next
	}
	return current
}

func launcherSetFieldValue(value *launcherAbstract, path []string, replacement launcherAbstract) bool {
	if value.kind != launcherAbstractStruct || len(path) == 0 {
		return false
	}
	if len(path) == 1 {
		value.fields[path[0]] = replacement
		return true
	}
	child, ok := value.fields[path[0]]
	if !ok || child.kind != launcherAbstractStruct {
		return false
	}
	if !launcherSetFieldValue(&child, path[1:], replacement) {
		return false
	}
	value.fields[path[0]] = child
	return true
}

type launcherTracked struct {
	value        launcherAbstract
	defaultValue launcherAbstract
	writes       []LauncherWriteProof
}

func (t *launcherTracked) clone() *launcherTracked {
	if t == nil {
		return nil
	}
	out := &launcherTracked{
		value:        t.value.clone(),
		defaultValue: t.defaultValue.clone(),
	}
	out.writes = append([]LauncherWriteProof(nil), t.writes...)
	return out
}

func (t *launcherTracked) writesFor(field string) []LauncherWriteProof {
	if t == nil {
		return nil
	}
	out := make([]LauncherWriteProof, 0, len(t.writes))
	for _, write := range t.writes {
		if field == "" || write.Field == "" || write.Field == field ||
			strings.HasPrefix(field, write.Field+".") || strings.HasPrefix(write.Field, field+".") {
			out = append(out, write)
		}
	}
	return out
}

type launcherRouteFrame struct {
	unit string
	env  string
}

type launcherRouteState struct {
	unit      *operationUnit
	pkg       *operationTypedPackage
	env       map[types.Object]*launcherTracked
	escaped   map[types.Object]bool
	path      []LauncherRouteStep
	guards    []LauncherGuardProof
	stack     []launcherRouteFrame
	value     LauncherProofValue
	scheduled bool
	uncertain bool
}

func (s *launcherRouteState) clone() *launcherRouteState {
	if s == nil {
		return nil
	}
	out := &launcherRouteState{
		unit:      s.unit,
		pkg:       s.pkg,
		value:     s.value,
		scheduled: s.scheduled,
		uncertain: s.uncertain,
	}
	out.env = make(map[types.Object]*launcherTracked, len(s.env))
	for object, tracked := range s.env {
		out.env[object] = tracked.clone()
	}
	out.escaped = make(map[types.Object]bool, len(s.escaped))
	for object, escaped := range s.escaped {
		out.escaped[object] = escaped
	}
	out.path = append([]LauncherRouteStep(nil), s.path...)
	out.guards = append([]LauncherGuardProof(nil), s.guards...)
	out.stack = append([]launcherRouteFrame(nil), s.stack...)
	return out
}

func launcherCombineValue(left, right LauncherProofValue) LauncherProofValue {
	if left == LauncherProofFalse || right == LauncherProofFalse {
		return LauncherProofFalse
	}
	if left == LauncherProofUnknown || right == LauncherProofUnknown {
		return LauncherProofUnknown
	}
	return LauncherProofTrue
}

func launcherObjectKey(object types.Object) string {
	if object == nil {
		return "nil"
	}
	return fmt.Sprintf("%s@%d", object.Name(), object.Pos())
}

func launcherEnvSignature(env map[types.Object]*launcherTracked) string {
	keys := make([]string, 0, len(env))
	for object, tracked := range env {
		keys = append(keys, launcherObjectKey(object)+"="+tracked.value.render()+"/"+tracked.defaultValue.render())
	}
	sort.Strings(keys)
	return strings.Join(keys, ";")
}

type launcherStoredRoute struct {
	symbolKey string
	route     LauncherCertificateRoute
}

type launcherAnalyzer struct {
	source       *rootedSource
	targets      map[string]LauncherSymbol
	routes       map[string]launcherStoredRoute
	visitedEdges map[string]bool
	residuals    []LauncherCensusResidual
	residualSeen map[string]bool
	panics       map[*operationUnit]bool
	work         int
	routeCount   int
	failed       bool
}

func newLauncherAnalyzer(graph *launcherGraph) *launcherAnalyzer {
	targets := make(map[string]LauncherSymbol, len(graph.Sites))
	for _, site := range graph.Sites {
		targets[site.Symbol.key()] = site.Symbol
	}
	return &launcherAnalyzer{
		source:       graph.source,
		targets:      targets,
		routes:       map[string]launcherStoredRoute{},
		visitedEdges: map[string]bool{},
		residualSeen: map[string]bool{},
		panics:       map[*operationUnit]bool{},
	}
}

func (a *launcherAnalyzer) run() {
	if a.source == nil {
		a.fail(launcherCensusResidualAdmission, fmt.Errorf("rooted launcher census lost its source"))
		return
	}
	for _, root := range a.source.roots {
		if a.failed {
			return
		}
		state := &launcherRouteState{
			unit:    root,
			pkg:     a.source.packages[root.packagePath],
			env:     map[types.Object]*launcherTracked{},
			escaped: map[types.Object]bool{},
			value:   LauncherProofTrue,
			stack:   []launcherRouteFrame{{unit: root.id, env: launcherEnvSignature(map[types.Object]*launcherTracked{})}},
		}
		a.exploreUnit(state)
	}
}

func (a *launcherAnalyzer) tick() bool {
	if a.failed {
		return false
	}
	a.work++
	if a.work > launcherRouteMaxWork {
		a.fail(launcherCensusResidualRouteBudget,
			fmt.Errorf("launcher route budget exceeded: predicate states exceed %d", launcherRouteMaxWork))
		return false
	}
	if a.work%256 == 0 {
		if err := a.source.checkContext(); err != nil {
			a.fail(launcherCensusResidualInterrupted, err)
			return false
		}
	}
	return true
}

func (a *launcherAnalyzer) fail(kind string, err error) {
	if a.failed {
		return
	}
	a.failed = true
	a.addResidual(kind, "", OperationCensusSite{}, "", err.Error())
}

func (a *launcherAnalyzer) addResidual(kind, unit string, site OperationCensusSite, callee, reason string) {
	key := fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s", kind, unit, site.File, site.ByteStart, site.ByteEnd, callee, reason)
	if a.residualSeen[key] {
		return
	}
	a.residualSeen[key] = true
	a.residuals = append(a.residuals, LauncherCensusResidual{
		Kind: kind, Unit: unit, Site: site, Callee: callee, Reason: reason,
	})
}

func (a *launcherAnalyzer) exploreUnit(state *launcherRouteState) {
	if a.failed || state == nil || state.unit == nil || state.pkg == nil {
		return
	}
	if !a.tick() {
		return
	}
	if len(state.stack) > launcherRouteMaxDepth {
		a.fail(launcherCensusResidualRouteBudget,
			fmt.Errorf("launcher route budget exceeded: call depth exceeds %d", launcherRouteMaxDepth))
		return
	}
	state.escaped = map[types.Object]bool{}
	if state.unit.node != nil {
		a.markEscapes(state, state.unit.node)
	}
	if state.unit.node == nil {
		for _, value := range state.unit.values {
			if a.failed {
				return
			}
			a.scanExpr(state, value, launcherEdgeDirect)
		}
		return
	}
	switch body := state.unit.node.(type) {
	case *ast.BlockStmt:
		a.execBlock(state, body.List)
	case ast.Stmt:
		a.execStmt(state, body)
	default:
		a.addResidual(string(launcherResidualUnsupportedControl), state.unit.id, a.site(state, state.unit.node),
			"", "launcher unit body is not an executable block")
	}
}

func (a *launcherAnalyzer) site(state *launcherRouteState, node ast.Node) OperationCensusSite {
	if state == nil || state.pkg == nil || state.unit == nil || node == nil {
		return OperationCensusSite{}
	}
	return a.source.site(state.pkg.importPath, state.unit.id, node)
}

// -- statement/expression traversal -----------------------------------------

func (a *launcherAnalyzer) execBlock(state *launcherRouteState, statements []ast.Stmt) []*launcherRouteState {
	if state == nil {
		return nil
	}
	states := []*launcherRouteState{state}
	for index, statement := range statements {
		if a.failed {
			return nil
		}
		var next []*launcherRouteState
		var dead *launcherRouteState
		for _, current := range states {
			out := a.execStmt(current, statement)
			if len(out) == 0 {
				if dead == nil {
					dead = current
				}
				continue
			}
			next = append(next, out...)
		}
		if len(next) == 0 {
			if dead == nil {
				return nil
			}
			// Traverse every remaining statically inventoried statement as
			// a cut. A later return in the dead code must not hide call edges
			// or launcher routes that follow it.
			seed := dead.clone()
			seed.value = LauncherProofFalse
			seed.guards = append(seed.guards, a.unreachableProof(seed, statement))
			pending := []*launcherRouteState{seed}
			for _, rest := range statements[index+1:] {
				if a.failed {
					return nil
				}
				var following []*launcherRouteState
				for _, current := range pending {
					following = append(following, a.execStmt(current, rest)...)
				}
				if len(following) == 0 {
					// Every pending path exits; rescan the rest from a dead
					// seed so coverage still sees the unreachable call edges.
					following = []*launcherRouteState{seed.clone()}
				}
				pending = following
			}
			return nil
		}
		states = next
	}
	return states
}

func (a *launcherAnalyzer) execStmt(state *launcherRouteState, statement ast.Stmt) []*launcherRouteState {
	if state == nil || a.failed {
		return nil
	}
	if !a.tick() {
		return nil
	}
	one := func() []*launcherRouteState { return []*launcherRouteState{state} }
	switch typed := statement.(type) {
	case *ast.BlockStmt:
		return a.execBlock(state, typed.List)
	case *ast.ExprStmt:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
		if a.panicCall(state, typed.X) {
			return nil
		}
		return one()
	case *ast.AssignStmt:
		a.execAssign(state, typed)
		return one()
	case *ast.DeclStmt:
		a.execDecl(state, typed)
		return one()
	case *ast.IfStmt:
		return a.execIf(state, typed)
	case *ast.ReturnStmt:
		for _, result := range typed.Results {
			a.scanExpr(state, result, launcherEdgeDirect)
		}
		return nil
	case *ast.BranchStmt:
		if typed.Tok == token.GOTO {
			a.addResidual(string(launcherResidualUnsupportedControl), state.unit.id,
				a.site(state, typed), "", "goto control transfer is not modeled")
		}
		return nil
	case *ast.GoStmt:
		a.scanExpr(state, typed.Call, launcherEdgeGo)
		return one()
	case *ast.DeferStmt:
		a.scanExpr(state, typed.Call, launcherEdgeDefer)
		return one()
	case *ast.ForStmt:
		return a.execFor(state, typed)
	case *ast.RangeStmt:
		return a.execRange(state, typed)
	case *ast.SwitchStmt:
		return a.execSwitch(state, typed)
	case *ast.TypeSwitchStmt:
		return a.execTypeSwitch(state, typed)
	case *ast.SelectStmt:
		return a.execSelect(state, typed)
	case *ast.LabeledStmt:
		return a.execStmt(state, typed.Stmt)
	case *ast.IncDecStmt:
		a.markMutationUnknown(state, typed.X)
		return one()
	case *ast.SendStmt:
		a.scanExpr(state, typed.Chan, launcherEdgeDirect)
		a.scanExpr(state, typed.Value, launcherEdgeDirect)
		// A send is an unmodeled synchronization point and may block.
		state.value = launcherCombineValue(state.value, LauncherProofUnknown)
		return one()
	case *ast.EmptyStmt:
		return one()
	default:
		return one()
	}
}

func (a *launcherAnalyzer) scanExpr(state *launcherRouteState, expr ast.Expr, edge string) {
	if state == nil || expr == nil || a.failed {
		return
	}
	if !a.tick() {
		return
	}
	switch typed := expr.(type) {
	case *ast.CallExpr:
		a.scanExpr(state, typed.Fun, launcherEdgeDirect)
		for _, argument := range typed.Args {
			a.scanExpr(state, argument, launcherEdgeDirect)
		}
		a.handleCall(state, typed, edge)
	case *ast.BinaryExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
		shortCircuit := false
		if typed.Op == token.LAND || typed.Op == token.LOR {
			if truth, known := a.value(state, typed.X).truth(); known {
				shortCircuit = (typed.Op == token.LAND && !truth) || (typed.Op == token.LOR && truth)
			}
		}
		if shortCircuit {
			dead := state.clone()
			dead.value = LauncherProofFalse
			dead.guards = append(dead.guards, a.shortCircuitProof(state, typed.X))
			a.scanExpr(dead, typed.Y, launcherEdgeDirect)
			return
		}
		a.scanExpr(state, typed.Y, launcherEdgeDirect)
	case *ast.UnaryExpr:
		if typed.Op == token.AND {
			a.markEscape(state, typed.X)
		}
		if typed.Op == token.ARROW {
			// A receive is an unmodeled input and may block indefinitely.
			state.value = launcherCombineValue(state.value, LauncherProofUnknown)
		}
		a.scanExpr(state, typed.X, launcherEdgeDirect)
	case *ast.ParenExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
	case *ast.SelectorExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
	case *ast.IndexExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
		a.scanExpr(state, typed.Index, launcherEdgeDirect)
	case *ast.IndexListExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
		for _, index := range typed.Indices {
			a.scanExpr(state, index, launcherEdgeDirect)
		}
	case *ast.SliceExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
		a.scanExpr(state, typed.Low, launcherEdgeDirect)
		a.scanExpr(state, typed.High, launcherEdgeDirect)
		a.scanExpr(state, typed.Max, launcherEdgeDirect)
	case *ast.StarExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
	case *ast.TypeAssertExpr:
		a.scanExpr(state, typed.X, launcherEdgeDirect)
	case *ast.KeyValueExpr:
		if key, ok := typed.Key.(ast.Expr); ok {
			a.scanExpr(state, key, launcherEdgeDirect)
		}
		a.scanExpr(state, typed.Value, launcherEdgeDirect)
	case *ast.CompositeLit:
		for _, element := range typed.Elts {
			a.scanExpr(state, element, launcherEdgeDirect)
		}
	case *ast.FuncLit:
		// Function literal bodies execute only through an indirect route,
		// which the launcher graph already keeps open.
	}
}

func (a *launcherAnalyzer) execAssign(state *launcherRouteState, statement *ast.AssignStmt) {
	for _, left := range statement.Lhs {
		a.scanExpr(state, left, launcherEdgeDirect)
	}
	for _, value := range statement.Rhs {
		a.scanExpr(state, value, launcherEdgeDirect)
	}
	if len(statement.Rhs) != len(statement.Lhs) {
		for _, left := range statement.Lhs {
			a.markMutationUnknown(state, left)
		}
		return
	}
	values := make([]launcherAbstract, len(statement.Rhs))
	for index, value := range statement.Rhs {
		values[index] = a.value(state, value)
	}
	if statement.Tok != token.ASSIGN && statement.Tok != token.DEFINE {
		for _, left := range statement.Lhs {
			a.markMutationUnknown(state, left)
		}
		return
	}
	site := a.site(state, statement)
	for index, left := range statement.Lhs {
		a.assignLHS(state, left, values[index], site)
	}
}

func (a *launcherAnalyzer) execDecl(state *launcherRouteState, statement *ast.DeclStmt) {
	declaration, ok := statement.Decl.(*ast.GenDecl)
	if !ok || declaration.Tok != token.VAR {
		return
	}
	for _, spec := range declaration.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, value := range valueSpec.Values {
			a.scanExpr(state, value, launcherEdgeDirect)
		}
		site := a.site(state, valueSpec)
		if len(valueSpec.Values) == 0 {
			for _, name := range valueSpec.Names {
				object := state.pkg.info.ObjectOf(name)
				if object == nil {
					continue
				}
				a.ensureTracked(state, object)
			}
			continue
		}
		if len(valueSpec.Values) != len(valueSpec.Names) {
			for _, name := range valueSpec.Names {
				object := state.pkg.info.ObjectOf(name)
				if object == nil {
					continue
				}
				tracked := a.ensureTracked(state, object)
				tracked.value = launcherValueUnknown()
			}
			continue
		}
		values := make([]launcherAbstract, len(valueSpec.Values))
		for index, value := range valueSpec.Values {
			values[index] = a.value(state, value)
		}
		for index, name := range valueSpec.Names {
			object := state.pkg.info.ObjectOf(name)
			if object == nil {
				continue
			}
			a.assignObject(state, object, values[index], site)
		}
	}
}

func (a *launcherAnalyzer) execIf(state *launcherRouteState, statement *ast.IfStmt) []*launcherRouteState {
	inputs := []*launcherRouteState{state}
	if statement.Init != nil {
		inputs = a.execStmt(state, statement.Init)
	}
	var out []*launcherRouteState
	for _, input := range inputs {
		if input == nil || a.failed {
			continue
		}
		a.scanExpr(input, statement.Cond, launcherEdgeDirect)
		condition := a.value(input, statement.Cond)
		thenState := input.clone()
		thenState.value = launcherCombineValue(thenState.value,
			a.edgeValue(condition, launcherEdgeValueTrue))
		thenState.guards = append(thenState.guards,
			a.conditionProof(input, statement.Cond, launcherEdgeValueTrue, condition))
		thenOut := a.execBlock(thenState, statement.Body.List)

		elseState := input.clone()
		elseState.value = launcherCombineValue(elseState.value,
			a.edgeValue(condition, launcherEdgeValueFalse))
		elseState.guards = append(elseState.guards,
			a.conditionProof(input, statement.Cond, launcherEdgeValueFalse, condition))
		var elseOut []*launcherRouteState
		switch alternative := statement.Else.(type) {
		case nil:
			elseOut = []*launcherRouteState{elseState}
		case *ast.BlockStmt:
			elseOut = a.execBlock(elseState, alternative.List)
		case *ast.IfStmt:
			elseOut = a.execStmt(elseState, alternative)
		}
		truth, known := condition.truth()
		switch {
		case known && truth:
			// The dead branch was still surveyed so its sites retain cuts,
			// but it cannot supply fallthrough states for later calls.
			out = append(out, thenOut...)
		case known && !truth:
			out = append(out, elseOut...)
		default:
			out = append(out, thenOut...)
			out = append(out, elseOut...)
		}
	}
	return out
}

func (a *launcherAnalyzer) execFor(state *launcherRouteState, statement *ast.ForStmt) []*launcherRouteState {
	inputs := []*launcherRouteState{state}
	if statement.Init != nil {
		inputs = a.execStmt(state, statement.Init)
	}
	var out []*launcherRouteState
	for _, input := range inputs {
		if input == nil || a.failed {
			continue
		}
		condition := launcherValueBool(true)
		if statement.Cond != nil {
			// A loop condition is re-evaluated after body writes. If the
			// first evaluation is not a constant false, a false route from
			// this scan cannot exclude a later iteration.
			if truth, known := a.value(input, statement.Cond).truth(); !(known && !truth) {
				input.uncertain = true
			}
			a.scanExpr(input, statement.Cond, launcherEdgeDirect)
			condition = a.value(input, statement.Cond)
		}
		body := input.clone()
		body.value = launcherCombineValue(body.value, a.edgeValue(condition, launcherEdgeValueTrue))
		truth, known := condition.truth()
		if input.uncertain || !(known && !truth) {
			body.uncertain = true
		}
		if statement.Cond == nil {
			body.guards = append(body.guards, LauncherGuardProof{
				Predicate: a.site(input, statement),
				Edge:      launcherEdgeValueLoop,
				Value:     LauncherProofTrue,
				Reason:    "loop body is entered without a condition",
			})
		} else {
			body.guards = append(body.guards, a.conditionProof(input, statement.Cond, launcherEdgeValueTrue, condition))
		}
		a.execBlock(body, statement.Body.List)
		if statement.Post != nil {
			post := body.clone()
			truth, known := condition.truth()
			if known && !truth {
				post.value = LauncherProofFalse
				post.guards = append(post.guards, LauncherGuardProof{
					Predicate: a.site(input, statement.Post),
					Edge:      launcherEdgeValueUnreachable,
					Value:     LauncherProofFalse,
					Reason:    "loop body is not entered",
				})
			} else {
				// break/continue and later iterations are not modeled, so a
				// post-statement route cannot be called unconditionally
				// reachable from this static loop edge.
				post.value = launcherCombineValue(post.value, LauncherProofUnknown)
			}
			a.execStmt(post, statement.Post)
		}

		after := input.clone()
		if known && !truth {
			out = append(out, after)
			continue
		}
		a.killLoopWrites(after, statement.Body)
		a.killLoopWrites(after, statement.Post)
		after.value = launcherCombineValue(after.value, LauncherProofUnknown)
		if statement.Cond != nil {
			after.guards = append(after.guards, a.conditionProof(input, statement.Cond, launcherEdgeValueFalse, condition))
		}
		out = append(out, after)
	}
	return out
}

func (a *launcherAnalyzer) execRange(state *launcherRouteState, statement *ast.RangeStmt) []*launcherRouteState {
	a.scanExpr(state, statement.X, launcherEdgeDirect)
	if isFunction, unknown := operationRangeOperand(state.pkg.info.TypeOf(statement.X)); isFunction && !unknown {
		a.handleRangeCallee(state, statement)
	}
	body := state.clone()
	body.value = launcherCombineValue(body.value, LauncherProofUnknown)
	body.uncertain = true
	a.markMutationUnknown(body, statement.Key)
	a.markMutationUnknown(body, statement.Value)
	body.guards = append(body.guards, a.unsupportedProof(state, statement.X,
		"range iteration count and element values are not modeled"))
	a.execBlock(body, statement.Body.List)

	after := state.clone()
	a.killLoopWrites(after, statement.Body)
	a.markMutationUnknown(after, statement.Key)
	a.markMutationUnknown(after, statement.Value)
	after.value = launcherCombineValue(after.value, LauncherProofUnknown)
	after.uncertain = true
	return []*launcherRouteState{after}
}

func (a *launcherAnalyzer) execSwitch(state *launcherRouteState, statement *ast.SwitchStmt) []*launcherRouteState {
	inputs := []*launcherRouteState{state}
	if statement.Init != nil {
		inputs = a.execStmt(state, statement.Init)
	}
	var out []*launcherRouteState
	for _, input := range inputs {
		if input == nil || a.failed {
			continue
		}
		if statement.Tag != nil {
			a.scanExpr(input, statement.Tag, launcherEdgeDirect)
		}
		for _, clause := range statement.Body.List {
			body := input.clone()
			body.value = launcherCombineValue(body.value, LauncherProofUnknown)
			body.uncertain = true
			body.guards = append(body.guards, a.unsupportedProof(input, clause,
				"switch case selection is not modeled"))
			if caseClause, ok := clause.(*ast.CaseClause); ok {
				for _, expression := range caseClause.List {
					a.scanExpr(body, expression, launcherEdgeDirect)
				}
				a.execBlock(body, caseClause.Body)
			}
		}
		after := input.clone()
		a.invalidateTracked(after)
		after.value = launcherCombineValue(after.value, LauncherProofUnknown)
		after.uncertain = true
		out = append(out, after)
	}
	return out
}

func (a *launcherAnalyzer) execTypeSwitch(state *launcherRouteState, statement *ast.TypeSwitchStmt) []*launcherRouteState {
	inputs := []*launcherRouteState{state}
	if statement.Init != nil {
		inputs = a.execStmt(state, statement.Init)
	}
	if statement.Assign != nil {
		for _, input := range inputs {
			if input != nil {
				a.execStmt(input, statement.Assign)
			}
		}
	}
	var out []*launcherRouteState
	for _, input := range inputs {
		if input == nil || a.failed {
			continue
		}
		for _, clause := range statement.Body.List {
			body := input.clone()
			body.value = launcherCombineValue(body.value, LauncherProofUnknown)
			body.uncertain = true
			body.guards = append(body.guards, a.unsupportedProof(input, clause,
				"type switch case selection is not modeled"))
			if caseClause, ok := clause.(*ast.CaseClause); ok {
				a.execBlock(body, caseClause.Body)
			}
		}
		after := input.clone()
		a.invalidateTracked(after)
		after.value = launcherCombineValue(after.value, LauncherProofUnknown)
		after.uncertain = true
		out = append(out, after)
	}
	return out
}

func (a *launcherAnalyzer) execSelect(state *launcherRouteState, statement *ast.SelectStmt) []*launcherRouteState {
	for _, clause := range statement.Body.List {
		body := state.clone()
		body.value = launcherCombineValue(body.value, LauncherProofUnknown)
		body.uncertain = true
		body.guards = append(body.guards, a.unsupportedProof(state, clause,
			"select case selection is not modeled"))
		if comm, ok := clause.(*ast.CommClause); ok {
			if comm.Comm != nil {
				a.execStmt(body, comm.Comm)
			}
			a.execBlock(body, comm.Body)
		}
	}
	after := state.clone()
	a.invalidateTracked(after)
	after.value = launcherCombineValue(after.value, LauncherProofUnknown)
	after.uncertain = true
	return []*launcherRouteState{after}
}

// -- calls ------------------------------------------------------------------

func (a *launcherAnalyzer) handleCall(state *launcherRouteState, call *ast.CallExpr, edge string) {
	if a.failed {
		return
	}
	fun := operationCalleeExpr(call.Fun)
	if fun == nil {
		return
	}
	if typeAndValue, ok := state.pkg.info.Types[fun]; ok && typeAndValue.IsType() {
		return
	}
	if literal, ok := fun.(*ast.FuncLit); ok {
		unit := a.source.closureUnit(state.pkg, state.unit.file, literal)
		if unit == nil {
			return
		}
		site := a.site(state, call)
		a.markEdge(state, site, edge, launcherLiteralDeclaration(state.pkg.importPath, unit))
		signature, _ := state.pkg.info.TypeOf(literal).(*types.Signature)
		env := a.bindArguments(state, call, signature)
		a.exploreCallee(state, unit, env, site, edge, state.scheduled || launcherEdgeScheduled(edge))
		if edge != launcherEdgeGo && edge != launcherEdgeDefer && a.unitMayNotReturn(unit, map[*operationUnit]bool{}) {
			state.value = launcherCombineValue(state.value, LauncherProofUnknown)
		}
		return
	}
	object := operationCalleeObject(state.pkg.info, fun)
	switch callee := object.(type) {
	case *types.Builtin, *types.TypeName:
		return
	case *types.Func:
		a.handleFunctionCall(state, call, callee, edge)
	}
}

func launcherDeclarationIdentity(declaration OperationDeclaration) string {
	return fmt.Sprintf("%s|%s|%t|%s|%s|%s|%d|%d",
		declaration.Package, declaration.Receiver, declaration.Pointer, declaration.Member,
		declaration.File, declaration.Digest, declaration.ByteStart, declaration.ByteEnd)
}

func launcherEdgeEvidenceKey(callerUnit string, site OperationCensusSite, edge string, declaration OperationDeclaration) string {
	return fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s",
		callerUnit, site.File, site.Digest, site.ByteStart, site.ByteEnd, edge,
		launcherDeclarationIdentity(declaration))
}

func (a *launcherAnalyzer) markEdge(state *launcherRouteState, site OperationCensusSite, edge string, declaration OperationDeclaration) {
	if a.visitedEdges == nil {
		a.visitedEdges = map[string]bool{}
	}
	a.visitedEdges[launcherEdgeEvidenceKey(state.unit.id, site, edge, declaration)] = true
}

func launcherEdgeScheduled(edge string) bool {
	return edge == launcherEdgeGo || edge == launcherEdgeDefer
}

func (a *launcherAnalyzer) handleFunctionCall(state *launcherRouteState, call *ast.CallExpr, callee *types.Func, edge string) {
	callee = callee.Origin()
	declaration := a.source.declarationForFunc(callee)
	symbol := launcherSymbolForFunc(callee)
	site := a.site(state, call)
	a.markEdge(state, site, edge, declaration)
	scheduled := state.scheduled || launcherEdgeScheduled(edge)
	if _, ok := a.targets[symbol.key()]; ok {
		a.recordRoute(state, symbol, site, edge, scheduled)
	}
	if launcherInterfaceReceiver(callee) || operationGenericFunction(callee) {
		return
	}
	unit := a.source.unitForFunc(callee)
	if unit == nil {
		return
	}
	signature, _ := callee.Type().(*types.Signature)
	env := a.bindArguments(state, call, signature)
	a.exploreCallee(state, unit, env, site, edge, scheduled)
	if edge != launcherEdgeGo && edge != launcherEdgeDefer && a.unitMayNotReturn(unit, map[*operationUnit]bool{}) {
		// A synchronous callee that may panic or never return cannot make a
		// later statement in this caller unconditionally reachable.
		state.value = launcherCombineValue(state.value, LauncherProofUnknown)
	}
}

func (a *launcherAnalyzer) handleRangeCallee(state *launcherRouteState, statement *ast.RangeStmt) {
	fun := operationCalleeExpr(statement.X)
	if fun == nil {
		return
	}
	if literal, ok := fun.(*ast.FuncLit); ok {
		unit := a.source.closureUnit(state.pkg, state.unit.file, literal)
		if unit == nil {
			return
		}
		site := a.site(state, statement.X)
		a.markEdge(state, site, launcherEdgeRange, launcherLiteralDeclaration(state.pkg.importPath, unit))
		a.exploreCallee(state, unit, map[types.Object]*launcherTracked{},
			site, launcherEdgeRange, state.scheduled)
		return
	}
	object := operationCalleeObject(state.pkg.info, fun)
	callee, ok := object.(*types.Func)
	if !ok {
		return
	}
	callee = callee.Origin()
	declaration := a.source.declarationForFunc(callee)
	symbol := launcherSymbolForFunc(callee)
	site := a.site(state, statement.X)
	a.markEdge(state, site, launcherEdgeRange, declaration)
	if _, ok := a.targets[symbol.key()]; ok {
		a.recordRoute(state, symbol, site, launcherEdgeRange, state.scheduled)
	}
	if launcherInterfaceReceiver(callee) || operationGenericFunction(callee) {
		return
	}
	unit := a.source.unitForFunc(callee)
	if unit == nil {
		return
	}
	signature, _ := callee.Type().(*types.Signature)
	env := map[types.Object]*launcherTracked{}
	if signature != nil {
		for index := range signature.Params().Len() {
			parameter := signature.Params().At(index)
			env[parameter] = a.zeroTracked(parameter)
		}
	}
	a.exploreCallee(state, unit, env, site, launcherEdgeRange, state.scheduled)
}

func (a *launcherAnalyzer) panicCall(state *launcherRouteState, expression ast.Expr) bool {
	call, ok := expression.(*ast.CallExpr)
	if !ok {
		return false
	}
	identifier, ok := operationCalleeExpr(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	builtin, ok := state.pkg.info.ObjectOf(identifier).(*types.Builtin)
	return ok && builtin.Name() == "panic"
}

func launcherConditionAlwaysTrue(pkg *operationTypedPackage, condition ast.Expr) bool {
	if condition == nil {
		return true
	}
	if pkg == nil {
		return false
	}
	typeAndValue, ok := pkg.info.Types[condition]
	if !ok || typeAndValue.Value == nil || typeAndValue.Value.Kind() != constant.Bool {
		return false
	}
	return constant.BoolVal(typeAndValue.Value)
}

// launcherLoopHasExit reports whether a loop body contains a construct that
// can leave the loop (or the whole function). depth counts enclosing
// loop/switch/select constructs; an unlabeled break only exits the subject
// loop at depth zero. Returns and gotos are always escapes.
func launcherChannelOperand(pkg *operationTypedPackage, expression ast.Expr) bool {
	if pkg == nil || expression == nil {
		return false
	}
	operand := pkg.info.TypeOf(expression)
	if operand == nil {
		return false
	}
	_, ok := types.Unalias(operand).Underlying().(*types.Chan)
	return ok
}

func launcherLoopHasExit(node ast.Node, depth int) bool {
	exited := false
	ast.Inspect(node, func(current ast.Node) bool {
		if exited {
			return false
		}
		switch typed := current.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			exited = true
			return false
		case *ast.BranchStmt:
			switch typed.Tok {
			case token.GOTO:
				exited = true
				return false
			case token.BREAK:
				if depth == 0 {
					exited = true
					return false
				}
			}
		case *ast.ForStmt:
			if launcherLoopHasExit(typed.Body, depth+1) {
				exited = true
			}
			return false
		case *ast.RangeStmt:
			if launcherLoopHasExit(typed.Body, depth+1) {
				exited = true
			}
			return false
		case *ast.SwitchStmt:
			if launcherLoopHasExit(typed.Body, depth+1) {
				exited = true
			}
			return false
		case *ast.TypeSwitchStmt:
			if launcherLoopHasExit(typed.Body, depth+1) {
				exited = true
			}
			return false
		case *ast.SelectStmt:
			if launcherLoopHasExit(typed.Body, depth+1) {
				exited = true
			}
			return false
		}
		return true
	})
	return exited
}

// unitMayNotReturn reports whether a captured unit contains a synchronous
// panic or a direct call to a unit that may not return. go/defer statements
// and nested function literals do not block the enclosing unit's return.
// Cycles are conservative: an unbounded recursion can fail to return, so a
// re-entered unit reports true instead of assuming termination.
func (a *launcherAnalyzer) unitMayNotReturn(unit *operationUnit, seen map[*operationUnit]bool) bool {
	if unit == nil || unit.node == nil || !a.tick() {
		return false
	}
	if a.panics[unit] {
		return true
	}
	if seen[unit] {
		return true
	}
	seen[unit] = true
	pkg := a.source.packages[unit.packagePath]
	if pkg == nil {
		return false
	}
	found := false
	ast.Inspect(unit.node, func(node ast.Node) bool {
		if found {
			return false
		}
		switch typed := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GoStmt, *ast.DeferStmt:
			return false
		case *ast.CallExpr:
			switch callee := operationCalleeObject(pkg.info, typed.Fun).(type) {
			case *types.Builtin:
				if callee.Name() == "panic" {
					found = true
					return false
				}
			case *types.Func:
				if nested := a.source.unitForFunc(callee.Origin()); nested != nil {
					if a.unitMayNotReturn(nested, seen) {
						found = true
						return false
					}
				}
			}
		case *ast.UnaryExpr:
			if typed.Op == token.ARROW {
				found = true
				return false
			}
		case *ast.SendStmt:
			found = true
			return false
		case *ast.RangeStmt:
			if launcherChannelOperand(pkg, typed.X) {
				found = true
				return false
			}
		case *ast.ForStmt:
			if launcherConditionAlwaysTrue(pkg, typed.Cond) && !launcherLoopHasExit(typed.Body, 0) {
				found = true
				return false
			}
		case *ast.SelectStmt:
			if len(typed.Body.List) == 0 {
				found = true
				return false
			}
		}
		return true
	})
	if found {
		a.panics[unit] = true
	}
	return found
}

func (a *launcherAnalyzer) recordRoute(state *launcherRouteState, symbol LauncherSymbol, site OperationCensusSite, edge string, scheduled bool) {
	if !a.tick() {
		return
	}
	step := LauncherRouteStep{
		CallerPackage: state.pkg.importPath, CallerUnit: state.unit.id, Site: site, Edge: edge,
	}
	route := LauncherCertificateRoute{
		Path:      append(append([]LauncherRouteStep(nil), state.path...), step),
		Site:      site,
		Edge:      edge,
		Guards:    append([]LauncherGuardProof(nil), state.guards...),
		Value:     state.value,
		Scheduled: scheduled,
	}
	if state.uncertain && route.Value == LauncherProofFalse {
		// A false value from one modeled iteration cannot exclude a later
		// iteration whose loop-carried state we do not track.
		route.Value = LauncherProofUnknown
		route.Reason = "loop iteration state is not modeled"
	} else {
		route.Reason = launcherRouteReason(route)
	}
	key := symbol.key() + "\x00" + launcherRouteKey(route)
	if _, exists := a.routes[key]; exists {
		return
	}
	if a.routeCount >= launcherRouteMaxRows {
		a.fail(launcherCensusResidualRouteBudget,
			fmt.Errorf("launcher route budget exceeded: retained routes exceed %d", launcherRouteMaxRows))
		return
	}
	a.routes[key] = launcherStoredRoute{symbolKey: symbol.key(), route: route}
	a.routeCount++
}

func launcherRouteKey(route LauncherCertificateRoute) string {
	var out strings.Builder
	for _, step := range route.Path {
		fmt.Fprintf(&out, "%s|%s|%s|%d|%d|%s>", step.CallerPackage, step.CallerUnit,
			step.Site.File, step.Site.ByteStart, step.Site.ByteEnd, step.Edge)
	}
	for _, guard := range route.Guards {
		fmt.Fprintf(&out, "%s|%s|%d|%d|%s|%s|%s;", guard.Predicate.File, guard.Edge,
			guard.Predicate.ByteStart, guard.Predicate.ByteEnd, guard.Value,
			strings.Join(guard.Consumed, ","), strings.Join(guard.Defaults, ","))
		for _, write := range guard.Writes {
			fmt.Fprintf(&out, "%s|%s|%s|%d|%d|%s,", write.Object, write.Field,
				write.Site.File, write.Site.ByteStart, write.Site.ByteEnd, write.Value)
		}
	}
	out.WriteString(string(route.Value))
	if route.Scheduled {
		out.WriteString("|scheduled")
	}
	return out.String()
}

func launcherRouteReason(route LauncherCertificateRoute) string {
	for _, guard := range route.Guards {
		if guard.Value == LauncherProofFalse && guard.Reason != "" {
			return guard.Reason
		}
	}
	for _, guard := range route.Guards {
		if guard.Value == LauncherProofUnknown && guard.Reason != "" {
			return guard.Reason
		}
	}
	return ""
}

func (a *launcherAnalyzer) exploreCallee(
	parent *launcherRouteState,
	unit *operationUnit,
	env map[types.Object]*launcherTracked,
	site OperationCensusSite,
	edge string,
	scheduled bool,
) {
	if parent == nil || unit == nil || a.failed {
		return
	}
	envSignature := launcherEnvSignature(env)
	for _, frame := range parent.stack {
		if frame.unit == unit.id && frame.env == envSignature {
			a.addResidual(launcherCensusResidualRecursion, parent.unit.id, site,
				unit.packagePath+":"+unit.name, "recursive route re-entry is not bounded by a measured cut")
			return
		}
	}
	if len(parent.stack) >= launcherRouteMaxDepth {
		a.fail(launcherCensusResidualRouteBudget,
			fmt.Errorf("launcher route budget exceeded: call depth exceeds %d", launcherRouteMaxDepth))
		return
	}
	step := LauncherRouteStep{
		CallerPackage: parent.pkg.importPath, CallerUnit: parent.unit.id, Site: site, Edge: edge,
	}
	child := &launcherRouteState{
		unit:      unit,
		pkg:       a.source.packages[unit.packagePath],
		env:       env,
		escaped:   map[types.Object]bool{},
		path:      append(append([]LauncherRouteStep(nil), parent.path...), step),
		guards:    append([]LauncherGuardProof(nil), parent.guards...),
		stack:     append(append([]launcherRouteFrame(nil), parent.stack...), launcherRouteFrame{unit: unit.id, env: envSignature}),
		value:     parent.value,
		scheduled: scheduled,
		uncertain: parent.uncertain,
	}
	a.exploreUnit(child)
}

func (a *launcherAnalyzer) bindArguments(state *launcherRouteState, call *ast.CallExpr, signature *types.Signature) map[types.Object]*launcherTracked {
	env := map[types.Object]*launcherTracked{}
	if signature == nil {
		return env
	}
	offset := 0
	if receiver := signature.Recv(); receiver != nil {
		var receiverExpression ast.Expr
		receiverBound := false
		if selector, ok := operationCalleeExpr(call.Fun).(*ast.SelectorExpr); ok {
			selection := state.pkg.info.Selections[selector]
			if selection != nil {
				switch selection.Kind() {
				case types.MethodVal:
					receiverExpression = selector.X
				case types.MethodExpr:
					if len(call.Args) > 0 {
						offset = 1
					}
				}
				if len(selection.Index()) > 1 {
					// Index ends with the method index; more than one element
					// means the declared receiver is an embedded field, not
					// the outer struct. Reading the outer value can shadow the
					// field the method actually consumes.
					env[receiver] = a.zeroTracked(receiver)
					receiverBound = true
				}
			}
		}
		if !receiverBound {
			if receiverExpression == nil && len(call.Args) > 0 {
				receiverExpression = call.Args[0]
				offset = 1
			}
			env[receiver] = a.bindParameter(state, receiver, receiverExpression)
		}
	}
	params := signature.Params()
	for index := range params.Len() {
		parameter := params.At(index)
		if signature.Variadic() && index == params.Len()-1 {
			env[parameter] = a.zeroTracked(parameter)
			continue
		}
		argumentIndex := index + offset
		if argumentIndex >= len(call.Args) {
			env[parameter] = a.zeroTracked(parameter)
			continue
		}
		env[parameter] = a.bindParameter(state, parameter, call.Args[argumentIndex])
	}
	return env
}

func (a *launcherAnalyzer) bindParameter(state *launcherRouteState, parameter *types.Var, expression ast.Expr) *launcherTracked {
	if parameter == nil || operationContainsTypeParam(parameter.Type()) {
		return a.zeroTracked(parameter)
	}
	switch types.Unalias(parameter.Type()).Underlying().(type) {
	case *types.Basic, *types.Struct:
	default:
		return a.zeroTracked(parameter)
	}
	if expression == nil {
		return a.zeroTracked(parameter)
	}
	value := a.value(state, expression)
	if !launcherValueFits(parameter.Type(), value) {
		return a.zeroTracked(parameter)
	}
	tracked := &launcherTracked{value: value.clone(), defaultValue: value.clone()}
	if source := a.trackedExpression(state, expression); source != nil {
		tracked.defaultValue = source.defaultValue.clone()
		tracked.writes = append([]LauncherWriteProof(nil), source.writes...)
	}
	return tracked
}

func launcherValueFits(t types.Type, value launcherAbstract) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Basic:
		info := types.Unalias(t).Underlying().(*types.Basic).Info()
		if info&types.IsBoolean != 0 {
			return value.kind == launcherAbstractBool
		}
		if info&types.IsString != 0 {
			return value.kind == launcherAbstractString
		}
	case *types.Struct:
		return value.kind == launcherAbstractStruct
	}
	return false
}

func (a *launcherAnalyzer) zeroTracked(object *types.Var) *launcherTracked {
	if object == nil {
		return &launcherTracked{value: launcherValueUnknown(), defaultValue: launcherValueUnknown()}
	}
	return &launcherTracked{
		value:        launcherValueUnknown(),
		defaultValue: launcherZeroType(object.Type()),
	}
}

func (a *launcherAnalyzer) trackedExpression(state *launcherRouteState, expression ast.Expr) *launcherTracked {
	if state == nil || expression == nil {
		return nil
	}
	switch typed := expression.(type) {
	case *ast.Ident:
		object := state.pkg.info.ObjectOf(typed)
		if tracked := state.env[object]; tracked != nil {
			return tracked
		}
	case *ast.SelectorExpr:
		if object, path, ok := a.fieldPath(state, typed); ok {
			root := state.env[object]
			if root == nil {
				return nil
			}
			return &launcherTracked{
				value:        launcherFieldValue(root.value, path),
				defaultValue: launcherFieldValue(root.defaultValue, path),
				writes:       root.writesFor(path),
			}
		}
	case *ast.ParenExpr:
		return a.trackedExpression(state, typed.X)
	}
	return nil
}

// -- guard proofs -----------------------------------------------------------

func (a *launcherAnalyzer) edgeValue(condition launcherAbstract, edge string) LauncherProofValue {
	truth, known := condition.truth()
	if !known {
		return LauncherProofUnknown
	}
	if (edge == launcherEdgeValueTrue && truth) || (edge == launcherEdgeValueFalse && !truth) {
		return LauncherProofTrue
	}
	return LauncherProofFalse
}

func (a *launcherAnalyzer) conditionProof(state *launcherRouteState, expression ast.Expr, edge string, condition launcherAbstract) LauncherGuardProof {
	proof := LauncherGuardProof{
		Predicate: a.site(state, expression),
		Edge:      edge,
		Value:     a.edgeValue(condition, edge),
	}
	consumed, defaults, writes := a.proofDetails(state, expression)
	proof.Consumed = consumed
	proof.Defaults = defaults
	proof.Writes = writes
	if proof.Value == LauncherProofUnknown {
		proof.Reason = "condition value is not modeled"
	} else if proof.Value == LauncherProofFalse {
		proof.Reason = "branch edge is not taken by the consumed value"
	}
	return proof
}

func (a *launcherAnalyzer) unsupportedProof(state *launcherRouteState, node ast.Node, reason string) LauncherGuardProof {
	proof := LauncherGuardProof{
		Predicate: a.site(state, node),
		Edge:      launcherEdgeValueUnsupported,
		Value:     LauncherProofUnknown,
		Reason:    reason,
	}
	if expression, ok := node.(ast.Expr); ok {
		consumed, defaults, writes := a.proofDetails(state, expression)
		proof.Consumed = consumed
		proof.Defaults = defaults
		proof.Writes = writes
	}
	return proof
}

func (a *launcherAnalyzer) shortCircuitProof(state *launcherRouteState, expression ast.Expr) LauncherGuardProof {
	proof := LauncherGuardProof{
		Predicate: a.site(state, expression),
		Edge:      launcherEdgeValueShort,
		Value:     LauncherProofFalse,
		Reason:    "right operand is not evaluated on this edge",
	}
	consumed, defaults, writes := a.proofDetails(state, expression)
	proof.Consumed = consumed
	proof.Defaults = defaults
	proof.Writes = writes
	return proof
}

func (a *launcherAnalyzer) unreachableProof(state *launcherRouteState, statement ast.Stmt) LauncherGuardProof {
	return LauncherGuardProof{
		Predicate: a.site(state, statement),
		Edge:      launcherEdgeValueUnreachable,
		Value:     LauncherProofFalse,
		Reason:    "statement exits before this call",
	}
}

type launcherConsumedRef struct {
	object types.Object
	name   string
	field  string
}

func (a *launcherAnalyzer) proofDetails(state *launcherRouteState, expression ast.Expr) ([]string, []string, []LauncherWriteProof) {
	if state == nil || expression == nil {
		return nil, nil, nil
	}
	refs := a.consumedRefs(state, expression)
	consumed := make([]string, 0, len(refs))
	defaults := make([]string, 0, len(refs))
	var writes []LauncherWriteProof
	writeSeen := map[string]bool{}
	for _, ref := range refs {
		tracked := state.env[ref.object]
		if tracked == nil {
			continue
		}
		name := ref.name
		if ref.field != "" {
			name += "." + ref.field
		}
		consumed = append(consumed, name)
		defaultValue := tracked.defaultValue
		if ref.field != "" {
			defaultValue = launcherFieldValue(tracked.defaultValue, ref.field)
		}
		defaults = append(defaults, name+"="+defaultValue.render())
		for _, write := range tracked.writesFor(ref.field) {
			key := fmt.Sprintf("%s|%s|%s|%d|%d|%s", write.Object, write.Field,
				write.Site.File, write.Site.ByteStart, write.Site.ByteEnd, write.Value)
			if writeSeen[key] {
				continue
			}
			writeSeen[key] = true
			writes = append(writes, write)
		}
	}
	sort.Strings(consumed)
	sort.Strings(defaults)
	return consumed, defaults, writes
}

func (a *launcherAnalyzer) consumedRefs(state *launcherRouteState, expression ast.Expr) []launcherConsumedRef {
	var refs []launcherConsumedRef
	seen := map[string]bool{}
	ast.Inspect(expression, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.SelectorExpr:
			if object, path, ok := a.fieldPath(state, typed); ok {
				key := launcherObjectKey(object) + "." + path
				if !seen[key] {
					seen[key] = true
					refs = append(refs, launcherConsumedRef{object: object, name: object.Name(), field: path})
				}
				return false
			}
		case *ast.Ident:
			object := state.pkg.info.ObjectOf(typed)
			if object == nil || state.env[object] == nil {
				return true
			}
			key := launcherObjectKey(object) + "."
			if !seen[key] {
				seen[key] = true
				refs = append(refs, launcherConsumedRef{object: object, name: object.Name()})
			}
		}
		return true
	})
	return refs
}

func (a *launcherAnalyzer) fieldPath(state *launcherRouteState, selector *ast.SelectorExpr) (types.Object, string, bool) {
	if state == nil || selector == nil {
		return nil, "", false
	}
	var names []string
	var current ast.Expr = selector
	for {
		typed, ok := current.(*ast.SelectorExpr)
		if !ok {
			break
		}
		selection := state.pkg.info.Selections[typed]
		if selection == nil || selection.Kind() != types.FieldVal {
			return nil, "", false
		}
		names = append([]string{selection.Obj().Name()}, names...)
		current = typed.X
	}
	identifier, ok := current.(*ast.Ident)
	if !ok {
		return nil, "", false
	}
	object := state.pkg.info.ObjectOf(identifier)
	if !launcherTrackableObject(object) {
		return nil, "", false
	}
	tracked := state.env[object]
	if tracked == nil || tracked.value.kind != launcherAbstractStruct {
		return nil, "", false
	}
	return object, strings.Join(names, "."), true
}

// -- value evaluation -------------------------------------------------------

func (a *launcherAnalyzer) value(state *launcherRouteState, expression ast.Expr) launcherAbstract {
	if state == nil || expression == nil {
		return launcherValueUnknown()
	}
	if typeAndValue, ok := state.pkg.info.Types[expression]; ok && typeAndValue.Value != nil {
		switch typeAndValue.Value.Kind() {
		case constant.Bool:
			return launcherValueBool(constant.BoolVal(typeAndValue.Value))
		case constant.String:
			return launcherValueString(constant.StringVal(typeAndValue.Value))
		}
	}
	switch typed := expression.(type) {
	case *ast.Ident:
		object := state.pkg.info.ObjectOf(typed)
		if tracked := state.env[object]; tracked != nil {
			return tracked.value
		}
	case *ast.ParenExpr:
		return a.value(state, typed.X)
	case *ast.UnaryExpr:
		if typed.Op == token.NOT {
			operand := a.value(state, typed.X)
			if truth, known := operand.truth(); known {
				return launcherValueBool(!truth)
			}
		}
	case *ast.BinaryExpr:
		return a.binaryValue(state, typed)
	case *ast.SelectorExpr:
		if object, path, ok := a.fieldPath(state, typed); ok {
			return launcherFieldValue(state.env[object].value, path)
		}
	case *ast.CompositeLit:
		return a.compositeValue(state, typed)
	case *ast.CallExpr:
		if typeAndValue, ok := state.pkg.info.Types[typed.Fun]; ok && typeAndValue.IsType() && len(typed.Args) == 1 {
			return a.conversionValue(state, typed)
		}
	}
	return launcherValueUnknown()
}

func (a *launcherAnalyzer) binaryValue(state *launcherRouteState, expression *ast.BinaryExpr) launcherAbstract {
	left := a.value(state, expression.X)
	right := a.value(state, expression.Y)
	switch expression.Op {
	case token.LAND:
		leftTruth, leftKnown := left.truth()
		rightTruth, rightKnown := right.truth()
		if (leftKnown && !leftTruth) || (rightKnown && !rightTruth) {
			return launcherValueBool(false)
		}
		if leftKnown && rightKnown {
			return launcherValueBool(true)
		}
		return launcherValueUnknown()
	case token.LOR:
		leftTruth, leftKnown := left.truth()
		rightTruth, rightKnown := right.truth()
		if (leftKnown && leftTruth) || (rightKnown && rightTruth) {
			return launcherValueBool(true)
		}
		if leftKnown && rightKnown {
			return launcherValueBool(false)
		}
		return launcherValueUnknown()
	case token.EQL, token.NEQ:
		if left.kind == launcherAbstractBool && right.kind == launcherAbstractBool {
			equal := left.boolean == right.boolean
			if expression.Op == token.NEQ {
				equal = !equal
			}
			return launcherValueBool(equal)
		}
		if left.kind == launcherAbstractString && right.kind == launcherAbstractString {
			equal := left.text == right.text
			if expression.Op == token.NEQ {
				equal = !equal
			}
			return launcherValueBool(equal)
		}
	}
	return launcherValueUnknown()
}

func (a *launcherAnalyzer) conversionValue(state *launcherRouteState, call *ast.CallExpr) launcherAbstract {
	target := state.pkg.info.TypeOf(call.Fun)
	if target == nil {
		return launcherValueUnknown()
	}
	source := a.value(state, call.Args[0])
	switch types.Unalias(target).Underlying().(type) {
	case *types.Basic:
		info := types.Unalias(target).Underlying().(*types.Basic).Info()
		if info&types.IsBoolean != 0 && source.kind == launcherAbstractBool {
			return source
		}
		if info&types.IsString != 0 && source.kind == launcherAbstractString {
			return source
		}
	}
	return launcherValueUnknown()
}

func (a *launcherAnalyzer) compositeValue(state *launcherRouteState, literal *ast.CompositeLit) launcherAbstract {
	target := state.pkg.info.TypeOf(literal)
	if target == nil {
		return launcherValueUnknown()
	}
	target = types.Unalias(target)
	structure, ok := target.Underlying().(*types.Struct)
	if !ok {
		return launcherValueUnknown()
	}
	fields := make(map[string]launcherAbstract, structure.NumFields())
	for index := range structure.NumFields() {
		field := structure.Field(index)
		fields[field.Name()] = launcherZeroType(field.Type())
	}
	for index, element := range literal.Elts {
		if keyValue, ok := element.(*ast.KeyValueExpr); ok {
			identifier, ok := keyValue.Key.(*ast.Ident)
			if !ok {
				return launcherValueUnknown()
			}
			fields[identifier.Name] = launcherTypeScopedValue(
				launcherStructFieldType(structure, identifier.Name), a.value(state, keyValue.Value))
			continue
		}
		if index >= structure.NumFields() {
			return launcherValueUnknown()
		}
		field := structure.Field(index)
		fields[field.Name()] = launcherTypeScopedValue(field.Type(), a.value(state, element))
	}
	return launcherValueStruct(fields)
}

// -- assignments and escapes ------------------------------------------------

func launcherTrackableObject(object types.Object) bool {
	variable, ok := object.(*types.Var)
	if !ok || variable.IsField() || !variable.Pos().IsValid() {
		return false
	}
	parent := variable.Parent()
	if parent == nil || parent.Parent() == types.Universe {
		// Package-level variables are shared state; an unmodeled writer or
		// override can change them after any measured assignment.
		return false
	}
	return true
}

func (a *launcherAnalyzer) ensureTracked(state *launcherRouteState, object types.Object) *launcherTracked {
	if state == nil || object == nil || !launcherTrackableObject(object) {
		return &launcherTracked{value: launcherValueUnknown(), defaultValue: launcherValueUnknown()}
	}
	if tracked := state.env[object]; tracked != nil {
		return tracked
	}
	tracked := &launcherTracked{
		value:        launcherZeroType(object.Type()),
		defaultValue: launcherZeroType(object.Type()),
	}
	if state.escaped[object] {
		tracked.value = launcherValueUnknown()
	}
	state.env[object] = tracked
	return tracked
}

func (a *launcherAnalyzer) assignLHS(state *launcherRouteState, left ast.Expr, value launcherAbstract, site OperationCensusSite) {
	switch typed := left.(type) {
	case *ast.Ident:
		object := state.pkg.info.ObjectOf(typed)
		if object == nil {
			return
		}
		a.assignObject(state, object, value, site)
	case *ast.SelectorExpr:
		if object, path, ok := a.fieldPath(state, typed); ok {
			a.assignField(state, object, path, value, site)
			return
		}
		a.markMutationUnknown(state, typed.X)
	case *ast.ParenExpr:
		a.assignLHS(state, typed.X, value, site)
	case *ast.IndexExpr:
		a.markMutationUnknown(state, typed.X)
	case *ast.StarExpr:
		a.markMutationUnknown(state, typed.X)
	}
}

func (a *launcherAnalyzer) assignObject(state *launcherRouteState, object types.Object, value launcherAbstract, site OperationCensusSite) {
	tracked := a.ensureTracked(state, object)
	if state.escaped[object] {
		tracked.value = launcherValueUnknown()
		return
	}
	value = launcherTypeScopedValue(object.Type(), value)
	tracked.value = value.clone()
	tracked.writes = append(tracked.writes, LauncherWriteProof{
		Object: object.Name(), Site: site, Value: value.render(),
	})
}

func (a *launcherAnalyzer) assignField(state *launcherRouteState, object types.Object, path string, value launcherAbstract, site OperationCensusSite) {
	tracked := a.ensureTracked(state, object)
	if state.escaped[object] {
		tracked.value = launcherValueUnknown()
		return
	}
	value = launcherTypeScopedValue(launcherFieldType(object.Type(), path), value)
	if tracked.value.kind != launcherAbstractStruct ||
		!launcherSetFieldValue(&tracked.value, strings.Split(path, "."), value.clone()) {
		tracked.value = launcherValueUnknown()
	}
	tracked.writes = append(tracked.writes, LauncherWriteProof{
		Object: object.Name(), Field: path, Site: site, Value: value.render(),
	})
}

func (a *launcherAnalyzer) invalidateTracked(state *launcherRouteState) {
	if state == nil {
		return
	}
	for _, tracked := range state.env {
		if tracked != nil {
			tracked.value = launcherValueUnknown()
		}
	}
}

func (a *launcherAnalyzer) markMutationUnknown(state *launcherRouteState, expression ast.Expr) {
	if state == nil || expression == nil {
		return
	}
	switch typed := expression.(type) {
	case *ast.Ident:
		object := state.pkg.info.ObjectOf(typed)
		if tracked := state.env[object]; tracked != nil {
			tracked.value = launcherValueUnknown()
		}
	case *ast.SelectorExpr:
		if object, _, ok := a.fieldPath(state, typed); ok {
			if tracked := state.env[object]; tracked != nil {
				tracked.value = launcherValueUnknown()
			}
			return
		}
		a.markMutationUnknown(state, typed.X)
	case *ast.IndexExpr:
		a.markMutationUnknown(state, typed.X)
	case *ast.StarExpr:
		a.markMutationUnknown(state, typed.X)
	case *ast.ParenExpr:
		a.markMutationUnknown(state, typed.X)
	}
}

func (a *launcherAnalyzer) markEscape(state *launcherRouteState, expression ast.Expr) {
	if state == nil || expression == nil {
		return
	}
	base := expression
	for {
		switch typed := base.(type) {
		case *ast.ParenExpr:
			base = typed.X
		case *ast.SelectorExpr:
			base = typed.X
		case *ast.IndexExpr:
			base = typed.X
		case *ast.StarExpr:
			base = typed.X
		default:
			goto resolved
		}
	}
resolved:
	identifier, ok := base.(*ast.Ident)
	if !ok {
		return
	}
	object := state.pkg.info.ObjectOf(identifier)
	if object == nil || !launcherTrackableObject(object) {
		return
	}
	state.escaped[object] = true
	if tracked := state.env[object]; tracked != nil {
		tracked.value = launcherValueUnknown()
	}
}

func (a *launcherAnalyzer) markEscapes(state *launcherRouteState, node ast.Node) {
	if state == nil || node == nil {
		return
	}
	ast.Inspect(node, func(current ast.Node) bool {
		switch typed := current.(type) {
		case *ast.FuncLit:
			// A literal can share writes with its enclosing function through
			// captured variables. Mark every captured local unknown instead of
			// assuming the outer binding still holds its last written value.
			ast.Inspect(typed.Body, func(inner ast.Node) bool {
				if identifier, ok := inner.(*ast.Ident); ok {
					a.markEscape(state, identifier)
				}
				return true
			})
			return false
		case *ast.UnaryExpr:
			if typed.Op == token.AND {
				a.markEscape(state, typed.X)
			}
		case *ast.CallExpr:
			selector, ok := operationCalleeExpr(typed.Fun).(*ast.SelectorExpr)
			if !ok {
				return true
			}
			selection := state.pkg.info.Selections[selector]
			if selection == nil {
				return true
			}
			function, ok := selection.Obj().(*types.Func)
			if !ok {
				return true
			}
			signature, _ := function.Type().(*types.Signature)
			if signature == nil || signature.Recv() == nil {
				return true
			}
			if _, pointer := signature.Recv().Type().(*types.Pointer); pointer {
				a.markEscape(state, selector.X)
			}
		}
		return true
	})
}

func (a *launcherAnalyzer) killLoopWrites(state *launcherRouteState, body ast.Node) {
	if state == nil || body == nil {
		return
	}
	ast.Inspect(body, func(current ast.Node) bool {
		switch typed := current.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for _, left := range typed.Lhs {
				a.markMutationUnknown(state, left)
			}
		case *ast.IncDecStmt:
			a.markMutationUnknown(state, typed.X)
		case *ast.RangeStmt:
			if typed.Key != nil {
				a.markMutationUnknown(state, typed.Key)
			}
			if typed.Value != nil {
				a.markMutationUnknown(state, typed.Value)
			}
		}
		return true
	})
}

// -- certificate assembly ---------------------------------------------------

type launcherIncomingKey struct {
	callerPackage string
	callerUnit    string
	sitePackage   string
	siteUnit      string
	file          string
	digest        string
	byteStart     int
	byteEnd       int
	edge          string
}

func launcherIncomingFor(incoming launcherIncoming) launcherIncomingKey {
	return launcherIncomingKey{
		callerPackage: incoming.CallerPackage, callerUnit: incoming.CallerUnit,
		sitePackage: incoming.Site.Package, siteUnit: incoming.Site.Unit,
		file: incoming.Site.File, digest: incoming.Site.Digest,
		byteStart: incoming.Site.ByteStart, byteEnd: incoming.Site.ByteEnd,
		edge: incoming.Edge,
	}
}

func launcherIncomingForStep(step LauncherRouteStep) launcherIncomingKey {
	return launcherIncomingKey{
		callerPackage: step.CallerPackage, callerUnit: step.CallerUnit,
		sitePackage: step.Site.Package, siteUnit: step.Site.Unit,
		file: step.Site.File, digest: step.Site.Digest,
		byteStart: step.Site.ByteStart, byteEnd: step.Site.ByteEnd,
		edge: step.Edge,
	}
}

func launcherCertificateCallSites(sites []LauncherCertificateSite) []LauncherCertificateCallSite {
	index := map[string]int{}
	var out []LauncherCertificateCallSite
	for _, site := range sites {
		for _, route := range site.Routes {
			if len(route.Path) == 0 {
				continue
			}
			step := route.Path[len(route.Path)-1]
			key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%d|%s",
				site.Symbol.key(), launcherDeclarationIdentity(site.Declaration),
				step.CallerPackage, step.CallerUnit, step.Site.File, step.Site.Digest,
				step.Site.ByteStart, step.Site.ByteEnd, step.Edge)
			if existing, ok := index[key]; ok {
				out[existing].Routes++
				continue
			}
			index[key] = len(out)
			out = append(out, LauncherCertificateCallSite{
				Symbol: site.Symbol, Declaration: site.Declaration,
				CallerPackage: step.CallerPackage, CallerUnit: step.CallerUnit,
				Site: step.Site, Edge: step.Edge, Routes: 1,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, right := out[i], out[j]
		if left.CallerPackage != right.CallerPackage {
			return left.CallerPackage < right.CallerPackage
		}
		if left.CallerUnit != right.CallerUnit {
			return left.CallerUnit < right.CallerUnit
		}
		if left.Site.File != right.Site.File {
			return left.Site.File < right.Site.File
		}
		if left.Site.Digest != right.Site.Digest {
			return left.Site.Digest < right.Site.Digest
		}
		if left.Site.ByteStart != right.Site.ByteStart {
			return left.Site.ByteStart < right.Site.ByteStart
		}
		if left.Site.ByteEnd != right.Site.ByteEnd {
			return left.Site.ByteEnd < right.Site.ByteEnd
		}
		if left.Site.Package != right.Site.Package {
			return left.Site.Package < right.Site.Package
		}
		if left.Site.Unit != right.Site.Unit {
			return left.Site.Unit < right.Site.Unit
		}
		if left.Edge != right.Edge {
			return left.Edge < right.Edge
		}
		return launcherSymbolLess(left.Symbol, right.Symbol)
	})
	return out
}

func (a *launcherAnalyzer) certificates(graph *launcherGraph) ([]LauncherCertificateSite, []LauncherCensusResidual, bool) {
	incoming := map[launcherIncomingKey]bool{}
	siteBySymbol := map[string]int{}
	sites := make([]LauncherCertificateSite, 0, len(graph.Sites))
	for index, site := range graph.Sites {
		sites = append(sites, LauncherCertificateSite{
			Symbol: site.Symbol, Declaration: site.Declaration,
		})
		if _, ok := siteBySymbol[site.Symbol.key()]; !ok {
			siteBySymbol[site.Symbol.key()] = index
		} else {
			a.addResidual(launcherCensusResidualUnlistedRoute, "", launcherDeclarationSite(site.Declaration),
				site.Symbol.String(), "catalogue symbol maps to more than one deduplicated declaration")
		}
		for _, row := range site.Incoming {
			incoming[launcherIncomingFor(row)] = true
		}
	}
	covered := map[launcherIncomingKey]bool{}
	for _, stored := range a.routes {
		symbolKey := stored.symbolKey
		route := stored.route
		index, ok := siteBySymbol[symbolKey]
		if !ok {
			a.addResidual(launcherCensusResidualUnlistedRoute, "", OperationCensusSite{},
				symbolKey, "route does not match an inventoried launcher declaration")
			continue
		}
		if len(route.Path) == 0 {
			a.addResidual(launcherCensusResidualUnlistedRoute, "", route.Site, symbolKey,
				"retained route has no call path")
			continue
		}
		step := route.Path[len(route.Path)-1]
		stepKey := launcherIncomingForStep(step)
		if !incoming[stepKey] {
			a.addResidual(launcherCensusResidualUnlistedRoute, step.CallerUnit, step.Site,
				symbolKey, "route call site is absent from the inventoried incoming edges")
			continue
		}
		covered[stepKey] = true
		sites[index].Routes = append(sites[index].Routes, route)
	}
	for index := range sites {
		sort.SliceStable(sites[index].Routes, func(left, right int) bool {
			return launcherRouteKey(sites[index].Routes[left]) < launcherRouteKey(sites[index].Routes[right])
		})
		if len(sites[index].Routes) == 0 {
			a.addResidual(launcherCensusResidualUncoveredSite, "", launcherDeclarationSite(sites[index].Declaration),
				sites[index].Symbol.String(), "inventoried launcher site has no measured route")
		}
	}
	for key := range incoming {
		if !covered[key] {
			a.addResidual(launcherCensusResidualUncoveredRoute, key.callerUnit,
				OperationCensusSite{
					Package: key.sitePackage, Unit: key.siteUnit, File: key.file,
					Digest: key.digest, ByteStart: key.byteStart, ByteEnd: key.byteEnd,
				}, "", "inventoried route has no retained proof")
		}
	}
	for _, edge := range graph.Edges {
		if !edge.Resolved {
			continue
		}
		if !a.visitedEdges[launcherEdgeEvidenceKey(edge.CallerUnit, edge.Site, edge.Edge, edge.Callee)] {
			a.addResidual(launcherCensusResidualUncoveredEdge, edge.CallerUnit, edge.Site,
				edge.Callee.String(), "inventoried call edge has no retained route")
		}
	}
	closed := len(a.residuals) == 0 && len(graph.Residuals) == 0 && !a.failed
	launcherSortResiduals(a.residuals)
	return sites, append([]LauncherCensusResidual(nil), a.residuals...), closed
}
