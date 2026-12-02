package triage

// This file owns the pure projection of one independently verified pass-one
// rooted build selection into the existing prerequisite fact vocabulary. It
// never reads a worker response, a legacy inventory, a serialized exclusion
// flag or a role archive: every row used here is authenticated by the signed
// table commitments and the exact request lookups.
//
// The projection mirrors the existing affected.RootedModuleMembership rules:
// selection and linkage are separate facts; a qualified exclusion requires an
// exact declared/effective owner nonmembership in both rooted-owner indexes,
// and a local replacement is never silently treated as a verified module.
// Positive package/entry membership is inventory evidence, not exploitability.

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/affected"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedBuildWitness is the rederived projection of one verified signed
// pass-one selection. Facts are the only values a reducer may consume;
// Findings are the audit projection of qualified entry exclusions; Selection
// exists only for a complete verified build.
type RootedBuildWitness struct {
	Facts     []ReachabilityFact
	Findings  []AcquisitionFinding
	Selection *RootedBuildSelectionReference
}

// BuildRootedBuildWitness derives the exact selected-module, rooted-owner and
// package facts from one VerifiedBuild. The verified value must bind the
// pinned case request and observation; the reference must be the producing
// observation. A signed gap projects no fact and grants no selection.
func BuildRootedBuildWitness(pins RootedCasePins, verified rootedproof.VerifiedBuild,
	ref ReachabilityObservationRef,
) (RootedBuildWitness, error) {
	var out RootedBuildWitness
	if !verified.Valid() {
		return out, errors.New("rooted build witness: the build is not independently verified")
	}
	if pins.RequestDigest == "" || verified.RequestDigest() != pins.RequestDigest ||
		verified.Observation() != pins.Request.Observation || verified.Variant() != pins.Variant {
		return out, errors.New("rooted build witness: the verified build is bound to a foreign request")
	}
	key := ref.ObservationKey()
	if !ref.FullKey() || key != observationKeyFromRooted(pins.Request.Observation) ||
		ref.Tool != RootedBuildAttestationTool || ref.Owner != VerificationRoleAcquisition {
		return out, errors.New("rooted build witness: the observation reference is not the pinned pass-one observation")
	}
	if ref.PayloadHash != verified.EnvelopeDigest() {
		return out, errors.New("rooted build witness: the observation reference does not bind the accepted envelope")
	}
	if verified.Outcome() == rootedproof.BuildGap {
		return out, nil
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		return out, fmt.Errorf("rooted build witness: unknown signed outcome %q", verified.Outcome())
	}
	if _, ok := verified.CompleteSelection(); !ok {
		return out, errors.New("rooted build witness: a complete statement carries no complete selection")
	}
	if pins.PlanInput.RequirementBinding == nil || pins.PlanInput.ReleaseScope == nil {
		return out, errors.New("rooted build witness: the pinned case lacks its independent requirement or release binding")
	}
	out.Selection = &RootedBuildSelectionReference{
		Observation:     observationKeyFromRooted(pins.Request.Observation),
		EnvelopeDigest:  verified.EnvelopeDigest(),
		StatementDigest: verified.StatementDigest(),
	}
	if !out.Selection.valid() {
		return RootedBuildWitness{}, errors.New("rooted build witness: the verified selection reference is incomplete")
	}

	memberships := make(map[string]affected.RootedModuleMembership)
	for _, entry := range moduleBearingEntryBindings(pins.PlanInput.RequirementBinding) {
		modulePath := strings.TrimSpace(entry.Module)
		if modulePath == "" {
			continue
		}
		if _, ok := memberships[modulePath]; ok {
			continue
		}
		membership, err := rootedBuildMembership(pins.Request, verified, modulePath)
		if err != nil {
			return RootedBuildWitness{}, err
		}
		memberships[modulePath] = membership
	}

	binding := pins.PlanInput.RequirementBinding
	for _, entry := range moduleBearingEntryBindings(binding) {
		membership := memberships[entry.Module]
		index := entry.EntryIndex
		fact := rootedBuildFactBase(pins, ref)
		fact.Subject = entry.Module
		fact.TargetProvenance = ReachabilityTargetAdvisoryDefined
		fact.AffectedEntry = entry.AffectedEntry
		fact.AffectedEntryIndex = &index
		fact.CoveredBranches = entryCoveredBranches(binding, entry)
		fact.ModuleSelection = membership.Selection
		fact.ModuleLinkage = membership.Linkage
		fact.ModuleOwners = append([]affected.RootedModuleOwner(nil), membership.Owners...)
		qualified, reasons := membership.QualifiedExclusion()
		if qualified && len(fact.CoveredBranches) > 0 {
			fact.Kind = ReachabilityFactEntryModuleExcluded
			fact.Qualified = true
			fact.Coverage = evidencetools.CompletenessComplete
			fact.Reason = fmt.Sprintf(
				"original advisory entry %s module %s is %s and %s in the signed rooted build selection",
				entry.AffectedEntry, entry.Module, membership.Selection, membership.Linkage)
			fact.NextMeasurement = "repeat the rooted build measurement if the build, recipe or advisory target changes"
			out.Facts = append(out.Facts, fact)
			out.Findings = append(out.Findings, rootedBuildExclusionFinding(fact))
			continue
		}
		fact.Kind = ReachabilityFactUnresolved
		switch {
		case qualified:
			fact.Reason = "entry module membership is UNKNOWN: no original planner branch is covered by the exclusion"
		case membership.Linkage == affected.ModuleLinked:
			fact.Reason = "entry module is LINKED in the signed rooted build owner index; linkage is inventory evidence only and cannot ground an exclusion"
		case len(reasons) > 0:
			fact.Reason = "entry module membership is UNKNOWN: " + strings.Join(reasons, "; ")
		default:
			fact.Reason = "entry module membership is UNKNOWN: no qualified selected-module and rooted-linkage proof"
		}
		fact.NextMeasurement = "record a complete signed selected-module list and both rooted-owner indexes for the exact module"
		out.Facts = append(out.Facts, fact)
	}

	for _, key := range pins.Request.Inputs.LookupKeys {
		if key.Kind != rootedproof.LookupPackage {
			continue
		}
		result, err := rootedBuildLookup(verified, key)
		if err != nil {
			return RootedBuildWitness{}, err
		}
		if result.Membership != nil {
			// Positive inventory membership is not positive exploitability
			// and does not manufacture an absence fact.
			continue
		}
		fact := rootedBuildFactBase(pins, ref)
		fact.Kind = ReachabilityFactPrerequisiteAbsent
		fact.Subject = key.Key
		fact.Package = key.Key
		fact.TargetProvenance = ReachabilityTargetAdvisoryDefined
		fact.Qualified = true
		fact.Coverage = evidencetools.CompletenessComplete
		fact.Reason = "the exact package is absent from the complete signed pass-one package table; this is a scoped build fact, not a product-wide safety verdict"
		fact.NextMeasurement = "repeat the rooted build measurement if the build, recipe or advisory target changes"
		out.Facts = append(out.Facts, fact)
	}
	out.Findings = CanonicalAcquisitionFindings(out.Findings)
	return out, nil
}

func rootedBuildLookup(verified rootedproof.VerifiedBuild, key rootedproof.LookupKey) (rootedproof.LookupResult, error) {
	result, err := verified.Lookup(key)
	if err != nil {
		return rootedproof.LookupResult{}, fmt.Errorf("rooted build witness: exact lookup %s/%s: %w", key.Kind, key.Key, err)
	}
	if result.Membership == nil && result.Nonmembership == nil {
		return rootedproof.LookupResult{}, fmt.Errorf("rooted build witness: exact lookup %s/%s carries no result", key.Kind, key.Key)
	}
	return result, nil
}

func rootedBuildFactBase(pins RootedCasePins, ref ReachabilityObservationRef) ReachabilityFact {
	fact := ReachabilityFact{
		FindingID:          pins.PlanInput.FindingID,
		SnapshotHash:       pins.PlanInput.SnapshotHash,
		AdvisoryDigest:     pins.Request.Inputs.AdvisoryDigest,
		ProfileDigest:      pins.Request.Case.ProfileDigest,
		BuildContextHash:   pins.PlanInput.EffectiveBuildHash,
		EffectiveBuildHash: pins.PlanInput.MeasuredBuildHash,
		ReleaseBound:       pins.PlanInput.ReleaseScope != nil,
		EvidenceRefs: []string{
			"rooted-build-envelope:" + ref.PayloadHash,
			"rooted-build-request:" + pins.RequestDigest,
		},
		ObservationRefs: []ReachabilityObservationRef{ref},
	}
	if pins.PlanInput.ReleaseScope != nil {
		fact.ReleaseScopeHash = hashCanonical(*pins.PlanInput.ReleaseScope)
		fact.ReleaseRecipeSHA256 = pins.PlanInput.ReleaseScope.RecipeSHA256
	}
	return fact
}

func rootedBuildExclusionFinding(fact ReachabilityFact) AcquisitionFinding {
	index := 0
	if fact.AffectedEntryIndex != nil {
		index = *fact.AffectedEntryIndex
	}
	finding := AcquisitionFinding{
		Kind:               AcquisitionFindingEntryModuleExcluded,
		Subject:            fact.Subject,
		Detail:             fact.Reason,
		AffectedEntry:      fact.AffectedEntry,
		AffectedEntryIndex: &index,
		CoveredBranches:    append([]string(nil), fact.CoveredBranches...),
		Qualified:          true,
		ReleaseBound:       fact.ReleaseBound,
		Coverage:           fact.Coverage,
		EvidenceRefs:       append([]string(nil), fact.EvidenceRefs...),
		ObservationRefs:    append([]ReachabilityObservationRef(nil), fact.ObservationRefs...),
	}
	return finding
}

// rootedBuildMembership projects one exact advisory module path from the
// signed selected-module/path rows and both rooted-owner indexes. Any
// structural inconsistency between the two selection tables is refused; a
// local replacement is retained as an explicit unknown rather than silently
// verified.
func rootedBuildMembership(request rootedproof.BuildRequest, verified rootedproof.VerifiedBuild,
	modulePath string,
) (affected.RootedModuleMembership, error) {
	out := affected.RootedModuleMembership{ModulePath: modulePath}
	requested := rootedBuildRequestedLookups(request)
	selectedKey := rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModule, Key: modulePath}
	pathKey := rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModulePath, Key: modulePath}

	selected, err := rootedBuildLookup(verified, selectedKey)
	if err != nil {
		return out, err
	}
	selectedPath, err := rootedBuildLookup(verified, pathKey)
	if err != nil {
		return out, err
	}

	var selectedCoordinate *affected.RootedModuleCoordinate
	var selectedRow *rootedproof.SelectedModuleRow
	switch {
	case selected.Membership != nil:
		if selected.Membership.Row.Module == nil {
			return out, errors.New("rooted build witness: selected-module membership carries no module row")
		}
		row := *selected.Membership.Row.Module
		selectedRow = &row
		if row.Path != modulePath {
			return out, errors.New("rooted build witness: selected-module row does not bind the exact lookup key")
		}
		if row.DeclaredPath != "" && row.DeclaredPath != row.Path {
			return out, errors.New("rooted build witness: selected-module row carries an inconsistent declared alias")
		}
		if selectedPath.Membership == nil || selectedPath.Membership.Row.ModulePath == nil {
			return out, errors.New("rooted build witness: selected-module membership has no matching path-index row")
		}
		pathRow := *selectedPath.Membership.Row.ModulePath
		if pathRow.Path != modulePath || pathRow.PathIndex != row.PathIndex {
			return out, errors.New("rooted build witness: selected-module and path-index rows disagree")
		}
		out.Selection = affected.ModuleSelected
		local := row.DirDigest != "" || row.EffectivePath != row.Path && row.EffectiveVersion == ""
		coordinate := affected.RootedModuleCoordinate{
			DeclaredPath: row.Path, DeclaredVersion: row.Version,
			EffectivePath: row.EffectivePath, EffectiveVersion: row.EffectiveVersion,
			LocalReplacement: local,
		}
		selectedCoordinate = &coordinate
		out.Selected = []affected.RootedModuleCoordinate{coordinate}
		if local {
			out.Unknowns = append(out.Unknowns,
				"selected module "+row.Path+" has an unverified local replacement")
		}
	case selectedPath.Membership != nil:
		return out, errors.New("rooted build witness: a path-index row exists without a selected-module row")
	default:
		out.Selection = affected.ModuleNotSelected
	}

	relevant, err := rootedBuildRelevantPaths(modulePath, selectedRow, request.Build.Replacements)
	if err != nil {
		return out, err
	}
	allAuthenticated := true
	for _, path := range relevant {
		ownerSelected := selectedCoordinate
		if path != modulePath {
			ownerSelected = nil
		}
		for _, declared := range []bool{true, false} {
			key := rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerDeclared, Key: path}
			if !declared {
				key.Kind = rootedproof.LookupRootedOwnerEffective
			}
			if !requested[key] {
				allAuthenticated = false
				if path == modulePath {
					return out, fmt.Errorf("rooted build witness: the exact owner %s lookup for %s was not requested", key.Kind, path)
				}
				out.Unknowns = append(out.Unknowns,
					"replacement path "+path+" has no authenticated owner lookup for "+string(key.Kind))
				continue
			}
			result, err := rootedBuildLookup(verified, key)
			if err != nil {
				return out, err
			}
			owners, unknowns, err := rootedBuildOwners(result, path, declared, ownerSelected)
			if err != nil {
				return out, err
			}
			out.Owners = append(out.Owners, owners...)
			out.Unknowns = append(out.Unknowns, unknowns...)
		}
	}
	if !allAuthenticated {
		out.Unknowns = append(out.Unknowns,
			"one or more relevant replacement aliases have no authenticated linked-owner nonmembership")
	}
	if out.Selection == affected.ModuleNotSelected && len(out.Owners) > 0 {
		out.Unknowns = append(out.Unknowns,
			"package ownership exists for "+modulePath+" but the selected-module list does not select it")
	}
	sortRootedOwners(out.Owners)
	out.Unknowns = dedupeSortedStrings(out.Unknowns)
	switch {
	case len(out.Owners) > 0:
		out.Linkage = affected.ModuleLinked
	case out.Selection == affected.ModuleSelectionUnknown || len(out.Unknowns) > 0:
		out.Linkage = affected.ModuleLinkageUnknown
	default:
		out.Linkage = affected.ModuleNotLinked
	}
	return out, nil
}

// rootedBuildRequestedLookups is the exact signed lookup set the statement
// must prove. An alias outside it has no authenticated nonmembership.
func rootedBuildRequestedLookups(request rootedproof.BuildRequest) map[rootedproof.LookupKey]bool {
	out := make(map[rootedproof.LookupKey]bool, len(request.Inputs.LookupKeys))
	for _, key := range request.Inputs.LookupKeys {
		out[key] = true
	}
	return out
}

// rootedBuildRelevantPaths returns the original advisory path plus every
// declared/effective alias the authenticated selection mapping and the
// independently pinned replacement set connect to it. A selected row's
// replacement fields must match exactly one pinned replacement; unpinned or
// contradictory replacement metadata is drift and is refused rather than
// interpreted.
func rootedBuildRelevantPaths(original string, selected *rootedproof.SelectedModuleRow,
	replacements []rootedproof.Replacement,
) ([]string, error) {
	paths := map[string]bool{original: true}
	if selected != nil {
		if selected.Main {
			if selected.DeclaredPath != "" || selected.EffectivePath != selected.Path ||
				selected.EffectiveVersion != "" || selected.DirDigest != "" {
				return nil, errors.New("rooted build witness: main-module row carries replacement metadata")
			}
		} else {
			var pinned []rootedproof.Replacement
			for _, replacement := range replacements {
				if replacement.DeclaredPath == selected.Path {
					pinned = append(pinned, replacement)
				}
			}
			if len(pinned) > 1 {
				return nil, fmt.Errorf("rooted build witness: multiple pinned replacements name %s", selected.Path)
			}
			hasReplacement := selected.DeclaredPath != "" ||
				selected.EffectivePath != selected.Path ||
				selected.EffectiveVersion != selected.Version ||
				selected.DirDigest != ""
			if hasReplacement {
				if len(pinned) != 1 {
					return nil, fmt.Errorf("rooted build witness: selected module %s carries an unpinned replacement", selected.Path)
				}
				replacement := pinned[0]
				if replacement.DeclaredVersion != selected.Version ||
					replacement.EffectivePath != selected.EffectivePath ||
					replacement.EffectiveVersion != selected.EffectiveVersion {
					return nil, fmt.Errorf("rooted build witness: selected module %s replacement mapping drifted from its pin", selected.Path)
				}
				if replacement.LocalDirectory != "" {
					if selected.DirDigest == "" || selected.DirDigest != replacement.LocalTreeDigest ||
						selected.EffectiveVersion != "" {
						return nil, fmt.Errorf("rooted build witness: selected local replacement %s drifted from its pinned tree", selected.Path)
					}
				} else if selected.DirDigest != "" || selected.ZipDigest == "" {
					return nil, fmt.Errorf("rooted build witness: selected module %s replacement material drifted from its pin", selected.Path)
				}
			} else if len(pinned) != 0 {
				return nil, fmt.Errorf("rooted build witness: selected module %s ignores its pinned replacement", selected.Path)
			}
			paths[selected.Path] = true
			paths[selected.EffectivePath] = true
			if selected.DeclaredPath != "" {
				paths[selected.DeclaredPath] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, replacement := range replacements {
			if !paths[replacement.DeclaredPath] && !paths[replacement.EffectivePath] {
				continue
			}
			if !paths[replacement.DeclaredPath] {
				paths[replacement.DeclaredPath] = true
				changed = true
			}
			if !paths[replacement.EffectivePath] {
				paths[replacement.EffectivePath] = true
				changed = true
			}
		}
	}
	out := make([]string, 0, len(paths))
	for path := range paths {
		out = append(out, path)
	}
	sort.Strings(out)
	return out, nil
}

func rootedBuildOwners(result rootedproof.LookupResult, modulePath string, declared bool,
	selected *affected.RootedModuleCoordinate,
) ([]affected.RootedModuleOwner, []string, error) {
	if result.Membership == nil {
		return nil, nil, nil
	}
	if result.Membership.Row.Owner == nil {
		return nil, nil, errors.New("rooted build witness: owner membership carries no owner row")
	}
	row := *result.Membership.Row.Owner
	if row.ModulePath != modulePath {
		return nil, nil, errors.New("rooted build witness: owner row does not bind the exact lookup key")
	}
	if len(row.Coordinates) == 0 {
		return nil, nil, errors.New("rooted build witness: owner row carries no module coordinate")
	}
	var unknowns []string
	if len(row.Coordinates) > 1 {
		unknowns = append(unknowns,
			"owner index row "+row.ModulePath+" carries multiple module coordinates")
	}
	if len(row.Packages) == 0 {
		unknowns = append(unknowns,
			"owner index row "+row.ModulePath+" carries no package")
	}
	owners := make([]affected.RootedModuleOwner, 0, len(row.Packages)*len(row.Coordinates))
	for _, coordinate := range row.Coordinates {
		if declared && !coordinate.Declared {
			return nil, nil, errors.New("rooted build witness: declared owner row carries an effective coordinate")
		}
		if !declared && coordinate.Declared {
			return nil, nil, errors.New("rooted build witness: effective owner row carries a declared coordinate")
		}
		if coordinate.Path != row.ModulePath {
			return nil, nil, errors.New("rooted build witness: owner coordinate does not match its row key")
		}
		if selected != nil {
			if declared && selected.DeclaredPath == row.ModulePath &&
				coordinate.Version != selected.DeclaredVersion {
				return nil, nil, fmt.Errorf("rooted build witness: declared owner coordinate version drifted from the selected mapping for %s", row.ModulePath)
			}
			if !declared && selected.EffectivePath == row.ModulePath &&
				coordinate.Version != selected.EffectiveVersion {
				return nil, nil, fmt.Errorf("rooted build witness: effective owner coordinate version drifted from the selected mapping for %s", row.ModulePath)
			}
		}
		ownerCoordinate := affected.RootedModuleCoordinate{
			DeclaredPath: row.ModulePath, DeclaredVersion: coordinate.Version,
			EffectivePath: row.ModulePath, EffectiveVersion: coordinate.Version,
		}
		if declared && selected != nil && selected.DeclaredPath == row.ModulePath {
			ownerCoordinate.EffectivePath = selected.EffectivePath
			ownerCoordinate.EffectiveVersion = selected.EffectiveVersion
			ownerCoordinate.LocalReplacement = selected.LocalReplacement
		}
		for _, pkg := range row.Packages {
			owners = append(owners, affected.RootedModuleOwner{
				ImportPath: pkg.ImportPath, Module: ownerCoordinate,
			})
		}
	}
	sortRootedOwners(owners)
	return owners, unknowns, nil
}

func sortRootedOwners(owners []affected.RootedModuleOwner) {
	sort.Slice(owners, func(i, j int) bool {
		if owners[i].ImportPath != owners[j].ImportPath {
			return owners[i].ImportPath < owners[j].ImportPath
		}
		a, b := owners[i].Module, owners[j].Module
		if a.DeclaredPath != b.DeclaredPath {
			return a.DeclaredPath < b.DeclaredPath
		}
		if a.DeclaredVersion != b.DeclaredVersion {
			return a.DeclaredVersion < b.DeclaredVersion
		}
		if a.EffectivePath != b.EffectivePath {
			return a.EffectivePath < b.EffectivePath
		}
		if a.EffectiveVersion != b.EffectiveVersion {
			return a.EffectiveVersion < b.EffectiveVersion
		}
		return !a.LocalReplacement && b.LocalReplacement
	})
}
