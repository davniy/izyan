package triage

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Decide applies the category policy to already-verified claims. It is the
// public boundary; Run uses decide with the advisory and the measured module
// graph so the policy can bind every decisive subject and check vendoring.
func Decide(category Category, claims []Claim) PolicyResult {
	return decide(category, claims, nil, nil)
}

// decide is the implementation behind Decide plus the advisory- and
// graph-dependent clauses. A nil advisory means there is nothing to bind
// decisive subjects to, so binding is vacuously satisfied; negative categories
// still need an advisory that names the component they clear. A nil graph is
// not "known unvendored": the release-not-affected form requires the measured
// graph and never fires without it.
func decide(category Category, claims []Claim, adv *Advisory, graph *ModuleGraph) PolicyResult {
	var res PolicyResult
	decisive := 0
	for _, c := range claims {
		if !isDecisive(c) {
			continue
		}
		decisive++
		switch c.Status {
		case StatusVerified:
			res.DecisiveVerified++
		case StatusRefuted:
			res.DecisiveRefuted++
		default:
			res.DecisiveUnverified++
		}
	}

	if !category.Valid() {
		if strings.TrimSpace(string(category)) == "" {
			res.Reasons = append(res.Reasons, "category is empty")
		} else {
			res.Reasons = append(res.Reasons, fmt.Sprintf("unknown category %q", category))
		}
		return res
	}
	if decisive == 0 {
		res.Reasons = append(res.Reasons, "no decisive claims")
		return res
	}
	if refuted := refutedDecisiveIDs(claims); len(refuted) > 0 {
		res.Reasons = append(res.Reasons, "decisive claims refuted: "+strings.Join(refuted, ", "))
		return res
	}
	if unverified := unverifiedDecisiveIDs(claims); len(unverified) > 0 {
		res.Reasons = append(res.Reasons, "decisive claims unverified: "+strings.Join(unverified, ", "))
		return res
	}
	if category == CategoryUncertain {
		res.Reasons = append(res.Reasons, "category uncertain always yields UNKNOWN")
		return res
	}

	names := advisoryNames(adv)
	// A dependency whose source imports an advisory import path, and which
	// the product uses from first-party code, is a measured reachability
	// path. Its subject names the dependency, not the advisory, so it binds
	// by that measurement rather than by advisory text.
	transitiveSubjects := map[string]bool{}
	for _, c := range claims {
		if isDecisive(c) && c.Status == StatusVerified && c.Check == CheckTransitiveImport {
			if subject := strings.TrimSpace(c.Subject); subject != "" {
				transitiveSubjects[subject] = true
			}
		}
	}
	transitiveUse := func(c Claim) bool {
		return c.Check == CheckOccurrence && c.Scope == ScopeFirstParty &&
			transitiveSubjects[strings.TrimSpace(c.Subject)]
	}
	// The govulncheck forms are measured reachability, not lexical evidence:
	// one VERIFIED finding decides whether a first-party call path reaches a
	// vulnerable symbol, independently of which identifier the product names.
	gvReachable := map[string]bool{}
	gvUnreachable := map[string]bool{}
	for _, c := range claims {
		if !isDecisive(c) || c.Status != StatusVerified {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" {
			continue
		}
		switch c.Check {
		case CheckGovulncheckReachable:
			gvReachable[subject] = true
		case CheckGovulncheckUnreachable:
			gvUnreachable[subject] = true
		}
	}
	gvReachableForm := len(gvReachable) > 0
	gvUnreachableForm := len(gvUnreachable) > 0
	var basis []string
	// A verified decisive measurement that names nothing in the advisory
	// cannot carry a category: the runtime ignores it and records why.
	unbound := map[int]bool{}
	for i, c := range claims {
		if !isDecisive(c) || c.Status != StatusVerified {
			continue
		}
		switch c.Check {
		case CheckAbsence, CheckSymbolAbsent, CheckOccurrence, CheckSymbolPresent, CheckSymbolLive, CheckSymbolNotLive:
			if !c.Bound && !boundToNames(c.Subject, names) && !isImportSubject(c, adv) && !transitiveUse(c) {
				unbound[i] = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("%s: subject %s is not named by the advisory",
					claimLabel(c, i), strings.TrimSpace(c.Subject)))
			}
		case CheckFixedCodePresent:
			if !c.Bound && !moduleVersionBound(strings.TrimSpace(c.Subject), adv) {
				unbound[i] = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("%s: subject %s is not a module that provides an advisory package",
					claimLabel(c, i), strings.TrimSpace(c.Subject)))
			}
		}
	}

	verified := func(pred func(Claim) bool) bool {
		for _, c := range claims {
			if isDecisive(c) && c.Status == StatusVerified && pred(c) {
				return true
			}
		}
		return false
	}
	verifiedBound := func(pred func(Claim) bool) bool {
		for i, c := range claims {
			if unbound[i] {
				continue
			}
			if isDecisive(c) && c.Status == StatusVerified && pred(c) {
				return true
			}
		}
		return false
	}
	presence := func(c Claim) bool {
		return c.Check == CheckOccurrence || c.Check == CheckSymbolPresent
	}
	absence := func(c Claim) bool {
		return c.Check == CheckAbsence || c.Check == CheckSymbolAbsent
	}
	module := func(c Claim) bool { return c.Check == CheckModuleVersion }
	// A module_version claim that proves the module absent cannot support a
	// vulnerability finding; it is the opposite fact.
	modulePresent := func(c Claim) bool {
		return module(c) && !strings.EqualFold(strings.TrimSpace(c.Want), "absent")
	}
	moduleAbsent := func(c Claim) bool {
		return module(c) && strings.EqualFold(strings.TrimSpace(c.Want), "absent")
	}
	// Only a module that provides an advisory Go package counts as a
	// version measurement the policy can use.
	verifiedModule := func(pred func(Claim) bool) bool {
		return verifiedBound(func(c Claim) bool {
			return module(c) && (c.Bound || moduleVersionBound(c.Subject, adv)) && pred(c)
		})
	}
	// transitiveForm is the measured third evidence form: a dependency whose
	// source imports an advisory import path, used from first-party code.
	transitiveForm := verified(transitiveUse)
	quoteOK := func(c Claim) bool {
		return c.Check == CheckQuote && quoteSubjectOK(c.Subject)
	}
	packageScope := func(s Scope) bool {
		return s == ScopeVendor || s == ScopeAllGo || s == ScopeRepo
	}
	reachScope := func(s Scope) bool {
		return s == ScopeFirstParty || s == ScopeAllGo
	}

	// fixedCodeForm is the third code_not_present form: the advisory symbols of
	// a module are identical in the installed and the fixed release, and a
	// module_version claim measures that same module. The fixed_code_present
	// claim is a code fact, so the version-only veto must not fire.
	fixedCodeForm := false
	for _, c := range claims {
		if !isDecisive(c) || c.Status != StatusVerified || c.Check != CheckFixedCodePresent {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" || !moduleVersionBound(subject, adv) {
			continue
		}
		for _, v := range claims {
			if isDecisive(v) && v.Status == StatusVerified && v.Check == CheckModuleVersion && strings.TrimSpace(v.Subject) == subject {
				fixedCodeForm = true
				break
			}
		}
		if fixedCodeForm {
			break
		}
	}

	// A negative category may not rest on a version fact alone: that is the
	// known false-safe trap. fixed_code_present is a code fact, not a version
	// fact, so it lifts the veto for the fixed-code form.
	if category.Negative() && res.DecisiveVerified > 0 && !verified(func(c Claim) bool {
		return !module(c) || c.Check == CheckFixedCodePresent
	}) {
		res.Reasons = append(res.Reasons, "negative rests on a version fact alone")
		return res
	}

	pkgPaths := advisoryPackagePaths(adv)

	switch category {
	case CategoryVulnerable:
		directSymbol := verifiedBound(func(c Claim) bool {
			return presence(c) && c.Scope == ScopeFirstParty && isSymbolSubject(c, adv)
		})
		liveSymbol := verifiedBound(func(c Claim) bool {
			return c.Check == CheckSymbolLive && isSymbolSubject(c, adv)
		})
		imported := verifiedBound(func(c Claim) bool {
			return c.Check == CheckOccurrence && c.Scope == ScopeFirstParty && isImportSubject(c, adv)
		})
		// govulncheck reachability is a call-path fact, not an exploitability
		// fact: the bench's non-exploitable cases are reachable too (a fixed
		// pseudo-version, a gated feature, a client wrapper of a daemon bug).
		// It corroborates a lexical form and vetoes the negative side; it
		// never decides vulnerable on its own.
		if !directSymbol && !(liveSymbol && imported) && !transitiveForm {
			res.Reasons = append(res.Reasons,
				"vulnerable needs an advisory symbol referenced in first_party, or symbol_live plus a first-party import, or a transitive_import dependency plus its first-party usage; a govulncheck_reachable finding corroborates but does not replace them")
		}
		if adv != nil && len(adv.GoPackages()) > 0 && !verifiedModule(modulePresent) {
			res.Reasons = append(res.Reasons,
				"advisory names Go affected packages; vulnerable requires a verified decisive module_version claim for a present module")
		}
		// govulncheck's silence on the calls a lexical form counted is a
		// contradiction: the call graph sees the whole build closure.
		if gvUnreachableForm && !gvReachableForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"govulncheck finds no reachable vulnerable symbol (%s); lexical reachability contradicted",
				strings.Join(sortedClaimSubjects(gvUnreachable), ", ")))
		}
		if gvReachableForm {
			basis = append(basis, "govulncheck_reachable")
		}
		if directSymbol {
			basis = append(basis, "lexical:symbol_occurrence")
		}
		if liveSymbol && imported {
			basis = append(basis, "lexical:symbol_live+import")
		}
		if transitiveForm {
			basis = append(basis, "lexical:transitive_import")
		}
		// A module whose advisory symbols are identical to the first fixed
		// release carries the fix: no vulnerable reading of that module holds.
		seenFixed := map[string]bool{}
		for _, c := range claims {
			if !isDecisive(c) || c.Status != StatusVerified || c.Check != CheckFixedCodePresent {
				continue
			}
			subject := strings.TrimSpace(c.Subject)
			if subject == "" || seenFixed[subject] || !moduleVersionBound(subject, adv) {
				continue
			}
			for _, v := range claims {
				if isDecisive(v) && v.Status == StatusVerified && v.Check == CheckModuleVersion && strings.TrimSpace(v.Subject) == subject {
					seenFixed[subject] = true
					res.Reasons = append(res.Reasons, "fixed code present in "+subject)
					break
				}
			}
		}
		// A complete measurement that places every installed advisory module
		// outside the advisory's affected ranges contradicts the positive.
		// Replacement is a graph fact, never a claim annotation: a replaced
		// module installs the replacement's bytes whatever the claim says, so
		// it prevents this veto. A nil graph cannot prove the absence of a
		// replacement, so it never fires the veto.
		outsideModules := map[string]bool{}
		outsideApplicable := 0
		allOutside := true
		for _, c := range claims {
			if graph == nil || adv == nil || !isDecisive(c) || c.Status != StatusVerified || c.Check != CheckModuleVersion {
				continue
			}
			subject := strings.TrimSpace(c.Subject)
			if subject == "" || !moduleVersionBound(subject, adv) {
				continue
			}
			selected := subject
			if mod, ok := graph.Lookup(subject); ok {
				if path := strings.TrimSpace(mod.Path); path != "" {
					selected = path
				}
			}
			outsideApplicable++
			if strings.TrimSpace(graph.Replacements[selected]) != "" {
				allOutside = false
				continue
			}
			if c.VersionStatus != VersionNotAffected || strings.TrimSpace(c.ReplacedBy) != "" {
				allOutside = false
				continue
			}
			outsideModules[selected] = true
		}
		if outsideApplicable > 0 && allOutside {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"the installed release of %s is outside the advisory's affected ranges",
				strings.Join(sortedClaimSubjects(outsideModules), ", ")))
		}

	case CategoryCodeNotPresent:
		absenceOK := verifiedBound(func(c Claim) bool {
			return c.Check == CheckAbsence && packageScope(c.Scope) && pkgPaths[strings.TrimSpace(c.Subject)]
		})
		moduleGone := verifiedModule(moduleAbsent)
		symbolGone := verifiedBound(func(c Claim) bool {
			return c.Check == CheckSymbolAbsent && packageScope(c.Scope)
		})
		releaseForm := releaseNotAffectedForm(claims, adv, graph)
		if !(absenceOK && (moduleGone || symbolGone)) && !fixedCodeForm && !releaseForm {
			res.Reasons = append(res.Reasons,
				"code_not_present requires an absence of an advisory import path or package path over all_go, vendor or repo together with an absent module or symbol, or a fixed_code_present plus a module_version for that same module, or a not_affected module_version plus first-party absence of every listed symbol (or every advisory import path when no symbols are listed) and, for a vendored snapshot, a release_code_matches for that same module")
		}
		switch {
		case fixedCodeForm:
			basis = append(basis, "fixed_code_present")
		case releaseForm:
			basis = append(basis, "module_version:not_affected")
		case absenceOK && moduleGone:
			basis = append(basis, "lexical:import_absence_all_go")
		case absenceOK && symbolGone:
			basis = append(basis, "lexical:import_absence+symbol_absence")
		}

	case CategoryCodeNotReachable:
		// Form (a'): an importable advisory import path (or package path
		// when the advisory lists no import paths) absent from all_go is
		// decisive on its own: nothing in the whole build closure, vendor
		// and tests included, imports the package.
		allGoImportAbsent := verifiedBound(func(c Claim) bool {
			subject := strings.TrimSpace(c.Subject)
			return c.Check == CheckAbsence && c.Scope == ScopeAllGo &&
				importable(subject) && advisoryImportPaths(adv)[subject]
		})
		// Form (a): an import absence plus a symbol absence, both from
		// first-party-relevant scopes.
		importAbsent := verifiedBound(func(c Claim) bool {
			return c.Check == CheckAbsence && reachScope(c.Scope) && isImportSubject(c, adv)
		})
		symbolAbsent := verifiedBound(func(c Claim) bool {
			return absence(c) && c.Scope == ScopeFirstParty && isSymbolSubject(c, adv)
		})
		// Form (b): nobody in the whole build closure calls the symbol —
		// neither the library nor a vendored third party — and the product
		// never names it. A dependency-only scope would miss a wrapper that
		// calls the symbol directly (cilium's apimachinery calls
		// spdystream.NewConnection), so only all_go is accepted here.
		notLive := verifiedBound(func(c Claim) bool {
			return c.Check == CheckSymbolNotLive && c.Scope == ScopeAllGo && isSymbolSubject(c, adv)
		})
		if !(allGoImportAbsent || (importAbsent && symbolAbsent) || (notLive && symbolAbsent) || gvUnreachableForm) {
			res.Reasons = append(res.Reasons,
				"code_not_reachable needs one of four forms: an importable advisory import path absent from all_go alone; an import path absent from first_party or all_go plus a symbol absent from first_party; symbol_not_live over all_go plus a symbol absent from first_party; or a govulncheck_unreachable finding")
		}
		// A reachable trace vetoes the negative only when the advisory names
		// the vulnerable symbols. A package-level record makes govulncheck
		// treat every function of the module as vulnerable, so a call to a
		// client wrapper or an init function "reaches" the bug (trivy calling
		// docker's Client.ImageHistory; helm importing containerd's remotes).
		if gvReachableForm && len(advisorySymbols(adv)) > 0 {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"govulncheck finds a reachable vulnerable symbol (%s)",
				strings.Join(sortedClaimSubjects(gvReachable), ", ")))
		}
		if gvUnreachableForm {
			basis = append(basis, "govulncheck_unreachable")
		}
		if allGoImportAbsent {
			basis = append(basis, "lexical:import_absence_all_go")
		}
		if importAbsent && symbolAbsent {
			basis = append(basis, "lexical:import_absence+symbol_absence")
		}
		if notLive && symbolAbsent {
			basis = append(basis, "lexical:symbol_not_live+symbol_absence")
		}

	case CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment:
		if !verifiedBound(quoteOK) {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified decisive quote of the gate from a first-party or non-vendor, non-test file", category))
		}
		if !verifiedBound(presence) && !transitiveForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified decisive occurrence or symbol_present of the vulnerable code", category))
		}
		if verifiedBound(quoteOK) && (verifiedBound(presence) || transitiveForm) {
			basis = append(basis, "lexical:quote+presence")
		}

	case CategoryCompilerProtected, CategoryRuntimeProtected, CategoryPerimeterProtected, CategoryMitigatingControlProtected:
		if !verifiedBound(quoteOK) {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified decisive quote of the control from a first-party or non-vendor, non-test file", category))
		}
		if !verifiedBound(presence) && !transitiveForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified decisive occurrence or symbol_present of the vulnerable code", category))
		}
		if verifiedBound(quoteOK) && (verifiedBound(presence) || transitiveForm) {
			basis = append(basis, "lexical:quote+presence")
		}

	case CategoryFalsePositive:
		if !verifiedBound(quoteOK) {
			res.Reasons = append(res.Reasons,
				"false_positive requires a verified decisive quote of the mapping mismatch from a first-party or non-vendor, non-test file")
		}
		if verifiedBound(quoteOK) {
			basis = append(basis, "lexical:quote")
		}
	}
	res.Accepted = len(res.Reasons) == 0
	if res.Accepted {
		res.Basis = basis
	}
	return res
}

// releaseNotAffectedForm is the fourth code_not_present form: a verified
// present module_version places an advisory module at an unreplaced release
// outside the advisory's affected ranges, and a complete first-party code
// measurement shows the vulnerable code cannot be reached through it. When the
// snapshot is vendored the vendor tree must also be byte-identical to the
// published release of that exact module, so a local patch or a replacement is
// never mistaken for the release the module author published. A nil graph is
// not "known unvendored": the form never fires without the measured graph.
func releaseNotAffectedForm(claims []Claim, adv *Advisory, graph *ModuleGraph) bool {
	if adv == nil || graph == nil {
		return false
	}
	verifiedDecisive := func(pred func(Claim) bool) bool {
		for _, c := range claims {
			if isDecisive(c) && c.Status == StatusVerified && pred(c) {
				return true
			}
		}
		return false
	}
	for _, version := range claims {
		if !isDecisive(version) || version.Status != StatusVerified || version.Check != CheckModuleVersion {
			continue
		}
		module := strings.TrimSpace(version.Subject)
		if module == "" || !moduleVersionBound(module, adv) ||
			strings.EqualFold(strings.TrimSpace(version.Want), "absent") ||
			version.VersionStatus != VersionNotAffected ||
			strings.TrimSpace(version.ReplacedBy) != "" {
			continue
		}
		// The graph is the authority on replacement for both source kinds: a
		// replaced module installs the replacement's bytes, never the
		// published release, whether or not the snapshot is vendored. The
		// claim annotation is not enough; a forged empty value must not pass.
		selected := module
		if mod, ok := graph.Lookup(module); ok {
			if path := strings.TrimSpace(mod.Path); path != "" {
				selected = path
			}
		}
		if strings.TrimSpace(graph.Replacements[selected]) != "" {
			continue
		}
		// A vendored snapshot proves the installed release only through the
		// independent published copy; an unvendored graph needs no such check.
		if graph.Vendored && !verifiedDecisive(func(c Claim) bool {
			return c.Check == CheckReleaseCodeMatches && strings.TrimSpace(c.Subject) == module
		}) {
			continue
		}
		// Collect every advisory entry the module owns, without the caps the
		// fixed-release and pre-measurement passes apply. graph ownership
		// keeps a nested module distinct from its parent.
		symbols := map[string]bool{}
		paths := map[string]bool{}
		for _, p := range adv.GoPackages() {
			if !affectedPackageProvidedBy(p, graph, module) {
				continue
			}
			for _, sym := range p.Symbols {
				if sym = strings.TrimSpace(sym); sym != "" {
					symbols[sym] = true
				}
			}
			entryPaths := p.ImportPaths
			if len(entryPaths) == 0 {
				entryPaths = []string{p.Package}
			}
			for _, path := range entryPaths {
				if path = strings.TrimSpace(path); path != "" {
					paths[path] = true
				}
			}
		}
		if len(symbols) > 0 {
			// Every listed symbol needs its own verified declaration absence
			// over first-party code; a raw occurrence absence is not a stand-in.
			allAbsent := true
			for sym := range symbols {
				if !verifiedDecisive(func(c Claim) bool {
					if c.Check != CheckSymbolAbsent || c.Scope != ScopeFirstParty {
						return false
					}
					subject := strings.TrimSpace(c.Subject)
					return subject == sym || subject == lastSegment(sym, ".")
				}) {
					allAbsent = false
					break
				}
			}
			if !allAbsent {
				continue
			}
		} else {
			// A package-level entry names paths instead of symbols. Every
			// advisory import path needs its exact first-party absence; a
			// parent, sibling or empty set is never enough.
			if len(paths) == 0 {
				continue
			}
			allAbsent := true
			for path := range paths {
				if !verifiedDecisive(func(c Claim) bool {
					return c.Check == CheckAbsence && c.Scope == ScopeFirstParty &&
						strings.TrimSpace(c.Subject) == path
				}) {
					allAbsent = false
					break
				}
			}
			if !allAbsent {
				continue
			}
		}
		return true
	}
	return false
}

// isDecisive treats an unset role as decisive: the conservative reading keeps
// a model from silencing a claim by omitting the field.
func isDecisive(c Claim) bool {
	return c.Role == RoleDecisive || c.Role == ""
}

// advisoryNames collects every name a decisive subject may bind to: advisory
// package paths, import paths and symbols, each with its last path or dot
// segment (a package path's module segment, a qualified symbol's identifier).
func advisoryNames(adv *Advisory) map[string]bool {
	names := map[string]bool{}
	if adv == nil {
		return names
	}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			names[s] = true
		}
	}
	for _, p := range adv.GoPackages() {
		add(p.Package)
		add(lastSegment(p.Package, "/"))
		for _, sym := range p.Symbols {
			add(sym)
			add(lastSegment(sym, "."))
		}
		for _, ip := range p.ImportPaths {
			add(ip)
			add(lastSegment(ip, "/"))
		}
	}
	return names
}

// boundToAdvisory reports whether the claim subject is named by the advisory.
// With nothing to bind to (nil advisory or no names) every subject passes;
// only negative categories demand an advisory that actually names something.
func boundToAdvisory(c Claim, adv *Advisory) bool {
	return boundToNames(c.Subject, advisoryNames(adv))
}

func boundToNames(subject string, names map[string]bool) bool {
	if len(names) == 0 {
		return true
	}
	return names[strings.TrimSpace(subject)]
}

// moduleVersionBound reports whether a module_version subject is an advisory
// Go package or a module that provides one (prefix match).
func moduleVersionBound(subject string, adv *Advisory) bool {
	if adv == nil {
		return true
	}
	pkgs := adv.GoPackages()
	if len(pkgs) == 0 {
		return false
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return false
	}
	for _, p := range pkgs {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		if pkg == subject || strings.HasPrefix(pkg, subject+"/") {
			return true
		}
	}
	return false
}

// advisoryPackagePaths is the exact set of advisory package and import paths.
func advisoryPackagePaths(adv *Advisory) map[string]bool {
	paths := map[string]bool{}
	if adv == nil {
		return paths
	}
	for _, p := range adv.GoPackages() {
		if pkg := strings.TrimSpace(p.Package); pkg != "" {
			paths[pkg] = true
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				paths[ip] = true
			}
		}
	}
	return paths
}

// advisoryImportPaths is the exact set of advisory import paths. When the
// advisory lists none, the package paths stand in for them.
func advisoryImportPaths(adv *Advisory) map[string]bool {
	paths := map[string]bool{}
	if adv == nil {
		return paths
	}
	for _, p := range adv.GoPackages() {
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				paths[ip] = true
			}
		}
	}
	if len(paths) > 0 {
		return paths
	}
	return advisoryPackagePaths(adv)
}

// advisorySymbols is the set of advisory symbols plus their last dot segment.
func advisorySymbols(adv *Advisory) map[string]bool {
	symbols := map[string]bool{}
	if adv == nil {
		return symbols
	}
	for _, p := range adv.GoPackages() {
		for _, sym := range p.Symbols {
			sym = strings.TrimSpace(sym)
			if sym == "" {
				continue
			}
			symbols[sym] = true
			symbols[lastSegment(sym, ".")] = true
		}
	}
	return symbols
}

// importable reports whether path is an importable Go package path. A path
// with an internal/ or plugin/ segment is restricted to the module that
// declares it, so a product cannot import it and its absence proves nothing.
func importable(path string) bool {
	for _, segment := range strings.Split(strings.TrimSpace(path), "/") {
		if segment == "internal" || segment == "plugin" {
			return false
		}
	}
	return true
}

// isSymbolSubject reports whether the claim subject names an advisory symbol
// or its last dot segment. A claim the verifier bound by measurement passes
// regardless of advisory text. With no advisory symbols there is nothing to
// bind to, so the claim passes (the convention of boundToNames).
func isSymbolSubject(c Claim, adv *Advisory) bool {
	// A measured binding is role-specific: an identifier was found declared in
	// the affected module. A bound path is not a symbol, so it cannot stand in
	// for the symbol absence a negative needs.
	if c.Bound && !strings.Contains(strings.TrimSpace(c.Subject), "/") {
		return true
	}
	return boundToNames(c.Subject, advisorySymbols(adv))
}

// isImportSubject reports whether the claim subject names an importable
// advisory import path or package path: exactly, by its last slash segment,
// as a child package of an advisory package, as a parent package of an
// advisory import path, or — for an absence — as a relative sub-package path
// starting with a tail of an advisory path. A claim the verifier bound by
// measurement passes regardless of advisory text.
func isImportSubject(c Claim, adv *Advisory) bool {
	subject := strings.TrimSpace(c.Subject)
	// Importability is checked first and always: a measured binding to the
	// affected module (a plugin or internal sub-package exists there) must not
	// turn a non-importable path into evidence of absence.
	if !importable(subject) {
		return false
	}
	// Only a bound path stands in for an advisory path here; a bound identifier
	// does not.
	if c.Bound && strings.Contains(subject, "/") {
		return true
	}
	paths := advisoryPackagePaths(adv)
	if len(paths) == 0 {
		return true
	}
	for p := range paths {
		if !importable(p) {
			continue
		}
		if p == subject || lastSegment(p, "/") == subject {
			return true
		}
		// A child package of an advisory package reaches the same affected
		// component through a subpackage import.
		if strings.HasPrefix(subject, p+"/") {
			return true
		}
	}
	// A parent package of an advisory import path contains the vulnerable
	// occurrence the product imports (a wrapper or re-export), so naming the
	// parent binds the evidence.
	for p := range advisoryImportPaths(adv) {
		if strings.HasPrefix(p, subject+"/") {
			return true
		}
	}
	// A relative sub-package name is sound for an absence: when the shorter
	// string never occurs, the full advisory path cannot occur either. A
	// subject binds when it starts with any tail of an advisory path (the
	// text after one of the path's slashes): the tail of
	// github.com/sigstore/timestamp-authority/v2 is
	// timestamp-authority/v2, which prefixes the relative child
	// timestamp-authority/v2/pkg/verification. This also covers a subject
	// that is exactly a suffix of an advisory path.
	// A dotted name without a slash is a symbol (unmarshal.Generate), never an
	// import path: it must not stand in for the import absence a negative needs.
	if !strings.Contains(subject, "/") && strings.Contains(subject, ".") {
		return false
	}
	if c.Check == CheckAbsence && relativeChildOf(strings.TrimSpace(c.Subject), advisoryPackagePaths(adv)) {
		return true
	}
	return false
}

// relativeChildOf reports whether subject starts with a tail of an advisory
// package or import path: some split of path into head + "/" + tail with
// strings.HasPrefix(subject, tail). An empty tail is ignored so a malformed
// trailing slash cannot bind every subject.
func relativeChildOf(subject string, paths map[string]bool) bool {
	if subject == "" {
		return false
	}
	for p := range paths {
		for i := range len(p) {
			if p[i] != '/' {
				continue
			}
			tail := p[i+1:]
			if tail != "" && strings.HasPrefix(subject, tail) {
				return true
			}
		}
	}
	return false
}

// quoteSubjectOK accepts a first-party .go file or another non-test file at
// the snapshot root, and rejects vendor, testdata and test files: a quote
// from those never proves what the product itself does.
func quoteSubjectOK(subject string) bool {
	s := strings.TrimSpace(subject)
	if s == "" {
		return false
	}
	s = filepath.ToSlash(s)
	s = strings.TrimPrefix(s, "./")
	if strings.HasPrefix(s, "/") {
		return false
	}
	parts := strings.Split(s, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		if part == "vendor" || part == "testdata" {
			return false
		}
	}
	if strings.HasSuffix(s, "_test.go") {
		return false
	}
	return true
}

func lastSegment(s, sep string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, sep); i >= 0 && i+len(sep) < len(s) {
		return s[i+len(sep):]
	}
	return s
}

func claimLabel(c Claim, index int) string {
	if id := strings.TrimSpace(c.ID); id != "" {
		return id
	}
	return fmt.Sprintf("claim[%d]", index)
}

func refutedDecisiveIDs(claims []Claim) []string {
	return decisiveIDsWithStatus(claims, StatusRefuted)
}

func unverifiedDecisiveIDs(claims []Claim) []string {
	var ids []string
	for i, c := range claims {
		if !isDecisive(c) || c.Status == StatusVerified || c.Status == StatusRefuted {
			continue
		}
		ids = append(ids, claimLabel(c, i))
	}
	return ids
}

func decisiveIDsWithStatus(claims []Claim, status VerifyStatus) []string {
	var ids []string
	for i, c := range claims {
		if !isDecisive(c) || c.Status != status {
			continue
		}
		ids = append(ids, claimLabel(c, i))
	}
	return ids
}

// sortedClaimSubjects lists the subjects of a set in stable order, so a
// policy reason reads the same across runs.
func sortedClaimSubjects(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for subject := range set {
		out = append(out, subject)
	}
	sort.Strings(out)
	return out
}
