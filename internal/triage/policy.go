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
	// R1 prose tokens are facts, not verdict evidence. They keep their
	// submitted role in the answer, but count for no form and their failure
	// neither counts nor vetoes here.
	claims = dropUnstructuredPrerequisiteClaims(claims, adv)
	for _, c := range claims {
		if !isDecisive(c) {
			continue
		}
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
	if category.Negative() {
		// generated_code is positive evidence: a checked-in artifact carrying
		// the installed generator's emission is never an absence fact. Refuse
		// it even when the claim arrives pre-verified, so no negative form can
		// quietly absorb it.
		for i, c := range claims {
			if isDecisive(c) && c.Check == CheckGeneratedCode {
				res.Reasons = append(res.Reasons, fmt.Sprintf("%s: generated_code supports no negative category", claimLabel(c, i)))
				return res
			}
		}
	}

	names := advisoryNames(adv)
	// A dependency whose source imports an advisory import path, and which
	// the product uses from first-party code, is a measured reachability
	// path. Its subject names the dependency, not the advisory, so it binds
	// by that measurement rather than by advisory text.
	transitiveSubjects := map[string]bool{}
	for _, c := range claims {
		if c.Status == StatusVerified && c.Check == CheckTransitiveImport {
			if subject := strings.TrimSpace(c.Subject); subject != "" {
				transitiveSubjects[subject] = true
			}
		}
	}
	transitiveUse := func(c Claim) bool {
		return c.Check == CheckOccurrence && c.Scope == ScopeFirstParty &&
			transitiveSubjects[strings.TrimSpace(c.Subject)]
	}
	// The decisive provenance of the transitive form needs both halves to be
	// decisive: a decisive occurrence paired with a supporting dependency
	// edge is not a decisive form.
	transitiveUseDecisive := func(c Claim) bool {
		if !isDecisive(c) || c.Status != StatusVerified ||
			c.Check != CheckOccurrence || c.Scope != ScopeFirstParty {
			return false
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" {
			return false
		}
		for _, edge := range claims {
			if isDecisive(edge) && edge.Status == StatusVerified &&
				edge.Check == CheckTransitiveImport &&
				strings.TrimSpace(edge.Subject) == subject {
				return true
			}
		}
		return false
	}
	// A decisive generated_code claim selects the four-claim generated form:
	// when one is offered, the weaker transitive form must not decide instead.
	generatedOffered := false
	for _, c := range claims {
		if isDecisive(c) && c.Check == CheckGeneratedCode {
			generatedOffered = true
			break
		}
	}
	// The govulncheck forms are measured reachability, not lexical evidence:
	// one VERIFIED finding decides whether a first-party call path reaches a
	// vulnerable symbol, independently of which identifier the product names.
	gvReachable := map[string]bool{}
	gvUnreachable := map[string]bool{}
	for _, c := range claims {
		if c.Status != StatusVerified {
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
	// A verified measurement that names nothing in the advisory cannot carry
	// a category. A decisive claim is also a rejection diagnostic; an unbound
	// supporting claim is simply ignored.
	unbound := map[int]bool{}
	for i, c := range claims {
		if c.Status != StatusVerified {
			continue
		}
		switch c.Check {
		case CheckAbsence, CheckSymbolAbsent, CheckOccurrence, CheckSymbolPresent, CheckSymbolLive, CheckSymbolNotLive:
			if !c.Bound && !boundToNames(c.Subject, names) && !isImportSubject(c, adv) && !transitiveUse(c) {
				unbound[i] = true
				if isDecisive(c) {
					res.Reasons = append(res.Reasons, fmt.Sprintf("%s: subject %s is not named by the advisory",
						claimLabel(c, i), normalizeSubject(c.Subject)))
				}
			}
		case CheckFixedCodePresent:
			if !c.Bound && !moduleVersionBound(strings.TrimSpace(c.Subject), adv) {
				unbound[i] = true
				if isDecisive(c) {
					res.Reasons = append(res.Reasons, fmt.Sprintf("%s: subject %s is not a module that provides an advisory package",
						claimLabel(c, i), normalizeSubject(c.Subject)))
				}
			}
		}
	}

	// Form membership is role-independent: every verified claim of the
	// answer's category counts, whatever its role. The decisive variants keep
	// the basis provenance honest: if a form needs supporting evidence the
	// decisive claims do not supply, its basis entry says so.
	verified := func(pred func(Claim) bool) bool {
		for _, c := range claims {
			if c.Status == StatusVerified && pred(c) {
				return true
			}
		}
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
	verifiedBound := func(pred func(Claim) bool) bool {
		for i, c := range claims {
			if unbound[i] {
				continue
			}
			if c.Status == StatusVerified && pred(c) {
				return true
			}
		}
		return false
	}
	verifiedDecisiveBound := func(pred func(Claim) bool) bool {
		for i, c := range claims {
			if unbound[i] || !isDecisive(c) {
				continue
			}
			if c.Status == StatusVerified && pred(c) {
				return true
			}
		}
		return false
	}
	addBasisWith := func(name string, anyRole, decisive bool, extra ...string) {
		if !anyRole {
			return
		}
		suffixes := make([]string, 0, len(extra)+1)
		for _, suffix := range extra {
			if suffix != "" {
				suffixes = append(suffixes, suffix)
			}
		}
		if !decisive {
			suffixes = append(suffixes, "supporting claims")
		}
		if len(suffixes) > 0 {
			name += " (" + strings.Join(suffixes, "; ") + ")"
		}
		basis = append(basis, name)
	}
	addBasis := func(name string, anyRole, decisive bool) {
		addBasisWith(name, anyRole, decisive)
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
	verifiedModuleDecisive := func(pred func(Claim) bool) bool {
		return verifiedDecisiveBound(func(c Claim) bool {
			return module(c) && (c.Bound || moduleVersionBound(c.Subject, adv)) && pred(c)
		})
	}
	// transitiveForm is the measured third evidence form: a dependency whose
	// source imports an advisory import path, used from first-party code.
	transitiveForm := verified(transitiveUse)
	transitiveFormDecisive := verifiedDecisive(transitiveUseDecisive)
	moduleVersionRequired := adv != nil && len(adv.GoPackages()) > 0
	modulePresenceDecisive := !moduleVersionRequired || verifiedModuleDecisive(modulePresent)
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
	fixedCodeFormFor := func(pick func(Claim) bool) bool {
		for _, c := range claims {
			if !pick(c) || c.Check != CheckFixedCodePresent {
				continue
			}
			subject := strings.TrimSpace(c.Subject)
			if subject == "" || !moduleVersionBound(subject, adv) {
				continue
			}
			for _, v := range claims {
				if pick(v) && v.Check == CheckModuleVersion && strings.TrimSpace(v.Subject) == subject {
					return true
				}
			}
		}
		return false
	}
	verifiedAll := func(c Claim) bool { return c.Status == StatusVerified }
	verifiedDecisiveOnly := func(c Claim) bool { return isDecisive(c) && c.Status == StatusVerified }
	verifiedClaimList := func(pick func(Claim) bool) []Claim {
		var out []Claim
		for _, c := range claims {
			if pick(c) {
				out = append(out, c)
			}
		}
		return out
	}
	fixedCodeForm := fixedCodeFormFor(verifiedAll)
	fixedCodeFormDecisive := fixedCodeFormFor(verifiedDecisiveOnly)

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
	entrySensitive := advisoryEntryCount(adv) > 0
	// isReachabilityClaim names the claims that can carry a vulnerable form.
	// An unrelated explanatory occurrence is not one, so it never vetoes an
	// otherwise entry-consistent answer.
	isReachabilityClaim := func(c Claim) bool {
		if c.Status != StatusVerified {
			return false
		}
		switch c.Check {
		case CheckSymbolLive, CheckGovulncheckReachable, CheckTransitiveImport, CheckGeneratedCode:
			return true
		case CheckOccurrence, CheckSymbolPresent:
			if c.Scope != ScopeFirstParty {
				return false
			}
			return isSymbolSubject(c, adv) || isImportSubject(c, adv) || transitiveUse(c)
		}
		return false
	}
	releaseRequirements := releaseProofRequirements(adv, graph)

	switch category {
	case CategoryVulnerable:
		directSymbol := verifiedBound(func(c Claim) bool {
			return presence(c) && c.Scope == ScopeFirstParty && isSymbolSubject(c, adv)
		})
		directSymbolDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return presence(c) && c.Scope == ScopeFirstParty && isSymbolSubject(c, adv)
		})
		liveSymbol := verifiedBound(func(c Claim) bool {
			return c.Check == CheckSymbolLive && isSymbolSubject(c, adv)
		})
		liveSymbolDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckSymbolLive && isSymbolSubject(c, adv)
		})
		imported := verifiedBound(func(c Claim) bool {
			return c.Check == CheckOccurrence && c.Scope == ScopeFirstParty && isImportSubject(c, adv)
		})
		importedDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckOccurrence && c.Scope == ScopeFirstParty && isImportSubject(c, adv)
		})
		// The generated form pairs the pre-fix artifact with the dependency
		// chain and a version fact about the module that owns the generator
		// package. The module is not the advisory's own package in this case:
		// the advisory path is non-importable, so the wrapper D and the
		// matched generator module are the measured bridge.
		generatedFormFor := func(pick func(Claim) bool) bool {
			for _, generated := range claims {
				if !pick(generated) || generated.Check != CheckGeneratedCode {
					continue
				}
				dependency := strings.TrimSpace(generated.Subject)
				if dependency == "" || len(generated.generatedModules) == 0 {
					continue
				}
				hasTransitive, hasUse := false, false
				for _, c := range claims {
					if !pick(c) || strings.TrimSpace(c.Subject) != dependency {
						continue
					}
					if c.Check == CheckTransitiveImport {
						hasTransitive = true
					}
					if transitiveUse(c) {
						hasUse = true
					}
				}
				if !hasTransitive || !hasUse {
					continue
				}
				for _, module := range generated.generatedModules {
					module = strings.TrimSpace(module)
					if module == "" {
						continue
					}
					for _, c := range claims {
						if pick(c) && c.Check == CheckModuleVersion && modulePresent(c) &&
							strings.TrimSpace(c.Subject) == module &&
							c.VersionStatus == VersionAffected {
							return true
						}
					}
				}
			}
			return false
		}
		generatedForm := generatedFormFor(verifiedAll)
		generatedFormDecisive := generatedFormFor(verifiedDecisiveOnly)
		// govulncheck reachability is a call-path fact, not an exploitability
		// fact: the bench's non-exploitable cases are reachable too (a fixed
		// pseudo-version, a gated feature, a client wrapper of a daemon bug).
		// It corroborates a lexical form and vetoes the negative side; it
		// never decides vulnerable on its own.
		evidenceOK := directSymbol || (liveSymbol && imported) || generatedForm
		if !generatedOffered {
			evidenceOK = evidenceOK || transitiveForm
		}
		if !evidenceOK {
			if generatedOffered && !generatedForm {
				res.Reasons = append(res.Reasons,
					"vulnerable requires the generated_code form: a verified generated_code(D), transitive_import(D), a first-party occurrence(D), and an affected module_version of the module that owns the generator package")
			} else {
				res.Reasons = append(res.Reasons,
					"vulnerable needs an advisory symbol referenced in first_party, or symbol_live plus a first-party import, or a transitive_import dependency plus its first-party usage; a govulncheck_reachable finding corroborates but does not replace them")
			}
		}
		if adv != nil && len(adv.GoPackages()) > 0 && !verifiedModule(modulePresent) {
			res.Reasons = append(res.Reasons,
				"advisory names Go affected packages; vulnerable requires a verified module_version claim for a present module")
		}
		// govulncheck's silence on the calls a lexical form counted is a
		// contradiction: the call graph sees the whole build closure.
		if gvUnreachableForm && !gvReachableForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"govulncheck finds no reachable vulnerable symbol (%s); lexical reachability contradicted",
				strings.Join(sortedClaimSubjects(gvUnreachable), ", ")))
		}
		addBasis("govulncheck_reachable", gvReachableForm,
			verifiedDecisive(func(c Claim) bool { return c.Check == CheckGovulncheckReachable }))
		addBasis("lexical:symbol_occurrence", directSymbol, directSymbolDecisive && modulePresenceDecisive)
		addBasis("lexical:symbol_live+import", liveSymbol && imported,
			liveSymbolDecisive && importedDecisive && modulePresenceDecisive)
		switch {
		case generatedOffered:
			addBasis("generated_code", generatedForm, generatedFormDecisive && modulePresenceDecisive)
		case transitiveForm:
			addBasis("lexical:transitive_import", true, transitiveFormDecisive && modulePresenceDecisive)
		case generatedForm:
			addBasis("generated_code", true, generatedFormDecisive && modulePresenceDecisive)
		}
		// A module whose advisory symbols are identical to the first fixed
		// release carries the fix: no vulnerable reading of that module holds.
		seenFixed := map[string]bool{}
		for _, c := range claims {
			if !verifiedAll(c) || c.Check != CheckFixedCodePresent {
				continue
			}
			subject := strings.TrimSpace(c.Subject)
			if subject == "" || seenFixed[subject] || !moduleVersionBound(subject, adv) {
				continue
			}
			for _, v := range claims {
				if verifiedAll(v) && v.Check == CheckModuleVersion && strings.TrimSpace(v.Subject) == subject {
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
			if graph == nil || adv == nil || !verifiedAll(c) || c.Check != CheckModuleVersion {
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
		// The version and every reachability claim offered as evidence must
		// name one advisory entry. The check runs after the form predicates so
		// a second, differently bound route cannot hide behind the first
		// complete one.
		if entrySensitive && evidenceOK && moduleVersionRequired && verifiedModule(modulePresent) {
			evidenceEntries := map[int]bool{}
			unboundEvidence := false
			for _, c := range claims {
				if !isReachabilityClaim(c) {
					continue
				}
				if c.Entry < 0 {
					unboundEvidence = true
					continue
				}
				evidenceEntries[c.Entry] = true
			}
			versionEntries := map[int]bool{}
			unboundVersion := false
			for _, c := range claims {
				if c.Status != StatusVerified || c.Check != CheckModuleVersion || !modulePresent(c) ||
					!(c.Bound || moduleVersionBound(c.Subject, adv)) {
					continue
				}
				if c.Entry < 0 {
					unboundVersion = true
					continue
				}
				versionEntries[c.Entry] = true
			}
			consistent := len(evidenceEntries) == 1 && !unboundEvidence && !unboundVersion
			if consistent {
				for entry := range evidenceEntries {
					if !versionEntries[entry] {
						consistent = false
					}
				}
			}
			if !consistent && (len(evidenceEntries) > 0 || unboundEvidence) {
				mixed := map[int]bool{}
				for entry := range evidenceEntries {
					mixed[entry] = true
				}
				for entry := range versionEntries {
					mixed[entry] = true
				}
				if unboundEvidence || unboundVersion {
					mixed[noAdvisoryEntry] = true
				}
				res.Reasons = append(res.Reasons, fmt.Sprintf(
					"vulnerable needs the module version and the reachability from one advisory entry; mixed: %s",
					joinEntryIndices(mixed)))
			}
		}

	case CategoryCodeNotPresent:
		absenceOK := verifiedBound(func(c Claim) bool {
			return c.Check == CheckAbsence && packageScope(c.Scope) && pkgPaths[normalizeSubject(c.Subject)]
		})
		absenceOKDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckAbsence && packageScope(c.Scope) && pkgPaths[normalizeSubject(c.Subject)]
		})
		moduleGone := verifiedModule(moduleAbsent)
		moduleGoneDecisive := verifiedModuleDecisive(moduleAbsent)
		symbolGone := verifiedBound(func(c Claim) bool {
			return c.Check == CheckSymbolAbsent && packageScope(c.Scope)
		})
		symbolGoneDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckSymbolAbsent && packageScope(c.Scope)
		})
		releaseForm := releaseNotAffectedForm(claims, adv, graph)
		releaseFormDecisive := releaseNotAffectedForm(verifiedClaimList(verifiedDecisiveOnly), adv, graph)
		if !entrySensitive {
			if !(absenceOK && (moduleGone || symbolGone)) && !fixedCodeForm && !releaseForm {
				res.Reasons = append(res.Reasons, codeNotPresentMissingReason())
			}
			switch {
			case fixedCodeForm:
				addBasis("fixed_code_present", true, fixedCodeFormDecisive)
			case releaseForm:
				addBasis("module_version:not_affected", true, releaseFormDecisive)
			case absenceOK && moduleGone:
				addBasis("lexical:import_absence_all_go", true, absenceOKDecisive && moduleGoneDecisive)
			case absenceOK && symbolGone:
				addBasis("lexical:import_absence+symbol_absence", true, absenceOKDecisive && symbolGoneDecisive)
			}
		}
		if entrySensitive {
			closed, open, forms := codeNotPresentClosures(claims, adv, graph, releaseRequirements)
			res.Basis = nil
			switch {
			case len(closed) > 0 && len(open) == 0:
				addEntryFormsBasis(&basis, forms, addBasisWith, "")
			case len(closed) > 0:
				res.Reasons = append(res.Reasons, partialEntryReason(CategoryCodeNotPresent, adv, closed[0], open[0]))
			default:
				res.Reasons = append(res.Reasons, codeNotPresentMissingReason())
			}
		}

	case CategoryCodeNotReachable:
		// Form (a) — an importable advisory import path absent over all_go —
		// needs every advisory package and import path absent. A parent, a
		// shorthand or the absence of a non-importable internal/plugin path
		// cannot cover another path.
		packagePaths := make([]string, 0, len(pkgPaths))
		for path := range pkgPaths {
			packagePaths = append(packagePaths, path)
		}
		sort.Strings(packagePaths)
		// all_go covers the build closure only on a vendored snapshot. On an
		// unvendored checkout the scan sees the product tree, not the source
		// of selected dependency modules; the form is still admissible, and
		// its basis says the measurement covered the checkout only.
		formAAvailable := graph != nil
		checkoutOnly := formAAvailable && !graph.Vendored
		checkoutSuffix := ""
		if checkoutOnly {
			checkoutSuffix = "checkout only"
		}
		allGoAbsenceCoverage := func(pick func(Claim) bool) (bool, []string) {
			if !formAAvailable || len(packagePaths) == 0 {
				return false, nil
			}
			var missing []string
			for _, path := range packagePaths {
				covered := false
				if importable(path) {
					for i, c := range claims {
						if !pick(c) || unbound[i] {
							continue
						}
						if c.Check == CheckAbsence && c.Scope == ScopeAllGo &&
							normalizeSubject(c.Subject) == path {
							covered = true
							break
						}
					}
				}
				if !covered {
					missing = append(missing, path)
				}
			}
			return len(missing) == 0, missing
		}
		allGoImportAbsent, allGoMissing := allGoAbsenceCoverage(verifiedAll)
		allGoImportAbsentDecisive, _ := allGoAbsenceCoverage(verifiedDecisiveOnly)
		// Form (a'): an import absence plus a symbol absence, both from
		// first-party-relevant scopes.
		importAbsent := verifiedBound(func(c Claim) bool {
			return c.Check == CheckAbsence && reachScope(c.Scope) && isImportSubject(c, adv)
		})
		importAbsentDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckAbsence && reachScope(c.Scope) && isImportSubject(c, adv)
		})
		symbolAbsent := verifiedBound(func(c Claim) bool {
			return absence(c) && c.Scope == ScopeFirstParty && isSymbolSubject(c, adv)
		})
		symbolAbsentDecisive := verifiedDecisiveBound(func(c Claim) bool {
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
		notLiveDecisive := verifiedDecisiveBound(func(c Claim) bool {
			return c.Check == CheckSymbolNotLive && c.Scope == ScopeAllGo && isSymbolSubject(c, adv)
		})
		allGoAttempted := false
		for _, c := range claims {
			if c.Check == CheckAbsence && c.Scope == ScopeAllGo {
				allGoAttempted = true
				break
			}
		}
		formsDecide := allGoImportAbsent || (importAbsent && symbolAbsent) ||
			(notLive && symbolAbsent) || gvUnreachableForm
		if !formsDecide && !entrySensitive {
			res.Reasons = append(res.Reasons,
				codeNotReachableMissingReason(allGoAttempted, graph, packagePaths, allGoMissing))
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
		if !entrySensitive {
			addBasis("govulncheck_unreachable", gvUnreachableForm,
				verifiedDecisive(func(c Claim) bool { return c.Check == CheckGovulncheckUnreachable }))
			addBasisWith("lexical:import_absence_all_go", allGoImportAbsent, allGoImportAbsentDecisive,
				checkoutSuffix)
			addBasis("lexical:import_absence+symbol_absence", importAbsent && symbolAbsent,
				importAbsentDecisive && symbolAbsentDecisive)
			addBasis("lexical:symbol_not_live+symbol_absence", notLive && symbolAbsent,
				notLiveDecisive && symbolAbsentDecisive)
		}
		if entrySensitive {
			closed, open, forms := codeNotReachableClosures(claims, adv, graph)
			res.Basis = nil
			switch {
			case len(closed) > 0 && len(open) == 0:
				addEntryFormsBasis(&basis, forms, addBasisWith, checkoutSuffix)
			case len(closed) > 0:
				res.Reasons = append(res.Reasons,
					partialEntryReason(CategoryCodeNotReachable, adv, closed[0], open[0]))
			default:
				res.Reasons = append(res.Reasons,
					codeNotReachableMissingReason(allGoAttempted, graph, packagePaths, allGoMissing))
			}
		}

	case CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment:
		quoteHere := verifiedBound(quoteOK)
		quoteHereDecisive := verifiedDecisiveBound(quoteOK)
		presenceOK := verifiedBound(presence)
		presenceDecisive := verifiedDecisiveBound(presence)
		if !quoteHere {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified decisive quote of the gate from a first-party or non-vendor, non-test file", category))
		}
		if !presenceOK && !transitiveForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified occurrence or symbol_present of the vulnerable code", category))
		}
		if quoteHere && (presenceOK || transitiveForm) {
			addBasis("lexical:quote+presence", true,
				quoteHereDecisive && (presenceDecisive || transitiveFormDecisive))
		}

	case CategoryCompilerProtected, CategoryRuntimeProtected, CategoryPerimeterProtected, CategoryMitigatingControlProtected:
		quoteHere := verifiedBound(quoteOK)
		quoteHereDecisive := verifiedDecisiveBound(quoteOK)
		presenceOK := verifiedBound(presence)
		presenceDecisive := verifiedDecisiveBound(presence)
		if !quoteHere {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified quote of the control from a first-party or non-vendor, non-test file", category))
		}
		if !presenceOK && !transitiveForm {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"%s requires a verified occurrence or symbol_present of the vulnerable code", category))
		}
		if quoteHere && (presenceOK || transitiveForm) {
			addBasis("lexical:quote+presence", true,
				quoteHereDecisive && (presenceDecisive || transitiveFormDecisive))
		}

	case CategoryFalsePositive:
		quoteHere := verifiedBound(quoteOK)
		if !quoteHere {
			res.Reasons = append(res.Reasons,
				"false_positive requires a verified quote of the mapping mismatch from a first-party or non-vendor, non-test file")
		}
		addBasis("lexical:quote", quoteHere, verifiedDecisiveBound(quoteOK))
	}
	res.Accepted = len(res.Reasons) == 0
	if res.Accepted {
		res.Basis = basis
	}
	return res
}

// releaseKey names one release-proof obligation: the advisory entry whose
// affected ranges and listed code are proven, and the module that provides it.
// The standard library uses the pseudo-module name stdlib.
type releaseKey struct {
	entry  int
	module string
}

// releaseProofRequirements is the one definition of the release-not-affected
// proof. Every Go affected entry is its own obligation: an entry's module must
// be an unreplaced selected module whose installed release that entry's ranges
// exclude, and the entry needs a module_version claim at that release, a
// release_code_matches claim when the snapshot is vendored, and first-party
// absence of every symbol the entry lists — or, when it lists none, of every
// listed import path (the package when it lists none). A stdlib entry uses the
// measured toolchain as its version fact and never a release match. A module
// that cannot satisfy a requirement, an unresolved advisory path and a
// replaced module stay in the map with no claims so coverage reports them as
// uncovered, never as omitted.
func releaseProofRequirements(adv *Advisory, graph *ModuleGraph) map[releaseKey][]Claim {
	requirements := map[releaseKey][]Claim{}
	if adv == nil || graph == nil {
		return requirements
	}
	uncovered := func(key releaseKey) {
		if _, ok := requirements[key]; !ok {
			requirements[key] = nil
		}
	}
	for entry, p := range advisoryEntries(adv) {
		if strings.TrimSpace(p.Package) == stdlibPackage {
			releaseStdlibRequirements(entry, p, graph, requirements, uncovered)
			continue
		}
		// Resolve every named path by its longest selected module prefix. An
		// entry whose package resolves to the parent and whose import path
		// resolves to a nested module obliges both: each selected module must
		// carry the proof for the vulnerable code it provides.
		keys := entryKeys(p)
		if len(keys) == 0 {
			uncovered(releaseKey{entry: entry, module: entryPackageLabel(p)})
			continue
		}
		owners := map[string]bool{}
		for _, key := range keys {
			mod, ok := advisoryModuleFor(graph, key)
			if !ok || strings.TrimSpace(mod.Path) == "" {
				uncovered(releaseKey{entry: entry, module: key})
				continue
			}
			owners[mod.Path] = true
		}
		for module := range owners {
			key := releaseKey{entry: entry, module: module}
			mod, ok := graph.Lookup(module)
			installed := strings.TrimSpace(mod.Version)
			if !ok || installed == "" || strings.TrimSpace(graph.Replacements[module]) != "" ||
				classifyPackageVersion(p, installed) != VersionNotAffected {
				uncovered(key)
				continue
			}
			claims := []Claim{{
				Role:    RoleDecisive,
				Check:   CheckModuleVersion,
				Subject: module,
				Want:    installed,
				Entry:   entry,
			}}
			if graph.Vendored {
				claims = append(claims, Claim{
					Role:           RoleDecisive,
					Check:          CheckReleaseCodeMatches,
					Subject:        module,
					Entry:          entry,
					coverageModule: module,
				})
			}
			claims = append(claims, releaseCodeClaims(entry, p)...)
			if !releaseCodeClaimsPresent(claims) {
				uncovered(key)
				continue
			}
			requirements[key] = claims
		}
	}
	return requirements
}

// releaseStdlibRequirements forms the stdlib entry's proof: the measured
// toolchain must place every possible installed release outside the entry's
// ranges (a concrete pin by interval comparison, a language minimum only when
// it is at or above every fixed bound), and first-party code must lack every
// symbol the entry lists — or every real import path when it lists none. The
// pseudo-module name stdlib is never code evidence, and the standard library
// is never in vendor/, so no release check is formed or waived.
func releaseStdlibRequirements(entry int, p AffectedPackage, graph *ModuleGraph, requirements map[releaseKey][]Claim, uncovered func(releaseKey)) {
	key := releaseKey{entry: entry, module: stdlibPackage}
	fact := toolchainFactFromGraph(graph)
	if stdlibVersionStatus(p, fact) != VersionNotAffected {
		uncovered(key)
		return
	}
	want := string(VersionNotAffected)
	if fact.status == toolchainStatusMeasured {
		// A concrete pin names the measured release; a minimum-only proof has
		// no installed patch release to name and keeps the classification want.
		want = fact.directive
	}
	claims := []Claim{{
		Role:    RoleDecisive,
		Check:   CheckModuleVersion,
		Subject: stdlibPackage,
		Want:    want,
		Entry:   entry,
	}}
	claims = append(claims, releaseCodeClaims(entry, p)...)
	if !releaseCodeClaimsPresent(claims) {
		uncovered(key)
		return
	}
	requirements[key] = claims
}

// releaseCodeClaims forms the first-party code half of one entry's release
// proof. Every listed symbol is required (its qualified spelling and its last
// dot segment, because either shape can name the declaration); an entry with
// no symbols requires every real import path, never the stdlib pseudo-module.
func releaseCodeClaims(entry int, p AffectedPackage) []Claim {
	var claims []Claim
	if symbols := sortedClaimSubjects(symbolSet(p.Symbols)); len(symbols) > 0 {
		for _, sym := range symbols {
			subjects := []string{sym}
			if tail := lastSegment(sym, "."); tail != sym && tail != "" {
				subjects = append(subjects, tail)
			}
			seen := map[string]bool{}
			for _, subject := range subjects {
				if seen[subject] {
					continue
				}
				seen[subject] = true
				claims = append(claims, Claim{
					Role:    RoleDecisive,
					Check:   CheckSymbolAbsent,
					Subject: subject,
					Scope:   ScopeFirstParty,
					Entry:   entry,
				})
			}
		}
		return claims
	}
	paths := map[string]bool{}
	if len(p.ImportPaths) > 0 {
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" && importable(ip) {
				paths[ip] = true
			}
		}
	} else if pkg := strings.TrimSpace(p.Package); pkg != "" && pkg != stdlibPackage && importable(pkg) {
		paths[pkg] = true
	}
	for _, path := range sortedClaimSubjects(paths) {
		claims = append(claims, Claim{
			Role:    RoleDecisive,
			Check:   CheckAbsence,
			Subject: path,
			Scope:   ScopeFirstParty,
			Entry:   entry,
		})
	}
	return claims
}

// releaseCodeClaimsPresent reports whether a requirement list carries at least
// one code claim. A version fact alone never closes a case.
func releaseCodeClaimsPresent(claims []Claim) bool {
	for _, c := range claims {
		if c.Check == CheckSymbolAbsent || c.Check == CheckAbsence {
			return true
		}
	}
	return false
}

func symbolSet(symbols []string) map[string]bool {
	set := map[string]bool{}
	for _, sym := range symbols {
		if sym = strings.TrimSpace(sym); sym != "" {
			set[sym] = true
		}
	}
	return set
}

// sortedReleaseKeys orders obligations by entry, then module, so a reason or
// summary is stable across runs.
func sortedReleaseKeys(keys map[releaseKey][]Claim) []releaseKey {
	out := make([]releaseKey, 0, len(keys))
	for key := range keys {
		out = append(out, key)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].entry != out[j].entry {
			return out[i].entry < out[j].entry
		}
		return out[i].module < out[j].module
	})
	return out
}

func sortReleaseKeySlice(keys []releaseKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].entry != keys[j].entry {
			return keys[i].entry < keys[j].entry
		}
		return keys[i].module < keys[j].module
	})
}

// releaseProofCoverage applies releaseProofRequirements to verified claims,
// whatever their role. Replacement is a graph fact, never a claim annotation:
// a replaced module is uncovered even when every claim verifies. A verified
// release match on a vendored snapshot waives the first-party absence
// requirements for that entry, but never for stdlib and never without the
// comparison.
func releaseProofCoverage(requirements map[releaseKey][]Claim, claims []Claim, graph *ModuleGraph) (covered, uncovered []releaseKey) {
	for _, key := range sortedReleaseKeys(requirements) {
		required := requirements[key]
		if graph == nil || len(required) == 0 ||
			(key.module != stdlibPackage && strings.TrimSpace(graph.Replacements[key.module]) != "") {
			uncovered = append(uncovered, key)
			continue
		}
		required = releaseRequiredProof(required, key, claims, graph)
		ok := true
		for _, req := range required {
			if !releaseRequirementMet(req, claims, graph) {
				ok = false
				break
			}
		}
		if ok {
			covered = append(covered, key)
		} else {
			uncovered = append(uncovered, key)
		}
	}
	sortReleaseKeySlice(covered)
	sortReleaseKeySlice(uncovered)
	return covered, uncovered
}

// verifiedReleaseMatch reports whether a verified release_code_matches claim
// proves the module's vendored bytes are the published release the advisory's
// ranges exclude for this entry. The comparison may cover several entries of
// the module, so either an exact entry or the recorded module coverage counts.
func verifiedReleaseMatch(claims []Claim, module string, entry int) bool {
	module = normalizeSubject(module)
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != CheckReleaseCodeMatches {
			continue
		}
		if normalizeSubject(c.Subject) != module {
			continue
		}
		if c.Entry == entry || strings.TrimSpace(c.coverageModule) == module {
			return true
		}
	}
	return false
}

// releaseRequiredProof drops a vendored entry's first-party absence
// requirements when its release match is verified: the vendored bytes are
// byte-identical to the published release, which the advisory's ranges
// exclude. The standard library never gets that waiver — it has no vendor tree
// and the code evidence must be measured.
func releaseRequiredProof(required []Claim, key releaseKey, claims []Claim, graph *ModuleGraph) []Claim {
	if graph == nil || key.module == stdlibPackage || !graph.Vendored ||
		!verifiedReleaseMatch(claims, key.module, key.entry) {
		return required
	}
	kept := make([]Claim, 0, len(required))
	for _, req := range required {
		if req.Check == CheckSymbolAbsent || req.Check == CheckAbsence {
			continue
		}
		kept = append(kept, req)
	}
	return kept
}

// releaseRequirementMet reports whether one verified claim supplies a required
// release-proof fact. Entry ownership and the predicate are both compared: a
// tag-along token from another entry never satisfies this obligation. A
// stdlib module_version accepts any verified not_affected toolchain fact (the
// minimum-only proof has no installed patch release to name).
func releaseRequirementMet(req Claim, claims []Claim, graph *ModuleGraph) bool {
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != req.Check {
			continue
		}
		if !releaseClaimCoversEntry(c, req) {
			continue
		}
		subject := normalizeSubject(c.Subject)
		switch req.Check {
		case CheckModuleVersion:
			if strings.TrimSpace(req.Subject) == stdlibPackage {
				if normalizeSubject(subject) != stdlibPackage {
					continue
				}
				if c.VersionStatus != VersionNotAffected || strings.TrimSpace(c.ReplacedBy) != "" {
					continue
				}
				return true
			}
			if subject != normalizeSubject(req.Subject) &&
				selectedModule(graph, subject) != normalizeSubject(req.Subject) {
				continue
			}
			if !versionEqual(c.Want, req.Want) {
				continue
			}
			if c.VersionStatus != VersionNotAffected || strings.TrimSpace(c.ReplacedBy) != "" {
				continue
			}
			return true
		case CheckReleaseCodeMatches:
			if subject == normalizeSubject(req.Subject) {
				return true
			}
		case CheckSymbolAbsent:
			required := normalizeSubject(req.Subject)
			if c.Scope == req.Scope && (subject == required || subject == lastSegment(required, ".")) {
				return true
			}
		case CheckAbsence:
			if c.Scope == req.Scope && subject == normalizeSubject(req.Subject) {
				return true
			}
		default:
			if subject == normalizeSubject(req.Subject) && c.Scope == req.Scope {
				return true
			}
		}
	}
	return false
}

// releaseClaimCoversEntry applies the requirement's entry obligation. A
// release match records its module coverage; a complete outside-build-graph
// negative covers every entry. Every other claim needs the exact entry stamp
// the verifier measured.
func releaseClaimCoversEntry(c Claim, req Claim) bool {
	if req.Entry < 0 {
		return true
	}
	if c.Entry == req.Entry {
		return true
	}
	if c.graphAllEntries {
		return true
	}
	if c.Check == CheckReleaseCodeMatches && strings.TrimSpace(c.coverageModule) != "" &&
		strings.TrimSpace(c.Subject) == strings.TrimSpace(req.Subject) {
		return true
	}
	return false
}

// selectedModule resolves a claim subject to the module the graph selects for
// it: the exact selected module, or the longest module prefix of a package
// path.
func selectedModule(graph *ModuleGraph, subject string) string {
	if graph == nil {
		return ""
	}
	if m, ok := graph.Lookup(strings.TrimSpace(subject)); ok {
		return strings.TrimSpace(m.Path)
	}
	if m, ok := advisoryModuleFor(graph, strings.TrimSpace(subject)); ok {
		return strings.TrimSpace(m.Path)
	}
	return ""
}

// releaseNotAffectedForm is the fourth code_not_present form: every advisory
// entry is proven at an unreplaced release outside its affected ranges and its
// advisory code is absent from first-party code. A model-authored proof gets
// the same complete-coverage rule and verified reachable-trace blocker as the
// runtime-synthesized one; a nil graph is not "known unvendored", so the form
// never fires without the measured graph.
func releaseNotAffectedForm(claims []Claim, adv *Advisory, graph *ModuleGraph) bool {
	if adv == nil || graph == nil {
		return false
	}
	for _, c := range claims {
		if c.Status == StatusVerified && c.Check == CheckGovulncheckReachable {
			return false
		}
	}
	covered, uncovered := releaseProofCoverage(releaseProofRequirements(adv, graph), claims, graph)
	return len(covered) > 0 && len(uncovered) == 0
}

// isDecisive treats an unset role as decisive: the conservative reading keeps
// a model from silencing a claim by omitting the field.
func isDecisive(c Claim) bool {
	// An advisory-prerequisite fact keeps the role the model gave it in the
	// report, but it is not decision evidence: its failure must not veto and
	// it must not trigger a repair turn.
	if c.prerequisiteFact {
		return false
	}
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

// normalizeSubject strips one pair of matching surrounding double quotes or
// backticks and trims spaces. The model may copy a subject from Go source,
// where an import path appears quoted; every advisory-name comparison reads
// that spelling as the bare path.
func normalizeSubject(subject string) string {
	s := strings.TrimSpace(subject)
	if len(s) < 2 {
		return s
	}
	if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '`' && s[len(s)-1] == '`') {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func boundToNames(subject string, names map[string]bool) bool {
	if len(names) == 0 {
		return true
	}
	return names[normalizeSubject(subject)]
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
	subject = normalizeSubject(subject)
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
	if c.Bound && !strings.Contains(normalizeSubject(c.Subject), "/") {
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
	subject := normalizeSubject(c.Subject)
	// The stdlib pseudo-module name is not an import path: a search for it is
	// never evidence about the standard library.
	if subject == stdlibPackage {
		return false
	}
	// Importability is checked first and always: a measured binding to the
	// affected module (a plugin or internal sub-package exists there) must not
	// turn a non-importable path into evidence of absence.
	if !importable(subject) {
		return false
	}
	paths := advisoryPackagePaths(adv)
	if len(paths) == 0 {
		return true
	}
	moduleLevel := moduleLevelAdvisoryPaths(adv)
	exact := paths[subject]
	// A slash-containing subject whose last segment has a dot is a qualified
	// symbol (P/child.Run), not an import path, unless it exactly names a
	// listed advisory path. A measured declaration binding never makes it a
	// path.
	if strings.Contains(subject, "/") && strings.Contains(lastSegment(subject, "/"), ".") && !exact {
		return false
	}
	// Only a bound path stands in for an advisory path here; a bound identifier
	// does not. A source-bound relative path is admissible only for a
	// module-level entry; a precise entry admits only its exact paths.
	if c.Bound && strings.Contains(subject, "/") {
		if exact {
			return true
		}
		for p := range paths {
			if moduleLevel[p] {
				return true
			}
		}
		return false
	}
	for p := range paths {
		if importSubjectDenotes(c, p, moduleLevel[p]) {
			return true
		}
	}
	return false
}

// moduleLevelAdvisoryPaths reports, for every advisory path, whether its entry
// names neither symbols nor import paths. Only a module-level entry admits a
// child path as an absence subject.
func moduleLevelAdvisoryPaths(adv *Advisory) map[string]bool {
	levels := map[string]bool{}
	seen := map[string]bool{}
	if adv == nil {
		return levels
	}
	for _, p := range adv.GoPackages() {
		level := len(p.Symbols) == 0 && len(p.ImportPaths) == 0
		keys := make([]string, 0, 1+len(p.ImportPaths))
		if pkg := strings.TrimSpace(p.Package); pkg != "" {
			keys = append(keys, pkg)
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				keys = append(keys, ip)
			}
		}
		for _, key := range keys {
			if !seen[key] {
				levels[key] = level
				seen[key] = true
			} else if !level {
				levels[key] = false
			}
		}
	}
	return levels
}

// importSubjectDenotes reports whether one advisory package path is the path
// the claim subject names: exactly, by its last slash segment, as a child
// package, as a parent of a listed import path, or — for an absence — as a
// relative sub-package starting with a tail of the path. The guard and the
// policy share these per-path textual rules so a claim cannot escape one by
// changing only the spelling of the same package. Importability of an exact,
// last-segment or child path is required before it can stand for a negative;
// the parent and relative-tail forms bind an importable subject to the
// advisory path that owns the vulnerable occurrence.
func importSubjectDenotes(c Claim, path string, moduleLevel bool) bool {
	subject := normalizeSubject(c.Subject)
	// A non-importable advisory path (internal/ or plugin/) never supplies
	// the exact, shortened or child spelling of an admitted absence; a
	// measured binding cannot make it importable.
	if importable(path) {
		if path == subject {
			return true
		}
		// A precise entry admits only its exact package and import paths: no
		// last-segment, child, parent or relative-child shortcut.
		if !moduleLevel {
			return false
		}
		if lastSegment(path, "/") == subject {
			return true
		}
		// A module-level entry keeps the existing child and parent binding.
		// A dotted last segment is a qualified symbol, never a path.
		if strings.HasPrefix(subject, path+"/") && !slashDottedSubject(subject) {
			return true
		}
		if strings.HasPrefix(path, subject+"/") && !slashDottedSubject(subject) {
			return true
		}
	}
	if !moduleLevel || c.Check != CheckAbsence || subject == "" {
		return false
	}
	if !strings.Contains(subject, "/") && strings.Contains(subject, ".") {
		return false
	}
	if slashDottedSubject(subject) {
		return false
	}
	// A relative sub-package name is sound for an absence: when the shorter
	// string never occurs, the full advisory path cannot occur either.
	return relativeChildOf(subject, map[string]bool{path: true})
}

func slashDottedSubject(subject string) bool {
	if !strings.Contains(subject, "/") {
		return false
	}
	return strings.Contains(lastSegment(subject, "/"), ".")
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

// entryForm is one complete form that closes an entry in a negative
// category, with the role provenance of the claims that supplied it.
type entryForm struct {
	name     string
	decisive bool
}

// broadClaimScope is the package-level file set a code_not_present absence may
// use.
func broadClaimScope(scope Scope) bool {
	return scope == ScopeVendor || scope == ScopeAllGo || scope == ScopeRepo
}

// reachableClaimScope is the file set a code_not_reachable import absence may
// use.
func reachableClaimScope(scope Scope) bool {
	return scope == ScopeFirstParty || scope == ScopeAllGo
}

// verifiedEntryPred reports whether one verified claim covering the entry
// matches pred, and whether at least one decisive claim did.
func verifiedEntryPred(claims []Claim, entry int, adv *Advisory, graph *ModuleGraph, pred func(Claim) bool) (any, decisive bool) {
	for _, c := range claims {
		if c.Status != StatusVerified || !claimCoversEntry(c, entry, adv, graph) || !pred(c) {
			continue
		}
		any = true
		if isDecisive(c) {
			decisive = true
		}
	}
	return any, decisive
}

// entryVersionAbsent reports whether a verified module_version want=absent
// claim covers the entry.
func entryVersionAbsent(claims []Claim, entry int, adv *Advisory, graph *ModuleGraph) (any, decisive bool) {
	return verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckModuleVersion &&
			strings.EqualFold(strings.TrimSpace(c.Want), "absent") &&
			moduleClaimForEntry(c, entry, adv, graph)
	})
}

// moduleClaimForEntry reports whether a module_version subject is an advisory
// module and, when the graph is measured, a module that provides this entry.
func moduleClaimForEntry(c Claim, entry int, adv *Advisory, graph *ModuleGraph) bool {
	if !c.Bound && !moduleVersionBound(c.Subject, adv) {
		return false
	}
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return false
	}
	return affectedPackageProvidedBy(p, graph, normalizeSubject(c.Subject))
}

// entryNamesSymbol reports whether the entry lists subject or its last dot
// segment, or is a package-wide entry that can declare any symbol. A symbol
// the binder measured inside the entry's own source owns that entry even when
// the advisory text does not name it.
func entryNamesSymbol(adv *Advisory, entry int, c Claim) bool {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return false
	}
	subject := normalizeSubject(c.Subject)
	if c.Bound && c.Entry == entry && !strings.Contains(subject, "/") {
		return true
	}
	if len(p.Symbols) == 0 {
		return true
	}
	return affectedPackageNamesSymbol(p, subject, lastSegment(subject, "."))
}

// entryDenotesPath reports whether a path-like subject denotes this entry's
// package or import path under the existing binding rules.
func entryDenotesPath(adv *Advisory, entry int, c Claim) bool {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return false
	}
	subject := normalizeSubject(c.Subject)
	if subject == "" {
		return false
	}
	// A relative path the binder measured under a module-level entry's own
	// source layout is that entry's fact; a precise entry admits only its
	// exact paths, and a measured flag never broadens it.
	if c.Bound && c.Entry == entry && len(p.Symbols) == 0 && len(p.ImportPaths) == 0 {
		return true
	}
	moduleLevel := moduleLevelAdvisoryPaths(adv)
	for _, key := range entryKeys(p) {
		if key == subject || importSubjectDenotes(c, key, moduleLevel[key]) {
			return true
		}
	}
	return false
}

// fixedCodeFormForEntry is the fixed-code negative form for one entry: a
// verified fixed_code_present whose module is an advisory module and a
// verified module_version for that same module, both covering the entry.
func fixedCodeFormForEntry(claims []Claim, entry int, adv *Advisory, graph *ModuleGraph) (any, decisive bool) {
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != CheckFixedCodePresent || !claimCoversEntry(c, entry, adv, graph) {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" || !moduleClaimForEntry(c, entry, adv, graph) {
			continue
		}
		for _, v := range claims {
			if v.Status != StatusVerified || v.Check != CheckModuleVersion ||
				strings.TrimSpace(v.Subject) != subject || !claimCoversEntry(v, entry, adv, graph) {
				continue
			}
			any = true
			if isDecisive(c) && isDecisive(v) {
				decisive = true
			}
		}
	}
	return any, decisive
}

// releaseFormForEntry reports whether the complete release proof closes this
// one entry. Requirements are formed once per category evaluation.
func releaseFormForEntry(requirements map[releaseKey][]Claim, entry int, claims []Claim, graph *ModuleGraph) bool {
	if graph == nil {
		return false
	}
	keys := 0
	for _, key := range sortedReleaseKeys(requirements) {
		if key.entry != entry {
			continue
		}
		keys++
		required := requirements[key]
		if len(required) == 0 || (key.module != stdlibPackage && strings.TrimSpace(graph.Replacements[key.module]) != "") {
			return false
		}
		required = releaseRequiredProof(required, key, claims, graph)
		for _, req := range required {
			if !releaseRequirementMet(req, claims, graph) {
				return false
			}
		}
	}
	return keys > 0
}

// codeNotPresentEntryForms lists the complete code_not_present forms that
// close one entry, in the existing basis priority order.
func codeNotPresentEntryForms(requirements map[releaseKey][]Claim, entry int, claims []Claim, adv *Advisory, graph *ModuleGraph) []entryForm {
	var forms []entryForm
	absenceAny, absenceDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckAbsence && broadClaimScope(c.Scope) &&
			importable(normalizeSubject(c.Subject)) && entryDenotesPath(adv, entry, c)
	})
	moduleGoneAny, moduleGoneDec := entryVersionAbsent(claims, entry, adv, graph)
	symbolGoneAny, symbolGoneDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckSymbolAbsent && broadClaimScope(c.Scope) && entryNamesSymbol(adv, entry, c)
	})
	fixedAny, fixedDec := fixedCodeFormForEntry(claims, entry, adv, graph)
	releaseAny := releaseFormForEntry(requirements, entry, claims, graph)
	releaseDec := false
	if releaseAny {
		releaseDec = entryReleaseFormDecisive(requirements, entry, claims, adv, graph)
	}
	switch {
	case fixedAny:
		forms = append(forms, entryForm{name: "fixed_code_present", decisive: fixedDec})
	case releaseAny:
		forms = append(forms, entryForm{name: "module_version:not_affected", decisive: releaseDec})
	case absenceAny && moduleGoneAny:
		forms = append(forms, entryForm{name: "lexical:import_absence_all_go", decisive: absenceDec && moduleGoneDec})
	case absenceAny && symbolGoneAny:
		forms = append(forms, entryForm{name: "lexical:import_absence+symbol_absence", decisive: absenceDec && symbolGoneDec})
	}
	return forms
}

// entryReleaseFormDecisive reports whether every requirement of the entry's
// release proof is supplied by a decisive verified claim.
func entryReleaseFormDecisive(requirements map[releaseKey][]Claim, entry int, claims []Claim, adv *Advisory, graph *ModuleGraph) bool {
	requiredAny := false
	for _, key := range sortedReleaseKeys(requirements) {
		if key.entry != entry {
			continue
		}
		required := releaseRequiredProof(requirements[key], key, claims, graph)
		for _, req := range required {
			requiredAny = true
			found := false
			for _, c := range claims {
				if !isDecisive(c) || c.Status != StatusVerified {
					continue
				}
				if !releaseRequirementMet(req, []Claim{c}, graph) {
					continue
				}
				found = true
				break
			}
			if !found {
				return false
			}
		}
	}
	return requiredAny
}

// codeNotReachableEntryForms lists the complete code_not_reachable forms that
// close one entry: a complete exact all-Go path absence, an import absence
// plus a first-party symbol absence, a whole-closure not-live plus first-party
// symbol absence, or a verified graph negative covering the entry.
func codeNotReachableEntryForms(entry int, claims []Claim, adv *Advisory, graph *ModuleGraph) []entryForm {
	var forms []entryForm
	graphAny, graphDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckGovulncheckUnreachable
	})
	if graphAny {
		forms = append(forms, entryForm{name: "govulncheck_unreachable", decisive: graphDec})
	}
	if graph != nil {
		paths := entryReachPaths(adv, entry)
		complete := len(paths) > 0
		importablePaths := 0
		for _, path := range paths {
			if !importable(path) {
				complete = false
				break
			}
			importablePaths++
			covered, _ := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
				return c.Check == CheckAbsence && c.Scope == ScopeAllGo &&
					normalizeSubject(c.Subject) == path
			})
			if !covered {
				complete = false
				break
			}
		}
		if complete && importablePaths > 0 {
			_, decisive := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
				return c.Check == CheckAbsence && c.Scope == ScopeAllGo && isEntryImportablePath(c.Subject, adv, entry)
			})
			forms = append(forms, entryForm{name: "lexical:import_absence_all_go", decisive: decisive})
		}
	}
	importAbsent, importAbsentDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckAbsence && reachableClaimScope(c.Scope) && isImportSubject(c, adv) &&
			entryDenotesPath(adv, entry, c)
	})
	symbolAbsent, symbolAbsentDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return (c.Check == CheckAbsence || c.Check == CheckSymbolAbsent) &&
			c.Scope == ScopeFirstParty && isSymbolSubject(c, adv) &&
			entryNamesSymbol(adv, entry, c)
	})
	notLive, notLiveDec := verifiedEntryPred(claims, entry, adv, graph, func(c Claim) bool {
		return c.Check == CheckSymbolNotLive && c.Scope == ScopeAllGo && isSymbolSubject(c, adv) &&
			entryNamesSymbol(adv, entry, c)
	})
	if importAbsent && symbolAbsent {
		forms = append(forms, entryForm{name: "lexical:import_absence+symbol_absence", decisive: importAbsentDec && symbolAbsentDec})
	}
	if notLive && symbolAbsent {
		forms = append(forms, entryForm{name: "lexical:symbol_not_live+symbol_absence", decisive: notLiveDec && symbolAbsentDec})
	}
	return forms
}

// entryReachPaths is the path set form (a) must cover for one entry: every
// package and import path the entry names, excluding the stdlib pseudo-module
// (a search for "stdlib" is not code evidence).
func entryReachPaths(adv *Advisory, entry int) []string {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return nil
	}
	var paths []string
	for _, key := range entryKeys(p) {
		if key == stdlibPackage {
			continue
		}
		paths = append(paths, key)
	}
	return paths
}

// isEntryImportablePath reports whether subject is one of the entry's
// importable package or import paths.
func isEntryImportablePath(subject string, adv *Advisory, entry int) bool {
	subject = normalizeSubject(subject)
	if subject == "" || subject == stdlibPackage || !importable(subject) {
		return false
	}
	for _, key := range entryReachPaths(adv, entry) {
		if key == subject {
			return true
		}
	}
	return false
}

// codeNotPresentClosures partitions the advisory entries into those closed by
// a complete code_not_present form of their own claims and those still open.
func codeNotPresentClosures(claims []Claim, adv *Advisory, graph *ModuleGraph, requirements map[releaseKey][]Claim) (closed, open []int, forms map[int]entryForm) {
	forms = map[int]entryForm{}
	for entry := range advisoryEntries(adv) {
		entryForms := codeNotPresentEntryForms(requirements, entry, claims, adv, graph)
		if len(entryForms) == 0 {
			open = append(open, entry)
			continue
		}
		closed = append(closed, entry)
		forms[entry] = entryForms[0]
	}
	return closed, open, forms
}

// codeNotReachableClosures partitions the advisory entries for
// code_not_reachable.
func codeNotReachableClosures(claims []Claim, adv *Advisory, graph *ModuleGraph) (closed, open []int, forms map[int]entryForm) {
	forms = map[int]entryForm{}
	for entry := range advisoryEntries(adv) {
		entryForms := codeNotReachableEntryForms(entry, claims, adv, graph)
		if len(entryForms) == 0 {
			open = append(open, entry)
			continue
		}
		closed = append(closed, entry)
		forms[entry] = entryForms[0]
	}
	return closed, open, forms
}

// addEntryFormsBasis adds one basis entry per distinct form. A form is marked
// decisive only when every entry that used it closed through decisive claims;
// mixing a supporting entry into a multi-entry negative records the suffix.
func addEntryFormsBasis(basis *[]string, forms map[int]entryForm, add func(string, bool, bool, ...string), checkoutSuffix string) {
	names := make([]string, 0, len(forms))
	decisive := map[string]bool{}
	seen := map[string]bool{}
	for _, form := range forms {
		if !seen[form.name] {
			seen[form.name] = true
			names = append(names, form.name)
			decisive[form.name] = true
		}
		if !form.decisive {
			decisive[form.name] = false
		}
	}
	sort.Strings(names)
	for _, name := range names {
		suffix := ""
		if name == "lexical:import_absence_all_go" {
			suffix = checkoutSuffix
		}
		add(name, true, decisive[name], suffix)
	}
}

// joinEntryIndices renders distinct entry indices in ascending order for a
// mixed-entry reason; noAdvisoryEntry sorts first and is written as -1.
func joinEntryIndices(set map[int]bool) string {
	entries := make([]int, 0, len(set))
	for entry := range set {
		entries = append(entries, entry)
	}
	sort.Ints(entries)
	parts := make([]string, len(entries))
	for i, entry := range entries {
		parts[i] = fmt.Sprintf("%d", entry)
	}
	return strings.Join(parts, ", ")
}

// codeNotPresentMissingReason is the established diagnostic when no entry
// closes through a complete code_not_present form.
func codeNotPresentMissingReason() string {
	return "code_not_present requires an absence of an advisory import path or package path over all_go, vendor or repo together with an absent module or symbol, or a fixed_code_present plus a module_version for that same module, or a not_affected module_version plus first-party absence of every listed symbol (or every advisory import path when no symbols are listed) and, for a vendored snapshot, a release_code_matches for that same module"
}

// codeNotReachableMissingReason is the established diagnostic when no entry
// closes through a complete code_not_reachable form.
func codeNotReachableMissingReason(allGoAttempted bool, graph *ModuleGraph, packagePaths, allGoMissing []string) string {
	switch {
	case allGoAttempted && graph == nil:
		return "code_not_reachable through import absence needs a measured module graph"
	case allGoAttempted && len(packagePaths) > 0:
		return fmt.Sprintf(
			"code_not_reachable through import absence needs every advisory import path absent from all_go; present: %s",
			strings.Join(allGoMissing, ", "))
	default:
		return "code_not_reachable needs one of four forms: every advisory import path absent from all_go (on an unvendored checkout the scan covers only the checkout); an import path absent from first_party or all_go plus a symbol absent from first_party; symbol_not_live over all_go plus a symbol absent from first_party; or a govulncheck_unreachable finding"
	}
}

// partialEntryReason names the first closed and the first open entry in
// advisory order. It is the only reason a partially closed negative emits.
func partialEntryReason(category Category, adv *Advisory, closed, open int) string {
	closedPkg, _ := advisoryEntryAt(adv, closed)
	openPkg, _ := advisoryEntryAt(adv, open)
	return fmt.Sprintf("%s closes entry %d (%s) but not entry %d (%s)",
		category, closed, entryPackageLabel(closedPkg), open, entryPackageLabel(openPkg))
}
