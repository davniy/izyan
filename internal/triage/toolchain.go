package triage

import (
	"fmt"
	"go/version"
	"os"
	"strings"
)

const (
	toolchainStatusMinimum = "minimum"
	toolchainStatusUnknown = "unknown"

	toolchainStatusEnforced  = "enforced"
	toolchainStatusSuggested = "suggested"
	toolchainStatusNone      = "none"

	// toolchainMinimumLimitation is the exact limitation line of a snapshot
	// whose only version evidence is the enforced go language minimum: the
	// build toolchain is not pinned, so the installed release is at least the
	// language minimum and not a measured release.
	toolchainMinimumLimitation = "the go directive is a lower bound; the build toolchain is not pinned in the snapshot"
	// toolchainSuggestionLimitation is the exact limitation line when a
	// toolchain directive is at or above every fix but the enforced go
	// directive is lower: the directive is a suggestion, not a measurement of
	// the toolchain that built the product.
	toolchainSuggestionLimitation = "the toolchain directive is a suggestion; the build toolchain is not measured"
	// toolchainUnknownLimitation is the exact limitation line when neither
	// directive yields a usable Go release.
	toolchainUnknownLimitation = "no usable Go toolchain version is recorded in go.mod"
)

// toolchainFact is the measured Go version fact of one snapshot: the go
// directive (the enforced language minimum), the toolchain directive when
// present (a suggestion), and what the pair can prove.
type toolchainFact struct {
	minimum         string
	directive       string
	status          string
	toolchainStatus string
	limitation      string
}

// measureToolchain reads the root go.mod's current bytes and measures the go
// and toolchain directives. It never trusts a cached ModuleGraph and never
// invokes a toolchain or the host go command.
func measureToolchain(repo string) toolchainFact {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return newToolchainFact("", "")
	}
	_, full, err := snapshotPath(repo, "go.mod")
	if err != nil {
		return newToolchainFact("", "")
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return newToolchainFact("", "")
	}
	graph, err := parseGoModFile(b)
	if err != nil {
		return newToolchainFact("", "")
	}
	return newToolchainFact(graph.GoVersion, graph.Toolchain)
}

// toolchainFactFromGraph builds the same fact from a module graph loaded for
// this run. Policy decisions that cannot read the snapshot use it; the
// synthesized claims re-measure through measureToolchain, so a stale graph
// field can never verify a claim by itself.
func toolchainFactFromGraph(graph *ModuleGraph) toolchainFact {
	if graph == nil {
		return newToolchainFact("", "")
	}
	return newToolchainFact(graph.GoVersion, graph.Toolchain)
}

// newToolchainFact classifies the two directives. The go directive is the
// enforced language minimum; a valid toolchain directive is only a suggestion.
// A snapshot with no usable go directive has no enforced minimum, whatever the
// toolchain line says.
func newToolchainFact(minimum, directive string) toolchainFact {
	fact := toolchainFact{
		minimum:         "none",
		directive:       "none",
		status:          toolchainStatusUnknown,
		toolchainStatus: toolchainStatusNone,
		limitation:      toolchainUnknownLimitation,
	}
	minimum = strings.TrimSpace(minimum)
	directive = strings.TrimSpace(directive)
	if minimum != "" {
		fact.minimum = minimum
	}
	if directive != "" {
		fact.directive = directive
	}
	language := validGoLanguage(minimum)
	suggested := validGoRelease(directive)
	switch {
	case language:
		fact.status = toolchainStatusMinimum
		if suggested {
			fact.toolchainStatus = toolchainStatusSuggested
			fact.limitation = toolchainSuggestionLimitation
		} else {
			fact.toolchainStatus = toolchainStatusEnforced
			fact.limitation = toolchainMinimumLimitation
		}
	case suggested:
		// The only version evidence is a suggestion, not an enforced minimum.
		fact.toolchainStatus = toolchainStatusSuggested
		fact.limitation = toolchainSuggestionLimitation
	}
	return fact
}

// executeToolchain renders the canonical toolchain measurement. The tool takes
// no arguments: any argument could turn a snapshot fact into a model-chosen
// claim.
func executeToolchain(env Env, args map[string]any) (string, error) {
	if len(args) != 0 {
		return "", fmt.Errorf("toolchain: no arguments are accepted")
	}
	return toolchainFactText(measureToolchain(env.Repo)), nil
}

// toolchainFactText is the canonical observation text: one header line with
// the directives, the status and the enforced/suggested classification, then
// exactly one limitation line when the measurement is not an exact build fact.
func toolchainFactText(fact toolchainFact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "toolchain minimum=%s toolchain=%s status=%s toolchain_status=%s",
		fact.minimum, fact.directive, fact.status, fact.toolchainStatus)
	if fact.limitation != "" {
		b.WriteString("\nlimitation ")
		b.WriteString(fact.limitation)
	}
	return b.String()
}

// validGoLanguage reports whether a go directive is a usable Go language
// version. The directive is written without the go prefix ("1.25"), but both
// spellings are accepted because the classifier compares values, not syntax.
func validGoLanguage(directive string) bool {
	return goLanguageVersion(directive) != ""
}

// goLanguageVersion returns the go directive in go/version spelling, or "".
func goLanguageVersion(directive string) string {
	directive = strings.TrimSpace(directive)
	if directive == "" {
		return ""
	}
	if !strings.HasPrefix(directive, "go") {
		directive = "go" + directive
	}
	if !version.IsValid(directive) {
		return ""
	}
	return directive
}

// validGoRelease reports whether a toolchain directive is a concrete Go
// release. It is still only a suggestion: valid syntax does not measure the
// toolchain that built the product. Keywords such as "default" are directives
// but not versions.
func validGoRelease(directive string) bool {
	directive = strings.TrimSpace(directive)
	if !strings.HasPrefix(directive, "go") {
		return false
	}
	if !version.IsValid(directive) {
		return false
	}
	raw := strings.TrimPrefix(directive, "go")
	// A language version such as go1.26 is not a concrete release; a
	// suggested toolchain must name a patch release or a pre-release.
	if strings.Count(raw, ".") >= 2 {
		return true
	}
	for _, label := range []string{"rc", "beta", "alpha"} {
		if strings.Contains(raw, label) {
			return true
		}
	}
	return false
}

// goVersionFromModuleVersion turns an advisory module-semver bound into the
// Go version spelling for go/version ordering: 1.26.6 -> go1.26.6,
// 1.27.0-rc.3 -> go1.27rc3. The empty string means the bound cannot be
// compared under Go's own ordering and the proof stays open.
func goVersionFromModuleVersion(v string) string {
	canonical := normalizeModuleVersion(v)
	if canonical == "" {
		return ""
	}
	raw := strings.TrimPrefix(canonical, "v")
	pre := ""
	if i := strings.IndexByte(raw, '-'); i >= 0 {
		pre = raw[i+1:]
		raw = raw[:i]
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	out := "go" + parts[0] + "." + parts[1] + "." + parts[2]
	if pre != "" {
		preParts := strings.Split(pre, ".")
		if len(preParts) != 2 {
			return ""
		}
		switch preParts[0] {
		case "rc", "beta", "alpha":
			// A Go pre-release omits the patch component: 1.27.0-rc.3 is
			// go1.27rc3, not go1.27.0rc3.
			base := "go" + parts[0] + "." + parts[1]
			if parts[2] != "0" {
				base += "." + parts[2]
			}
			out = base + preParts[0] + preParts[1]
		default:
			return ""
		}
	}
	if !version.IsValid(out) {
		return ""
	}
	return out
}

// stdlibVersionStatus classifies the enforced go language minimum against one
// stdlib entry. Only not_affected is provable: the minimum must be at or above
// every fixed bound under Go's own version ordering, with no open interval and
// no listed affected version at or above it. A toolchain directive is not a
// measurement of the installed toolchain and never makes a version fact.
func stdlibVersionStatus(p AffectedPackage, fact toolchainFact) VersionStatus {
	if fact.status != toolchainStatusMinimum {
		return VersionUnknown
	}
	if minimumClearsFixes(p, fact.minimum) {
		return VersionNotAffected
	}
	return VersionUnknown
}

// minimumClearsFixes proves that every version at or above the go directive's
// language minimum is outside the entry's affected set. It uses go/version
// ordering, so the language version 1.26 sorts below the release 1.26.0 and
// its candidates.
func minimumClearsFixes(p AffectedPackage, minimum string) bool {
	min := goLanguageVersion(minimum)
	if min == "" {
		return false
	}
	upperBounds := 0
	for _, interval := range p.Intervals {
		switch {
		case strings.TrimSpace(interval.Fixed) != "":
			fixed := goVersionFromModuleVersion(interval.Fixed)
			if fixed == "" {
				return false
			}
			// Fixed is exclusive: the minimum may equal it.
			if version.Compare(min, fixed) < 0 {
				return false
			}
			upperBounds++
		case strings.TrimSpace(interval.LastAffected) != "":
			last := goVersionFromModuleVersion(interval.LastAffected)
			if last == "" {
				return false
			}
			// LastAffected is inclusive: the minimum must be above it.
			if version.Compare(min, last) <= 0 {
				return false
			}
			upperBounds++
		default:
			// An open interval has no upper bound; the minimum cannot clear it.
			return false
		}
	}
	if upperBounds == 0 {
		return false
	}
	for _, listed := range p.Versions {
		listedGo := goVersionFromModuleVersion(listed)
		if listedGo == "" {
			// An unclassifiable listed version could be at or above the
			// minimum; the proof stays open.
			return false
		}
		if version.Compare(listedGo, min) >= 0 {
			return false
		}
	}
	return true
}

// stdlibNotAffectedLimitation names why a stdlib not_affected claim is not
// verified. When only a toolchain suggestion clears the fixes, the limitation
// says so; when the enforced minimum itself is lower, the lower-bound
// limitation is the honest one.
func stdlibNotAffectedLimitation(p AffectedPackage, fact toolchainFact) string {
	if fact.status == toolchainStatusMinimum && minimumClearsFixes(p, fact.minimum) {
		return ""
	}
	if validGoRelease(fact.directive) && minimumClearsFixes(p, fact.directive) {
		return toolchainSuggestionLimitation
	}
	if fact.status == toolchainStatusUnknown && !validGoRelease(fact.directive) {
		return toolchainUnknownLimitation
	}
	if fact.status == toolchainStatusMinimum || validGoRelease(fact.directive) {
		return toolchainMinimumLimitation
	}
	return toolchainUnknownLimitation
}

// stdlibVersionNote is the reason suffix of a stdlib version claim, naming the
// measured directives and what they can prove. There is no measured pin.
func stdlibVersionNote(fact toolchainFact, status VersionStatus) string {
	return fmt.Sprintf("toolchain=%s minimum=%s status=%s toolchain_status=%s version_status=%s",
		fact.directive, fact.minimum, fact.status, fact.toolchainStatus, status)
}
