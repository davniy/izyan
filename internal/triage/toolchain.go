package triage

import (
	"fmt"
	"go/version"
	"os"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"
)

const (
	toolchainStatusMeasured = "measured"
	toolchainStatusMinimum  = "minimum"
	toolchainStatusUnknown  = "unknown"

	// toolchainMinimumLimitation is the exact limitation line of a snapshot
	// whose go.mod records only the language minimum: the build toolchain is
	// not pinned, so the installed release is a lower bound rather than a
	// measured version.
	toolchainMinimumLimitation = "the go directive is a lower bound; the build toolchain is not pinned in the snapshot"
	// toolchainUnknownLimitation is the exact limitation line when neither
	// directive yields a usable Go release.
	toolchainUnknownLimitation = "no usable Go toolchain version is recorded in go.mod"
)

// toolchainFact is the measured Go version fact of one snapshot: the go
// directive (a language minimum), the toolchain directive when present, and
// what the pair can prove.
type toolchainFact struct {
	minimum    string
	directive  string
	status     string
	limitation string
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

// newToolchainFact classifies the two directives. A valid toolchain directive
// is a concrete pin and measured; otherwise a valid go directive is the
// language minimum; anything else is unknown.
func newToolchainFact(minimum, directive string) toolchainFact {
	fact := toolchainFact{
		minimum:    "none",
		directive:  "none",
		status:     toolchainStatusUnknown,
		limitation: toolchainUnknownLimitation,
	}
	minimum = strings.TrimSpace(minimum)
	directive = strings.TrimSpace(directive)
	if minimum != "" {
		fact.minimum = minimum
	}
	if directive != "" {
		fact.directive = directive
	}
	switch {
	case validGoRelease(directive):
		fact.status = toolchainStatusMeasured
		fact.limitation = ""
	case validGoLanguage(minimum):
		fact.status = toolchainStatusMinimum
		fact.limitation = toolchainMinimumLimitation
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

// toolchainFactText is the canonical observation text: one header line and,
// for a minimum or unknown measurement, exactly one limitation line.
func toolchainFactText(fact toolchainFact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "toolchain minimum=%s toolchain=%s status=%s",
		fact.minimum, fact.directive, fact.status)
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
	directive = strings.TrimSpace(directive)
	if directive == "" {
		return false
	}
	if !strings.HasPrefix(directive, "go") {
		directive = "go" + directive
	}
	return version.IsValid(directive)
}

// validGoRelease reports whether a toolchain directive is a concrete Go
// release, which is the only pin that can be measured. Keywords such as
// "default" are directives but not versions.
func validGoRelease(directive string) bool {
	directive = strings.TrimSpace(directive)
	if !strings.HasPrefix(directive, "go") {
		return false
	}
	if !version.IsValid(directive) {
		return false
	}
	return normalizeGoRelease(directive) != ""
}

var goReleasePattern = regexp.MustCompile(
	`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?(?:(rc|beta)([0-9]+))?$`)

// normalizeGoRelease turns a Go release spelling into module semver:
// go1.26.6 -> v1.26.6, go1.27rc3 -> v1.27.0-rc.3. A malformed or non-version
// pin yields the empty string rather than an invented version.
func normalizeGoRelease(release string) string {
	raw := strings.TrimSpace(release)
	raw = strings.TrimPrefix(raw, "go")
	if raw == "" {
		return ""
	}
	if semver.IsValid(raw) {
		return semver.Canonical(raw)
	}
	m := goReleasePattern.FindStringSubmatch(raw)
	if m == nil {
		candidate := "v" + raw
		if semver.IsValid(candidate) {
			return semver.Canonical(candidate)
		}
		return ""
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	out := "v" + m[1] + "." + m[2] + "." + patch
	if m[4] != "" {
		out += "-" + m[4] + "." + m[5]
	}
	if !semver.IsValid(out) {
		return ""
	}
	return semver.Canonical(out)
}

// stdlibVersionStatus classifies the measured Go toolchain against one stdlib
// entry. A concrete pin is compared with the entry's intervals and listed
// versions. A language minimum can only prove not_affected: it must be at or
// above every fixed upper bound, with no open interval, and no listed affected
// version at or above it. Anything weaker is unknown, never affected.
func stdlibVersionStatus(p AffectedPackage, fact toolchainFact) VersionStatus {
	switch fact.status {
	case toolchainStatusMeasured:
		release := normalizeGoRelease(fact.directive)
		if release == "" {
			return VersionUnknown
		}
		return classifyPackageVersion(p, release)
	case toolchainStatusMinimum:
		if minimumClearsFixes(p, fact.minimum) {
			return VersionNotAffected
		}
		return VersionUnknown
	default:
		return VersionUnknown
	}
}

// minimumClearsFixes proves that every version at or above the go directive's
// language minimum is outside the entry's affected set. It requires a
// nonempty set of usable fixed bounds, a minimum at or above every one of
// them, and no listed affected version at or above the minimum.
func minimumClearsFixes(p AffectedPackage, minimum string) bool {
	min := normalizeGoRelease(minimum)
	if min == "" {
		return false
	}
	fixes := 0
	for _, interval := range p.Intervals {
		switch {
		case strings.TrimSpace(interval.Fixed) != "":
			fv := normalizeModuleVersion(interval.Fixed)
			if fv == "" {
				return false
			}
			// Fixed is exclusive: the minimum may equal it.
			if semver.Compare(min, fv) < 0 {
				return false
			}
			fixes++
		case strings.TrimSpace(interval.LastAffected) != "":
			lv := normalizeModuleVersion(interval.LastAffected)
			if lv == "" {
				return false
			}
			// LastAffected is inclusive: the minimum must be above it.
			if semver.Compare(min, lv) <= 0 {
				return false
			}
			fixes++
		default:
			// An open interval has no upper bound; the minimum cannot clear it.
			return false
		}
	}
	if fixes == 0 {
		return false
	}
	for _, listed := range p.Versions {
		lv := normalizeModuleVersion(listed)
		if lv == "" {
			// An unclassifiable listed version could be at or above the
			// minimum; the proof stays open.
			return false
		}
		if semver.Compare(lv, min) >= 0 {
			return false
		}
	}
	return true
}

// stdlibVersionNote is the reason suffix of a verified stdlib version claim,
// parallel to moduleVersionSuffix but naming the measured toolchain fact.
func stdlibVersionNote(fact toolchainFact, status VersionStatus) string {
	return fmt.Sprintf("toolchain=%s minimum=%s version_status=%s",
		fact.directive, fact.minimum, status)
}
