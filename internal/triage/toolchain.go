package triage

import (
	"fmt"
	"go/version"
	"os"
	"regexp"
	"strings"
)

const (
	toolchainStatusMinimum = "minimum"
	toolchainStatusUnknown = "unknown"

	toolchainStatusEnforced  = "enforced"
	toolchainStatusSuggested = "suggested"
	toolchainStatusTicket    = "ticket"
	toolchainStatusBinary    = "binary"
	toolchainStatusNone      = "none"

	// goVersionSourceBinary, goVersionSourceTicket, goVersionSourceMetadata
	// and goVersionSourceGoMod are the sources of the decision's go_version
	// fact, narrowest first. A distribution binary is a measurement and
	// outranks every declaration; the typed caller value and the bench
	// metadata share one source name because both are supplied outside the
	// snapshot.
	goVersionSourceBinary   = "binary"
	goVersionSourceBuild    = "build"
	goVersionSourceTicket   = "ticket"
	goVersionSourceMetadata = "metadata"
	goVersionSourceGoMod    = "go.mod"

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
	// toolchainTicketBelowMinimumLimitation is the exact limitation line when
	// the ticket states a release below the go directive's enforced language
	// minimum: no product can have been built by such a toolchain, so the
	// ticket value is not a fact.
	toolchainTicketBelowMinimumLimitation = "the ticket states go%s, below the go directive minimum %s"
)

// toolchainFact is the measured Go version fact of one snapshot: the go
// directive (the enforced language minimum), the toolchain directive when
// present (a suggestion), the release the ticket or the caller states
// verbatim, and what that evidence can prove.
type toolchainFact struct {
	minimum   string
	directive string
	// ticket is the normalized exact release (1.N.P) admitted from the typed
	// caller value, from the ticket text, or from a measured distribution
	// binary. It is the measured product release and outranks both
	// directives; empty when no single release was stated or when the stated
	// release is below the enforced language minimum.
	ticket string
	// binary marks a release measured from the distribution's Go binary.
	// The release is exact like a ticket fact, but the status names the
	// measurement instead of the declaration.
	binary bool
	build  bool
	// ticketRejected marks a stated release below the enforced language
	// minimum: the limitation names the inconsistency and the directives stay
	// the only version evidence.
	ticketRejected  bool
	status          string
	toolchainStatus string
	limitation      string
}

// measureToolchain reads the root go.mod's current bytes and measures the go
// and toolchain directives together with the ticket-stated release. It never
// trusts a cached ModuleGraph and never invokes a toolchain or the host go
// command.
func measureToolchain(repo, ticket string) toolchainFact {
	return measureToolchainSource(repo, ticket, "")
}

// measureToolchainSource measures the go.mod directives with the exact
// release and its source. The binary source makes the fact report the
// distribution measurement instead of a declared ticket release.
func measureToolchainSource(repo, release, source string) toolchainFact {
	fact := toolchainFactFromGraph(nil, release, source)
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return fact
	}
	_, full, err := snapshotPath(repo, "go.mod")
	if err != nil {
		return fact
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return fact
	}
	graph, err := parseGoModFile(b)
	if err != nil {
		return fact
	}
	return toolchainFactFromGraph(graph, release, source)
}

// toolchainFactFromGraph builds the same fact from a module graph loaded for
// this run. Policy decisions that cannot read the snapshot use it; the
// synthesized claims re-measure through measureToolchainSource, so a stale
// graph field can never verify a claim by itself.
func toolchainFactFromGraph(graph *ModuleGraph, release, source string) toolchainFact {
	minimum, directive := "", ""
	if graph != nil {
		minimum, directive = graph.GoVersion, graph.Toolchain
	}
	if source == goVersionSourceBinary {
		return newBinaryToolchainFact(minimum, release)
	}
	fact := newToolchainFact(minimum, directive, release)
	fact.build = source == goVersionSourceBuild && fact.ticket != ""
	return fact
}

// envToolchainFact is the fact every runtime measurement of the snapshot
// reads: the go.mod directives plus the admitted release and source, with the
// distribution scan's limitation line appended when one exists.
func envToolchainFact(env Env) toolchainFact {
	fact := measureToolchainSource(env.Repo, env.GoVersion, env.GoVersionSource)
	if limitation := strings.TrimSpace(env.ToolchainLimitation); limitation != "" {
		if fact.limitation == "" {
			fact.limitation = limitation
		} else {
			fact.limitation += "; " + limitation
		}
	}
	return fact
}

// newToolchainFact classifies the two directives and the ticket release. The
// go directive is the enforced language minimum; a valid toolchain directive
// is only a suggestion. A snapshot with no usable go directive has no enforced
// minimum, whatever the toolchain line says. A valid ticket release is the
// measured release of the product and carries no limitation, except when it is
// below the go directive's language minimum: such a toolchain cannot have
// built the product, so the ticket value is ignored and the inconsistency is
// named.
func newToolchainFact(minimum, directive, ticket string) toolchainFact {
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
	release := normalizeGoRelease(ticket)
	if release == "" {
		return fact
	}
	if language && version.Compare("go"+release, goLanguageVersion(minimum)) < 0 {
		fact.ticketRejected = true
		fact.limitation = fmt.Sprintf(toolchainTicketBelowMinimumLimitation, release, fact.minimum)
		return fact
	}
	fact.ticket = release
	fact.toolchainStatus = toolchainStatusTicket
	fact.limitation = ""
	return fact
}

// newBinaryToolchainFact builds the fact a measured distribution binary
// supplies. The release is exact like a ticket release, but the status names
// the measurement and the header has no directive field. A release below the
// go directive's minimum cannot have built the product and yields no binary
// fact; the resolver excludes it before this constructor runs.
func newBinaryToolchainFact(minimum, release string) toolchainFact {
	fact := newToolchainFact(minimum, "", release)
	if fact.ticket == "" {
		return fact
	}
	fact.binary = true
	fact.toolchainStatus = toolchainStatusBinary
	fact.limitation = ""
	return fact
}

// executeToolchain renders the canonical toolchain measurement. The tool takes
// no arguments: any argument could turn a snapshot fact into a model-chosen
// claim.
func executeToolchain(env Env, args map[string]any) (string, error) {
	if len(args) != 0 {
		return "", fmt.Errorf("toolchain: no arguments are accepted")
	}
	return toolchainFactText(envToolchainFact(env)), nil
}

// toolchainFactText is the canonical observation text: one header line with
// the directives, the status and the enforced/suggested/ticket classification,
// then at most one limitation line when the measurement is not an exact build
// fact. A binary-sourced fact names the measurement; a ticket-sourced fact
// names the literal ticket. Both replace the directive field with their
// source and name the measured release as go=<1.N.P>.
func toolchainFactText(fact toolchainFact) string {
	var b strings.Builder
	switch {
	case fact.binary:
		fmt.Fprintf(&b, "toolchain minimum=%s toolchain=binary go=%s status=%s toolchain_status=%s",
			fact.minimum, fact.ticket, fact.status, fact.toolchainStatus)
	case fact.build:
		fmt.Fprintf(&b, "toolchain minimum=%s toolchain=build go=%s status=%s toolchain_status=%s",
			fact.minimum, fact.ticket, fact.status, fact.toolchainStatus)
	case fact.ticket != "":
		fmt.Fprintf(&b, "toolchain minimum=%s toolchain=ticket go=%s status=%s toolchain_status=%s",
			fact.minimum, fact.ticket, fact.status, fact.toolchainStatus)
	default:
		fmt.Fprintf(&b, "toolchain minimum=%s toolchain=%s status=%s toolchain_status=%s",
			fact.minimum, fact.directive, fact.status, fact.toolchainStatus)
	}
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

// stableGoReleaseRE matches the bare 1.N.P spelling of a Go release.
var stableGoReleaseRE = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// ticketGoReleaseRE matches the spellings a ticket uses to state a Go release:
// go1.N.P, go v1.N.P, Go 1.N.P, golang 1.N.P and go_version: 1.N.P (also
// quoted and case-insensitive). The trailing suffix is captured so a
// pre-release or a fourth component is rejected instead of being truncated.
var ticketGoReleaseRE = regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z_/.])(?:go_version["']?[ \t]*:[ \t]*["']?[ \t]*|golang[ \t]+v?|go[ \t]*v?)(\d+\.\d+\.\d+(?:[.-][0-9A-Za-z]+)*)\b`)

// normalizeGoRelease returns a concrete Go release as the bare spelling,
// accepting the go and v prefixes a caller may use. A language version (1.25)
// or any other non-release spelling is "". The typed source may name a
// pre-release; ticketGoVersion separately admits only stable 1.N.P tokens.
func normalizeGoRelease(value string) string {
	s := strings.TrimSpace(value)
	if len(s) >= 2 && strings.EqualFold(s[:2], "go") {
		s = strings.TrimSpace(s[2:])
	}
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if !validGoRelease("go" + s) {
		return ""
	}
	return s
}

// ticketGoVersion returns the single Go release the raw ticket states
// verbatim, normalized as 1.N.P. Every matching spelling is collected; no
// release or more than one distinct release is not a fact. A range marker or
// a planned/expected qualifier before or after the token is not a release and
// supplies nothing. The text is never interpreted beyond these literal
// patterns: no image name, CI file or scanner output is read.
func ticketGoVersion(text string) string {
	release := ""
	for _, match := range ticketGoReleaseRE.FindAllStringSubmatchIndex(text, -1) {
		raw := text[match[2]:match[3]]
		// The ticket is prose: only a literal stable 1.N.P token becomes a
		// fact, never a pre-release or a longer dotted token.
		if !stableGoReleaseRE.MatchString(raw) {
			continue
		}
		candidate := normalizeGoRelease(raw)
		if candidate == "" || ticketReleaseQualifierFollows(text, match[1]) || goReleaseRangePrecedes(text, match[0]) {
			continue
		}
		if release != "" && release != candidate {
			return ""
		}
		release = candidate
	}
	return release
}

// resolveCaseGoVersion applies the three-source priority: the typed caller
// value wins, then the single release the ticket states, then nothing (the
// go.mod directives remain). The returned source is the decision's
// go_version_source.
func resolveCaseGoVersion(c Case) (release, source string) {
	if release := normalizeGoRelease(c.GoVersion); release != "" {
		return release, goVersionSourceMetadata
	}
	if release := ticketGoVersion(c.Ticket); release != "" {
		return release, goVersionSourceTicket
	}
	return "", ""
}

// goReleaseRangePrecedes reports whether an operator immediately before the
// stated release turns it into a bound (">= go1.24.2", "~go1.24.2").
func goReleaseRangePrecedes(text string, start int) bool {
	before := strings.TrimRight(text[:start], " \t\r\n")
	if before == "" {
		return false
	}
	if strings.HasSuffix(before, ">=") || strings.HasSuffix(before, "<=") ||
		strings.HasSuffix(before, "≥") || strings.HasSuffix(before, "≤") {
		return true
	}
	switch before[len(before)-1] {
	case '>', '<', '~':
		return true
	}
	return false
}

// ticketReleaseQualifierFollows reports whether a stated release is
// immediately qualified as planned/expected or as a range bound. It reads the
// rest of the same quoted value when the token is inside quotes, and in every
// case the next 12 characters before a newline.
func ticketReleaseQualifierFollows(text string, end int) bool {
	tail := text[end:]
	windows := make([]string, 0, 2)
	if quote := openQuote(text, end); quote != 0 {
		if i := strings.IndexByte(tail, quote); i >= 0 {
			windows = append(windows, tail[:i])
		}
	}
	short := tail
	if i := strings.IndexByte(short, '\n'); i >= 0 {
		short = short[:i]
	}
	if len(short) > 12 {
		short = short[:12]
	}
	windows = append(windows, short)
	for _, window := range windows {
		s := strings.ToLower(strings.TrimSpace(window))
		s = strings.TrimLeft(s, `,;:)"' `)
		for _, prefix := range []string{
			"(planned)", "(expected)", "(target)",
			"or later", "and above",
			">=", ">", "~", "+", "min", "at least", "up to", "<", "-rc", "beta",
		} {
			if strings.HasPrefix(s, prefix) {
				return true
			}
		}
	}
	return false
}

// openQuote returns the quote character still open at pos, or 0. It is a
// best-effort scan of the raw ticket text, not a JSON parser.
func openQuote(text string, pos int) byte {
	var quote byte
	for i := 0; i < pos && i < len(text); i++ {
		c := text[i]
		switch {
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote && (i == 0 || text[i-1] != '\\'):
			quote = 0
		}
	}
	return quote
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

// stdlibVersionStatus classifies the measured release against one stdlib
// entry. A ticket-sourced release is exact, so the advisory ranges classify it
// as affected or not_affected. A ticket release below the go directive is
// contradictory and leaves the fact unknown. Without a ticket release, only
// not_affected is provable from the enforced go language minimum: it must be
// at or above every fixed bound under Go's own version ordering, with no open
// interval and no listed affected version at or above it. A toolchain
// directive is not a measurement of the installed toolchain and never makes a
// version fact.
func stdlibVersionStatus(p AffectedPackage, fact toolchainFact) VersionStatus {
	if fact.ticketRejected {
		// The ticket contradicts the enforced language minimum; that makes the
		// snapshot's toolchain fact unknown, not the minimum proof.
		return VersionUnknown
	}
	if fact.ticket != "" {
		return classifyPackageVersion(p, fact.ticket)
	}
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
	if fact.ticketRejected {
		return fact.limitation
	}
	if fact.ticket != "" {
		// An exact ticket release needs no lower-bound limitation: the
		// advisory ranges either classify it or the claim is refuted.
		return ""
	}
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
// measured directives or ticket release and what they can prove. There is no
// measured pin unless the ticket states it.
func stdlibVersionNote(fact toolchainFact, status VersionStatus) string {
	source := "toolchain=" + fact.directive
	switch {
	case fact.binary:
		source = "toolchain=binary go=" + fact.ticket
	case fact.build:
		source = "toolchain=build go=" + fact.ticket
	case fact.ticket != "":
		source = "toolchain=ticket go=" + fact.ticket
	}
	return fmt.Sprintf("%s minimum=%s status=%s toolchain_status=%s version_status=%s",
		source, fact.minimum, fact.status, fact.toolchainStatus, status)
}
