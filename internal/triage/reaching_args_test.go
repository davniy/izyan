package triage

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// reachingArgsConfigSource declares a first-party configuration package: the
// Settings.TLS and Settings.Addr fields carry config tags, Settings.Plain does
// not, and two different receivers declare the same method name.
const reachingArgsConfigSource = "package config\n\n" +
	"type TLSConfig struct {\n" +
	"\tProtocol   string `yaml:\"protocol\"`\n" +
	"\tMinVersion string\n" +
	"}\n\n" +
	"func (t *TLSConfig) Clone() *TLSConfig { return t }\n\n" +
	"type Other struct{}\n\n" +
	"func (o *Other) Clone() *Other { return o }\n\n" +
	"type NestedConfig struct {\n" +
	"\tProtocol string `yaml:\"protocol\"`\n" +
	"}\n\n" +
	"type Settings struct {\n" +
	"\tTLS    *TLSConfig `mapstructure:\"tls\"`\n" +
	"\tAddr   string     `mapstructure:\"addr\"`\n" +
	"\tPlain  string\n" +
	"\tNested NestedConfig\n" +
	"}\n"

// reachingArgsBuildSource declares the builders of reaching-call arguments: a
// leaf function without a call in its body, a chain that calls a second
// builder and a collected default.
const reachingArgsBuildSource = `package tlsbuild

import "example.com/product/config"

func Default() *config.TLSConfig {
	return &config.TLSConfig{MinVersion: "1.2"}
}

func Leaf() *config.TLSConfig {
	return &config.TLSConfig{MinVersion: "1.3"}
}

func Chain() *config.TLSConfig {
	return ChainLeaf()
}

func ChainLeaf() *config.TLSConfig {
	return &config.TLSConfig{MinVersion: "1.4"}
}

func Outer() *config.TLSConfig {
	return Leaf()
}

func Defaults() []*config.TLSConfig {
	return []*config.TLSConfig{{MinVersion: "1.2"}}
}
`

// reachingArgsMainSource exercises every origin shape in one reaching
// function and the assignment/range/branch cases in separate roots.
const reachingArgsMainSource = `package product

import (
	"example.com/product/config"
	alias "example.com/product/pkg/tlsbuild"
	vuln "example.com/vulnlib"
)

func notify(*config.TLSConfig) {}

func Serve(cfg *config.Settings, raw string, arr []*config.TLSConfig, other *config.Other) {
	vuln.Run("literal")
	vuln.Run(raw)
	vuln.Run(cfg.TLS)
	vuln.Run(cfg.Addr)
	vuln.Run(cfg.Plain)
	vuln.Run(alias.Default())
	vuln.Run(alias.Leaf())
	vuln.Run(cfg.TLS.Clone())
	vuln.Run(other.Clone())
	vuln.Run(arr[0])
	vuln.Run(alias.Chain())
	vuln.Run(alias.Default())
	vuln.Run(42)
	vuln.Run(&config.TLSConfig{MinVersion: "1.0"})
	vuln.Run(cfg.TLS.MinVersion)
	vuln.Run(alias.Default()); vuln.Run(cfg.TLS)
	notify(alias.Chain()); vuln.Run(alias.Outer())
}

func Assigned() {
	var x = alias.Default()
	y := x
	x = alias.Leaf()
	vuln.Run(y)
	vuln.Run(x)
}

func Parallel() {
	a, b := alias.Default(), alias.Leaf()
	vuln.Run(a)
	vuln.Run(b)
}

func Ranged() {
	for _, item := range alias.Defaults() {
		vuln.Run(item)
	}
}

func RangedParam(arr []*config.TLSConfig) {
	for _, item := range arr {
		vuln.Run(item)
	}
}

func Shadowed(cfg *config.Settings) {
	v := cfg.TLS
	{
		v := alias.Leaf()
		_ = v
	}
	vuln.Run(v)
}

func Branchy(cfg *config.Settings, flag bool) {
	v := cfg.TLS
	if flag {
		v = alias.Leaf()
	}
	vuln.Run(v)
}

func Mutated(cfg *config.Settings) {
	v := cfg.TLS
	v.MinVersion = "1.0"
	vuln.Run(v)
}

func Escaped(cfg *config.Settings) {
	v := cfg.TLS
	notify(&v)
	vuln.Run(v)
}

func Unresolved(load func() *config.Other) {
	x := load()
	vuln.Run(x.Clone())
}

func SwitchNoDefault(flag int) {
	v := alias.Default()
	switch flag {
	case 1:
		v = alias.Leaf()
	}
	vuln.Run(v)
}

func SwitchWithDefault(flag int) {
	v := alias.Default()
	switch flag {
	case 1:
		v = alias.Leaf()
	default:
		v = alias.Leaf()
	}
	vuln.Run(v)
}

func RangeEmpty(vals []*config.TLSConfig) {
	v := alias.Default()
	for range vals {
		v = alias.Leaf()
	}
	vuln.Run(v)
}

func RangeAssignEmpty() {
	v := alias.Leaf()
	for _, v = range alias.Defaults() {
	}
	vuln.Run(v)
}

func LoopChanged() {
	v := alias.Default()
	for i := 0; i < 2; i++ {
		vuln.Run(v)
		v = alias.Leaf()
	}
}

func LoopStable() {
	v := alias.Default()
	for i := 0; i < 2; i++ {
		_ = i
		vuln.Run(v)
	}
}

func LoopBreak(vals []*config.TLSConfig) {
	v := alias.Default()
	for _, item := range vals {
		v = alias.Leaf()
		if item == nil {
			break
		}
		v = alias.Default()
	}
	vuln.Run(v)
}

func Overwritten(cfg *config.Settings, request string) {
	cfg.Addr = request
	vuln.Run(cfg.Addr)
}

func AliasedField(cfg *config.Settings) {
	local := cfg
	vuln.Run(local.TLS)
}

func GotoValue(cfg *config.Settings) {
	v := cfg.TLS
	goto done
done:
	vuln.Run(v)
}

func Fallthrough(flag int) {
	v := alias.Default()
	switch flag {
	case 1:
		v = alias.Leaf()
		fallthrough
	case 2:
		vuln.Run(v)
	}
}

func FallthroughSame(flag int) {
	v := alias.Default()
	switch flag {
	case 1:
		v = alias.Default()
		fallthrough
	case 2:
		vuln.Run(v)
	}
}

func NestedRange(vals []*config.TLSConfig) {
	v := alias.Default()
	for i := 0; i < 2; i++ {
		for _, v = range vals {
		}
		vuln.Run(v)
	}
}

func Reassigned(cfg *config.Settings, request *config.Settings) {
	cfg = request
	vuln.Run(cfg.TLS)
}

func ReassignedInner(cfg *config.Settings, request *config.Settings) {
	cfg = request
	vuln.Run(cfg.Nested.Protocol)
}

func EarlyBreak(flag int, stop bool) {
	x := alias.Default()
	switch flag {
	case 1:
		if stop {
			break
		}
		x = alias.Leaf()
	default:
		x = alias.Leaf()
	}
	vuln.Run(x)
}

func RangeReassign(cfg *config.Settings, requests []*config.Settings) {
	for _, cfg = range requests {
		vuln.Run(cfg.TLS)
	}
}
`

// reachingArgsRepo writes the vendored snapshot and returns the two source
// files whose line numbers the builder assertions need.
func reachingArgsRepo(t *testing.T) (repo, buildSource string) {
	t.Helper()
	repo = reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "config/config.go", reachingArgsConfigSource)
	writeLeanTriageFile(t, repo, "pkg/tlsbuild/build.go", reachingArgsBuildSource)
	writeLeanTriageFile(t, repo, "main.go", reachingArgsMainSource)
	return repo, reachingArgsBuildSource
}

// reachingSourceLine is the one-based line of the first needle occurrence.
func reachingSourceLine(source, needle string) int {
	index := strings.Index(source, needle)
	if index < 0 {
		return 0
	}
	return strings.Count(source[:index], "\n") + 1
}

// reachingArgsAt returns the traced arguments of the call on one line, in
// argument order. A site may have two calls on the same line.
func reachingArgsAt(t *testing.T, site reachingSite, line int) []reachingArg {
	t.Helper()
	var out []reachingArg
	for _, arg := range site.args {
		if arg.callLine == line {
			out = append(out, arg)
		}
	}
	return out
}

func TestReachingArgumentSources(t *testing.T) {
	repo, buildSource := reachingArgsRepo(t)
	adv := reachingVulnAdvisory()
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	sites, err := reachingSites(context.Background(), env, adv)
	if err != nil {
		t.Fatalf("reachingSites: %v", err)
	}
	byName := reachingSitesByName(t, sites)
	serve, ok := byName["Serve"]
	if !ok {
		t.Fatalf("missing Serve root: %+v", sites)
	}

	t.Run("origins from syntax", func(t *testing.T) {
		source := reachingArgsMainSource
		cases := []struct {
			name        string
			needle      string
			kind        string
			description string
			config      bool
			builder     string
		}{
			{"basic literal", `vuln.Run("literal")`, reachingArgLiteral, "basic literal", false, ""},
			{"parameter", "vuln.Run(raw)", reachingArgUnknown, "parameter raw", false, ""},
			{"config field", "vuln.Run(cfg.TLS)", reachingArgField, "configuration field cfg.TLS", true, ""},
			{"config string field", "vuln.Run(cfg.Addr)", reachingArgField, "configuration field cfg.Addr", true, ""},
			{"untagged field", "vuln.Run(cfg.Plain)", reachingArgField, "field cfg.Plain", false, ""},
			{"aliased call", "vuln.Run(alias.Default())", reachingArgCall, "first-party call Default", false, "Default"},
			{"leaf builder", "vuln.Run(alias.Leaf())", reachingArgCall, "first-party call Leaf", false, "Leaf"},
			{"method on a config field", "vuln.Run(cfg.TLS.Clone())", reachingArgCall, "first-party call Clone", false, "Clone"},
			{"method on another receiver", "vuln.Run(other.Clone())", reachingArgCall, "first-party call Clone", false, "Clone"},
			{"index is not its value", "vuln.Run(arr[0])", reachingArgUnknown, "index expression", false, ""},
			{"chained builder", "vuln.Run(alias.Chain())", reachingArgCall, "first-party call Chain", false, "Chain"},
			{"integer literal", "vuln.Run(42)", reachingArgLiteral, "basic literal", false, ""},
			{"composite literal", `vuln.Run(&config.TLSConfig{MinVersion: "1.0"})`, reachingArgLiteral, "composite literal", false, ""},
			{"field of a field", "vuln.Run(cfg.TLS.MinVersion)", reachingArgField, "field cfg.TLS.MinVersion", false, ""},
		}
		for _, tc := range cases {
			line := reachingSourceLine(source, tc.needle)
			args := reachingArgsAt(t, serve, line)
			if len(args) != 1 {
				t.Fatalf("%s: args on line %d = %+v, want one", tc.name, line, args)
			}
			arg := args[0]
			if arg.pos != 1 || arg.kind != tc.kind || arg.description != tc.description || arg.config != tc.config {
				t.Fatalf("%s = pos %d kind %q description %q config %v, want kind %q description %q config %v",
					tc.name, arg.pos, arg.kind, arg.description, arg.config, tc.kind, tc.description, tc.config)
			}
			if tc.builder == "" {
				if arg.builder != nil {
					t.Fatalf("%s gained a builder: %+v", tc.name, arg.builder)
				}
				continue
			}
			if arg.builder == nil || arg.builder.name != tc.builder {
				t.Fatalf("%s builder = %+v, want %q", tc.name, arg.builder, tc.builder)
			}
			if tc.builder != "Clone" && !strings.HasSuffix(arg.builder.path, "pkg/tlsbuild/build.go") {
				t.Fatalf("%s builder path = %q, want the aliased builder package", tc.name, arg.builder.path)
			}
		}

		// A same-named method on another receiver resolves to its own
		// declaration, not to the first spelling of Clone.
		tlsCloneLine := reachingSourceLine(reachingArgsConfigSource, "func (t *TLSConfig) Clone")
		otherCloneLine := reachingSourceLine(reachingArgsConfigSource, "func (o *Other) Clone")
		if tlsCloneLine == 0 || otherCloneLine == 0 || tlsCloneLine == otherCloneLine {
			t.Fatalf("fixture Clone lines = %d and %d", tlsCloneLine, otherCloneLine)
		}
		fromField := reachingArgsAt(t, serve, reachingSourceLine(source, "vuln.Run(cfg.TLS.Clone())"))[0]
		fromOther := reachingArgsAt(t, serve, reachingSourceLine(source, "vuln.Run(other.Clone())"))[0]
		if fromField.builder == nil || fromField.builder.declLine != tlsCloneLine {
			t.Fatalf("cfg.TLS.Clone builder = %+v, want the TLSConfig method at %d", fromField.builder, tlsCloneLine)
		}
		if fromOther.builder == nil || fromOther.builder.declLine != otherCloneLine {
			t.Fatalf("other.Clone builder = %+v, want the Other method at %d", fromOther.builder, otherCloneLine)
		}

		// Two reaching calls on one line keep their own arguments.
		line := reachingSourceLine(source, "vuln.Run(alias.Default()); vuln.Run(cfg.TLS)")
		sameLine := reachingArgsAt(t, serve, line)
		if len(sameLine) != 2 || sameLine[0].kind != reachingArgCall || sameLine[1].kind != reachingArgField {
			t.Fatalf("same-line args = %+v, want call then field", sameLine)
		}
		if sameLine[0].callPos >= sameLine[1].callPos {
			t.Fatalf("same-line call positions are not in source order: %+v", sameLine)
		}
		// An unrelated call on the same line never donates its argument.
		line = reachingSourceLine(source, "notify(alias.Chain()); vuln.Run(alias.Outer())")
		outer := reachingArgsAt(t, serve, line)
		if len(outer) != 1 || outer[0].builder == nil || outer[0].builder.name != "Outer" {
			t.Fatalf("unrelated-call line args = %+v, want only the Outer builder", outer)
		}
	})

	t.Run("assignment and control flow", func(t *testing.T) {
		originAt := func(site reachingSite, needle string) reachingArg {
			t.Helper()
			args := reachingArgsAt(t, site, reachingSourceLine(reachingArgsMainSource, needle))
			if len(args) != 1 {
				t.Fatalf("%s: args = %+v, want one", needle, args)
			}
			return args[0]
		}
		firstOrigin := func(site reachingSite) reachingArg {
			t.Helper()
			if len(site.callLines) == 0 {
				t.Fatalf("%s has no reaching call: %+v", site.name, site)
			}
			args := reachingArgsAt(t, site, site.callLines[0])
			if len(args) != 1 {
				t.Fatalf("%s first call args = %+v, want one", site.name, args)
			}
			return args[0]
		}

		assigned := byName["Assigned"]
		if got := originAt(assigned, "vuln.Run(y)").builder; got == nil || got.name != "Default" {
			t.Fatalf("y = %+v, want the builder resolved before the later write", got)
		}
		if got := originAt(assigned, "vuln.Run(x)").builder; got == nil || got.name != "Leaf" {
			t.Fatalf("x = %+v, want the later assignment", got)
		}

		parallel := byName["Parallel"]
		if got := originAt(parallel, "vuln.Run(a)").builder; got == nil || got.name != "Default" {
			t.Fatalf("parallel a = %+v, want Default", got)
		}
		if got := originAt(parallel, "vuln.Run(b)").builder; got == nil || got.name != "Leaf" {
			t.Fatalf("parallel b = %+v, want Leaf", got)
		}

		ranged := firstOrigin(byName["Ranged"])
		if ranged.kind != reachingArgCall || ranged.builder != nil ||
			ranged.description != "element of first-party call Defaults" {
			t.Fatalf("range element = %+v, want the element of the Defaults call without a builder read", ranged)
		}
		if got := firstOrigin(byName["RangedParam"]); got.kind != reachingArgUnknown || got.description != "parameter arr" {
			t.Fatalf("range over a parameter = %+v, want unknown parameter arr", got)
		}

		shadowed := firstOrigin(byName["Shadowed"])
		if shadowed.kind != reachingArgField || shadowed.description != "configuration field cfg.TLS" {
			t.Fatalf("shadowed v = %+v, want the outer configuration field", shadowed)
		}

		branchy := firstOrigin(byName["Branchy"])
		if branchy.kind != reachingArgUnknown || !strings.Contains(branchy.description, "ambiguous") {
			t.Fatalf("branch-written v = %+v, want unknown ambiguous", branchy)
		}

		mutated := firstOrigin(byName["Mutated"])
		if mutated.kind != reachingArgUnknown || !strings.Contains(mutated.description, "mutated") {
			t.Fatalf("mutated v = %+v, want unknown mutated", mutated)
		}

		escaped := firstOrigin(byName["Escaped"])
		if escaped.kind != reachingArgUnknown || !strings.Contains(escaped.description, "escaped") {
			t.Fatalf("escaped v = %+v, want unknown escaped", escaped)
		}

		unresolved := firstOrigin(byName["Unresolved"])
		if unresolved.kind != reachingArgUnknown || !strings.Contains(unresolved.description, "not a proven first-party function") {
			t.Fatalf("unresolved call = %+v, want unknown", unresolved)
		}

		// A switch without a default can execute no case: the post-switch
		// origin is unknown unless every path assigns the same value.
		if got := firstOrigin(byName["SwitchNoDefault"]); got.kind != reachingArgUnknown {
			t.Fatalf("switch without default = %+v, want unknown", got)
		}
		if got := firstOrigin(byName["SwitchWithDefault"]); got.kind != reachingArgCall ||
			got.builder == nil || got.builder.name != "Leaf" {
			t.Fatalf("switch with agreeing default = %+v, want the Leaf builder", got)
		}
		// A range may run zero times: the pre-loop origin survives then, so a
		// body assignment that disagrees makes the post-loop origin unknown.
		if got := firstOrigin(byName["RangeEmpty"]); got.kind != reachingArgUnknown {
			t.Fatalf("range whose body assigns = %+v, want unknown", got)
		}
		if got := firstOrigin(byName["RangeAssignEmpty"]); got.kind != reachingArgUnknown {
			t.Fatalf("range with an assignment target = %+v, want unknown", got)
		}
		// A call inside a loop sees the first entry and the previous
		// iteration: unknown when they disagree, definite when they agree.
		if got := firstOrigin(byName["LoopChanged"]); got.kind != reachingArgUnknown {
			t.Fatalf("loop-changed value = %+v, want unknown", got)
		}
		if got := firstOrigin(byName["LoopStable"]); got.kind != reachingArgCall ||
			got.builder == nil || got.builder.name != "Default" {
			t.Fatalf("loop-stable value = %+v, want the Default builder", got)
		}
		if got := firstOrigin(byName["LoopBreak"]); got.kind != reachingArgUnknown {
			t.Fatalf("loop with early break = %+v, want unknown", got)
		}
		// An overwritten field is not a configuration source any more.
		overwritten := firstOrigin(byName["Overwritten"])
		if overwritten.kind != reachingArgUnknown || !strings.Contains(overwritten.description, "mutated") {
			t.Fatalf("overwritten field = %+v, want unknown after the mutation", overwritten)
		}
		// An alias of a parameter is still a field container; only an
		// invalidated root loses the field source.
		aliased := firstOrigin(byName["AliasedField"])
		if aliased.kind != reachingArgField || !aliased.config ||
			aliased.description != "configuration field local.TLS" {
			t.Fatalf("parameter alias field = %+v, want the configuration field", aliased)
		}
		// goto re-executes a statement with another state; the textual order
		// does not establish a source.
		if got := firstOrigin(byName["GotoValue"]); got.kind != reachingArgUnknown ||
			!strings.Contains(got.description, "goto") {
			t.Fatalf("goto position = %+v, want unknown control flow", got)
		}
		// A case reached by fallthrough sees the previous case's assignment;
		// when the tag path and the fallthrough path disagree it is unknown,
		// and when they agree the origin survives.
		if got := firstOrigin(byName["Fallthrough"]); got.kind != reachingArgUnknown {
			t.Fatalf("fallthrough with disagreeing paths = %+v, want unknown", got)
		}
		if got := firstOrigin(byName["FallthroughSame"]); got.kind != reachingArgCall ||
			got.builder == nil || got.builder.name != "Default" {
			t.Fatalf("fallthrough with agreeing paths = %+v, want the Default builder", got)
		}
		// A nested range in an outer loop probe assigns its targets before
		// merging, so the value cannot look unchanged on the next iteration.
		if got := firstOrigin(byName["NestedRange"]); got.kind != reachingArgUnknown {
			t.Fatalf("nested range target = %+v, want unknown", got)
		}
		// A wholesale root replacement no longer carries a configuration tag,
		// including a tagged field reached through an untagged field.
		reassigned := firstOrigin(byName["Reassigned"])
		if reassigned.kind != reachingArgUnknown || !strings.Contains(reassigned.description, "reassigned") {
			t.Fatalf("reassigned root field = %+v, want unknown reassigned", reassigned)
		}
		reassignedInner := firstOrigin(byName["ReassignedInner"])
		if reassignedInner.kind != reachingArgUnknown || !strings.Contains(reassignedInner.description, "reassigned") {
			t.Fatalf("reassigned nested field = %+v, want unknown reassigned", reassignedInner)
		}
		// A break can exit the case before its textual end; the later call
		// must not take the builder the complete path leaves.
		if got := firstOrigin(byName["EarlyBreak"]); got.kind != reachingArgUnknown {
			t.Fatalf("early break = %+v, want unknown", got)
		}
		// An existing range target is a replacement, not an anchored
		// parameter value.
		rangeReassigned := firstOrigin(byName["RangeReassign"])
		if rangeReassigned.kind != reachingArgUnknown || !strings.Contains(rangeReassigned.description, "reassigned") {
			t.Fatalf("range target replacement = %+v, want unknown reassigned", rangeReassigned)
		}
	})

	t.Run("builder reads and caps", func(t *testing.T) {
		specs := reachingReadSpecs([]reachingSite{serve})
		if len(specs) != 1+preMeasureMaxBuilderReads {
			t.Fatalf("specs = %d, want one root and %d builder reads: %+v", len(specs), preMeasureMaxBuilderReads, specs)
		}
		if specs[0].kind != KindRead || specs[0].args["path"] != "main.go" || specs[0].readMeta == nil {
			t.Fatalf("root spec = %+v, want the Serve read with metadata", specs[0])
		}
		var builtNames []string
		for _, arg := range specs[0].readMeta.args {
			if arg.builder != nil {
				builtNames = append(builtNames, arg.builder.name)
			}
		}
		wantBuilt := []string{"Default", "Leaf", "Clone", "Clone", "Chain", "Default", "Default", "Outer"}
		if !reflect.DeepEqual(builtNames, wantBuilt) {
			t.Fatalf("argument builders = %v, want %v (all origins kept, in call order)", builtNames, wantBuilt)
		}
		var builderNames []string
		for _, spec := range specs[1:] {
			if spec.readMeta == nil || len(spec.readMeta.args) != 1 || spec.readMeta.args[0].builder == nil {
				t.Fatalf("builder spec = %+v, want one built argument", spec)
			}
			arg := spec.readMeta.args[0]
			builder := arg.builder
			builderNames = append(builderNames, builder.name)
			if spec.args["path"] != builder.path {
				t.Fatalf("builder %s read path = %v, want %s", builder.name, spec.args["path"], builder.path)
			}
			start, _ := spec.args["start"].(int)
			end, _ := spec.args["end"].(int)
			if start != builder.declLine || end > builder.declLine+reachingReadMaxLines-1 || end < start {
				t.Fatalf("builder %s read = %d-%d, want %d through min(%d, %d)",
					builder.name, start, end, builder.declLine, builder.endLine, builder.declLine+reachingReadMaxLines-1)
			}
		}
		wantNames := []string{"Default", "Leaf", "Clone", "Clone"}
		if !reflect.DeepEqual(builderNames, wantNames) {
			t.Fatalf("builder reads = %v, want %v (deduplicated by declaration, capped at four)", builderNames, wantNames)
		}
		leafLine := reachingSourceLine(buildSource, "func Leaf()")
		leafStart := -1
		for _, spec := range specs[1:] {
			if builder := spec.readMeta.args[0].builder; builder.name == "Leaf" {
				leafStart, _ = spec.args["start"].(int)
			}
		}
		if leafStart != leafLine {
			t.Fatalf("Leaf read start = %d, want %d", leafStart, leafLine)
		}
		// A builder that calls a second builder does not seed that second
		// declaration: one hop only.
		chainLeaf := reachingSourceLine(buildSource, "func ChainLeaf()")
		for _, spec := range specs[1:] {
			if start, _ := spec.args["start"].(int); spec.args["path"] == "pkg/tlsbuild/build.go" && start == chainLeaf {
				t.Fatalf("ChainLeaf was read as a second hop: %+v", spec)
			}
		}
	})

	t.Run("declaration extents and total budget", func(t *testing.T) {
		long := &reachingDeclRef{path: "x/a.go", name: "Long", declLine: 10, endLine: 200}
		sites := []reachingSite{{
			path: "main.go", declLine: 1, endLine: 40, depth: 0, callLines: []int{5},
			args: []reachingArg{
				{pos: 1, text: "Long()", kind: reachingArgCall, callLine: 5, builder: long},
				{pos: 2, text: "Long()", kind: reachingArgCall, callLine: 5, builder: long},
			},
		}}
		specs := reachingReadSpecs(sites)
		if len(specs) != 2 {
			t.Fatalf("specs = %d, want the root and one deduplicated builder: %+v", len(specs), specs)
		}
		if got, want := specs[1].args["end"], 10+reachingReadMaxLines-1; got != want {
			t.Fatalf("builder read end = %v, want %d (the declaration extent clipped to 80 lines)", got, want)
		}

		builderRef := func(name string, line int) *reachingDeclRef {
			return &reachingDeclRef{path: "build/" + name + ".go", name: name, declLine: line, endLine: line + 2}
		}
		root := func(path string, line int, builders ...*reachingDeclRef) reachingSite {
			site := reachingSite{path: path, declLine: 1, endLine: 20, depth: 0, callLines: []int{line}}
			for i, builder := range builders {
				site.args = append(site.args, reachingArg{pos: i + 1, kind: reachingArgCall, callLine: line, builder: builder})
			}
			return site
		}
		frameOf := func(path string, rootKey string) reachingSite {
			return reachingSite{path: path, declLine: 1, endLine: 5, depth: 1, proven: true, callLines: []int{2}, roots: []string{rootKey}}
		}

		a := root("a.go", 3, builderRef("B1", 5), builderRef("B2", 10), builderRef("B3", 15), builderRef("B4", 20))
		frame := frameOf("frame.go", reachingSiteKey(a))
		specs = reachingReadSpecs([]reachingSite{a, frame})
		if len(specs) != preMeasureMaxReachingReads {
			t.Fatalf("specs = %d, want %d: %+v", len(specs), preMeasureMaxReachingReads, specs)
		}
		var order []string
		for _, spec := range specs {
			path, _ := spec.args["path"].(string)
			order = append(order, path)
		}
		wantOrder := []string{"a.go", "build/B1.go", "build/B2.go", "build/B3.go", "build/B4.go", "frame.go"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("read order = %v, want roots, builders, frames %v", order, wantOrder)
		}

		// Three roots leave no room for the fourth builder or a frame: the
		// six-read total wins over the four-builder cap.
		b := root("b.go", 3, builderRef("B5", 5))
		c := root("c.go", 3, builderRef("B6", 5))
		specs = reachingReadSpecs([]reachingSite{a, b, c, frame})
		if len(specs) != preMeasureMaxReachingReads {
			t.Fatalf("specs = %d, want %d: %+v", len(specs), preMeasureMaxReachingReads, specs)
		}
		order = order[:0]
		for _, spec := range specs {
			path, _ := spec.args["path"].(string)
			order = append(order, path)
		}
		wantOrder = []string{"a.go", "b.go", "c.go", "build/B1.go", "build/B2.go", "build/B3.go"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("read order = %v, want three roots then three builders %v", order, wantOrder)
		}
	})

	t.Run("errors never become argument evidence", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package product\n\nfunc Serve() {}\n")
		meta := &reachingReadMeta{
			callLine: 3,
			args:     []reachingArg{{pos: 1, text: "x", kind: reachingArgLiteral, description: "basic literal"}},
		}
		specs := []preMeasureSpec{
			{kind: KindRead, args: map[string]any{"path": "main.go", "start": 1, "end": 5}, readMeta: meta},
			{kind: KindRead, args: map[string]any{"path": "missing.go", "start": 1, "end": 5}, readMeta: meta},
		}
		results := runPreMeasureSpecs(context.Background(), Env{Repo: repo}, specs)
		if !results[0].done || results[0].obs.Error != "" || results[0].obs.readMeta != meta {
			t.Fatalf("successful read = %+v, want its metadata", results[0])
		}
		if !results[1].done || results[1].obs.Error == "" || results[1].obs.readMeta != nil {
			t.Fatalf("errored read = %+v, want an error and no argument evidence", results[1])
		}
	})
}

// TestPreMeasureReachingReadWindow pins the focused call window: the reader
// clips a long call line around the call's byte span and uses the returned
// window for the byte cap, so the call is citable and visible in the prompt.
func TestPreMeasureReachingReadWindow(t *testing.T) {
	run := func(t *testing.T, src string) (Observation, Env, []Observation) {
		t.Helper()
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "main.go", src)
		adv := reachingVulnAdvisory()
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
		obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		for _, o := range obs {
			if o.Kind != KindRead || o.Args["path"] != "main.go" {
				continue
			}
			return o, env, obs
		}
		t.Fatalf("no main.go read: %+v", obs)
		return Observation{}, env, obs
	}
	roundTrip := func(t *testing.T, env Env, read Observation) Observation {
		t.Helper()
		raw, err := json.Marshal(read)
		if err != nil {
			t.Fatalf("marshal read: %v", err)
		}
		var decoded Observation
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal read: %v", err)
		}
		if decoded.Focus == nil {
			t.Fatalf("the serialized read lost its focus: %s", raw)
		}
		replayed, err := ReplayObservation(context.Background(), env, decoded)
		if err != nil || replayed != read.Result || obsHashText(replayed) != read.Hash {
			t.Fatalf("round-tripped replay = %q, err=%v; want %q", replayed, err, read.Result)
		}
		return decoded
	}

	t.Run("a long line keeps the call", func(t *testing.T) {
		long := strings.Repeat("x", 700)
		src := `package product

import "example.com/vulnlib"

func LongCall() {
	/* ` + long + ` */ vuln.Run("x")
}
`
		read, env, obs := run(t, src)
		if read.Error != "" {
			t.Fatalf("focused read errored: %s", read.Error)
		}
		if !strings.Contains(read.Result, `vuln.Run("x")`) {
			t.Fatalf("the call was clipped out of the read:\n%s", read.Result)
		}
		if !strings.Contains(read.Result, "…") {
			t.Fatalf("the long line was not clipped around the call:\n%s", read.Result)
		}
		replayed, err := ReplayObservation(context.Background(), env, read)
		if err != nil || replayed != read.Result {
			t.Fatalf("focused read replay = %q, err=%v; want %q", replayed, err, read.Result)
		}
		roundTrip(t, env, read)
		g, err := LoadModuleGraph(env.Repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		prompt := BuildUserPrompt(&Config{Case: Case{RepoPath: env.Repo}}, env.Advisory, g, obs)
		if !strings.Contains(prompt, `vuln.Run("x")`) {
			t.Fatalf("the prompt lost the call:\n%s", prompt)
		}
	})

	t.Run("a byte-capped window still measures the call", func(t *testing.T) {
		var src strings.Builder
		src.WriteString("package product\n\nimport \"example.com/vulnlib\"\n\nfunc HugeWindow() {\n")
		for i := 0; i < 30; i++ {
			src.WriteString("\t_ = \"" + strings.Repeat("a", 2000) + "\"\n")
		}
		src.WriteString("\tvuln.Run(\"x\")\n")
		for i := 0; i < 80; i++ {
			src.WriteString("\t_ = \"" + strings.Repeat("b", 2000) + "\"\n")
		}
		src.WriteString("}\n")
		read, env, _ := run(t, src.String())
		if read.Error != "" {
			t.Fatalf("focused read rejected the window: %s", read.Error)
		}
		if !strings.Contains(read.Result, `vuln.Run("x")`) {
			t.Fatalf("the call was lost in the byte-capped window:\n%s", read.Result)
		}
		replayed, err := ReplayObservation(context.Background(), env, read)
		if err != nil || replayed != read.Result {
			t.Fatalf("focused replay = %q, err=%v; want %q", replayed, err, read.Result)
		}
		roundTrip(t, env, read)
	})

	t.Run("a call span that fits is kept whole", func(t *testing.T) {
		long := strings.Repeat("z", 480)
		prefix := strings.Repeat("x", 300)
		src := `package product

import "example.com/vulnlib"

func LongSpan() {
	/* ` + prefix + ` */ vuln.Run("` + long + `")
}
`
		read, env, _ := run(t, src)
		call := `vuln.Run("` + long + `")`
		if len(call) >= readMaxLineBytes {
			t.Fatalf("fixture call span = %d bytes, want < %d", len(call), readMaxLineBytes)
		}
		if !strings.Contains(read.Result, call) {
			t.Fatalf("the fitting call span was cut by leading context:\n%s", read.Result)
		}
		roundTrip(t, env, read)
	})
}
