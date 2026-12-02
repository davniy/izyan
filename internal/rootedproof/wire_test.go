package rootedproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

var updateWireFixtures = flag.Bool("update-rooted-wire-fixtures", false, "rewrite canonical rooted wire fixtures")

const testCredential = "AKIAIOSFODNN7EXAMPLE"

type wireFixture struct {
	name   string
	value  any
	decode func([]byte) (any, error)
}

func TestRootedWireCanonical(t *testing.T) {
	fixtures := rootedWireFixtures(t)
	seenRoots := map[string]bool{}
	seenVariants := map[string]map[string]bool{
		"request":     {},
		"attestation": {},
		"census":      {},
		"certificate": {},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.name, func(t *testing.T) {
			want := mustCanonical(t, fixture.value)
			fixturePath := filepath.Join("testdata", fixture.name)
			if *updateWireFixtures {
				if err := os.WriteFile(fixturePath, want, 0o644); err != nil {
					t.Fatalf("write fixture: %v", err)
				}
			}
			got, err := os.ReadFile(fixturePath)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("fixture bytes differ from canonical encoding:\n got %s\nwant %s", got, want)
			}
			decoded, err := fixture.decode(got)
			if err != nil {
				t.Fatalf("decode fixture: %v", err)
			}
			roundTrip, err := EncodeCanonical(decoded)
			if err != nil {
				t.Fatalf("re-encode decoded fixture: %v", err)
			}
			if !bytes.Equal(got, roundTrip) {
				t.Fatalf("decoded fixture does not round-trip byte-for-byte:\n got %s\nwant %s", roundTrip, got)
			}
			for _, canary := range []string{"package ", "func ", "// Copyright", "CapturedSourceSpan", "FileText"} {
				if bytes.Contains(got, []byte(canary)) {
					t.Fatalf("fixture contains forbidden source-bearing canary %q", canary)
				}
			}
			switch value := decoded.(type) {
			case *BuildRequest:
				seenVariants["request"][string(value.Variant)] = true
				seenRoots[string(value.Root.Kind)+":"+value.Root.Entrypoint] = true
			case *BuildAttestation:
				seenVariants["attestation"][string(value.Variant)] = true
			case *CensusRequest:
				seenVariants["census"][string(value.Variant)] = true
			case *CensusCertificate:
				seenVariants["certificate"][string(value.Variant)] = true
			}
		})
	}
	if !seenRoots[string(BuildRootReleaseMain)+":."] {
		t.Fatal("fixtures do not cover the literal release-main root .")
	}
	if !seenRoots[string(BuildRootLibraryAPI)+":./middleware"] {
		t.Fatal("fixtures do not cover the library/API root ./middleware")
	}
	for kind, variants := range seenVariants {
		if !variants[string(VariantOperation)] || !variants[string(VariantLauncher)] {
			t.Fatalf("%s fixtures do not cover both operation and launcher variants: %v", kind, variants)
		}
	}
}

func TestRootedWireClosedSchemas(t *testing.T) {
	fixtures := rootedWireFixtures(t)
	byName := make(map[string]wireFixture, len(fixtures))
	for _, fixture := range fixtures {
		byName[fixture.name] = fixture
	}
	request := byName["build_request_operation.json"]
	requestRaw := mustCanonical(t, request.value)
	launcherRequest := byName["build_request_launcher.json"]
	launcherRequestRaw := mustCanonical(t, launcherRequest.value)
	censusLauncherRequest := byName["census_request_launcher.json"]
	censusLauncherRequestRaw := mustCanonical(t, censusLauncherRequest.value)
	attestation := byName["build_attestation_operation.json"]
	attestationRaw := mustCanonical(t, attestation.value)
	gapAttestation := byName["build_attestation_gap.json"]
	gapRaw := mustCanonical(t, gapAttestation.value)
	certificate := byName["census_certificate_operation.json"]
	certificateRaw := mustCanonical(t, certificate.value)

	tests := []struct {
		name    string
		fixture wireFixture
		raw     []byte
	}{
		{"duplicate top-level key", request, injectDuplicate(requestRaw, `"variant":`, `"schema":"rooted-build-request.v1","variant":`)},
		{"duplicate nested key", request, injectDuplicate(requestRaw, `"run_id":`, `"run_id":"other","run_id":`)},
		{"duplicate case alias", request, injectDuplicate(requestRaw, `"variant":`, `"Schema":"rooted-build-request.v1","variant":`)},
		{"unknown top-level field", request, mutateCanonical(t, requestRaw, func(m map[string]any) { m["extra"] = json.Number("1") })},
		{"unknown nested field", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "observation")["extra"] = true
		})},
		{"trailing object", request, append(append([]byte(nil), requestRaw...), []byte("{}")...)},
		{"trailing whitespace", request, append(append([]byte(nil), requestRaw...), '\n')},
		{"case alias field", request, bytes.Replace(requestRaw, []byte(`"schema"`), []byte(`"Schema"`), 1)},
		{"case alias enum", request, bytes.Replace(requestRaw, []byte(`"variant":"operation"`), []byte(`"variant":"Operation"`), 1)},
		{"float number", attestation, bytes.Replace(attestationRaw, []byte(`"count":2`), []byte(`"count":2.0`), 1)},
		{"negative zero", request, bytes.Replace(requestRaw, []byte(`"attempt":1`), []byte(`"attempt":-0`), 1)},
		{"noncanonical escape", request, bytes.Replace(requestRaw, []byte(`"variant":"operation"`), []byte(`"variant":"operati\u006fn"`), 1)},
		{"invalid UTF-8", request, invalidUTF8(requestRaw)},
		{"unsorted tags", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "build")["tags"] = []any{"z", "a"}
		})},
		{"repeated lookup key", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			inputs := nested(t, m, "inputs")
			keys := array(t, inputs["lookup_keys"])
			inputs["lookup_keys"] = append(keys, keys[0])
		})},
		{"absolute module root", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "root")["module_root"] = "/work/echo"
		})},
		{"traversal entrypoint", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "root")["entrypoint"] = "../middleware"
		})},
		{"Go source-file entrypoint", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "root")["entrypoint"] = "./main.go"
		})},
		{"absolute recipe path", launcherRequest, mutateCanonical(t, launcherRequestRaw, func(m map[string]any) {
			nested(t, nested(t, m, "root"), "recipe")["path"] = "/etc/Dockerfile"
		})},
		{"absolute local replacement", launcherRequest, mutateCanonical(t, launcherRequestRaw, func(m map[string]any) {
			replacements := array(t, nested(t, m, "build")["replacements"])
			object(t, replacements[0])["local_directory"] = "/tmp/dep"
		})},
		{"source argument selection without command digest", censusLauncherRequest, mutateCanonical(t, censusLauncherRequestRaw, func(m map[string]any) {
			nested(t, nested(t, m, "launcher"), "configuration")["mode"] = "SOURCE_ARGUMENT_SELECTION"
		})},
		{"defaults selection with command digest", censusLauncherRequest, mutateCanonical(t, censusLauncherRequestRaw, func(m map[string]any) {
			nested(t, nested(t, m, "launcher"), "configuration")["command_digest"] = testDigest("unexpected-command")
		})},
		{"wrong request variant body", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			m["variant"] = "launcher"
		})},
		{"wrong census request variant body", censusLauncherRequest, mutateCanonical(t, censusLauncherRequestRaw, func(m map[string]any) {
			m["variant"] = "operation"
		})},
		{"wrong attestation statement variant", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			nested(t, m, "statement")["variant"] = "launcher"
		})},
		{"wrong certificate statement variant", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			m["variant"] = "launcher"
		})},
		{"unknown schema", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			m["schema"] = SchemaBuildRequest + "2"
		})},
		{"unknown semantics", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			nested(t, m, "statement")["semantics"] = SelectionSemantics + "2"
		})},
		{"unknown census rules", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			nested(t, m, "proof")["rules"] = CensusRules + "2"
		})},
		{"unknown residual reason", gapAttestation, mutateCanonical(t, gapRaw, func(m map[string]any) {
			residuals := array(t, nested(t, nested(t, m, "statement"), "gap")["residuals"])
			object(t, residuals[0])["reason"] = "other"
		})},
		{"unknown event kind", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			openings := array(t, m["openings"])
			leaves := array(t, object(t, openings[0])["leaves"])
			object(t, leaves[0])["event"].(map[string]any)["kind"] = "other"
		})},
		{"unknown table", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			openings := array(t, m["openings"])
			object(t, openings[0])["table"] = "other"
		})},
		{"unknown proof step kind", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			steps := array(t, nested(t, m, "proof")["steps"])
			object(t, steps[0])["kind"] = "other"
		})},
		{"null required array", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			nested(t, m, "build")["tags"] = nil
		})},
		{"unsorted openings", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			openings := array(t, m["openings"])
			openings[0], openings[1] = openings[1], openings[0]
		})},
		{"wrong table commitment", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			nested(t, nested(t, nested(t, m, "statement"), "complete"), "tables")["selected_modules"].(map[string]any)["table"] = TablePackages
		})},
		{"mod-only with ZIP digest", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			modOnlyModuleRow(t, m)["zip_digest"] = testDigest("unexpected-mod-only-zip")
		})},
		{"mod-only with directory digest", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			modOnlyModuleRow(t, m)["dir_digest"] = testDigest("unexpected-mod-only-dir")
		})},
		{"mod-only without go.mod digest", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			delete(modOnlyModuleRow(t, m), "go_mod_digest")
		})},
		{"mod-only main module", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			modOnlyModuleRow(t, m)["main"] = true
		})},
		{"dependency without ZIP or directory", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			delete(modOnlyModuleRow(t, m), "mod_only")
		})},
		{"gap with openings", gapAttestation, mutateCanonical(t, gapRaw, func(m map[string]any) {
			m["openings"] = array(t, mustObject(t, attestationRaw)["openings"])
		})},
		{"overlay argument", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			build := nested(t, m, "build")
			build["package_argv"] = append(array(t, build["package_argv"]), "-overlay=overlay.json")
		})},
		{"modfile argument", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			build := nested(t, m, "build")
			build["package_argv"] = append(array(t, build["package_argv"]), "-modfile=deps.mod")
		})},
		{"absolute package argument", request, mutateCanonical(t, requestRaw, func(m map[string]any) {
			build := nested(t, m, "build")
			build["package_argv"] = append(array(t, build["package_argv"]), "/private/bin")
		})},
		{"raw launcher credential", censusLauncherRequest, mutateCanonical(t, censusLauncherRequestRaw, func(m map[string]any) {
			config := nested(t, nested(t, m, "launcher"), "configuration")
			config["mode"] = "SOURCE_ARGUMENT_SELECTION"
			config["command"] = []any{"gitleaks", testCredential}
		})},
		{"absolute selected-file opening key", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			for _, item := range array(t, m["openings"]) {
				opening := object(t, item)
				if opening["table"] == "selected_files" {
					opening["key"] = "/private/source.go"
				}
			}
		})},
		{"event bucket membership opening", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			openings := array(t, m["openings"])
			object(t, openings[0])["kind"] = "membership"
		})},
		{"noncontiguous complete event bucket", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			for _, item := range array(t, m["openings"]) {
				opening := object(t, item)
				leaves := array(t, opening["leaves"])
				if opening["table"] == "unit_events" && len(leaves) == 3 {
					leaf := object(t, leaves[2])
					leaf["position"] = 4
					object(t, leaf["event"])["index"] = 4
				}
			}
		})},
		{"build attestation with census event opening", attestation, mutateCanonical(t, attestationRaw, func(m map[string]any) {
			m["openings"] = array(t, mustObject(t, certificateRaw)["openings"])
		})},
		{"census certificate with build row opening", certificate, mutateCanonical(t, certificateRaw, func(m map[string]any) {
			m["openings"] = array(t, mustObject(t, attestationRaw)["openings"])
		})},
		{"noncanonical key order", request, bytes.Replace(requestRaw, []byte(`"schema":"rooted-build-request.v1","variant":"operation"`), []byte(`"variant":"operation","schema":"rooted-build-request.v1"`), 1)},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			if bytes.Equal(test.raw, mustCanonical(t, test.fixture.value)) {
				t.Fatal("mutation did not change the payload")
			}
			if _, err := test.fixture.decode(test.raw); err == nil {
				t.Fatalf("decoder accepted %s", test.name)
			}
		})
	}
}

func TestRootedWireSourceFreeCanaries(t *testing.T) {
	fixtures := rootedWireFixtures(t)
	byName := make(map[string]wireFixture, len(fixtures))
	for _, fixture := range fixtures {
		byName[fixture.name] = fixture
		if bytes.Contains(mustCanonical(t, fixture.value), []byte(testCredential)) {
			t.Fatalf("%s contains the credential canary", fixture.name)
		}
	}

	launcher := byName["census_request_launcher.json"]
	launcherRaw := mustCanonical(t, launcher.value)
	rawCommand := mutateCanonical(t, launcherRaw, func(m map[string]any) {
		config := nested(t, nested(t, m, "launcher"), "configuration")
		config["mode"] = "SOURCE_ARGUMENT_SELECTION"
		config["command"] = []any{"gitleaks", testCredential}
	})
	if _, err := launcher.decode(rawCommand); err == nil {
		t.Fatal("decoder accepted a raw launcher command credential")
	}

	certificate := byName["census_certificate_operation.json"]
	certificateRaw := mustCanonical(t, certificate.value)
	rawString := mutateCanonical(t, certificateRaw, func(m map[string]any) {
		for _, item := range array(t, m["openings"]) {
			opening := object(t, item)
			for _, leafItem := range array(t, opening["leaves"]) {
				event := object(t, object(t, leafItem)["event"])
				if event["kind"] != "root_initializer" {
					continue
				}
				root := object(t, event["root"])
				initialization := array(t, root["initialization"])
				if len(initialization) == 0 {
					continue
				}
				source := object(t, object(t, initialization[0])["source"])
				source["literal"] = map[string]any{
					"kind":   "string",
					"string": testCredential,
				}
			}
		}
	})
	if _, err := certificate.decode(rawString); err == nil {
		t.Fatal("decoder accepted a raw signed string credential")
	}
}

func TestRootedWireIdentityDistinctness(t *testing.T) {
	file := SelectedFileBinding{Path: "p.go", Digest: testDigest("identity-file")}
	baseSite := UnitID{
		Kind:        UnitSite,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        file,
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 10, End: 20}},
		CallKind:    CallKindStatic,
	}
	if err := baseSite.validate(); err == nil {
		t.Fatal("site without site_span was accepted")
	}
	first := baseSite
	first.SiteSpan = &ByteSpan{Start: 30, End: 40}
	second := baseSite
	second.SiteSpan = &ByteSpan{Start: 50, End: 60}
	if first.validate() != nil || second.validate() != nil {
		t.Fatal("valid sites were rejected")
	}
	if unitIDKey(first) == unitIDKey(second) {
		t.Fatal("distinct call sites collapsed to one unit identity")
	}
	function := UnitID{
		Kind:        UnitFunction,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        file,
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 10, End: 20}},
		CallKind:    CallKindNone,
	}
	functionWithSite := function
	functionWithSite.SiteSpan = &ByteSpan{Start: 30, End: 40}
	if function.validate() != nil {
		t.Fatal("valid function unit was rejected")
	}
	if functionWithSite.validate() == nil {
		t.Fatal("function unit with site_span was accepted")
	}
	spanNine := function
	spanNine.Declaration.Span = ByteSpan{Start: 9, End: 10}
	spanTen := function
	spanTen.Declaration.Span = ByteSpan{Start: 10, End: 20}
	if !unitIDLess(spanNine, spanTen) || unitIDKey(spanNine) < unitIDKey(spanTen) {
		t.Fatal("UnitID ordering is not the documented numeric declaration-span tuple")
	}
	siteAtTwo := baseSite
	siteAtTwo.SiteSpan = &ByteSpan{Start: 2, End: 3}
	siteAtTen := baseSite
	siteAtTen.SiteSpan = &ByteSpan{Start: 10, End: 11}
	if !unitIDLess(siteAtTwo, siteAtTen) || unitIDKey(siteAtTwo) < unitIDKey(siteAtTen) {
		t.Fatal("UnitID ordering is not the documented numeric site-span tuple")
	}

	rootFirst := RootIdentity{
		Kind:            RootInitializer,
		Package:         "example.com/p",
		Symbol:          "init",
		File:            file,
		DeclarationSpan: ByteSpan{Start: 10, End: 20},
	}
	rootSecond := rootFirst
	rootSecond.DeclarationSpan = ByteSpan{Start: 30, End: 40}
	if rootFirst.validate() != nil || rootSecond.validate() != nil {
		t.Fatal("valid root identities were rejected")
	}
	if rootIdentityKey(rootFirst) == rootIdentityKey(rootSecond) {
		t.Fatal("distinct initializer declarations collapsed to one root identity")
	}
	rootOtherFile := rootFirst
	rootOtherFile.File = SelectedFileBinding{Path: "other.go", Digest: testDigest("other-identity-file")}
	if rootOtherFile.validate() != nil {
		t.Fatal("root identity with a different selected file was rejected")
	}
	if rootIdentityKey(rootFirst) == rootIdentityKey(rootOtherFile) {
		t.Fatal("same-offset initializers in different files collapsed to one root identity")
	}
	missingSpan := rootFirst
	missingSpan.DeclarationSpan = ByteSpan{}
	if missingSpan.validate() == nil {
		t.Fatal("root identity without declaration_span was accepted")
	}
	missingFile := rootFirst
	missingFile.File = SelectedFileBinding{}
	if missingFile.validate() == nil {
		t.Fatal("root identity without a selected file was accepted")
	}
	methodA := rootFirst
	methodA.Kind = RootAPI
	methodA.Symbol = "M"
	methodA.Receiver = "A"
	methodB := methodA
	methodB.Receiver = "B"
	if rootIdentityKey(methodA) == rootIdentityKey(methodB) {
		t.Fatal("same-named API methods on different receivers collapsed")
	}
}

func TestRootedWireOpeningShapes(t *testing.T) {
	unit := UnitID{
		Kind:        UnitFunction,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        SelectedFileBinding{Path: "p.go", Digest: testDigest("opening-file")},
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 1, End: 2}},
		CallKind:    CallKindNone,
	}
	event := func(index int) *EventRow {
		return &EventRow{
			Index:       index,
			Kind:        EventUnsupportedTransfer,
			Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection},
		}
	}
	eventBucket := func(leaves ...OpeningLeaf) TableOpening {
		if leaves == nil {
			leaves = []OpeningLeaf{}
		}
		return TableOpening{Table: TableUnitEvents, Unit: &unit, Kind: OpeningComplete, Leaves: leaves}
	}
	if err := eventBucket().validate(0); err != nil {
		t.Fatalf("explicit empty event bucket was rejected: %v", err)
	}
	if err := eventBucket(OpeningLeaf{Position: 0, Event: event(0)}).validate(1); err != nil {
		t.Fatalf("one-event complete bucket was rejected: %v", err)
	}
	if err := eventBucket(
		OpeningLeaf{Position: 0, Event: event(0)},
		OpeningLeaf{Position: 1, Event: event(1)},
	).validate(2); err != nil {
		t.Fatalf("two-event complete bucket was rejected: %v", err)
	}
	if err := eventBucket(OpeningLeaf{Position: 1, Event: event(1)}).validate(2); err == nil {
		t.Fatal("complete bucket not starting at index zero was accepted")
	}
	badIndex := eventBucket(
		OpeningLeaf{Position: 0, Event: event(0)},
		OpeningLeaf{Position: 1, Event: event(2)},
	)
	if badIndex.validate(2) == nil {
		t.Fatal("event row index mismatch was accepted")
	}
	membershipEvent := eventBucket(OpeningLeaf{Position: 0, Event: event(0)})
	membershipEvent.Kind = OpeningMembership
	if membershipEvent.validate(1) == nil {
		t.Fatal("membership event opening was accepted")
	}
	statement := CensusFactStatement{Units: []UnitCommitment{{
		Unit:   unit,
		Events: TableCommitment{Table: TableUnitEvents, Count: 0},
	}}}
	if err := validateCensusOpenings([]TableOpening{eventBucket(), eventBucket()}, statement); err == nil {
		t.Fatal("duplicate complete event bucket was accepted")
	}

	packageRow := func(path string) *PackageRow {
		return &PackageRow{ImportPath: path, Owner: "example.com/p", Name: "p"}
	}
	rowOpening := func(kind OpeningKind, leaves ...OpeningLeaf) TableOpening {
		if leaves == nil {
			leaves = []OpeningLeaf{}
		}
		return TableOpening{Table: TablePackages, Key: "example.com/missing", Kind: kind, Leaves: leaves}
	}
	withPaths := func(opening TableOpening, count int, seed string) TableOpening {
		opening.Paths = [][]string{}
		for _, leaf := range opening.Leaves {
			opening.Paths = append(opening.Paths, testMerklePath(count, leaf.Position, seed))
		}
		return opening
	}
	if err := rowOpening(OpeningNonmembership).validate(0); err != nil {
		t.Fatalf("empty nonmembership boundary was rejected: %v", err)
	}
	if err := withPaths(rowOpening(OpeningNonmembership,
		OpeningLeaf{Position: 4, Package: packageRow("example.com/p")},
	), 6, "boundary-one").validate(6); err != nil {
		t.Fatalf("one-leaf nonmembership boundary was rejected: %v", err)
	}
	if err := withPaths(rowOpening(OpeningNonmembership,
		OpeningLeaf{Position: 4, Package: packageRow("example.com/p")},
		OpeningLeaf{Position: 5, Package: packageRow("example.com/q")},
	), 6, "boundary-two").validate(6); err != nil {
		t.Fatalf("two-leaf nonmembership boundary was rejected: %v", err)
	}
	if err := withPaths(rowOpening(OpeningNonmembership,
		OpeningLeaf{Position: 4, Package: packageRow("example.com/p")},
		OpeningLeaf{Position: 5, Package: packageRow("example.com/q")},
		OpeningLeaf{Position: 6, Package: packageRow("example.com/r")},
	), 7, "boundary-three").validate(7); err == nil {
		t.Fatal("three-leaf nonmembership opening was accepted")
	}
	if err := withPaths(rowOpening(OpeningNonmembership,
		OpeningLeaf{Position: 4, Package: packageRow("example.com/p")},
		OpeningLeaf{Position: 6, Package: packageRow("example.com/q")},
	), 7, "boundary-nonadjacent").validate(7); err == nil {
		t.Fatal("nonadjacent nonmembership boundary was accepted")
	}
	rowComplete := rowOpening(OpeningComplete)
	if rowComplete.validate(0) == nil {
		t.Fatal("complete row-table opening was accepted")
	}

	membership := withPaths(rowOpening(OpeningMembership,
		OpeningLeaf{Position: 3, Package: packageRow("example.com/p")},
	), 8, "membership")
	if err := membership.validate(8); err != nil {
		t.Fatalf("membership with authentication path was rejected: %v", err)
	}
	missing := membership
	missing.Paths = nil
	if missing.validate(8) == nil {
		t.Fatal("membership without authentication path was accepted")
	}
	extra := membership
	extra.Paths = append(append([][]string{}, membership.Paths...), testMerklePath(8, 3, "extra"))
	if extra.validate(8) == nil {
		t.Fatal("membership with an extra path was accepted")
	}
	short := membership
	short.Paths = [][]string{membership.Paths[0][:len(membership.Paths[0])-1]}
	if short.validate(8) == nil {
		t.Fatal("membership with a short authentication path was accepted")
	}
	badDigest := membership
	badDigest.Paths = [][]string{append([]string{}, membership.Paths[0]...)}
	badDigest.Paths[0][0] = "not-a-digest"
	if badDigest.validate(8) == nil {
		t.Fatal("membership with a malformed path digest was accepted")
	}
	oneLeaf := withPaths(rowOpening(OpeningMembership,
		OpeningLeaf{Position: 0, Package: packageRow("example.com/p")},
	), 1, "single")
	if err := oneLeaf.validate(1); err != nil {
		t.Fatalf("single-leaf membership path was rejected: %v", err)
	}
	if len(oneLeaf.Paths) != 1 || len(oneLeaf.Paths[0]) != 0 {
		t.Fatal("single-leaf membership did not carry one empty path")
	}

	fullBucket := eventBucket(
		OpeningLeaf{Position: 0, Event: event(0)},
		OpeningLeaf{Position: 1, Event: event(1)},
		OpeningLeaf{Position: 2, Event: event(2)},
	)
	if err := fullBucket.validate(3); err != nil {
		t.Fatalf("complete bucket without redundant paths was rejected: %v", err)
	}
	fullBucket.Paths = [][]string{
		testMerklePath(3, 0, "events"),
		testMerklePath(3, 1, "events"),
		testMerklePath(3, 2, "events"),
	}
	if err := fullBucket.validate(3); err != nil {
		t.Fatalf("complete bucket with exact paths was rejected: %v", err)
	}
	fullBucket.Paths = fullBucket.Paths[:2]
	if fullBucket.validate(3) == nil {
		t.Fatal("complete bucket with a missing path was accepted")
	}
	fullBucket.Paths = [][]string{
		testMerklePath(3, 0, "events"),
		testMerklePath(3, 1, "events")[:0],
		testMerklePath(3, 2, "events"),
	}
	if fullBucket.validate(3) == nil {
		t.Fatal("complete bucket with a wrong-length path was accepted")
	}
	fullBucket.Paths = nil
	if fullBucket.validate(4) == nil {
		t.Fatal("complete bucket with fewer leaves than its signed count was accepted")
	}
}

func TestRootedWireMerkleOpeningPaths(t *testing.T) {
	for _, tc := range []struct {
		count, position, want int
	}{
		{1, 0, 0},
		{2, 0, 1},
		{3, 0, 2},
		{3, 2, 1},
		{4, 3, 2},
		{5, 0, 3},
		{5, 4, 1},
		{7, 4, 3},
		{7, 6, 2},
		{8, 7, 3},
	} {
		if got := expectedMerklePathLength(tc.position, tc.count); got != tc.want {
			t.Fatalf("count %d position %d path length = %d, want %d", tc.count, tc.position, got, tc.want)
		}
	}

	rows := []PackageRow{
		{ImportPath: "example.com/a", Owner: "example.com/p", Name: "a"},
		{ImportPath: "example.com/b", Owner: "example.com/p", Name: "b"},
		{ImportPath: "example.com/c", Owner: "example.com/p", Name: "c"},
	}
	tables, err := CommitBuildTables(BuildTableSet{Packages: rows})
	if err != nil {
		t.Fatalf("commit packages: %v", err)
	}
	opening, err := OpenLookup(BuildTableSet{Packages: rows}, LookupKey{Kind: LookupPackage, Key: "example.com/b"})
	if err != nil {
		t.Fatalf("open package lookup: %v", err)
	}
	if _, err := VerifyLookup(tables.Packages, opening); err != nil {
		t.Fatalf("verify package lookup: %v", err)
	}
	if len(opening.Paths) != 1 || len(opening.Paths[0]) != 2 {
		t.Fatalf("expected a two-entry package path, got %#v", opening.Paths)
	}

	reordered := opening
	reordered.Paths = [][]string{append([]string(nil), opening.Paths[0]...)}
	reordered.Paths[0][0], reordered.Paths[0][1] = reordered.Paths[0][1], reordered.Paths[0][0]
	if _, err := VerifyLookup(tables.Packages, reordered); err == nil {
		t.Fatal("reordered sibling path authenticated to the table root")
	}
	missing := opening
	missing.Paths = nil
	if _, err := VerifyLookup(tables.Packages, missing); err == nil {
		t.Fatal("missing authentication path authenticated to the table root")
	}
	extra := opening
	extra.Paths = [][]string{append(append([]string(nil), opening.Paths[0]...), testDigest("extra-sibling"))}
	if _, err := VerifyLookup(tables.Packages, extra); err == nil {
		t.Fatal("extra authentication path entry authenticated to the table root")
	}
	absent, err := OpenLookup(BuildTableSet{Packages: rows}, LookupKey{Kind: LookupPackage, Key: "example.com/bb"})
	if err != nil {
		t.Fatalf("open absent package lookup: %v", err)
	}
	if len(absent.Paths) != 2 || len(absent.Paths[0]) != 2 || len(absent.Paths[1]) != 1 {
		t.Fatalf("expected adjacent boundary paths of lengths 2 and 1, got %#v", absent.Paths)
	}
	absentReordered := absent
	absentReordered.Paths = [][]string{absent.Paths[1], absent.Paths[0]}
	if _, err := VerifyLookup(tables.Packages, absentReordered); err == nil {
		t.Fatal("reordered boundary paths authenticated to the same table root")
	}

	unit := UnitID{
		Kind:        UnitFunction,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        SelectedFileBinding{Path: "p.go", Digest: testDigest("event-file")},
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 1, End: 2}},
		CallKind:    CallKindNone,
	}
	events := []EventRow{
		{Index: 0, Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection}},
		{Index: 1, Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection}},
		{Index: 2, Kind: EventUnsupportedTransfer, Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection}},
	}
	commitment, err := CommitEventBucket(TableUnitEvents, events)
	if err != nil {
		t.Fatalf("commit event bucket: %v", err)
	}
	bucket := TableOpening{Table: TableUnitEvents, Unit: &unit, Kind: OpeningComplete}
	for i := range events {
		bucket.Leaves = append(bucket.Leaves, OpeningLeaf{Position: i, Event: &events[i]})
	}
	if err := VerifyEventBucket(commitment, bucket); err != nil {
		t.Fatalf("verify event bucket without redundant paths: %v", err)
	}
	tree := &tableTree{table: TableUnitEvents, leaves: make([][sha256.Size]byte, len(events)), cache: map[[2]int][sha256.Size]byte{}}
	for i := range events {
		tree.leaves[i], err = tableLeafHash(TableUnitEvents, i, events[i])
		if err != nil {
			t.Fatalf("hash event %d: %v", i, err)
		}
	}
	for i := range events {
		path, err := tree.path(i)
		if err != nil {
			t.Fatalf("event path %d: %v", i, err)
		}
		bucket.Paths = append(bucket.Paths, path)
	}
	if err := VerifyEventBucket(commitment, bucket); err != nil {
		t.Fatalf("verify event bucket with exact paths: %v", err)
	}
	bucket.Paths[0][0], bucket.Paths[0][1] = bucket.Paths[0][1], bucket.Paths[0][0]
	if err := VerifyEventBucket(commitment, bucket); err == nil {
		t.Fatal("reordered event sibling path authenticated to the event root")
	}
}

func TestRootedWireKeyProjections(t *testing.T) {
	moduleRow := SelectedModuleRow{
		PathIndex: 7, Path: "example.com/m", Version: "v1.0.0",
		EffectivePath: "example.com/m", EffectiveVersion: "v1.0.0",
	}
	if selectedModuleKey(moduleRow) != lookupKeyProjection(LookupKey{Kind: LookupSelectedModule, Key: "example.com/m"}) {
		t.Fatal("selected-module row and lookup keys diverged")
	}
	pathRow := SelectedModulePathRow{PathIndex: 7, Path: "example.com/m"}
	if selectedModulePathKey(pathRow) != lookupKeyProjection(LookupKey{Kind: LookupSelectedModulePath, Key: "example.com/m"}) {
		t.Fatal("selected-module-path row and lookup keys diverged")
	}
	if packageRowKey(PackageRow{ImportPath: "example.com/p", Owner: "example.com/p", Name: "p"}) !=
		lookupKeyProjection(LookupKey{Kind: LookupPackage, Key: "example.com/p"}) {
		t.Fatal("package row and lookup keys diverged")
	}
	if ownerIndexRowKey(OwnerIndexRow{ModulePath: "example.com/m", Packages: []OwnerPackageRef{}, Coordinates: []OwnerCoordinate{{Path: "example.com/m", Version: "v1.0.0"}}}) !=
		lookupKeyProjection(LookupKey{Kind: LookupRootedOwnerEffective, Key: "example.com/m"}) {
		t.Fatal("owner row and lookup keys diverged")
	}
	fileA := SelectedFileRow{Package: "example.com/a", Origin: FileOriginModule, Path: "x.go", Digest: testDigest("a"), Size: 1}
	fileB := SelectedFileRow{Package: "example.com/b", Origin: FileOriginModule, Path: "x.go", Digest: testDigest("b"), Size: 1}
	lookupA := LookupKey{Kind: LookupSelectedFile, Key: "x.go", Package: "example.com/a"}
	lookupB := LookupKey{Kind: LookupSelectedFile, Key: "x.go", Package: "example.com/b"}
	if selectedFileRowKey(fileA) != lookupKeyProjection(lookupA) ||
		selectedFileRowKey(fileB) != lookupKeyProjection(lookupB) {
		t.Fatal("selected-file row and lookup keys diverged")
	}
	if selectedFileRowKey(fileA) == selectedFileRowKey(fileB) ||
		lookupKeySortKey(lookupA) == lookupKeySortKey(lookupB) {
		t.Fatal("selected-file package was dropped from the key projection")
	}
	residualA := ResidualScope{Lookup: &lookupA}
	residualB := ResidualScope{Lookup: &lookupB}
	if residualScopeKey(residualA) == residualScopeKey(residualB) {
		t.Fatal("residual ordering dropped the selected-file package")
	}
	if !lookupKeyLess(lookupA, lookupB) {
		t.Fatal("lookup ordering is not stable for selected-file packages")
	}
}

func TestRootedWireBuildArgvGrammar(t *testing.T) {
	validPackages := [][]string{
		{"list", "-deps", "-json", "."},
		{"list", "-deps", "-json", "./middleware"},
		{"list", "-deps", "-json", "example.com/p"},
		{"list", "-deps", "-json", "-mod=readonly", "-tags", "integration", "."},
		{"list", "-deps", "-json", "-mod=readonly", "-tags=integration,netgo", "./middleware"},
	}
	for _, argv := range validPackages {
		if err := validatePackageArgv(argv); err != nil {
			t.Fatalf("valid package argv %v was rejected: %v", argv, err)
		}
	}
	if err := validEntrypoint("entrypoint", "./main.go"); err == nil {
		t.Fatal("Go source-file entrypoint was accepted")
	}
	if err := validEntrypoint("entrypoint", "./main"); err != nil {
		t.Fatalf("rooted package entrypoint was rejected: %v", err)
	}
	invalidPackages := [][]string{
		{"list", "-deps", "-json"},
		{"go", "-deps", "-json", "."},
		{"list", "-json", "-deps", "."},
		{"list", "-deps", "-json", "-overlay=overlay.json", "."},
		{"list", "-deps", "-json", "-mod=../private", "."},
		{"list", "-deps", "-json", "-tags", "../private", "."},
		{"list", "-deps", "-json", "/private/source"},
		{"list", "-deps", "-json", "./middleware@v1"},
		{"list", "-deps", "-json", "./main.go"},
		{"list", "-deps", "-json", "main.go"},
		{"list", "-deps", "-json", "example.com/p/main.go"},
		{"list", "-deps", "-json", "all"},
		{"list", "-deps", "-json", "-tags"},
		{"list", "-deps", "-json", "a b"},
	}
	for _, argv := range invalidPackages {
		if err := validatePackageArgv(argv); err == nil {
			t.Fatalf("unreviewed package argv %v was accepted", argv)
		}
	}
	validModules := [][]string{
		{"list", "-m", "-json", "all"},
		{"list", "-m", "-json", "-mod=readonly", "-tags", "integration", "all"},
	}
	for _, argv := range validModules {
		if err := validateModuleArgv(argv); err != nil {
			t.Fatalf("valid module argv %v was rejected: %v", argv, err)
		}
	}
	invalidModules := [][]string{
		{"list", "-m", "-json"},
		{"list", "-m", "-json", "-deps", "all"},
		{"list", "-m", "-json", "example.com/m"},
		{"list", "-m", "-json", "/private"},
		{"list", "-m", "-json", "-mod=../private", "all"},
	}
	for _, argv := range invalidModules {
		if err := validateModuleArgv(argv); err == nil {
			t.Fatalf("unreviewed module argv %v was accepted", argv)
		}
	}
}

func TestRootedWireLauncherCommandDigest(t *testing.T) {
	configDigest := testDigest("launcher-config")
	commandDigest := testDigest("private-launcher-command")
	valid := []struct {
		name          string
		mode          ConfigurationMode
		commandDigest string
	}{
		{"defaults", ConfigurationSourceDefaultsOnly, ""},
		{"argument selection", ConfigurationSourceArgumentSelect, commandDigest},
	}
	for _, test := range valid {
		t.Run(test.name, func(t *testing.T) {
			config := LauncherConfiguration{
				Mode:          test.mode,
				Digest:        configDigest,
				CommandDigest: test.commandDigest,
			}
			if err := config.validate(); err != nil {
				t.Fatalf("valid launcher configuration was rejected: %v", err)
			}
		})
	}
	invalid := []struct {
		name          string
		mode          ConfigurationMode
		commandDigest string
	}{
		{"defaults with command", ConfigurationSourceDefaultsOnly, commandDigest},
		{"selection without command", ConfigurationSourceArgumentSelect, ""},
		{"selection with invalid digest", ConfigurationSourceArgumentSelect, "secret-command"},
		{"defaults with invalid digest", ConfigurationSourceDefaultsOnly, "secret-command"},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			config := LauncherConfiguration{
				Mode:          test.mode,
				Digest:        configDigest,
				CommandDigest: test.commandDigest,
			}
			if err := config.validate(); err == nil {
				t.Fatalf("unreviewed launcher configuration was accepted: %+v", config)
			}
		})
	}

	command := []string{"tool", "--token", "private-value"}
	got, err := LauncherCommandDigest(command)
	if err != nil {
		t.Fatalf("launcher command digest: %v", err)
	}
	canonical := `["tool","--token","private-value"]`
	sum := sha256.Sum256([]byte("rooted-launcher-command.v1\x00" + canonical))
	want := hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("launcher command digest = %s, want independent preimage %s", got, want)
	}
	other, err := LauncherCommandDigest([]string{"tool", "--token", "private", "value"})
	if err != nil {
		t.Fatalf("second launcher command digest: %v", err)
	}
	if other == got {
		t.Fatal("launcher command digest collapsed distinct argument boundaries")
	}
	for _, bad := range [][]string{nil, []string{}, []string{""}, []string{"tool", string([]byte{0xff})}} {
		if _, err := LauncherCommandDigest(bad); err == nil {
			t.Fatalf("invalid private launcher command %#v was accepted", bad)
		}
	}
}

func TestRootedWireTypedValues(t *testing.T) {
	boolean, stringDigest := false, testDigest("typed-string")
	integer := int64(-7)
	if err := (TypedValue{Kind: TypedValueBoolean, Boolean: &boolean}).validate(); err != nil {
		t.Fatalf("valid boolean value was rejected: %v", err)
	}
	if err := (TypedValue{Kind: TypedValueString, StringDigest: stringDigest}).validate(); err != nil {
		t.Fatalf("valid string digest value was rejected: %v", err)
	}
	if err := (TypedValue{Kind: TypedValueInteger, Integer: &integer}).validate(); err != nil {
		t.Fatalf("valid integer value was rejected: %v", err)
	}
	for _, value := range []TypedValue{
		{Kind: TypedValueBoolean},
		{Kind: TypedValueBoolean, Boolean: &boolean, StringDigest: stringDigest},
		{Kind: TypedValueString, StringDigest: stringDigest, Integer: &integer},
		{Kind: TypedValueString},
		{Kind: TypedValueInteger, Integer: &integer, Boolean: &boolean},
		{Kind: "float", Integer: &integer},
	} {
		if err := value.validate(); err == nil {
			t.Fatalf("invalid typed value %+v was accepted", value)
		}
	}
	literal := ValueSource{Kind: ValueSourceLiteral, Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &boolean}}
	copySource := ValueSource{Kind: ValueSourceCopy, Source: &ValueRef{}}
	negateSource := ValueSource{Kind: ValueSourceNegate, Source: &ValueRef{}}
	unknownSource := ValueSource{Kind: ValueSourceUnknown}
	if err := literal.validate(); err != nil {
		t.Fatalf("valid literal source was rejected: %v", err)
	}
	if copySource.validate() == nil {
		t.Fatal("copy source with an invalid value reference was accepted")
	}
	if negateSource.validate() == nil {
		t.Fatal("negate source with an invalid value reference was accepted")
	}
	if err := unknownSource.validate(); err != nil {
		t.Fatalf("valid unknown source was rejected: %v", err)
	}
	unit := UnitID{
		Kind:        UnitFunction,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        SelectedFileBinding{Path: "p.go", Digest: testDigest("typed-source-file")},
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 10, End: 20}},
		CallKind:    CallKindNone,
	}
	sourceValue := ValueRef{Unit: unit, Symbol: "cfg"}
	if err := (ValueSource{Kind: ValueSourceCopy, Source: &sourceValue}).validate(); err != nil {
		t.Fatalf("valid copy source was rejected: %v", err)
	}
	if err := (ValueSource{Kind: ValueSourceNegate, Source: &sourceValue}).validate(); err != nil {
		t.Fatalf("valid negate source was rejected: %v", err)
	}
	if err := (ValueTransfer{Target: sourceValue, Source: ValueSource{Kind: ValueSourceLiteral, Literal: &TypedValue{Kind: TypedValueString, StringDigest: stringDigest}}}).validate(); err != nil {
		t.Fatalf("valid typed transfer was rejected: %v", err)
	}
	if err := (WriteEvent{Target: sourceValue, Kind: WriteUnknown, Value: ValueSource{Kind: ValueSourceUnknown}}).validate(); err != nil {
		t.Fatalf("valid explicit unknown write was rejected: %v", err)
	}
	if err := (ValueSource{Kind: ValueSourceLiteral, Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &boolean}, Source: &ValueRef{}}).validate(); err == nil {
		t.Fatal("literal source with an extra source was accepted")
	}
	if err := (ValueSource{Kind: ValueSourceCopy}).validate(); err == nil {
		t.Fatal("copy source without source was accepted")
	}
	if err := (ValueSource{Kind: ValueSourceUnknown, Source: &ValueRef{}}).validate(); err == nil {
		t.Fatal("unknown source with an extra source was accepted")
	}
	if err := (ValueOperand{Value: ValueRef{}, Negated: true}).validate(); err == nil {
		t.Fatal("value operand with an invalid value was accepted")
	}
}

func TestRootedWireSignedEventOperands(t *testing.T) {
	file := SelectedFileBinding{Path: "p.go", Digest: testDigest("event-file")}
	unit := UnitID{
		Kind:        UnitFunction,
		Package:     "example.com/p",
		Owner:       "example.com/p",
		File:        file,
		Declaration: DeclarationRef{Symbol: "F", Span: ByteSpan{Start: 1, End: 2}},
		CallKind:    CallKindNone,
	}
	value := ValueRef{Unit: unit, Symbol: "v"}
	callee := SymbolRef{Package: "example.com/q", Member: "Q"}
	calleeUnit := UnitID{
		Kind:        UnitFunction,
		Package:     callee.Package,
		Owner:       "example.com/q",
		File:        file,
		Declaration: DeclarationRef{Symbol: callee.Member, Span: ByteSpan{Start: 10, End: 20}},
		CallKind:    CallKindNone,
	}
	root := RootIdentity{
		Kind:            RootInitializer,
		Package:         "example.com/p",
		Symbol:          "init",
		File:            file,
		DeclarationSpan: ByteSpan{Start: 1, End: 2},
	}
	predicate := &ValueOperand{Value: value, Negated: true}
	if err := (SuccessorEvent{To: unit, Edge: EdgeBranchTrue}).validate(); err == nil {
		t.Fatal("conditional successor without predicate was accepted")
	}
	if err := (SuccessorEvent{To: unit, Edge: EdgeBranchTrue, Predicate: predicate}).validate(); err != nil {
		t.Fatalf("conditional successor with negated predicate was rejected: %v", err)
	}
	if err := (SuccessorEvent{To: unit, Edge: EdgeUnconditional, Predicate: predicate}).validate(); err == nil {
		t.Fatal("unconditional successor with predicate was accepted")
	}
	if err := (CallEvent{Callee: callee, ReturnTo: unit, Kind: CallKindStatic}).validate(); err == nil {
		t.Fatal("call event without explicit arguments array was accepted")
	}
	if err := (CallEvent{Callee: callee, ReturnTo: unit, Kind: CallKindStatic, Arguments: []ValueRef{}, FormalSlots: []FormalSlot{}}).validate(); err != nil {
		t.Fatalf("call event with empty arguments was rejected: %v", err)
	}
	if err := (CallEvent{Callee: callee, ReturnTo: unit, Kind: CallKindStatic, Arguments: []ValueRef{value}}).validate(); err == nil {
		t.Fatal("call event without a formal-slot mapping was accepted")
	}
	if err := (CallEvent{
		Callee: callee, ReturnTo: unit, Kind: CallKindStatic,
		Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: calleeUnit, Slot: 0,
			Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"},
		}},
	}).validate(); err != nil {
		t.Fatalf("call event with a formal-slot mapping was rejected: %v", err)
	}
	duplicateDestination := ValueRef{Unit: calleeUnit, Symbol: "enabled"}
	if err := (CallEvent{
		Callee: callee, ReturnTo: unit, Kind: CallKindStatic,
		Arguments: []ValueRef{value, value},
		FormalSlots: []FormalSlot{
			{Source: value, Target: calleeUnit, Slot: 0, Destination: duplicateDestination},
			{Source: value, Target: calleeUnit, Slot: 1, Destination: duplicateDestination},
		},
	}).validate(); err == nil {
		t.Fatal("call formal slots binding two slots to one destination were accepted")
	}
	if err := (CallEvent{
		Callee: callee, ReturnTo: unit, Kind: CallKindStatic,
		Arguments: []ValueRef{value, value},
		FormalSlots: []FormalSlot{
			{Source: value, Target: calleeUnit, Slot: 0, Destination: duplicateDestination},
			{Source: value, Target: calleeUnit, Slot: 1, Destination: ValueRef{Unit: calleeUnit, Symbol: "other"}},
		},
	}).validate(); err != nil {
		t.Fatalf("call formal slots with distinct destinations were rejected: %v", err)
	}
	if err := (CallEvent{
		Callee: callee, ReturnTo: unit, Kind: CallKindStatic,
		Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: unit, Slot: 0,
			Destination: ValueRef{Unit: unit, Symbol: "enabled"},
		}},
	}).validate(); err == nil {
		t.Fatal("call formal-slot target not matching callee was accepted")
	}
	if err := (CallEvent{
		Callee: callee, ReturnTo: unit, Kind: CallKindStatic,
		Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: calleeUnit, Slot: 0,
			Destination: ValueRef{Unit: unit, Symbol: "enabled"},
		}},
	}).validate(); err == nil {
		t.Fatal("call formal-slot destination outside its target unit was accepted")
	}
	if err := (RootEvent{Root: root}).validate(); err == nil {
		t.Fatal("root event without explicit initialization array was accepted")
	}
	if err := (RootEvent{Root: root, Initialization: []ValueTransfer{}}).validate(); err != nil {
		t.Fatalf("root event with empty initialization was rejected: %v", err)
	}
	boolean := true
	literal := ValueSource{Kind: ValueSourceLiteral, Literal: &TypedValue{Kind: TypedValueBoolean, Boolean: &boolean}}
	initialization := ValueTransfer{Target: value, Source: literal}
	if err := (RootEvent{Root: root, Initialization: []ValueTransfer{initialization}}).validate(); err != nil {
		t.Fatalf("root event with typed initialization was rejected: %v", err)
	}
	if err := (WriteEvent{Target: value, Kind: WriteDirect, Value: literal}).validate(); err != nil {
		t.Fatalf("write event with typed value was rejected: %v", err)
	}
	if err := (WriteEvent{Target: value, Kind: WriteDirect}).validate(); err == nil {
		t.Fatal("write event without an explicit signed value was accepted")
	}
	if err := (DispatchEvent{Method: "Do", Targets: []SymbolRef{callee}}).validate(); err == nil {
		t.Fatal("dispatch event without explicit arguments array was accepted")
	}
	if err := (DispatchEvent{Method: "Do", Targets: []SymbolRef{callee}, Arguments: []ValueRef{}, FormalSlots: []FormalSlot{}}).validate(); err != nil {
		t.Fatalf("dispatch event with empty arguments was rejected: %v", err)
	}
	if err := (DispatchEvent{
		Method: "Do", Targets: []SymbolRef{callee}, Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: unit, Slot: 0,
			Destination: ValueRef{Unit: unit, Symbol: "enabled"},
		}},
	}).validate(); err == nil {
		t.Fatal("dispatch formal-slot target not matching targets was accepted")
	}
	calleeTwo := SymbolRef{Package: callee.Package, Member: "Q2"}
	calleeUnitTwo := calleeUnit
	calleeUnitTwo.Declaration.Symbol = calleeTwo.Member
	secondTarget := []SymbolRef{callee, calleeTwo}
	if err := (DispatchEvent{
		Method: "Do", Targets: secondTarget, Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{
			{Source: value, Target: calleeUnit, Slot: 0, Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"}},
			{Source: value, Target: calleeUnitTwo, Slot: 0, Destination: ValueRef{Unit: calleeUnitTwo, Symbol: "enabled"}},
		},
	}).validate(); err != nil {
		t.Fatalf("dispatch with one argument mapped to both targets was rejected: %v", err)
	}
	if err := (DispatchEvent{
		Method: "Do", Targets: secondTarget, Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: calleeUnit, Slot: 0,
			Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"},
		}},
	}).validate(); err == nil {
		t.Fatal("dispatch with an unbound target was accepted")
	}
	if err := (DispatchEvent{
		Method: "Do", Targets: secondTarget, Arguments: []ValueRef{value, value},
		FormalSlots: []FormalSlot{
			{Source: value, Target: calleeUnit, Slot: 0, Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"}},
			{Source: value, Target: calleeUnitTwo, Slot: 0, Destination: ValueRef{Unit: calleeUnitTwo, Symbol: "enabled"}},
		},
	}).validate(); err == nil {
		t.Fatal("dispatch missing the second argument/target cross product was accepted")
	}
	if err := (DispatchEvent{
		Method: "Do", Targets: []SymbolRef{callee}, Arguments: []ValueRef{value, value},
		FormalSlots: []FormalSlot{
			{Source: value, Target: calleeUnit, Slot: 0, Destination: duplicateDestination},
			{Source: value, Target: calleeUnit, Slot: 1, Destination: duplicateDestination},
		},
	}).validate(); err == nil {
		t.Fatal("dispatch formal slots binding two slots to one destination were accepted")
	}
	if err := (CallbackEvent{Registration: unit, Value: value, Target: unit}).validate(); err == nil {
		t.Fatal("callback event without explicit arguments array was accepted")
	}
	if err := (CallbackEvent{Registration: unit, Value: value, Target: unit, Arguments: []ValueRef{}, FormalSlots: []FormalSlot{}}).validate(); err != nil {
		t.Fatalf("callback event with empty arguments was rejected: %v", err)
	}
	if err := (CallbackEvent{
		Registration: unit, Value: value, Target: unit, Arguments: []ValueRef{value},
		FormalSlots: []FormalSlot{{
			Source: value, Target: calleeUnit, Slot: 0,
			Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"},
		}},
	}).validate(); err == nil {
		t.Fatal("callback formal-slot target not matching callback target was accepted")
	}
}

func TestRootedWireEncodeRejectsRawDuplicates(t *testing.T) {
	if _, err := EncodeCanonical(json.RawMessage(`{"x":1,"x":2}`)); err == nil {
		t.Fatal("EncodeCanonical accepted duplicate raw JSON members")
	}
}

func rootedWireFixtures(t *testing.T) []wireFixture {
	t.Helper()
	requestOperation := operationBuildRequest()
	requestLauncher := launcherBuildRequest()
	requestOperationBytes := mustCanonical(t, requestOperation)
	requestLauncherBytes := mustCanonical(t, requestLauncher)
	attestationOperation := completeAttestation(requestOperation, requestOperationBytes, "echo")
	attestationLauncher := completeAttestation(requestLauncher, requestLauncherBytes, "gitleaks")
	attestationOperationBytes := mustCanonical(t, attestationOperation)
	attestationLauncherBytes := mustCanonical(t, attestationLauncher)
	gapAttestation := gapAttestationFor(requestLauncher, requestLauncherBytes)
	censusOperation := censusRequestFor(requestOperation, requestOperationBytes, attestationOperation, attestationOperationBytes, "echo")
	censusLauncher := censusRequestFor(requestLauncher, requestLauncherBytes, attestationLauncher, attestationLauncherBytes, "gitleaks")
	censusOperationBytes := mustCanonical(t, censusOperation)
	censusLauncherBytes := mustCanonical(t, censusLauncher)
	certificateOperation := censusCertificateFor(censusOperation, censusOperationBytes, attestationOperation, attestationOperationBytes, "echo", censusOperation.Variant, false)
	certificateLauncher := censusCertificateFor(censusLauncher, censusLauncherBytes, attestationLauncher, attestationLauncherBytes, "gitleaks", censusLauncher.Variant, true)

	fixtures := []wireFixture{
		{"build_request_operation.json", requestOperation, decodeRequest},
		{"build_request_launcher.json", requestLauncher, decodeRequest},
		{"build_attestation_operation.json", attestationOperation, decodeAttestation},
		{"build_attestation_launcher.json", attestationLauncher, decodeAttestation},
		{"build_attestation_gap.json", gapAttestation, decodeAttestation},
		{"census_request_operation.json", censusOperation, decodeCensusRequest},
		{"census_request_launcher.json", censusLauncher, decodeCensusRequest},
		{"census_certificate_operation.json", certificateOperation, decodeCensusCertificate},
		{"census_certificate_launcher.json", certificateLauncher, decodeCensusCertificate},
	}
	for _, fixture := range fixtures {
		if _, err := fixture.decode(mustCanonical(t, fixture.value)); err != nil {
			t.Fatalf("%s is not a valid wire payload: %v", fixture.name, err)
		}
	}
	return fixtures
}

func decodeRequest(raw []byte) (any, error) {
	value, err := DecodeBuildRequest(raw)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func decodeAttestation(raw []byte) (any, error) {
	value, err := DecodeBuildAttestation(raw)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func decodeCensusRequest(raw []byte) (any, error) {
	value, err := DecodeCensusRequest(raw)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func decodeCensusCertificate(raw []byte) (any, error) {
	value, err := DecodeCensusCertificate(raw)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

// ---- fixture values ------------------------------------------------------

func operationBuildRequest() BuildRequest {
	return BuildRequest{
		Schema:      SchemaBuildRequest,
		Variant:     VariantOperation,
		Observation: testObservation("echo", "pass-one", "rooted-build-attestation", "obs-build-echo"),
		PolicyEpoch: "rooted-measurement-trust.v1/epoch-1",
		Case: BuildCaseScope{
			FindingID:           "GHSA-w73w-5m7g-f7qc",
			InputDigest:         testDigest("echo-input"),
			ContentDigest:       testDigest("echo-content"),
			Revision:            "3f2d0e6a1b4c5d6e7f8091a2b3c4d5e6f7081920",
			PreparedScopeDigest: testDigest("echo-scope"),
			TargetIdentity:      "github.com/labstack/echo/v4",
			ProfileDigest:       testDigest("echo-profile"),
		},
		Configuration: ConfigurationPolicy{Digest: testDigest("echo-config"), Mode: ConfigurationSourceDefaultsOnly},
		Root: BuildRoot{
			Kind:       BuildRootLibraryAPI,
			ModuleRoot: ".",
			Entrypoint: "./middleware",
			ImportPath: "github.com/labstack/echo/v4/middleware",
		},
		Build: testExpectedBuild("./middleware"),
		Inputs: BuildInputs{
			AdvisoryDigest:          testDigest("echo-advisory"),
			ReviewedMaterialDigests: []string{testDigest("echo-reviewed")},
			AffectedIndices:         []int{1},
			BranchUniverse:          []BranchKey{echoBranch()},
			ServicedKeys:            []BranchKey{echoBranch()},
			LookupKeys: []LookupKey{
				{Kind: LookupPackage, Key: "github.com/dgrijalva/jwt-go/v4"},
				{Kind: LookupRootedOwnerEffective, Key: "github.com/dgrijalva/jwt-go/v4"},
				{Kind: LookupSelectedModule, Key: "github.com/dgrijalva/jwt-go/v4"},
			},
		},
		Operation: &OperationBuildPins{RequirementHashes: []string{testDigest("echo-requirement")}},
	}
}

func launcherBuildRequest() BuildRequest {
	first := gitleaksBranch("launcher.defaults")
	second := gitleaksBranch("launcher.diagnostics")
	return BuildRequest{
		Schema:      SchemaBuildRequest,
		Variant:     VariantLauncher,
		Observation: testObservation("gitleaks", "pass-one", "rooted-build-attestation", "obs-build-gitleaks"),
		PolicyEpoch: "rooted-measurement-trust.v1/epoch-1",
		Case: BuildCaseScope{
			FindingID:           "GO-2025-3563",
			InputDigest:         testDigest("gitleaks-input"),
			ContentDigest:       testDigest("gitleaks-content"),
			Revision:            "5d4c3b2a1908f7e6d5c4b3a29180706050403020",
			PreparedScopeDigest: testDigest("gitleaks-scope"),
			TargetIdentity:      "github.com/zricethezav/gitleaks/v8",
			ProfileDigest:       testDigest("gitleaks-profile"),
		},
		Configuration: ConfigurationPolicy{Digest: testDigest("gitleaks-config"), Mode: ConfigurationSourceDefaultsOnly},
		Root: BuildRoot{
			Kind:       BuildRootReleaseMain,
			ModuleRoot: ".",
			Entrypoint: ".",
			ImportPath: "github.com/zricethezav/gitleaks/v8",
			Recipe:     &RecipeIdentity{Path: "Dockerfile", Digest: testDigest("gitleaks-recipe")},
		},
		Build: testExpectedBuild("."),
		Inputs: BuildInputs{
			AdvisoryDigest:          testDigest("gitleaks-advisory"),
			ReviewedMaterialDigests: []string{testDigest("gitleaks-reviewed")},
			AffectedIndices:         []int{0},
			BranchUniverse:          []BranchKey{first, second},
			ServicedKeys:            []BranchKey{first, second},
			LookupKeys: []LookupKey{
				{Kind: LookupRootedOwnerDeclared, Key: "github.com/spf13/cobra"},
				{Kind: LookupRootedOwnerEffective, Key: "github.com/spf13/cobra"},
				{Kind: LookupSelectedModule, Key: "github.com/spf13/cobra"},
			},
		},
		Launcher: &LauncherBuildPins{
			AuthorityDigest: testDigest("gitleaks-authority"),
			CatalogueDigest: testDigest("gitleaks-catalogue"),
		},
	}
}

func testExpectedBuild(entrypoint string) ExpectedBuild {
	return ExpectedBuild{
		MeasuredIdentity:  testDigest("measured-build"),
		EffectiveIdentity: testDigest("effective-build"),
		Toolchain:         ToolchainPin{Version: "go1.25.0", Digest: testDigest("toolchain")},
		GOOS:              "linux",
		GOARCH:            "arm64",
		Tags:              []string{"integration"},
		PlatformFeatures:  []string{"netgo"},
		CGO:               "0",
		ModuleMode:        "readonly",
		WorkspaceMode:     "off",
		VendorMode:        "off",
		OverlayPolicy:     "none",
		Replacements: []Replacement{{
			DeclaredPath:     "example.com/dep",
			DeclaredVersion:  "v1.0.0",
			EffectivePath:    "example.com/dep",
			EffectiveVersion: "v1.0.0",
			LocalDirectory:   "deps/dep",
			LocalTreeDigest:  testDigest("local-tree"),
		}},
		Language: LanguagePolicy{
			GoVersion:       "1.25",
			Experiments:     []string{},
			SourceSelection: "go_directive",
		},
		PackageArgv: []string{"list", "-deps", "-json", entrypoint},
		ModuleArgv:  []string{"list", "-m", "-json", "all"},
	}
}

func completeAttestation(request BuildRequest, requestBytes []byte, seed string) BuildAttestation {
	statement := BuildStatement{
		Variant:             request.Variant,
		RequestDigest:       testDigestBytes(requestBytes),
		Observation:         request.Observation,
		TrustEpoch:          "rooted-measurement-trust.v1/epoch-1",
		KeyID:               "rooted-test-key-1",
		Semantics:           SelectionSemantics,
		MeasuredBuildDigest: testDigest("measured-" + seed),
		InputDigest:         testDigest("input-" + seed),
		Outcome:             BuildComplete,
		Complete: &CompleteSelection{
			Tables: BuildSelectionTables{
				SelectedModules:       TableCommitment{Table: TableSelectedModules, Root: testDigest("selected-modules-" + seed), Count: 2},
				SelectedModulePaths:   TableCommitment{Table: TableSelectedModulePaths, Root: testDigest("selected-module-paths-" + seed), Count: 2},
				Packages:              TableCommitment{Table: TablePackages, Root: testDigest("packages-" + seed), Count: 7},
				SelectedFiles:         TableCommitment{Table: TableSelectedFiles, Root: testDigest("selected-files-" + seed), Count: 11},
				RootedOwnersDeclared:  TableCommitment{Table: TableRootedOwnersDeclared, Root: testDigest("owners-declared-" + seed), Count: 3},
				RootedOwnersEffective: TableCommitment{Table: TableRootedOwnersEffective, Root: testDigest("owners-effective-" + seed), Count: 3},
			},
			Stdlib: StdlibSelection{
				BuildIdentity: testDigest("stdlib-" + seed),
				Stream:        StreamMeasurement{Digest: testDigest("stdlib-stream-" + seed), Size: 91234},
			},
			PackageStream: StreamMeasurement{Digest: testDigest("package-stream-" + seed), Size: 234567},
			ModuleStream:  StreamMeasurement{Digest: testDigest("module-stream-" + seed), Size: 34567},
		},
	}
	return BuildAttestation{
		Schema:    SchemaBuildAttestation,
		Variant:   request.Variant,
		Statement: statement,
		Signature: testSignature("attestation-" + seed),
		Openings:  selectionOpenings(request, seed),
	}
}

func gapAttestationFor(request BuildRequest, requestBytes []byte) BuildAttestation {
	return BuildAttestation{
		Schema:  SchemaBuildAttestation,
		Variant: request.Variant,
		Statement: BuildStatement{
			Variant:             request.Variant,
			RequestDigest:       testDigestBytes(requestBytes),
			Observation:         request.Observation,
			TrustEpoch:          "rooted-measurement-trust.v1/epoch-1",
			KeyID:               "rooted-test-key-1",
			Semantics:           SelectionSemantics,
			MeasuredBuildDigest: testDigest("measured-gap"),
			InputDigest:         testDigest("input-gap"),
			Outcome:             BuildGap,
			Gap: &GapSelection{Residuals: []Residual{{
				Reason: ResidualIncompletePackageStream,
				Scope: ResidualScope{Lookup: &LookupKey{
					Kind: LookupPackage,
					Key:  "github.com/zricethezav/gitleaks/v8/cmd",
				}},
				MissingMeasurement: MissingPackageStream,
			}}},
		},
		Signature: testSignature("attestation-gap"),
		Openings:  []TableOpening{},
	}
}

func selectionOpenings(request BuildRequest, seed string) []TableOpening {
	openings := []TableOpening{
		{
			Table: TablePackages,
			Key:   "github.com/dgrijalva/jwt-go/v4/not-selected",
			Kind:  OpeningNonmembership,
			Leaves: []OpeningLeaf{
				{Position: 0, Package: &PackageRow{
					ImportPath: "github.com/dgrijalva/jwt-go/v4",
					Owner:      "github.com/dgrijalva/jwt-go/v4",
					Name:       "jwt",
				}},
				{Position: 1, Package: &PackageRow{
					ImportPath: "github.com/dgrijalva/jwt-go/v4/not-selected",
					Owner:      "github.com/dgrijalva/jwt-go/v4",
					Name:       "notselected",
				}},
			},
			Paths: [][]string{
				testMerklePath(7, 0, "packages-path-"+seed),
				testMerklePath(7, 1, "packages-path-"+seed),
			},
		},
		{
			Table: TableRootedOwnersEffective,
			Key:   "github.com/spf13/cobra",
			Kind:  OpeningNonmembership,
			Leaves: []OpeningLeaf{
				{Position: 0, Owner: &OwnerIndexRow{
					ModulePath: "github.com/spf13/cobra",
					Packages:   []OwnerPackageRef{},
					Coordinates: []OwnerCoordinate{
						{Declared: false, Path: "github.com/spf13/cobra", Version: "v1.9.1"},
					},
				}},
				{Position: 1, Owner: &OwnerIndexRow{
					ModulePath: "github.com/spf13/pflag",
					Packages:   []OwnerPackageRef{},
					Coordinates: []OwnerCoordinate{
						{Declared: false, Path: "github.com/spf13/pflag", Version: "v1.0.6"},
					},
				}},
			},
			Paths: [][]string{
				testMerklePath(3, 0, "owners-path-"+seed),
				testMerklePath(3, 1, "owners-path-"+seed),
			},
		},
		{
			Table:   TableSelectedFiles,
			Key:     "middleware/jwt.go",
			Package: "github.com/labstack/echo/v4/middleware",
			Kind:    OpeningMembership,
			Leaves: []OpeningLeaf{{Position: 0, File: &SelectedFileRow{
				Package: "github.com/labstack/echo/v4/middleware",
				Origin:  FileOriginModule,
				Path:    "middleware/jwt.go",
				Digest:  testDigest("file-middleware-jwt-" + seed),
				Size:    4096,
			}}},
			Paths: [][]string{testMerklePath(11, 0, "files-path-"+seed)},
		},
		{
			Table: TableSelectedModulePaths,
			Key:   "github.com/dgrijalva/jwt-go/v4",
			Kind:  OpeningMembership,
			Leaves: []OpeningLeaf{{Position: 0, ModulePath: &SelectedModulePathRow{
				PathIndex: 0,
				Path:      "github.com/dgrijalva/jwt-go/v4",
			}}},
			Paths: [][]string{testMerklePath(2, 0, "module-paths-path-"+seed)},
		},
		{
			Table: TableSelectedModules,
			Key:   "github.com/dgrijalva/jwt-go/v4",
			Kind:  OpeningMembership,
			Leaves: []OpeningLeaf{{Position: 0, Module: &SelectedModuleRow{
				PathIndex:        0,
				Path:             "github.com/dgrijalva/jwt-go/v4",
				Version:          "v4.0.0",
				DeclaredPath:     "github.com/dgrijalva/jwt-go",
				DeclaredVersion:  "v3.2.0+incompatible",
				EffectivePath:    "github.com/dgrijalva/jwt-go/v4",
				EffectiveVersion: "v4.0.0",
				GoModDigest:      testDigest("go-mod-jwt-" + seed),
				ZipDigest:        testDigest("zip-jwt-" + seed),
			}}},
			Paths: [][]string{testMerklePath(2, 0, "modules-path-"+seed)},
		},
		{
			Table: TableSelectedModules,
			Key:   "example.com/mod-only",
			Kind:  OpeningMembership,
			Leaves: []OpeningLeaf{{Position: 1, Module: &SelectedModuleRow{
				PathIndex:        1,
				Path:             "example.com/mod-only",
				Version:          "v1.0.0",
				ModOnly:          true,
				EffectivePath:    "example.com/mod-only",
				EffectiveVersion: "v1.0.0",
				GoModDigest:      testDigest("go-mod-mod-only-" + seed),
			}}},
			Paths: [][]string{testMerklePath(2, 1, "modules-path-"+seed)},
		},
	}
	sort.Slice(openings, func(i, j int) bool { return tableOpeningLess(openings[i], openings[j]) })
	return openings
}

func censusRequestFor(request BuildRequest, requestBytes []byte, attestation BuildAttestation, attestationBytes []byte, seed string) CensusRequest {
	requestDigest := testDigestBytes(requestBytes)
	statementDigest := testDigestBytes(mustCanonicalValue(attestation.Statement))
	out := CensusRequest{
		Schema:                 SchemaCensusRequest,
		Variant:                request.Variant,
		Observation:            testObservation(seed, "pass-two", "rooted-census", "obs-census-"+seed),
		BuildRequestDigest:     requestDigest,
		CaseDigest:             testDigest("case-" + seed),
		PassOneObservation:     request.Observation,
		PassOneEnvelopeDigest:  testDigestBytes(attestationBytes),
		PassOneStatementDigest: statementDigest,
		Batch: CensusBatch{
			Digest:          testDigest("batch-" + seed),
			ServicedKeys:    append([]BranchKey(nil), request.Inputs.ServicedKeys...),
			LookupKeys:      append([]LookupKey(nil), request.Inputs.LookupKeys...),
			AffectedIndices: append([]int(nil), request.Inputs.AffectedIndices...),
		},
	}
	switch request.Variant {
	case VariantOperation:
		out.Operation = &OperationCensusInputs{
			RequirementHashes: []string{testDigest("echo-requirement")},
			Selectors: []OperationSelector{
				{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Pointer: false, Member: "VerifyAudience"},
				{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Pointer: true, Member: "Valid"},
			},
		}
	case VariantLauncher:
		catalogue := []LauncherCatalogueRow{
			{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: true, Member: "Execute"},
			{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: false, Member: "ExecuteC"},
		}
		sort.Slice(catalogue, func(i, j int) bool { return launcherCatalogueLess(catalogue[i], catalogue[j]) })
		out.Launcher = &LauncherCensusInputs{
			AuthorityDigest:    testDigest("gitleaks-authority"),
			CatalogueDigest:    testDigest("gitleaks-catalogue"),
			Catalogue:          catalogue,
			AuthorizedBranches: append([]BranchKey(nil), request.Inputs.ServicedKeys...),
			Configuration: LauncherConfiguration{
				Mode:   ConfigurationSourceDefaultsOnly,
				Digest: testDigest("gitleaks-config"),
			},
		}
	}
	return out
}

func censusCertificateFor(census CensusRequest, censusBytes []byte, attestation BuildAttestation, attestationBytes []byte, seed string, variant Variant, withResidual bool) CensusCertificate {
	unitPackage := "github.com/labstack/echo/v4/middleware"
	owner := "github.com/labstack/echo/v4"
	filePath := "middleware/jwt.go"
	callee := SymbolRef{Package: "github.com/dgrijalva/jwt-go/v4", Receiver: "MapClaims", Member: "VerifyAudience"}
	if variant == VariantLauncher {
		unitPackage = "github.com/zricethezav/gitleaks/v8/cmd"
		owner = "github.com/zricethezav/gitleaks/v8"
		filePath = "cmd/root.go"
		callee = SymbolRef{Package: "github.com/spf13/cobra", Receiver: "Command", Pointer: true, Member: "Execute"}
	}
	file := SelectedFileBinding{Path: filePath, Digest: testDigest("file-" + seed)}
	function := UnitID{
		Kind:        UnitFunction,
		Package:     unitPackage,
		Owner:       owner,
		File:        file,
		Declaration: DeclarationRef{Symbol: "JWT", Span: ByteSpan{Start: 100, End: 400}},
		CallKind:    CallKindNone,
	}
	site := UnitID{
		Kind:        UnitSite,
		Package:     unitPackage,
		Owner:       owner,
		File:        file,
		Declaration: DeclarationRef{Symbol: "JWTWithConfig", Span: ByteSpan{Start: 500, End: 900}},
		SiteSpan:    &ByteSpan{Start: 520, End: 560},
		CallKind:    CallKindStatic,
	}
	emptyUnit := UnitID{
		Kind:        UnitFunction,
		Package:     unitPackage,
		Owner:       owner,
		File:        file,
		Declaration: DeclarationRef{Symbol: "NoEvents", Span: ByteSpan{Start: 1000, End: 1100}},
		CallKind:    CallKindNone,
	}
	if variant == VariantLauncher {
		function.Declaration.Symbol = "Run"
		site.Declaration.Symbol = "RunE"
		emptyUnit.Declaration.Symbol = "NoLauncherEvents"
	}
	root := RootIdentity{
		Kind:            RootAPI,
		Package:         unitPackage,
		Symbol:          "Middleware",
		Entrypoint:      "./middleware",
		File:            file,
		DeclarationSpan: ByteSpan{Start: 100, End: 400},
	}
	if variant == VariantLauncher {
		root = RootIdentity{
			Kind:            RootEntry,
			Package:         "github.com/zricethezav/gitleaks/v8/cmd/gitleaks",
			Symbol:          "main",
			Entrypoint:      ".",
			File:            file,
			DeclarationSpan: ByteSpan{Start: 100, End: 400},
		}
	}
	calleeUnit := UnitID{
		Kind:        UnitFunction,
		Package:     callee.Package,
		Owner:       callee.Package,
		File:        file,
		Declaration: DeclarationRef{Symbol: callee.Member, Span: ByteSpan{Start: 700, End: 800}},
		Receiver:    callee.Receiver,
		CallKind:    CallKindNone,
	}
	value := ValueRef{Unit: function, Symbol: "cfg"}
	write := WriteRef{Value: value, Site: site}
	falseValue, trueValue := false, true
	rootEvent := EventRow{
		Index: 0,
		Kind:  EventRootInitializer,
		Root: &RootEvent{
			Root: root,
			Initialization: []ValueTransfer{{
				Target: value,
				Source: ValueSource{
					Kind: ValueSourceLiteral,
					Literal: &TypedValue{
						Kind:    TypedValueBoolean,
						Boolean: &falseValue,
					},
				},
			}},
		},
	}
	callEvent := EventRow{
		Index: 0,
		Kind:  EventCall,
		Call: &CallEvent{
			Callee:    callee,
			ReturnTo:  function,
			Kind:      CallKindStatic,
			Arguments: []ValueRef{value},
			FormalSlots: []FormalSlot{{
				Source:      value,
				Target:      calleeUnit,
				Slot:        0,
				Destination: ValueRef{Unit: calleeUnit, Symbol: "enabled"},
			}},
		},
	}
	successorEvent := EventRow{
		Index: 1,
		Kind:  EventControlFlowSuccessor,
		Successor: &SuccessorEvent{
			To:        site,
			Edge:      EdgeBranchTrue,
			Predicate: &ValueOperand{Value: value, Negated: true},
		},
	}
	writeEvent := EventRow{
		Index: 2,
		Kind:  EventWrite,
		Write: &WriteEvent{
			Target: value,
			Kind:   WriteDirect,
			Value: ValueSource{
				Kind: ValueSourceLiteral,
				Literal: &TypedValue{
					Kind:    TypedValueBoolean,
					Boolean: &trueValue,
				},
			},
		},
	}
	steps := []ProofStep{
		{Kind: ProofRootState, Root: &RootStateStep{Root: root, State: ReachReachable}},
		{Kind: ProofSuccessor, Successor: &SuccessorStep{From: function, To: site, Edge: EdgeBranchTrue}},
		{Kind: ProofCall, Call: &CallStep{Site: site, Callee: callee, ReturnTo: function, Kind: CallKindStatic}},
		{Kind: ProofJoin, Join: &JoinStep{Unit: function, Incoming: []JoinInput{{From: site, State: ReachReachable}}}},
		{Kind: ProofFalseCut, Cut: &FalseCutStep{
			Rule:           FalseCutConstantValue,
			Branch:         EdgeRef{From: function, To: site, Kind: EdgeBranchFalse},
			Value:          value,
			Initialization: value,
			ReachingWrites: []WriteRef{write},
			Aliases:        []ValueRef{value},
			Invalidations:  []ValueRef{value},
			ProfileDigest:  testDigest("profile-" + seed),
		}},
		{Kind: ProofSummary, Summary: &SummaryStep{
			Rule:          SummaryExactCode,
			SummaryDigest: testDigest("summary-" + seed),
			Code:          SelectedCodeRef{File: file, Span: ByteSpan{Start: 100, End: 400}, Symbol: function.Declaration.Symbol},
			Effects: SummaryEffects{
				Callbacks:      []UnitID{function},
				Returns:        []ValueRef{value},
				Writes:         []WriteRef{write},
				Escapes:        []ValueRef{value},
				SubjectEntries: []UnitID{function},
			},
		}},
	}
	fact := CensusFactStatement{
		Variant:                variant,
		RequestDigest:          testDigestBytes(censusBytes),
		PassOneStatementDigest: testDigestBytes(mustCanonicalValue(attestation.Statement)),
		PassOneEnvelopeDigest:  testDigestBytes(attestationBytes),
		ProducingCall:          CallIdentity{Observation: census.Observation, CallID: "call-" + seed},
		TrustEpoch:             "rooted-measurement-trust.v1/epoch-1",
		KeyID:                  "rooted-test-key-1",
		Normalization:          FactsNormalization,
		Roots: []RootCommitment{{
			Root:   root,
			Events: TableCommitment{Table: TableRootEvents, Root: testDigest("root-events-" + seed), Count: 1},
		}},
		Units: []UnitCommitment{
			{Unit: function, Events: TableCommitment{Table: TableUnitEvents, Root: testDigest("unit-events-function-" + seed), Count: 1}},
			{Unit: site, Events: TableCommitment{Table: TableUnitEvents, Root: testDigest("unit-events-site-" + seed), Count: 3}},
			{Unit: emptyUnit, Events: TableCommitment{Table: TableUnitEvents, Root: testDigest("unit-events-empty-" + seed), Count: 0}},
		},
		SelectedFiles: []SelectedFileBinding{file},
	}
	sort.Slice(fact.Units, func(i, j int) bool { return unitIDLess(fact.Units[i].Unit, fact.Units[j].Unit) })
	residuals := []Residual{}
	if withResidual {
		residuals = []Residual{{
			Reason:             ResidualUnsupportedSelection,
			Scope:              ResidualScope{Branch: &census.Batch.ServicedKeys[0]},
			MissingMeasurement: MissingSelection,
		}}
	}
	openings := []TableOpening{
		{
			Table: TableRootEvents,
			Root:  &root,
			Kind:  OpeningComplete,
			Leaves: []OpeningLeaf{{
				Position: 0,
				Event:    &rootEvent,
			}},
		},
		{
			Table:  TableUnitEvents,
			Unit:   &emptyUnit,
			Kind:   OpeningComplete,
			Leaves: []OpeningLeaf{},
		},
		{
			Table: TableUnitEvents,
			Unit:  &function,
			Kind:  OpeningComplete,
			Leaves: []OpeningLeaf{{
				Position: 0,
				Event:    &callEvent,
			}},
		},
		{
			Table: TableUnitEvents,
			Unit:  &site,
			Kind:  OpeningComplete,
			Leaves: []OpeningLeaf{
				{Position: 0, Event: &callEvent},
				{Position: 1, Event: &successorEvent},
				{Position: 2, Event: &writeEvent},
			},
		},
	}
	sort.Slice(openings, func(i, j int) bool { return tableOpeningLess(openings[i], openings[j]) })
	return CensusCertificate{
		Schema:        SchemaCensusCertificate,
		Variant:       variant,
		FactStatement: SignedFactStatement{Statement: fact, Signature: testSignature("certificate-" + seed)},
		Openings:      openings,
		Proof:         CensusProof{Rules: CensusRules, Steps: steps},
		Residuals:     residuals,
	}
}

func testObservation(seed, phase, tool, observationID string) ObservationIdentity {
	return ObservationIdentity{
		RunID:         "run-" + seed,
		Attempt:       1,
		SessionID:     "session-" + seed,
		Role:          "acquisition",
		Phase:         phase,
		Tool:          tool,
		ObservationID: observationID,
	}
}

func echoBranch() BranchKey {
	return BranchKey{
		AdvisoryDigest:     testDigest("echo-advisory"),
		AffectedEntry:      "pkg:github.com/dgrijalva/jwt-go/v4",
		AffectedEntryIndex: 1,
		TargetIdentity:     "github.com/labstack/echo/v4",
		ProfileDigest:      testDigest("echo-profile"),
		Branch:             "affected[1].release-closure",
		Premise:            PremiseReleaseClosure,
		Subject:            "github.com/dgrijalva/jwt-go/v4",
	}
}

func gitleaksBranch(branch string) BranchKey {
	return BranchKey{
		AdvisoryDigest:     testDigest("gitleaks-advisory"),
		AffectedEntry:      "pkg:github.com/zricethezav/gitleaks/v8",
		AffectedEntryIndex: 0,
		TargetIdentity:     "github.com/zricethezav/gitleaks/v8",
		ProfileDigest:      testDigest("gitleaks-profile"),
		Branch:             branch,
		Premise:            PremiseLauncherCensus,
		Subject:            "github.com/zricethezav/gitleaks/v8/cmd",
	}
}

func testDigest(seed string) string {
	sum := sha256.Sum256([]byte("rooted-wire-fixture:" + seed))
	return hex.EncodeToString(sum[:])
}

func testDigestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func testMerklePath(count, position int, seed string) []string {
	length := expectedMerklePathLength(position, count)
	path := make([]string, 0, length)
	for level := 0; level < length; level++ {
		path = append(path, testDigest(seed+"-"+string(rune('a'+level))))
	}
	return path
}

func testSignature(seed string) string {
	first := sha256.Sum256([]byte("signature-1:" + seed))
	second := sha256.Sum256([]byte("signature-2:" + seed))
	return hex.EncodeToString(append(first[:], second[:]...))
}

func mustCanonical(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := EncodeCanonical(value)
	if err != nil {
		t.Fatalf("encode canonical wire: %v", err)
	}
	return raw
}

func mustCanonicalValue(value any) []byte {
	raw, err := EncodeCanonical(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func injectDuplicate(raw []byte, needle, replacement string) []byte {
	return bytes.Replace(raw, []byte(needle), []byte(replacement), 1)
}

func invalidUTF8(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	for i := 0; i < len(out); i++ {
		if out[i] == 's' {
			out[i] = 0xff
			break
		}
	}
	return out
}

func mutateCanonical(t *testing.T, raw []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode fixture for mutation: %v", err)
	}
	mutate(doc)
	mutated, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode mutated fixture: %v", err)
	}
	return mutated
}

func mustObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode object: %v", err)
	}
	return doc
}

// modOnlyModuleRow returns the canonical fixture's mod-only selected-module
// row so schema mutations target exactly one row.
func modOnlyModuleRow(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	for _, item := range array(t, doc["openings"]) {
		opening := object(t, item)
		if opening["table"] != string(TableSelectedModules) || opening["key"] != "example.com/mod-only" {
			continue
		}
		leaves := array(t, opening["leaves"])
		if len(leaves) != 1 {
			t.Fatalf("mod-only opening carries %d leaves", len(leaves))
		}
		return object(t, object(t, leaves[0])["module"])
	}
	t.Fatal("fixture has no mod-only selected-module row")
	return nil
}

func nested(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := parent[key]
	if !ok {
		t.Fatalf("missing object %q", key)
	}
	return object(t, value)
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()
	out, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("value is %T, want object", value)
	}
	return out
}

func array(t *testing.T, value any) []any {
	t.Helper()
	out, ok := value.([]any)
	if !ok {
		t.Fatalf("value is %T, want array", value)
	}
	return out
}
