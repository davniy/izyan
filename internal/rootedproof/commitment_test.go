package rootedproof

import (
	"sort"
	"strconv"
	"testing"
)

func TestRootedCommitment(t *testing.T) {
	t.Run("one deterministic tree shape", func(t *testing.T) {
		wantDepths := map[int][]int{
			1: {0},
			2: {1, 1},
			3: {2, 2, 1},
			4: {2, 2, 2, 2},
			5: {3, 3, 3, 3, 1},
		}
		for count, want := range wantDepths {
			for position := range count {
				steps, err := merkleSteps(position, count)
				if err != nil {
					t.Fatalf("count %d position %d: %v", count, position, err)
				}
				if len(steps) != want[position] {
					t.Fatalf("count %d position %d depth = %d, want %d", count, position, len(steps), want[position])
				}
			}
		}
		if _, err := merkleSteps(0, 0); err == nil {
			t.Fatal("zero-count leaf position was accepted")
		}
		if _, err := merkleSteps(3, 3); err == nil {
			t.Fatal("position outside count was accepted")
		}
	})

	t.Run("bounded tree arithmetic", func(t *testing.T) {
		if strconv.IntSize < 64 {
			t.Skip("64-bit overflow regression")
		}
		const nearLimit = 1 << 62
		if got := largestPowerBelow(nearLimit + 12345); got != nearLimit {
			t.Fatalf("largestPowerBelow near the integer limit = %d, want %d", got, nearLimit)
		}
		if _, err := merkleSteps(0, nearLimit+1); err == nil {
			t.Fatal("an unreasonable signed table count was accepted")
		}
		if _, err := merkleSteps(0, maxTableLeaves+1); err == nil {
			t.Fatal("count above the supported maximum was accepted")
		}
		if _, err := merkleSteps(0, maxTableLeaves); err != nil {
			t.Fatalf("count at the supported maximum was rejected: %v", err)
		}
		if got := expectedMerklePathLength(0, maxTableLeaves+1); got != -1 {
			t.Fatalf("expectedMerklePathLength on an over-limit count = %d, want -1", got)
		}
		opening := mustOpenLookup(t, commitmentTestSet(), LookupKey{Kind: LookupPackage, Key: "example.com/c"})
		if err := opening.validate(maxTableLeaves + 1); err == nil {
			t.Fatal("an opening with an over-limit table count was accepted")
		}
	})

	t.Run("sorted unique commitments", func(t *testing.T) {
		set := commitmentTestSet()
		shuffled := commitmentTestSet()
		sort.Slice(shuffled.Packages, func(i, j int) bool {
			return shuffled.Packages[i].ImportPath > shuffled.Packages[j].ImportPath
		})
		sort.Slice(shuffled.SelectedFiles, func(i, j int) bool {
			return selectedFileRowKey(shuffled.SelectedFiles[i]) > selectedFileRowKey(shuffled.SelectedFiles[j])
		})
		first, err := CommitBuildTables(set)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		second, err := CommitBuildTables(shuffled)
		if err != nil {
			t.Fatalf("commit shuffled: %v", err)
		}
		if first != second {
			t.Fatalf("row order changed the commitments:\nfirst  %+v\nsecond %+v", first, second)
		}
		if first.Packages.Count != 3 || first.SelectedFiles.Count != 3 {
			t.Fatalf("unexpected counts: packages=%d files=%d", first.Packages.Count, first.SelectedFiles.Count)
		}
		duplicate := commitmentTestSet()
		duplicate.Packages = append(duplicate.Packages, testPackageRow("example.com/a"))
		if _, err := CommitBuildTables(duplicate); err == nil {
			t.Fatal("duplicate table key was accepted")
		}
		changed := commitmentTestSet()
		changed.Packages[0].Name = "different"
		changedTables, err := CommitBuildTables(changed)
		if err != nil {
			t.Fatalf("commit changed: %v", err)
		}
		if changedTables.Packages.Root == first.Packages.Root {
			t.Fatal("altering a row did not change the table root")
		}
	})

	t.Run("membership", func(t *testing.T) {
		set := commitmentTestSet()
		tables, err := CommitBuildTables(set)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		opening := mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/c"})
		result := mustVerifyLookup(t, tables.Packages, opening)
		if result.Membership == nil || result.Nonmembership != nil {
			t.Fatalf("expected membership, got %+v", result)
		}
		if result.Membership.Position != 1 || result.Membership.Row.Package == nil || result.Membership.Row.Package.ImportPath != "example.com/c" {
			t.Fatalf("unexpected membership: %+v", result.Membership)
		}
	})

	t.Run("boundary and interior nonmembership", func(t *testing.T) {
		set := commitmentTestSet()
		tables, err := CommitBuildTables(set)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		beforeFirst := mustVerifyLookup(t, tables.Packages, mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/0"}))
		if beforeFirst.Nonmembership == nil || beforeFirst.Nonmembership.Empty {
			t.Fatalf("expected nonempty nonmembership, got %+v", beforeFirst)
		}
		if beforeFirst.Nonmembership.After == nil || beforeFirst.Nonmembership.Before != nil {
			t.Fatalf("before-first boundary must carry only the after leaf: %+v", beforeFirst.Nonmembership)
		}
		if beforeFirst.Nonmembership.After.Position != 0 {
			t.Fatalf("before-first boundary position = %d, want 0", beforeFirst.Nonmembership.After.Position)
		}
		afterLast := mustVerifyLookup(t, tables.Packages, mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/z"}))
		if afterLast.Nonmembership == nil || afterLast.Nonmembership.Before == nil || afterLast.Nonmembership.After != nil {
			t.Fatalf("after-last boundary must carry only the before leaf: %+v", afterLast.Nonmembership)
		}
		if afterLast.Nonmembership.Before.Position != 2 {
			t.Fatalf("after-last boundary position = %d, want 2", afterLast.Nonmembership.Before.Position)
		}
		interior := mustVerifyLookup(t, tables.Packages, mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/b"}))
		if interior.Nonmembership == nil || interior.Nonmembership.Before == nil || interior.Nonmembership.After == nil {
			t.Fatalf("interior nonmembership is missing adjacent neighbors: %+v", interior.Nonmembership)
		}
		if interior.Nonmembership.Before.Position+1 != interior.Nonmembership.After.Position {
			t.Fatalf("interior neighbors are not adjacent: %d and %d", interior.Nonmembership.Before.Position, interior.Nonmembership.After.Position)
		}

		oneRow := BuildTableSet{RootedOwnersDeclared: []OwnerIndexRow{testOwnerRow("example.com/a", true)}}
		oneTables, err := CommitBuildTables(oneRow)
		if err != nil {
			t.Fatalf("commit one-row table: %v", err)
		}
		first := mustVerifyLookup(t, oneTables.RootedOwnersDeclared, mustOpenLookup(t, oneRow, LookupKey{Kind: LookupRootedOwnerDeclared, Key: "example.com/0"}))
		if first.Nonmembership == nil || first.Nonmembership.After == nil || first.Nonmembership.After.Position != 0 {
			t.Fatalf("one-row before-first boundary is not authenticated: %+v", first.Nonmembership)
		}
		last := mustVerifyLookup(t, oneTables.RootedOwnersDeclared, mustOpenLookup(t, oneRow, LookupKey{Kind: LookupRootedOwnerDeclared, Key: "example.com/z"}))
		if last.Nonmembership == nil || last.Nonmembership.Before == nil || last.Nonmembership.Before.Position != 0 {
			t.Fatalf("one-row after-last boundary is not authenticated: %+v", last.Nonmembership)
		}
	})

	t.Run("empty table", func(t *testing.T) {
		set := commitmentTestSet()
		tables, err := CommitBuildTables(set)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		if tables.SelectedModulePaths.Count != 0 {
			t.Fatalf("empty table count = %d, want 0", tables.SelectedModulePaths.Count)
		}
		if tables.SelectedModulePaths.Root != emptyTableRootHex(TableSelectedModulePaths) {
			t.Fatal("empty table root is not the domain-separated empty root")
		}
		opening := mustOpenLookup(t, set, LookupKey{Kind: LookupSelectedModulePath, Key: "example.com/missing"})
		result := mustVerifyLookup(t, tables.SelectedModulePaths, opening)
		if result.Nonmembership == nil || !result.Nonmembership.Empty {
			t.Fatalf("empty table did not produce an authenticated empty absence: %+v", result)
		}
		if result.Nonmembership.Before != nil || result.Nonmembership.After != nil {
			t.Fatalf("empty absence carries boundary leaves: %+v", result.Nonmembership)
		}
	})

	t.Run("rejects tampered openings", func(t *testing.T) {
		set := commitmentTestSet()
		tables, err := CommitBuildTables(set)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		commitment := tables.Packages
		membership := mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/c"})
		interior := mustOpenLookup(t, set, LookupKey{Kind: LookupPackage, Key: "example.com/b"})

		clone := func(opening TableOpening) TableOpening {
			opening.Leaves = append([]OpeningLeaf(nil), opening.Leaves...)
			paths := opening.Paths
			opening.Paths = make([][]string, len(paths))
			for i := range paths {
				if paths[i] == nil {
					opening.Paths[i] = nil
					continue
				}
				opening.Paths[i] = append([]string{}, paths[i]...)
			}
			return opening
		}
		rejects := func(name string, mutate func(*TableOpening), wantCommitment TableCommitment) {
			t.Helper()
			opening := clone(membership)
			mutate(&opening)
			if _, err := VerifyLookup(wantCommitment, opening); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		}
		rejects("wrong table", func(o *TableOpening) { o.Table = TableSelectedModulePaths }, commitment)
		rejects("wrong commitment table", func(o *TableOpening) {}, tables.SelectedModules)
		rejects("wrong count", func(o *TableOpening) {}, TableCommitment{Table: commitment.Table, Root: commitment.Root, Count: commitment.Count + 1})
		rejects("wrong root", func(o *TableOpening) {}, TableCommitment{Table: commitment.Table, Root: testDigest("other-root"), Count: commitment.Count})
		rejects("altered row", func(o *TableOpening) { o.Leaves[0].Package.Name = "altered" }, commitment)
		rejects("missing path", func(o *TableOpening) { o.Paths = nil }, commitment)
		rejects("null inner path", func(o *TableOpening) { o.Paths[0] = nil }, commitment)
		rejects("extra path", func(o *TableOpening) { o.Paths = append(o.Paths, o.Paths[0]) }, commitment)
		rejects("short path", func(o *TableOpening) { o.Paths[0] = o.Paths[0][1:] }, commitment)
		rejects("wrong position", func(o *TableOpening) { o.Leaves[0].Position = 0 }, commitment)
		rejects("bad path digest", func(o *TableOpening) {
			path := []byte(o.Paths[0][0])
			if path[0] == '0' {
				path[0] = '1'
			} else {
				path[0] = '0'
			}
			o.Paths[0][0] = string(path)
		}, commitment)

		nonadjacent := clone(interior)
		tree := &tableTree{table: TablePackages, leaves: packageLeafHashes(t, set.Packages), cache: map[[2]int][32]byte{}}
		firstPath, err := tree.path(0)
		if err != nil {
			t.Fatal(err)
		}
		lastPath, err := tree.path(2)
		if err != nil {
			t.Fatal(err)
		}
		leafA := OpeningLeaf{Position: 0, Package: &set.Packages[0]}
		leafC := OpeningLeaf{Position: 2, Package: &set.Packages[2]}
		nonadjacent.Leaves = []OpeningLeaf{leafA, leafC}
		nonadjacent.Paths = [][]string{firstPath, lastPath}
		if _, err := VerifyLookup(commitment, nonadjacent); err == nil {
			t.Fatal("nonadjacent nonmembership neighbors were accepted")
		}
	})

	t.Run("domain separation", func(t *testing.T) {
		module := testModuleRow("example.com/a", 0)
		modulePath := SelectedModulePathRow{PathIndex: 0, Path: "example.com/a"}
		moduleHash, err := tableLeafHash(TableSelectedModules, 0, &module)
		if err != nil {
			t.Fatal(err)
		}
		modulePathHash, err := tableLeafHash(TableSelectedModulePaths, 0, &modulePath)
		if err != nil {
			t.Fatal(err)
		}
		if moduleHash == modulePathHash {
			t.Fatal("the same module path in different table domains produced the same leaf hash")
		}
		indexHash, err := tableLeafHash(TableSelectedModules, 1, &module)
		if err != nil {
			t.Fatal(err)
		}
		if moduleHash == indexHash {
			t.Fatal("the same row at different indexes produced the same leaf hash")
		}

		set := BuildTableSet{
			SelectedModules:     []SelectedModuleRow{module},
			SelectedModulePaths: []SelectedModulePathRow{modulePath},
		}
		tables, err := CommitBuildTables(set)
		if err != nil {
			t.Fatal(err)
		}
		moduleOpening := mustOpenLookup(t, set, LookupKey{Kind: LookupSelectedModule, Key: "example.com/a"})
		if _, err := VerifyLookup(tables.SelectedModulePaths, moduleOpening); err == nil {
			t.Fatal("a selected-module opening replayed against the module-path table")
		}
		pathOpening := mustOpenLookup(t, set, LookupKey{Kind: LookupSelectedModulePath, Key: "example.com/a"})
		if _, err := VerifyLookup(tables.SelectedModules, pathOpening); err == nil {
			t.Fatal("a module-path opening replayed against the selected-module table")
		}
		if _, err := VerifyLookup(tables.SelectedModules, moduleOpening); err != nil {
			t.Fatalf("selected-module opening rejected against its own table: %v", err)
		}

		files := BuildTableSet{SelectedFiles: []SelectedFileRow{
			testFileRow("example.com/a", "a.go"),
			testFileRow("example.com/b", "a.go"),
		}}
		fileTables, err := CommitBuildTables(files)
		if err != nil {
			t.Fatal(err)
		}
		sameRelative := mustOpenLookup(t, files, LookupKey{Kind: LookupSelectedFile, Key: "a.go", Package: "example.com/b"})
		result := mustVerifyLookup(t, fileTables.SelectedFiles, sameRelative)
		if result.Membership == nil || result.Membership.Row.File == nil || result.Membership.Row.File.Package != "example.com/b" {
			t.Fatalf("selected-file package projection was lost: %+v", result.Membership)
		}
	})

	t.Run("event buckets", func(t *testing.T) {
		events := []EventRow{
			testEventRow(0),
			testEventRow(1),
			testEventRow(2),
		}
		commitment, err := CommitEventBucket(TableUnitEvents, events)
		if err != nil {
			t.Fatalf("commit event bucket: %v", err)
		}
		unit := testUnitID()
		opening := TableOpening{
			Table: TableUnitEvents,
			Unit:  &unit,
			Kind:  OpeningComplete,
			Leaves: []OpeningLeaf{
				{Position: 0, Event: &events[0]},
				{Position: 1, Event: &events[1]},
				{Position: 2, Event: &events[2]},
			},
			Paths: [][]string{},
		}
		if err := VerifyEventBucket(commitment, opening); err != nil {
			t.Fatalf("complete event bucket rejected: %v", err)
		}
		selective := opening
		selective.Leaves = selective.Leaves[:2]
		if err := VerifyEventBucket(commitment, selective); err == nil {
			t.Fatal("selective event bucket was accepted as complete")
		}
		altered := opening
		altered.Leaves = append([]OpeningLeaf(nil), opening.Leaves...)
		replacement := testEventRow(1)
		replacement.Unsupported.Reason = UnsupportedNative
		altered.Leaves[1].Event = &replacement
		if err := VerifyEventBucket(commitment, altered); err == nil {
			t.Fatal("altered event row was accepted")
		}
		if _, err := CommitEventBucket(TableUnitEvents, []EventRow{testEventRow(1)}); err == nil {
			t.Fatal("non-contiguous event index was committed")
		}
		empty, err := CommitEventBucket(TableRootEvents, nil)
		if err != nil {
			t.Fatalf("commit empty bucket: %v", err)
		}
		root := testRootIdentity()
		emptyOpening := TableOpening{Table: TableRootEvents, Root: &root, Kind: OpeningComplete, Leaves: []OpeningLeaf{}, Paths: [][]string{}}
		if err := VerifyEventBucket(empty, emptyOpening); err != nil {
			t.Fatalf("explicit empty event bucket rejected: %v", err)
		}
		bound, err := CommitRootEvents(root, events)
		if err != nil {
			t.Fatalf("bind root events: %v", err)
		}
		if bound.Root != root || bound.Events.Table != TableRootEvents {
			t.Fatalf("root commitment does not bind its root: %+v", bound)
		}
	})
}

func commitmentTestSet() BuildTableSet {
	return BuildTableSet{
		SelectedModules: []SelectedModuleRow{
			testModuleRow("example.com/a", 0),
			testModuleRow("example.com/c", 1),
			testModuleRow("example.com/e", 2),
		},
		Packages: []PackageRow{
			testPackageRow("example.com/a"),
			testPackageRow("example.com/c"),
			testPackageRow("example.com/e"),
		},
		SelectedFiles: []SelectedFileRow{
			testFileRow("example.com/a", "a.go"),
			testFileRow("example.com/a", "b.go"),
			testFileRow("example.com/b", "a.go"),
		},
		RootedOwnersDeclared: []OwnerIndexRow{testOwnerRow("example.com/a", true)},
	}
}

func testModuleRow(path string, index int) SelectedModuleRow {
	return SelectedModuleRow{
		PathIndex:        index,
		Path:             path,
		Version:          "v1.0.0",
		EffectivePath:    path,
		EffectiveVersion: "v1.0.0",
		GoModDigest:      testDigest("go-mod-" + path),
		ZipDigest:        testDigest("zip-" + path),
	}
}

func testPackageRow(path string) PackageRow {
	return PackageRow{ImportPath: path, Owner: path, Name: "pkg"}
}

func testFileRow(pkg, path string) SelectedFileRow {
	return SelectedFileRow{
		Package: pkg,
		Origin:  FileOriginModule,
		Path:    path,
		Digest:  testDigest("file-" + pkg + "-" + path),
		Size:    123,
	}
}

func testOwnerRow(path string, declared bool) OwnerIndexRow {
	return OwnerIndexRow{
		ModulePath:  path,
		Packages:    []OwnerPackageRef{{ImportPath: path, Name: "pkg"}},
		Coordinates: []OwnerCoordinate{{Declared: declared, Path: path, Version: "v1.0.0"}},
	}
}

func testEventRow(index int) EventRow {
	return EventRow{
		Index:       index,
		Kind:        EventUnsupportedTransfer,
		Unsupported: &UnsupportedEvent{Reason: UnsupportedReflection},
	}
}

func testUnitID() UnitID {
	return UnitID{
		Kind:    UnitFunction,
		Package: "example.com/a",
		Owner:   "example.com/a",
		File:    SelectedFileBinding{Path: "a.go", Digest: testDigest("unit-file")},
		Declaration: DeclarationRef{
			Symbol: "F",
			Span:   ByteSpan{Start: 10, End: 20},
		},
		CallKind: CallKindNone,
	}
}

func testRootIdentity() RootIdentity {
	return RootIdentity{
		Kind:            RootInitializer,
		Package:         "example.com/a",
		Symbol:          "init",
		File:            SelectedFileBinding{Path: "a.go", Digest: testDigest("root-file")},
		DeclarationSpan: ByteSpan{Start: 1, End: 9},
	}
}

func mustOpenLookup(t *testing.T, set BuildTableSet, key LookupKey) TableOpening {
	t.Helper()
	opening, err := OpenLookup(set, key)
	if err != nil {
		t.Fatalf("open lookup %q: %v", lookupKeySortKey(key), err)
	}
	return opening
}

func mustVerifyLookup(t *testing.T, commitment TableCommitment, opening TableOpening) LookupResult {
	t.Helper()
	result, err := VerifyLookup(commitment, opening)
	if err != nil {
		t.Fatalf("verify lookup %q: %v", lookupKeySortKey(openingKey(t, opening)), err)
	}
	return result
}

func openingKey(t *testing.T, opening TableOpening) LookupKey {
	t.Helper()
	key, err := lookupKeyForOpening(opening)
	if err != nil {
		t.Fatalf("opening key: %v", err)
	}
	return key
}

func packageLeafHashes(t *testing.T, rows []PackageRow) [][32]byte {
	t.Helper()
	leaves := make([][32]byte, len(rows))
	for i := range rows {
		leaf, err := tableLeafHash(TablePackages, i, &rows[i])
		if err != nil {
			t.Fatalf("leaf %d: %v", i, err)
		}
		leaves[i] = leaf
	}
	return leaves
}
