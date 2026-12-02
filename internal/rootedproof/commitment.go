package rootedproof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strconv"
)

// maxTableLeaves bounds one signed table count. The value is far above any
// measured table that can fit the frozen acquisition budget and keeps path
// arithmetic, depth and verification work bounded. It is also far below the
// signed-shift overflow range.
const maxTableLeaves = 1 << 24

// This file freezes the sorted-table commitment and opening encoding. One tree
// shape is used everywhere:
//
//   - zero leaves: the table root is the table-specific empty root;
//   - one leaf: the tree hash is that leaf hash;
//   - otherwise the leaf range is split at the largest power of two strictly
//     below the range size, and the node hash covers the two child hashes.
//
// A leaf hash commits the leaf domain label, the table ID, the zero-based leaf
// position and the canonical row bytes. A node hash commits the node domain
// label and the two fixed-width child digests. A nonempty table root commits
// the root domain label, the table ID, the complete leaf count and the tree
// hash; the empty root commits the empty domain label and the table ID. A
// selective opening must therefore authenticate both its row position and the
// signed count.
//
// Authentication paths are one sibling digest per tree level, ordered from
// the leaf to the root. Orientation and path length are always derived from
// the verified leaf position and table count; no caller-supplied direction is
// consulted.

// BuildTableSet is the complete in-memory row set for every pass-one row
// table. Element order is irrelevant: commitments and openings assign leaf
// positions by sorting the unique table keys.
type BuildTableSet struct {
	SelectedModules       []SelectedModuleRow
	SelectedModulePaths   []SelectedModulePathRow
	Packages              []PackageRow
	SelectedFiles         []SelectedFileRow
	RootedOwnersDeclared  []OwnerIndexRow
	RootedOwnersEffective []OwnerIndexRow
}

// tableRow is one validated row with its exact table key.
type tableRow struct {
	key  LookupKey
	leaf OpeningLeaf
}

var buildTableOrder = []TableKind{
	TableSelectedModules,
	TableSelectedModulePaths,
	TablePackages,
	TableSelectedFiles,
	TableRootedOwnersDeclared,
	TableRootedOwnersEffective,
}

// tableForLookup maps one lookup kind to its unique row table.
func tableForLookup(kind LookupKind) (TableKind, error) {
	switch kind {
	case LookupSelectedModule:
		return TableSelectedModules, nil
	case LookupSelectedModulePath:
		return TableSelectedModulePaths, nil
	case LookupPackage:
		return TablePackages, nil
	case LookupRootedOwnerDeclared:
		return TableRootedOwnersDeclared, nil
	case LookupRootedOwnerEffective:
		return TableRootedOwnersEffective, nil
	case LookupSelectedFile:
		return TableSelectedFiles, nil
	default:
		return "", fmt.Errorf("unknown lookup kind %q", kind)
	}
}

func lookupKindForTable(table TableKind) (LookupKind, error) {
	switch table {
	case TableSelectedModules:
		return LookupSelectedModule, nil
	case TableSelectedModulePaths:
		return LookupSelectedModulePath, nil
	case TablePackages:
		return LookupPackage, nil
	case TableRootedOwnersDeclared:
		return LookupRootedOwnerDeclared, nil
	case TableRootedOwnersEffective:
		return LookupRootedOwnerEffective, nil
	case TableSelectedFiles:
		return LookupSelectedFile, nil
	default:
		return "", fmt.Errorf("table %q is not a pass-one row table", table)
	}
}

// rows validates and sorts one complete table. Positions in the returned slice
// are the canonical leaf indices.
func (s BuildTableSet) rows(table TableKind) ([]tableRow, error) {
	var rows []tableRow
	switch table {
	case TableSelectedModules:
		rows = make([]tableRow, len(s.SelectedModules))
		for i := range s.SelectedModules {
			row := &s.SelectedModules[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("selected_modules row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupSelectedModule, Key: row.Path},
				leaf: OpeningLeaf{Module: row},
			}
		}
	case TableSelectedModulePaths:
		rows = make([]tableRow, len(s.SelectedModulePaths))
		for i := range s.SelectedModulePaths {
			row := &s.SelectedModulePaths[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("selected_module_paths row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupSelectedModulePath, Key: row.Path},
				leaf: OpeningLeaf{ModulePath: row},
			}
		}
	case TablePackages:
		rows = make([]tableRow, len(s.Packages))
		for i := range s.Packages {
			row := &s.Packages[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("packages row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupPackage, Key: row.ImportPath},
				leaf: OpeningLeaf{Package: row},
			}
		}
	case TableSelectedFiles:
		rows = make([]tableRow, len(s.SelectedFiles))
		for i := range s.SelectedFiles {
			row := &s.SelectedFiles[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("selected_files row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupSelectedFile, Key: row.Path, Package: row.Package},
				leaf: OpeningLeaf{File: row},
			}
		}
	case TableRootedOwnersDeclared:
		rows = make([]tableRow, len(s.RootedOwnersDeclared))
		for i := range s.RootedOwnersDeclared {
			row := &s.RootedOwnersDeclared[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("rooted_owners_declared row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupRootedOwnerDeclared, Key: row.ModulePath},
				leaf: OpeningLeaf{Owner: row},
			}
		}
	case TableRootedOwnersEffective:
		rows = make([]tableRow, len(s.RootedOwnersEffective))
		for i := range s.RootedOwnersEffective {
			row := &s.RootedOwnersEffective[i]
			if err := row.validate(); err != nil {
				return nil, fmt.Errorf("rooted_owners_effective row %d: %w", i, err)
			}
			rows[i] = tableRow{
				key:  LookupKey{Kind: LookupRootedOwnerEffective, Key: row.ModulePath},
				leaf: OpeningLeaf{Owner: row},
			}
		}
	default:
		return nil, fmt.Errorf("table %q is not a pass-one row table", table)
	}
	if len(rows) > maxTableLeaves {
		return nil, fmt.Errorf("table %q has %d rows, exceeding the supported maximum of %d", table, len(rows), maxTableLeaves)
	}
	sort.Slice(rows, func(i, j int) bool {
		return lookupKeySortKey(rows[i].key) < lookupKeySortKey(rows[j].key)
	})
	for i := 1; i < len(rows); i++ {
		if lookupKeyProjection(rows[i-1].key) == lookupKeyProjection(rows[i].key) {
			return nil, fmt.Errorf("table %q repeats key %q", table, lookupKeyProjection(rows[i].key))
		}
	}
	return rows, nil
}

// CommitBuildTables sorts each named table by its unique key, validates every
// row, and returns the complete table commitments. The commitment covers every
// row, including rows for which no lookup opening is requested.
func CommitBuildTables(set BuildTableSet) (BuildSelectionTables, error) {
	var tables BuildSelectionTables
	for _, table := range buildTableOrder {
		rows, err := set.rows(table)
		if err != nil {
			return BuildSelectionTables{}, err
		}
		commitment, err := commitTableRows(table, rows)
		if err != nil {
			return BuildSelectionTables{}, err
		}
		switch table {
		case TableSelectedModules:
			tables.SelectedModules = commitment
		case TableSelectedModulePaths:
			tables.SelectedModulePaths = commitment
		case TablePackages:
			tables.Packages = commitment
		case TableSelectedFiles:
			tables.SelectedFiles = commitment
		case TableRootedOwnersDeclared:
			tables.RootedOwnersDeclared = commitment
		case TableRootedOwnersEffective:
			tables.RootedOwnersEffective = commitment
		}
	}
	if err := tables.validate(); err != nil {
		return BuildSelectionTables{}, err
	}
	return tables, nil
}

func commitTableRows(table TableKind, rows []tableRow) (TableCommitment, error) {
	leaves := make([][sha256.Size]byte, len(rows))
	for i := range rows {
		leaf, err := tableLeafHash(table, i, rows[i].leaf)
		if err != nil {
			return TableCommitment{}, err
		}
		leaves[i] = leaf
	}
	return TableCommitment{
		Table: table,
		Root:  tableRootHex(table, leaves),
		Count: len(rows),
	}, nil
}

// CommitEventBucket commits every event in one root or unit bucket. Event rows
// must carry contiguous indices starting at zero; the returned count is the
// complete bucket length. A census opening for selected events cannot
// authenticate this bucket: verification recomputes the root from every row.
func CommitEventBucket(table TableKind, events []EventRow) (TableCommitment, error) {
	if table != TableRootEvents && table != TableUnitEvents {
		return TableCommitment{}, fmt.Errorf("table %q is not an event bucket", table)
	}
	ordered := append([]EventRow(nil), events...)
	if len(ordered) > maxTableLeaves {
		return TableCommitment{}, fmt.Errorf("%s has %d events, exceeding the supported maximum of %d", table, len(ordered), maxTableLeaves)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Index < ordered[j].Index })
	for i := range ordered {
		if err := ordered[i].validate(); err != nil {
			return TableCommitment{}, fmt.Errorf("%s event %d: %w", table, i, err)
		}
		if ordered[i].Index != i {
			return TableCommitment{}, fmt.Errorf("%s event indices must be contiguous from zero: got %d at position %d", table, ordered[i].Index, i)
		}
	}
	leaves := make([][sha256.Size]byte, len(ordered))
	for i := range ordered {
		leaf, err := tableLeafHash(table, i, ordered[i])
		if err != nil {
			return TableCommitment{}, err
		}
		leaves[i] = leaf
	}
	return TableCommitment{
		Table: table,
		Root:  tableRootHex(table, leaves),
		Count: len(ordered),
	}, nil
}

// CommitRootEvents binds a root identity to its complete event bucket.
func CommitRootEvents(root RootIdentity, events []EventRow) (RootCommitment, error) {
	if err := root.validate(); err != nil {
		return RootCommitment{}, err
	}
	commitment, err := CommitEventBucket(TableRootEvents, events)
	if err != nil {
		return RootCommitment{}, err
	}
	return RootCommitment{Root: root, Events: commitment}, nil
}

// CommitUnitEvents binds a unit identity to its complete event bucket.
func CommitUnitEvents(unit UnitID, events []EventRow) (UnitCommitment, error) {
	if err := unit.validate(); err != nil {
		return UnitCommitment{}, err
	}
	commitment, err := CommitEventBucket(TableUnitEvents, events)
	if err != nil {
		return UnitCommitment{}, err
	}
	return UnitCommitment{Unit: unit, Events: commitment}, nil
}

// MembershipOpening is one verified membership row. Position is the
// authenticated zero-based leaf index; the row is the authenticated row.
type MembershipOpening struct {
	Table    TableKind
	Key      LookupKey
	Position int
	Row      OpeningLeaf
}

// NonmembershipOpening is one verified absence. Empty is set only for an
// authenticated empty table. Otherwise exactly the boundary leaf or the two
// adjacent boundary leaves are carried.
type NonmembershipOpening struct {
	Table TableKind
	Key   LookupKey
	Empty bool
	// Before is the nearest authenticated row below the missing key.
	Before *OpeningLeaf
	// After is the nearest authenticated row above the missing key.
	After *OpeningLeaf
}

// LookupResult is exactly one of a verified membership or a verified
// nonmembership proof.
type LookupResult struct {
	Membership    *MembershipOpening
	Nonmembership *NonmembershipOpening
}

// VerifyLookup verifies one wire opening against one signed table
// commitment. It reconstructs the root from each leaf row and its
// authentication path, deriving path orientation and length from the leaf
// position and the commitment count. It rejects missing, extra and
// wrong-length paths, nonadjacent or misordered boundary leaves, a wrong
// position, count or table, altered rows and an unauthenticated empty table.
func VerifyLookup(commitment TableCommitment, opening TableOpening) (LookupResult, error) {
	if err := commitment.validate(); err != nil {
		return LookupResult{}, err
	}
	if commitment.Count > maxTableLeaves {
		return LookupResult{}, fmt.Errorf("table count %d exceeds the supported maximum of %d", commitment.Count, maxTableLeaves)
	}
	if err := opening.validate(commitment.Count); err != nil {
		return LookupResult{}, err
	}
	if opening.Table != commitment.Table {
		return LookupResult{}, fmt.Errorf("opening table %q does not match commitment table %q", opening.Table, commitment.Table)
	}
	if opening.Kind == OpeningComplete {
		return LookupResult{}, fmt.Errorf("row lookup cannot use a complete event-bucket opening")
	}
	key, err := lookupKeyForOpening(opening)
	if err != nil {
		return LookupResult{}, err
	}
	if err := validateOpeningPaths(opening, commitment.Count); err != nil {
		return LookupResult{}, err
	}
	if commitment.Count == 0 {
		if opening.Kind != OpeningNonmembership || len(opening.Leaves) != 0 {
			return LookupResult{}, fmt.Errorf("empty table requires a zero-leaf nonmembership opening")
		}
		if commitment.Root != emptyTableRootHex(commitment.Table) {
			return LookupResult{}, fmt.Errorf("empty table root does not match the authenticated empty root")
		}
		return LookupResult{Nonmembership: &NonmembershipOpening{
			Table: commitment.Table,
			Key:   key,
			Empty: true,
		}}, nil
	}
	if len(opening.Leaves) == 0 {
		return LookupResult{}, fmt.Errorf("nonempty table requires authenticated boundary leaves")
	}
	var tableTreeHash [sha256.Size]byte
	for i, leaf := range opening.Leaves {
		if leaf.Position < 0 || leaf.Position >= commitment.Count {
			return LookupResult{}, fmt.Errorf("opening leaf position %d is outside count %d", leaf.Position, commitment.Count)
		}
		digest, err := verifyLeafPath(opening.Table, leaf.Position, commitment.Count, opening.Paths[i], leaf)
		if err != nil {
			return LookupResult{}, err
		}
		if i == 0 {
			tableTreeHash = digest
		} else if digest != tableTreeHash {
			return LookupResult{}, fmt.Errorf("nonmembership boundary leaves do not authenticate to the same table root")
		}
	}
	expectedRoot := tableRootFromTreeHashHex(commitment.Table, commitment.Count, tableTreeHash)
	if expectedRoot != commitment.Root {
		return LookupResult{}, fmt.Errorf("authenticated table root does not match the signed commitment")
	}
	query := lookupKeyProjection(key)
	switch opening.Kind {
	case OpeningMembership:
		if len(opening.Leaves) != 1 {
			return LookupResult{}, fmt.Errorf("membership opening requires exactly one leaf")
		}
		leaf := opening.Leaves[0]
		leafKey := leafLookupKey(opening.Table, leaf)
		if lookupKeyProjection(leafKey) != query {
			return LookupResult{}, fmt.Errorf("membership leaf key %q does not match lookup key %q", lookupKeyProjection(leafKey), query)
		}
		return LookupResult{Membership: &MembershipOpening{
			Table:    commitment.Table,
			Key:      key,
			Position: leaf.Position,
			Row:      leaf,
		}}, nil
	case OpeningNonmembership:
		switch len(opening.Leaves) {
		case 1:
			leaf := opening.Leaves[0]
			leafKey := lookupKeyProjection(leafLookupKey(opening.Table, leaf))
			switch {
			case leaf.Position == 0 && query < leafKey:
				return LookupResult{Nonmembership: &NonmembershipOpening{
					Table: commitment.Table, Key: key, After: &opening.Leaves[0],
				}}, nil
			case leaf.Position == commitment.Count-1 && leafKey < query:
				return LookupResult{Nonmembership: &NonmembershipOpening{
					Table: commitment.Table, Key: key, Before: &opening.Leaves[0],
				}}, nil
			default:
				return LookupResult{}, fmt.Errorf("single nonmembership leaf is not the authenticated first or last boundary")
			}
		case 2:
			before, after := opening.Leaves[0], opening.Leaves[1]
			beforeKey := lookupKeyProjection(leafLookupKey(opening.Table, before))
			afterKey := lookupKeyProjection(leafLookupKey(opening.Table, after))
			if after.Position != before.Position+1 {
				return LookupResult{}, fmt.Errorf("nonmembership boundary leaves are not adjacent")
			}
			if !(beforeKey < query && query < afterKey) {
				return LookupResult{}, fmt.Errorf("nonmembership boundary leaves do not bracket the lookup key")
			}
			return LookupResult{Nonmembership: &NonmembershipOpening{
				Table: commitment.Table, Key: key,
				Before: &opening.Leaves[0], After: &opening.Leaves[1],
			}}, nil
		}
	}
	return LookupResult{}, fmt.Errorf("unsupported row opening kind %q", opening.Kind)
}

// VerifyEventBucket verifies a complete root/unit event bucket by recomputing
// the commitment over every indexed event. Selective openings are rejected.
// Complete buckets may omit paths for full recomputation; supplied paths are
// checked against the exact tree paths.
func VerifyEventBucket(commitment TableCommitment, opening TableOpening) error {
	if err := commitment.validate(); err != nil {
		return err
	}
	if commitment.Table != TableRootEvents && commitment.Table != TableUnitEvents {
		return fmt.Errorf("commitment table %q is not an event bucket", commitment.Table)
	}
	if err := opening.validate(commitment.Count); err != nil {
		return err
	}
	if opening.Table != commitment.Table {
		return fmt.Errorf("opening table %q does not match commitment table %q", opening.Table, commitment.Table)
	}
	if opening.Kind != OpeningComplete {
		return fmt.Errorf("event bucket requires a complete opening")
	}
	if commitment.Count == 0 {
		if len(opening.Leaves) != 0 {
			return fmt.Errorf("empty event bucket carries %d leaves", len(opening.Leaves))
		}
		if commitment.Root != emptyTableRootHex(commitment.Table) {
			return fmt.Errorf("empty event bucket root does not match the authenticated empty root")
		}
		return nil
	}
	if len(opening.Leaves) != commitment.Count {
		return fmt.Errorf("event bucket opening carries %d of %d leaves", len(opening.Leaves), commitment.Count)
	}
	leaves := make([][sha256.Size]byte, commitment.Count)
	for i := range opening.Leaves {
		leaf := opening.Leaves[i]
		if leaf.Position != i {
			return fmt.Errorf("complete event bucket positions must be contiguous from zero")
		}
		digest, err := tableLeafHash(commitment.Table, i, leaf)
		if err != nil {
			return err
		}
		leaves[i] = digest
	}
	if got := tableRootHex(commitment.Table, leaves); got != commitment.Root {
		return fmt.Errorf("recomputed event bucket root does not match the signed commitment")
	}
	if len(opening.Paths) != 0 {
		tree := &tableTree{table: commitment.Table, leaves: leaves, cache: make(map[[2]int][sha256.Size]byte)}
		for i := range opening.Leaves {
			want, err := tree.path(i)
			if err != nil {
				return err
			}
			if !slices.Equal(opening.Paths[i], want) {
				return fmt.Errorf("complete event bucket path %d is not the exact leaf-to-root path", i)
			}
		}
	}
	return nil
}

// OpenLookup constructs the exact membership or nonmembership opening for one
// lookup key and the complete table set. The set order is irrelevant; rows are
// sorted by their unique table keys. The returned paths are ordered from the
// leaf to the root. Returned leaf rows reference the supplied set's backing
// arrays, which the caller must not mutate while the openings are in use.
func OpenLookup(set BuildTableSet, key LookupKey) (TableOpening, error) {
	if err := key.validate(); err != nil {
		return TableOpening{}, err
	}
	table, err := tableForLookup(key.Kind)
	if err != nil {
		return TableOpening{}, err
	}
	rows, err := set.rows(table)
	if err != nil {
		return TableOpening{}, err
	}
	tree, err := newTableTree(table, rows)
	if err != nil {
		return TableOpening{}, err
	}
	query := lookupKeyProjection(key)
	position := sort.Search(len(rows), func(i int) bool {
		return lookupKeyProjection(rows[i].key) >= query
	})
	found := position < len(rows) && lookupKeyProjection(rows[position].key) == query
	opening := TableOpening{Table: table, Key: key.Key, Package: key.Package}
	if found {
		leaf := rows[position].leaf
		leaf.Position = position
		path, err := tree.path(position)
		if err != nil {
			return TableOpening{}, err
		}
		opening.Kind = OpeningMembership
		opening.Leaves = []OpeningLeaf{leaf}
		opening.Paths = [][]string{path}
		return opening, nil
	}
	opening.Kind = OpeningNonmembership
	opening.Leaves = []OpeningLeaf{}
	opening.Paths = [][]string{}
	switch len(rows) {
	case 0:
		return opening, nil
	default:
		if position == 0 {
			return appendNonmembershipLeaf(opening, tree, rows, 0)
		}
		if position == len(rows) {
			return appendNonmembershipLeaf(opening, tree, rows, len(rows)-1)
		}
		opening, err = appendNonmembershipLeaf(opening, tree, rows, position-1)
		if err != nil {
			return TableOpening{}, err
		}
		return appendNonmembershipLeaf(opening, tree, rows, position)
	}
}

func appendNonmembershipLeaf(opening TableOpening, tree *tableTree, rows []tableRow, index int) (TableOpening, error) {
	leaf := rows[index].leaf
	leaf.Position = index
	path, err := tree.path(index)
	if err != nil {
		return TableOpening{}, err
	}
	opening.Leaves = append(opening.Leaves, leaf)
	opening.Paths = append(opening.Paths, path)
	return opening, nil
}

func lookupKeyForOpening(opening TableOpening) (LookupKey, error) {
	kind, err := lookupKindForTable(opening.Table)
	if err != nil {
		return LookupKey{}, err
	}
	return LookupKey{Kind: kind, Key: opening.Key, Package: opening.Package}, nil
}

func leafLookupKey(table TableKind, leaf OpeningLeaf) LookupKey {
	switch table {
	case TableSelectedModules:
		if leaf.Module == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupSelectedModule, Key: leaf.Module.Path}
	case TableSelectedModulePaths:
		if leaf.ModulePath == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupSelectedModulePath, Key: leaf.ModulePath.Path}
	case TablePackages:
		if leaf.Package == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupPackage, Key: leaf.Package.ImportPath}
	case TableSelectedFiles:
		if leaf.File == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupSelectedFile, Key: leaf.File.Path, Package: leaf.File.Package}
	case TableRootedOwnersDeclared:
		if leaf.Owner == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupRootedOwnerDeclared, Key: leaf.Owner.ModulePath}
	case TableRootedOwnersEffective:
		if leaf.Owner == nil {
			return LookupKey{}
		}
		return LookupKey{Kind: LookupRootedOwnerEffective, Key: leaf.Owner.ModulePath}
	default:
		return LookupKey{}
	}
}

// validateOpeningPaths enforces the authentication-path shape before any hash
// is trusted. Row openings carry exactly one path per leaf, each with the depth
// derived from its position and the signed count. Complete event buckets may
// omit paths for full recomputation, but supplied paths must have the same
// exact shape.
func validateOpeningPaths(opening TableOpening, count int) error {
	if count < 0 {
		return fmt.Errorf("table count must not be negative")
	}
	if opening.Table == TableRootEvents || opening.Table == TableUnitEvents {
		return opening.validatePaths(count, true)
	}
	return opening.validatePaths(count, false)
}

// verifyLeafPath recomputes one leaf hash and folds it to the table tree hash
// using the authenticated position and count. Orientation is derived from the
// deterministic tree shape; the path itself contributes only sibling digests.
func verifyLeafPath(table TableKind, position, count int, path []string, leaf OpeningLeaf) ([sha256.Size]byte, error) {
	steps, err := merkleSteps(position, count)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if len(path) != len(steps) {
		return [sha256.Size]byte{}, fmt.Errorf("leaf %d carries %d path entries, want %d", position, len(path), len(steps))
	}
	current, err := tableLeafHash(table, position, leaf)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	for i, step := range steps {
		raw, err := hex.DecodeString(path[i])
		if err != nil || len(raw) != sha256.Size {
			return [sha256.Size]byte{}, fmt.Errorf("leaf %d authentication path entry %d is not a SHA-256 digest", position, i)
		}
		var sibling [sha256.Size]byte
		copy(sibling[:], raw)
		if step.siblingLeft {
			current = hashTableNode(sibling, current)
		} else {
			current = hashTableNode(current, sibling)
		}
	}
	return current, nil
}

// merkleStep names the sibling subtree at one level of the leaf-to-root path.
type merkleStep struct {
	siblingLeft bool
	lo, hi      int
}

// merkleSteps derives the bottom-up path shape for one leaf. The tree splits
// at the largest power of two strictly below the subtree size.
func merkleSteps(position, count int) ([]merkleStep, error) {
	if count <= 0 {
		return nil, fmt.Errorf("leaf position requires a positive table count")
	}
	if count > maxTableLeaves {
		return nil, fmt.Errorf("table count %d exceeds the supported maximum of %d", count, maxTableLeaves)
	}
	if position < 0 || position >= count {
		return nil, fmt.Errorf("leaf position %d is outside count %d", position, count)
	}
	return merkleStepsRange(position, 0, count), nil
}

func merkleStepsRange(position, lo, hi int) []merkleStep {
	if hi-lo == 1 {
		return nil
	}
	split := lo + largestPowerBelow(hi-lo)
	if position < split {
		steps := merkleStepsRange(position, lo, split)
		return append(steps, merkleStep{siblingLeft: false, lo: split, hi: hi})
	}
	steps := merkleStepsRange(position, split, hi)
	return append(steps, merkleStep{siblingLeft: true, lo: lo, hi: split})
}

// largestPowerBelow returns the largest power of two strictly below n for
// n >= 2. bits.Len avoids the signed overflow that a repeated left shift
// would hit for counts near the integer limit.
func largestPowerBelow(n int) int {
	if n <= 2 {
		return 1
	}
	return 1 << (bits.Len(uint(n-1)) - 1)
}

// tableTree computes leaf hashes and memoizes subtree hashes so a table is
// hashed once per commit or opening generation.
type tableTree struct {
	table  TableKind
	leaves [][sha256.Size]byte
	cache  map[[2]int][sha256.Size]byte
}

func newTableTree(table TableKind, rows []tableRow) (*tableTree, error) {
	tree := &tableTree{
		table:  table,
		leaves: make([][sha256.Size]byte, len(rows)),
		cache:  make(map[[2]int][sha256.Size]byte),
	}
	for i := range rows {
		leaf, err := tableLeafHash(table, i, rows[i].leaf)
		if err != nil {
			return nil, err
		}
		tree.leaves[i] = leaf
	}
	return tree, nil
}

func (t *tableTree) hash(lo, hi int) [sha256.Size]byte {
	if hi-lo == 1 {
		return t.leaves[lo]
	}
	key := [2]int{lo, hi}
	if cached, ok := t.cache[key]; ok {
		return cached
	}
	split := lo + largestPowerBelow(hi-lo)
	digest := hashTableNode(t.hash(lo, split), t.hash(split, hi))
	t.cache[key] = digest
	return digest
}

func (t *tableTree) path(position int) ([]string, error) {
	steps, err := merkleSteps(position, len(t.leaves))
	if err != nil {
		return nil, err
	}
	path := make([]string, len(steps))
	for i, step := range steps {
		sibling := t.hash(step.lo, step.hi)
		path[i] = hex.EncodeToString(sibling[:])
	}
	return path, nil
}

// tableLeafHash commits the leaf domain, table ID, leaf index and canonical
// row bytes.
func tableLeafHash(table TableKind, position int, row any) ([sha256.Size]byte, error) {
	if err := table.validate(); err != nil {
		return [sha256.Size]byte{}, err
	}
	if position < 0 {
		return [sha256.Size]byte{}, fmt.Errorf("table leaf position must not be negative")
	}
	raw, err := canonicalRowBytes(row)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	index := strconv.Itoa(position)
	input := make([]byte, 0, len(DomainTableLeaf)+1+len(table)+1+len(index)+1+len(raw))
	input = append(input, DomainTableLeaf...)
	input = append(input, 0)
	input = append(input, table...)
	input = append(input, 0)
	input = append(input, index...)
	input = append(input, 0)
	input = append(input, raw...)
	return sha256.Sum256(input), nil
}

// canonicalRowBytes renders one leaf row. OpeningLeaf carries exactly one row;
// all other callers pass a row value or pointer directly.
func canonicalRowBytes(row any) ([]byte, error) {
	if leaf, ok := row.(OpeningLeaf); ok {
		leafRow, err := openingLeafRow(leaf)
		if err != nil {
			return nil, err
		}
		return EncodeCanonical(leafRow)
	}
	if leaf, ok := row.(*OpeningLeaf); ok {
		leafRow, err := openingLeafRow(*leaf)
		if err != nil {
			return nil, err
		}
		return EncodeCanonical(leafRow)
	}
	return EncodeCanonical(row)
}

func openingLeafRow(leaf OpeningLeaf) (any, error) {
	present := 0
	var row any
	if leaf.Module != nil {
		present++
		row = leaf.Module
	}
	if leaf.ModulePath != nil {
		present++
		row = leaf.ModulePath
	}
	if leaf.Package != nil {
		present++
		row = leaf.Package
	}
	if leaf.File != nil {
		present++
		row = leaf.File
	}
	if leaf.Owner != nil {
		present++
		row = leaf.Owner
	}
	if leaf.Event != nil {
		present++
		row = leaf.Event
	}
	if present != 1 {
		return nil, fmt.Errorf("opening leaf must carry exactly one row")
	}
	return row, nil
}

func hashTableNode(left, right [sha256.Size]byte) [sha256.Size]byte {
	var input [len(DomainTableNode) + 1 + 2*sha256.Size]byte
	copy(input[:], DomainTableNode)
	offset := len(DomainTableNode)
	input[offset] = 0
	offset++
	copy(input[offset:], left[:])
	offset += sha256.Size
	copy(input[offset:], right[:])
	return sha256.Sum256(input[:])
}

func emptyTableRootHex(table TableKind) string {
	digest := domainDigest(DomainTableEmpty, []byte(table))
	return hex.EncodeToString(digest[:])
}

func tableRootFromTreeHashHex(table TableKind, count int, treeHash [sha256.Size]byte) string {
	if count == 0 {
		return emptyTableRootHex(table)
	}
	encodedCount := strconv.Itoa(count)
	input := make([]byte, 0, len(DomainTableRoot)+1+len(table)+1+len(encodedCount)+1+sha256.Size)
	input = append(input, DomainTableRoot...)
	input = append(input, 0)
	input = append(input, table...)
	input = append(input, 0)
	input = append(input, encodedCount...)
	input = append(input, 0)
	input = append(input, treeHash[:]...)
	digest := sha256.Sum256(input)
	return hex.EncodeToString(digest[:])
}

func tableRootHex(table TableKind, leaves [][sha256.Size]byte) string {
	if len(leaves) == 0 {
		return emptyTableRootHex(table)
	}
	if len(leaves) == 1 {
		return tableRootFromTreeHashHex(table, 1, leaves[0])
	}
	tree := &tableTree{table: table, leaves: leaves, cache: make(map[[2]int][sha256.Size]byte)}
	root := tree.hash(0, len(leaves))
	return tableRootFromTreeHashHex(table, len(leaves), root)
}
