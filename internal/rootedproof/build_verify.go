package rootedproof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
)

// VerifiedBuild is the opaque result of a successful pass-one verification. A
// caller cannot construct a valid value: only VerifyBuildAttestation sets the
// verified flag, and every linkage lookup is checked against the signed table
// commitments before it is stored here.
type VerifiedBuild struct {
	verified        bool
	statement       BuildStatement
	envelopeDigest  string
	statementDigest string
	proofIdentity   string
	lookups         map[LookupKey]LookupResult
	lookupOrder     []LookupKey
}

// Valid reports whether this value was produced by VerifyBuildAttestation.
func (v VerifiedBuild) Valid() bool { return v.verified }

func (v VerifiedBuild) requireVerified() error {
	if !v.verified {
		return fmt.Errorf("verified build is not authenticated")
	}
	return nil
}

// Outcome returns the signed outcome. A gap exposes no linkage lookups.
func (v VerifiedBuild) Outcome() BuildOutcome { return v.statement.Outcome }

// Variant returns the signed pass-one variant.
func (v VerifiedBuild) Variant() Variant { return v.statement.Variant }

// Observation returns the full pass-one observation identity.
func (v VerifiedBuild) Observation() ObservationIdentity { return v.statement.Observation }

// RequestDigest returns the authenticated canonical request digest.
func (v VerifiedBuild) RequestDigest() string { return v.statement.RequestDigest }

// StatementDigest returns the domain-separated digest of the signed statement.
func (v VerifiedBuild) StatementDigest() string { return v.statementDigest }

// EnvelopeDigest returns the plain SHA-256 of the accepted envelope bytes. It
// is the observation transport join, not a trust anchor.
func (v VerifiedBuild) EnvelopeDigest() string { return v.envelopeDigest }

// ProofIdentity returns the domain-separated digest of the verified opening
// set.
func (v VerifiedBuild) ProofIdentity() string { return v.proofIdentity }

// TrustEpoch returns the signed trust epoch.
func (v VerifiedBuild) TrustEpoch() string { return v.statement.TrustEpoch }

// KeyID returns the signed key ID.
func (v VerifiedBuild) KeyID() string { return v.statement.KeyID }

// CompleteSelection returns the signed complete selection. The second result
// is false for a gap.
func (v VerifiedBuild) CompleteSelection() (CompleteSelection, bool) {
	if v.statement.Outcome != BuildComplete || v.statement.Complete == nil {
		return CompleteSelection{}, false
	}
	return *v.statement.Complete, true
}

// Tables returns the signed table commitments. A gap has no tables.
func (v VerifiedBuild) Tables() (BuildSelectionTables, bool) {
	complete, ok := v.CompleteSelection()
	if !ok {
		return BuildSelectionTables{}, false
	}
	return complete.Tables, true
}

// Residuals returns a detached copy of the signed gap residuals. A complete
// statement returns nil.
func (v VerifiedBuild) Residuals() []Residual {
	if v.statement.Gap == nil {
		return nil
	}
	residuals := make([]Residual, len(v.statement.Gap.Residuals))
	for i, residual := range v.statement.Gap.Residuals {
		residuals[i] = cloneResidual(residual)
	}
	return residuals
}

// Lookup returns the verified membership or nonmembership proof for one exact
// request lookup key. A signed gap, an unrequested key or an invalid value
// returns an error instead of unauthenticated absence.
func (v VerifiedBuild) Lookup(key LookupKey) (LookupResult, error) {
	if err := v.requireVerified(); err != nil {
		return LookupResult{}, err
	}
	if err := key.validate(); err != nil {
		return LookupResult{}, err
	}
	if v.statement.Outcome != BuildComplete {
		return LookupResult{}, fmt.Errorf("signed gap exposes no linkage lookup")
	}
	result, ok := v.lookups[key]
	if !ok {
		return LookupResult{}, fmt.Errorf("lookup key %q is not among the exact verified queries", lookupKeySortKey(key))
	}
	return cloneLookupResult(result), nil
}

// Lookups returns every verified lookup in request order. Each result is a
// detached copy; mutating a returned row cannot change this VerifiedBuild.
func (v VerifiedBuild) Lookups() []LookupResult {
	if !v.verified || v.statement.Outcome != BuildComplete {
		return nil
	}
	results := make([]LookupResult, 0, len(v.lookupOrder))
	for _, key := range v.lookupOrder {
		results = append(results, cloneLookupResult(v.lookups[key]))
	}
	return results
}

// VerifyBuildAttestation strictly decodes one pass-one envelope and verifies
// it against the independently expected request and the independently
// configured trust policy. It performs no filesystem, network or toolchain
// access. Success requires:
//
//   - canonical envelope bytes and a valid wire shape;
//   - a signed statement over the exact expected request digest;
//   - the expected variant, full observation identity, policy epoch, measured
//     build identity and input digest;
//   - a key authorized for this epoch, statement kind and selection semantics;
//   - a valid Ed25519 signature over the domain-separated statement;
//   - for complete outcomes, exactly one authenticated opening per request
//     lookup key and no additional openings.
//
// A signed gap verifies only as a gap and carries no linkage lookups.
func VerifyBuildAttestation(expected BuildRequest, policy TrustPolicy, envelope []byte) (VerifiedBuild, error) {
	if err := expected.validate(); err != nil {
		return VerifiedBuild{}, fmt.Errorf("expected build request: %w", err)
	}
	attestation, err := DecodeBuildAttestation(envelope)
	if err != nil {
		return VerifiedBuild{}, err
	}
	if err := policy.validate(); err != nil {
		return VerifiedBuild{}, fmt.Errorf("trust policy: %w", err)
	}
	statement := attestation.Statement
	if statement.Outcome == BuildComplete {
		if statement.Complete == nil {
			return VerifiedBuild{}, fmt.Errorf("complete statement is missing its complete body")
		}
		if err := validateBuildTableCommitments(statement.Complete.Tables); err != nil {
			return VerifiedBuild{}, err
		}
	}
	requestDigest, err := BuildRequestDigest(expected)
	if err != nil {
		return VerifiedBuild{}, err
	}
	if statement.RequestDigest != requestDigest {
		return VerifiedBuild{}, fmt.Errorf("signed statement does not bind the expected request")
	}
	if statement.Variant != expected.Variant {
		return VerifiedBuild{}, fmt.Errorf("signed variant %q does not match expected variant %q", statement.Variant, expected.Variant)
	}
	if statement.Observation != expected.Observation {
		return VerifiedBuild{}, fmt.Errorf("signed observation does not match the expected observation key")
	}
	if statement.TrustEpoch != expected.PolicyEpoch {
		return VerifiedBuild{}, fmt.Errorf("signed trust epoch %q does not match the expected policy epoch %q", statement.TrustEpoch, expected.PolicyEpoch)
	}
	if statement.Semantics != SelectionSemantics {
		return VerifiedBuild{}, fmt.Errorf("unsupported selection semantics %q", statement.Semantics)
	}
	if statement.MeasuredBuildDigest != expected.Build.MeasuredIdentity {
		return VerifiedBuild{}, fmt.Errorf("signed measured build identity does not match the expected measured identity")
	}
	if statement.InputDigest != expected.Case.InputDigest {
		return VerifiedBuild{}, fmt.Errorf("signed input digest does not match the expected case input digest")
	}
	publicKey, err := policy.authorizedKey(statement.TrustEpoch, statement.KeyID, StatementKindBuild, SelectionSemantics)
	if err != nil {
		return VerifiedBuild{}, err
	}
	if err := verifyStatementSignature(statement, publicKey, attestation.Signature); err != nil {
		return VerifiedBuild{}, err
	}
	signingInput, err := BuildStatementSigningInput(statement)
	if err != nil {
		return VerifiedBuild{}, err
	}
	statementDigest := sha256.Sum256(signingInput)
	proofIdentity, err := BuildProofIdentity(attestation.Openings)
	if err != nil {
		return VerifiedBuild{}, fmt.Errorf("proof identity: %w", err)
	}
	verified := VerifiedBuild{
		verified:        true,
		statement:       statement,
		envelopeDigest:  BuildEnvelopeDigest(envelope),
		statementDigest: hex.EncodeToString(statementDigest[:]),
		proofIdentity:   proofIdentity,
	}
	if statement.Outcome == BuildGap {
		if len(attestation.Openings) != 0 {
			return VerifiedBuild{}, fmt.Errorf("signed gap carries openings")
		}
		return verified, nil
	}
	if statement.Complete == nil {
		return VerifiedBuild{}, fmt.Errorf("complete statement is missing its complete body")
	}
	lookups, order, err := verifyBuildLookups(expected.Inputs.LookupKeys, statement.Complete.Tables, attestation.Openings)
	if err != nil {
		return VerifiedBuild{}, err
	}
	verified.lookups = lookups
	verified.lookupOrder = order
	return verified, nil
}

// verifyBuildLookups requires exact proof coverage: every expected lookup key
// has exactly one opening for its unique table and the opening authenticates
// against the signed commitment. Extra openings, duplicate queries and
// misplaced tables are rejected.
func verifyBuildLookups(keys []LookupKey, tables BuildSelectionTables, openings []TableOpening) (map[LookupKey]LookupResult, []LookupKey, error) {
	if len(openings) != len(keys) {
		return nil, nil, fmt.Errorf("proof carries %d openings for %d expected lookup keys", len(openings), len(keys))
	}
	byKey := make(map[LookupKey]int, len(openings))
	for i, opening := range openings {
		key, err := lookupKeyForOpening(opening)
		if err != nil {
			return nil, nil, err
		}
		if _, exists := byKey[key]; exists {
			return nil, nil, fmt.Errorf("proof repeats lookup key %q", lookupKeySortKey(key))
		}
		byKey[key] = i
	}
	lookups := make(map[LookupKey]LookupResult, len(keys))
	order := make([]LookupKey, 0, len(keys))
	for _, key := range keys {
		index, ok := byKey[key]
		if !ok {
			return nil, nil, fmt.Errorf("proof is missing lookup key %q", lookupKeySortKey(key))
		}
		delete(byKey, key)
		table, err := tableForLookup(key.Kind)
		if err != nil {
			return nil, nil, err
		}
		commitment, err := commitmentForTable(tables, table)
		if err != nil {
			return nil, nil, err
		}
		opening := openings[index]
		if opening.Table != table {
			return nil, nil, fmt.Errorf("lookup key %q is in table %q, want %q", lookupKeySortKey(key), opening.Table, table)
		}
		result, err := VerifyLookup(commitment, opening)
		if err != nil {
			return nil, nil, fmt.Errorf("lookup key %q: %w", lookupKeySortKey(key), err)
		}
		lookups[key] = result
		order = append(order, key)
	}
	if len(byKey) != 0 {
		return nil, nil, fmt.Errorf("proof carries additional lookup openings")
	}
	return lookups, order, nil
}

func commitmentForTable(tables BuildSelectionTables, table TableKind) (TableCommitment, error) {
	switch table {
	case TableSelectedModules:
		return tables.SelectedModules, nil
	case TableSelectedModulePaths:
		return tables.SelectedModulePaths, nil
	case TablePackages:
		return tables.Packages, nil
	case TableSelectedFiles:
		return tables.SelectedFiles, nil
	case TableRootedOwnersDeclared:
		return tables.RootedOwnersDeclared, nil
	case TableRootedOwnersEffective:
		return tables.RootedOwnersEffective, nil
	default:
		return TableCommitment{}, fmt.Errorf("unknown pass-one table %q", table)
	}
}

// validateBuildTableCommitments checks every signed pass-one table commitment,
// not only the tables named by requested lookups. A zero-count table must
// carry its exact table-specific empty root and a nonempty table must not
// masquerade as empty. Counts are bounded before any path arithmetic.
func validateBuildTableCommitments(tables BuildSelectionTables) error {
	checks := []struct {
		table      TableKind
		commitment TableCommitment
	}{
		{TableSelectedModules, tables.SelectedModules},
		{TableSelectedModulePaths, tables.SelectedModulePaths},
		{TablePackages, tables.Packages},
		{TableSelectedFiles, tables.SelectedFiles},
		{TableRootedOwnersDeclared, tables.RootedOwnersDeclared},
		{TableRootedOwnersEffective, tables.RootedOwnersEffective},
	}
	for _, check := range checks {
		if err := check.commitment.validateFor(check.table); err != nil {
			return err
		}
		if check.commitment.Count > maxTableLeaves {
			return fmt.Errorf("table %q count %d exceeds the supported maximum of %d",
				check.table, check.commitment.Count, maxTableLeaves)
		}
		emptyRoot := emptyTableRootHex(check.table)
		if check.commitment.Count == 0 {
			if check.commitment.Root != emptyRoot {
				return fmt.Errorf("empty table %q does not carry its authenticated empty root", check.table)
			}
		} else if check.commitment.Root == emptyRoot {
			return fmt.Errorf("nonempty table %q carries the empty root", check.table)
		}
	}
	return nil
}

// cloneLookupResult returns a detached copy. No field of the returned result
// aliases the authenticated result stored by VerifiedBuild.
func cloneLookupResult(result LookupResult) LookupResult {
	var out LookupResult
	if result.Membership != nil {
		membership := *result.Membership
		membership.Row = cloneOpeningLeaf(membership.Row)
		out.Membership = &membership
	}
	if result.Nonmembership != nil {
		nonmembership := *result.Nonmembership
		if result.Nonmembership.Before != nil {
			before := cloneOpeningLeaf(*result.Nonmembership.Before)
			nonmembership.Before = &before
		}
		if result.Nonmembership.After != nil {
			after := cloneOpeningLeaf(*result.Nonmembership.After)
			nonmembership.After = &after
		}
		out.Nonmembership = &nonmembership
	}
	return out
}

func cloneOpeningLeaf(leaf OpeningLeaf) OpeningLeaf {
	out := leaf
	if leaf.Module != nil {
		row := *leaf.Module
		out.Module = &row
	}
	if leaf.ModulePath != nil {
		row := *leaf.ModulePath
		out.ModulePath = &row
	}
	if leaf.Package != nil {
		row := *leaf.Package
		out.Package = &row
	}
	if leaf.File != nil {
		row := *leaf.File
		out.File = &row
	}
	if leaf.Owner != nil {
		row := *leaf.Owner
		row.Packages = slices.Clone(leaf.Owner.Packages)
		row.Coordinates = slices.Clone(leaf.Owner.Coordinates)
		out.Owner = &row
	}
	if leaf.Event != nil {
		row := cloneEventRow(*leaf.Event)
		out.Event = &row
	}
	return out
}

func cloneResidual(residual Residual) Residual {
	out := residual
	if residual.Scope.Branch != nil {
		branch := *residual.Scope.Branch
		out.Scope.Branch = &branch
	}
	if residual.Scope.Lookup != nil {
		lookup := *residual.Scope.Lookup
		out.Scope.Lookup = &lookup
	}
	if residual.Scope.Unit != nil {
		unit := cloneUnitID(*residual.Scope.Unit)
		out.Scope.Unit = &unit
	}
	if residual.Scope.Site != nil {
		site := cloneUnitID(*residual.Scope.Site)
		out.Scope.Site = &site
	}
	if residual.Scope.Root != nil {
		root := *residual.Scope.Root
		out.Scope.Root = &root
	}
	return out
}

func cloneUnitID(unit UnitID) UnitID {
	out := unit
	if unit.SiteSpan != nil {
		span := *unit.SiteSpan
		out.SiteSpan = &span
	}
	return out
}

func cloneValueRef(value ValueRef) ValueRef {
	out := value
	out.Unit = cloneUnitID(value.Unit)
	return out
}

func cloneValueRefs(values []ValueRef) []ValueRef {
	if values == nil {
		return nil
	}
	out := make([]ValueRef, len(values))
	for i, value := range values {
		out[i] = cloneValueRef(value)
	}
	return out
}

func cloneTypedValue(value TypedValue) TypedValue {
	out := value
	if value.Boolean != nil {
		boolean := *value.Boolean
		out.Boolean = &boolean
	}
	if value.Integer != nil {
		integer := *value.Integer
		out.Integer = &integer
	}
	return out
}

func cloneValueSource(source ValueSource) ValueSource {
	out := source
	if source.Literal != nil {
		literal := cloneTypedValue(*source.Literal)
		out.Literal = &literal
	}
	if source.Source != nil {
		ref := cloneValueRef(*source.Source)
		out.Source = &ref
	}
	return out
}

func cloneValueTransfers(transfers []ValueTransfer) []ValueTransfer {
	if transfers == nil {
		return nil
	}
	out := make([]ValueTransfer, len(transfers))
	for i, transfer := range transfers {
		out[i] = ValueTransfer{
			Target: cloneValueRef(transfer.Target),
			Source: cloneValueSource(transfer.Source),
		}
	}
	return out
}

func cloneFormalSlots(slots []FormalSlot) []FormalSlot {
	if slots == nil {
		return nil
	}
	out := make([]FormalSlot, len(slots))
	for i, slot := range slots {
		out[i] = FormalSlot{
			Source:      cloneValueRef(slot.Source),
			Target:      cloneUnitID(slot.Target),
			Slot:        slot.Slot,
			Destination: cloneValueRef(slot.Destination),
		}
	}
	return out
}

func cloneSymbolRefs(refs []SymbolRef) []SymbolRef {
	if refs == nil {
		return nil
	}
	return append([]SymbolRef(nil), refs...)
}

// cloneEventRow is only a defensive path: VerifiedBuild lookups are populated
// exclusively from pass-one row tables, never event buckets.
func cloneEventRow(row EventRow) EventRow {
	out := row
	if row.Root != nil {
		event := *row.Root
		event.Initialization = cloneValueTransfers(row.Root.Initialization)
		out.Root = &event
	}
	if row.Successor != nil {
		event := *row.Successor
		event.To = cloneUnitID(row.Successor.To)
		if row.Successor.Predicate != nil {
			predicate := *row.Successor.Predicate
			predicate.Value = cloneValueRef(row.Successor.Predicate.Value)
			event.Predicate = &predicate
		}
		out.Successor = &event
	}
	if row.Call != nil {
		event := *row.Call
		event.ReturnTo = cloneUnitID(row.Call.ReturnTo)
		event.Arguments = cloneValueRefs(row.Call.Arguments)
		event.FormalSlots = cloneFormalSlots(row.Call.FormalSlots)
		out.Call = &event
	}
	if row.Dispatch != nil {
		event := *row.Dispatch
		event.Targets = cloneSymbolRefs(row.Dispatch.Targets)
		event.Arguments = cloneValueRefs(row.Dispatch.Arguments)
		event.FormalSlots = cloneFormalSlots(row.Dispatch.FormalSlots)
		out.Dispatch = &event
	}
	if row.Callable != nil {
		event := *row.Callable
		event.Value = cloneValueRef(row.Callable.Value)
		out.Callable = &event
	}
	if row.Callback != nil {
		event := *row.Callback
		event.Registration = cloneUnitID(row.Callback.Registration)
		event.Value = cloneValueRef(row.Callback.Value)
		event.Target = cloneUnitID(row.Callback.Target)
		event.Arguments = cloneValueRefs(row.Callback.Arguments)
		event.FormalSlots = cloneFormalSlots(row.Callback.FormalSlots)
		out.Callback = &event
	}
	if row.Schedule != nil {
		event := *row.Schedule
		event.Call = cloneUnitID(row.Schedule.Call)
		event.CapturedReads = cloneValueRefs(row.Schedule.CapturedReads)
		event.LaterReads = cloneValueRefs(row.Schedule.LaterReads)
		out.Schedule = &event
	}
	if row.Write != nil {
		event := *row.Write
		event.Target = cloneValueRef(row.Write.Target)
		event.Value = cloneValueSource(row.Write.Value)
		out.Write = &event
	}
	if row.Escape != nil {
		event := *row.Escape
		event.Value = cloneValueRef(row.Escape.Value)
		out.Escape = &event
	}
	if row.Invalidation != nil {
		event := *row.Invalidation
		event.Value = cloneValueRef(row.Invalidation.Value)
		out.Invalidation = &event
	}
	if row.Unsupported != nil {
		event := *row.Unsupported
		out.Unsupported = &event
	}
	return out
}
