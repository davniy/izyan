package rootedproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// VerifiedCensusFacts is the opaque result of a successful pass-two
// verification. Only VerifyCensusFacts sets the verified flag, and every event
// bucket is recomputed from its complete opening against the signed root/unit
// commitment before it is stored here. The value exposes authenticated facts
// only: it carries no proof steps, residuals, admitted findings or outcome.
type VerifiedCensusFacts struct {
	verified        bool
	statement       CensusFactStatement
	requestDigest   string
	statementDigest string
	envelopeDigest  string
	rootEvents      map[string][]EventRow
	unitEvents      map[string][]EventRow
	proof           CensusProof
}

// Valid reports whether this value was produced by VerifyCensusFacts.
func (v VerifiedCensusFacts) Valid() bool { return v.verified }

func (v VerifiedCensusFacts) requireVerified() error {
	if !v.verified {
		return fmt.Errorf("verified census facts are not authenticated")
	}
	return nil
}

// Variant returns the signed census variant.
func (v VerifiedCensusFacts) Variant() Variant { return v.statement.Variant }

// Observation returns the exact producing pass-two observation identity.
func (v VerifiedCensusFacts) Observation() ObservationIdentity {
	return v.statement.ProducingCall.Observation
}

// TrustEpoch returns the signed trust epoch.
func (v VerifiedCensusFacts) TrustEpoch() string { return v.statement.TrustEpoch }

// KeyID returns the signed key ID.
func (v VerifiedCensusFacts) KeyID() string { return v.statement.KeyID }

// RequestDigest returns the authenticated canonical request digest.
func (v VerifiedCensusFacts) RequestDigest() string { return v.requestDigest }

// StatementDigest returns the domain-separated digest of the signed fact
// statement.
func (v VerifiedCensusFacts) StatementDigest() string { return v.statementDigest }

// EnvelopeDigest returns the plain SHA-256 of the accepted envelope bytes. It
// is the observation transport join, not a trust anchor.
func (v VerifiedCensusFacts) EnvelopeDigest() string { return v.envelopeDigest }

// Statement returns a detached copy of the signed fact inventory. Mutating the
// returned value, including nested unit site spans, cannot change the
// authenticated result.
func (v VerifiedCensusFacts) Statement() CensusFactStatement {
	return cloneCensusFactStatement(v.statement)
}

// UntrustedProof returns a detached copy of the shape-validated but untrusted
// proof steps. Only CheckCensus may interpret them; they never authenticate
// facts or outcomes.
func (v VerifiedCensusFacts) UntrustedProof() CensusProof {
	out := v.proof
	out.Steps = append([]ProofStep(nil), v.proof.Steps...)
	return out
}

// RootEvents returns the authenticated complete event bucket for one signed
// root. The second result is false when the certificate did not open that
// bucket; an unopened bucket remains an open obligation for the checker.
func (v VerifiedCensusFacts) RootEvents(root RootIdentity) ([]EventRow, bool) {
	if !v.verified {
		return nil, false
	}
	events, ok := v.rootEvents[rootIdentityKey(root)]
	if !ok {
		return nil, false
	}
	return cloneEventRows(events), true
}

// UnitEvents returns the authenticated complete event bucket for one signed
// unit. The second result is false when the certificate did not open that
// bucket.
func (v VerifiedCensusFacts) UnitEvents(unit UnitID) ([]EventRow, bool) {
	if !v.verified {
		return nil, false
	}
	events, ok := v.unitEvents[unitIDKey(unit)]
	if !ok {
		return nil, false
	}
	return cloneEventRows(events), true
}

// VerifyCensusFacts strictly decodes one pass-two certificate and verifies it
// against the independently expected request, the exact producing call, the
// independently verified complete pass-one build and the independently
// configured trust policy. It performs no filesystem, network or toolchain
// access. Success requires:
//
//   - canonical envelope bytes and a valid wire shape;
//   - a signed statement over the exact expected request digest, variant,
//     producing call and expected pass-two observation;
//   - the exact verified pass-one request, statement, envelope and observation
//     identities, and a matching trust epoch;
//   - a key authorized for this epoch, statement kind and facts normalization;
//   - a valid Ed25519 signature over the domain-separated fact statement;
//   - an accepted proof-rule version;
//   - internally consistent package, file and owner identities, including
//     agreement with every exact pass-one lookup;
//   - every supplied event bucket recomputed from all of its leaves against
//     the signed table, root and count.
//
// Openings and proof steps remain untrusted: they can select which authenticated
// buckets to expose, but they cannot alter the signed inventory or pass a
// subset off as a complete bucket.
func VerifyCensusFacts(expected CensusRequest, call CallIdentity, build VerifiedBuild, policy TrustPolicy, envelope []byte) (VerifiedCensusFacts, error) {
	return verifyCensusFactsWithProfile(expected, call, build, policy, envelope, censusPortableWireProfile())
}

// VerifyCensusFactsLive verifies one pass-two certificate under the private
// live ceiling. It applies exactly the same request, call, build, policy,
// signature, inventory and complete-bucket checks as VerifyCensusFacts; the
// only difference is that the certificate and its signed statement are not
// required to fit the portable 1 MiB/960 KiB ceilings. The result is
// explicitly non-replayable: it carries no marker and must not be published as
// the portable package.
func VerifyCensusFactsLive(expected CensusRequest, call CallIdentity, build VerifiedBuild, policy TrustPolicy, envelope []byte) (VerifiedCensusFacts, error) {
	return verifyCensusFactsWithProfile(expected, call, build, policy, envelope, censusLiveWireProfile())
}

type censusWireProfile struct {
	decodeCertificate  func([]byte) (CensusCertificate, error)
	signingInput       func(CensusFactStatement) ([]byte, error)
	statementHardBytes int64
}

func censusPortableWireProfile() censusWireProfile {
	return censusWireProfile{
		decodeCertificate:  DecodeCensusCertificate,
		signingInput:       CensusFactSigningInput,
		statementHardBytes: RootedCensusStatementHardBytes,
	}
}

func censusLiveWireProfile() censusWireProfile {
	return censusWireProfile{
		decodeCertificate: DecodeCensusCertificateLive,
		signingInput:      CensusFactSigningInputLive,
	}
}

func verifyCensusFactsWithProfile(expected CensusRequest, call CallIdentity, build VerifiedBuild, policy TrustPolicy, envelope []byte, profile censusWireProfile) (VerifiedCensusFacts, error) {
	if err := expected.validate(); err != nil {
		return VerifiedCensusFacts{}, fmt.Errorf("expected census request: %w", err)
	}
	certificate, err := profile.decodeCertificate(envelope)
	if err != nil {
		return VerifiedCensusFacts{}, err
	}
	if err := policy.validate(); err != nil {
		return VerifiedCensusFacts{}, fmt.Errorf("trust policy: %w", err)
	}
	if err := build.requireVerified(); err != nil {
		return VerifiedCensusFacts{}, err
	}
	if build.Outcome() != BuildComplete {
		return VerifiedCensusFacts{}, fmt.Errorf("census facts require an independently verified complete build, got outcome %q", build.Outcome())
	}
	if build.Variant() != expected.Variant {
		return VerifiedCensusFacts{}, fmt.Errorf("verified build variant %q does not match expected census variant %q", build.Variant(), expected.Variant)
	}
	if err := call.validate(); err != nil {
		return VerifiedCensusFacts{}, fmt.Errorf("producing call: %w", err)
	}
	statement := certificate.FactStatement.Statement
	if profile.statementHardBytes > 0 {
		statementCanonical, err := EncodeCensusCanonical(statement)
		if err != nil {
			return VerifiedCensusFacts{}, fmt.Errorf("census fact statement encoding: %w", err)
		}
		if int64(len(statementCanonical)) > profile.statementHardBytes {
			return VerifiedCensusFacts{}, fmt.Errorf("census fact statement is %d bytes, exceeding the %d-byte hard limit",
				len(statementCanonical), profile.statementHardBytes)
		}
	}

	requestDigest, err := CensusRequestDigest(expected)
	if err != nil {
		return VerifiedCensusFacts{}, err
	}
	if statement.RequestDigest != requestDigest {
		return VerifiedCensusFacts{}, fmt.Errorf("signed census facts do not bind the expected request")
	}
	if statement.Variant != expected.Variant {
		return VerifiedCensusFacts{}, fmt.Errorf("signed census variant %q does not match expected variant %q", statement.Variant, expected.Variant)
	}
	if statement.ProducingCall != call {
		return VerifiedCensusFacts{}, fmt.Errorf("signed producing call does not match the expected producing call")
	}
	if expected.Observation != call.Observation {
		return VerifiedCensusFacts{}, fmt.Errorf("expected pass-two observation does not match the producing call observation")
	}
	if expected.BuildRequestDigest != build.RequestDigest() {
		return VerifiedCensusFacts{}, fmt.Errorf("expected census request does not bind the verified pass-one build request")
	}
	if expected.PassOneObservation != build.Observation() {
		return VerifiedCensusFacts{}, fmt.Errorf("expected pass-one observation does not match the verified build")
	}
	if expected.PassOneEnvelopeDigest != build.EnvelopeDigest() {
		return VerifiedCensusFacts{}, fmt.Errorf("expected pass-one envelope digest does not match the verified build")
	}
	if expected.PassOneStatementDigest != build.StatementDigest() {
		return VerifiedCensusFacts{}, fmt.Errorf("expected pass-one statement digest does not match the verified build")
	}
	if statement.PassOneEnvelopeDigest != build.EnvelopeDigest() {
		return VerifiedCensusFacts{}, fmt.Errorf("signed census facts do not bind the verified pass-one envelope")
	}
	if statement.PassOneStatementDigest != build.StatementDigest() {
		return VerifiedCensusFacts{}, fmt.Errorf("signed census facts do not bind the verified pass-one statement")
	}
	if statement.TrustEpoch != build.TrustEpoch() {
		return VerifiedCensusFacts{}, fmt.Errorf("signed census trust epoch %q does not match the verified build epoch %q",
			statement.TrustEpoch, build.TrustEpoch())
	}
	if !policy.AcceptsProofRule(certificate.Proof.Rules) {
		return VerifiedCensusFacts{}, fmt.Errorf("trust policy does not accept census proof rules %q", certificate.Proof.Rules)
	}
	publicKey, err := policy.authorizedKey(statement.TrustEpoch, statement.KeyID, StatementKindCensus, FactsNormalization)
	if err != nil {
		return VerifiedCensusFacts{}, err
	}
	if err := verifyCensusFactSignature(statement, publicKey, certificate.FactStatement.Signature, profile.signingInput); err != nil {
		return VerifiedCensusFacts{}, err
	}
	signingInput, err := profile.signingInput(statement)
	if err != nil {
		return VerifiedCensusFacts{}, err
	}
	if err := validateCensusCommitments(statement); err != nil {
		return VerifiedCensusFacts{}, err
	}
	rootEvents, unitEvents, err := verifyCensusBuckets(statement, certificate.Openings)
	if err != nil {
		return VerifiedCensusFacts{}, err
	}
	if err := validateCensusInventory(statement, build, rootEvents, unitEvents); err != nil {
		return VerifiedCensusFacts{}, err
	}
	statementDigest := sha256.Sum256(signingInput)
	return VerifiedCensusFacts{
		verified:        true,
		statement:       cloneCensusFactStatement(statement),
		requestDigest:   statement.RequestDigest,
		statementDigest: hex.EncodeToString(statementDigest[:]),
		envelopeDigest:  BuildEnvelopeDigest(envelope),
		rootEvents:      rootEvents,
		unitEvents:      unitEvents,
		proof:           certificate.Proof,
	}, nil
}

func verifyCensusFactSignature(statement CensusFactStatement, publicKey ed25519.PublicKey, signatureHex string,
	signingInput func(CensusFactStatement) ([]byte, error),
) error {
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("census fact signature is not a valid Ed25519 signature")
	}
	message, err := signingInput(statement)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, message, signature) {
		return fmt.Errorf("census fact signature does not verify under the authorized key")
	}
	return nil
}

// validateCensusCommitments checks every signed root/unit event commitment,
// including buckets no opening selects. A zero-count bucket must carry its
// table-specific empty root and a nonempty bucket must not masquerade as empty.
func validateCensusCommitments(statement CensusFactStatement) error {
	for _, root := range statement.Roots {
		if err := root.Events.validateFor(TableRootEvents); err != nil {
			return err
		}
		if err := validateCensusEventCommitment(root.Events); err != nil {
			return err
		}
	}
	for _, unit := range statement.Units {
		if err := unit.Events.validateFor(TableUnitEvents); err != nil {
			return err
		}
		if err := validateCensusEventCommitment(unit.Events); err != nil {
			return err
		}
	}
	return nil
}

func validateCensusEventCommitment(commitment TableCommitment) error {
	emptyRoot := emptyTableRootHex(commitment.Table)
	if commitment.Count == 0 {
		if commitment.Root != emptyRoot {
			return fmt.Errorf("empty %s bucket does not carry its authenticated empty root", commitment.Table)
		}
		return nil
	}
	if commitment.Root == emptyRoot {
		return fmt.Errorf("nonempty %s bucket carries the empty root", commitment.Table)
	}
	return nil
}

// censusInventory accumulates every package, file and owner identity signed by
// the census facts, including identities embedded in authenticated event rows.
type censusInventory struct {
	selected          map[string]map[string]struct{}
	packageOwner      map[string]string
	packagePathDigest map[string]string
	roots             []RootIdentity
	units             []UnitID
}

func newCensusInventory(statement CensusFactStatement) *censusInventory {
	inventory := &censusInventory{
		selected:          make(map[string]map[string]struct{}, len(statement.SelectedFiles)),
		packageOwner:      make(map[string]string),
		packagePathDigest: make(map[string]string),
	}
	for _, binding := range statement.SelectedFiles {
		digests := inventory.selected[binding.Path]
		if digests == nil {
			digests = make(map[string]struct{})
			inventory.selected[binding.Path] = digests
		}
		digests[binding.Digest] = struct{}{}
	}
	return inventory
}

func (inv *censusInventory) recordFile(kind, pkg, owner string, file SelectedFileBinding) error {
	digests, ok := inv.selected[file.Path]
	if !ok {
		return fmt.Errorf("%s file %q for package %q is not in the signed selected-file binding", kind, file.Path, pkg)
	}
	if _, ok := digests[file.Digest]; !ok {
		return fmt.Errorf("%s file %q digest for package %q is not the signed selected-file binding", kind, file.Path, pkg)
	}
	key := pkg + "\x00" + file.Path
	if previous, ok := inv.packagePathDigest[key]; ok {
		if previous != file.Digest {
			return fmt.Errorf("contradictory selected-file digest for package %q path %q", pkg, file.Path)
		}
	} else {
		inv.packagePathDigest[key] = file.Digest
	}
	if owner != "" {
		if previous, ok := inv.packageOwner[pkg]; ok && previous != owner {
			return fmt.Errorf("contradictory owner for package %q: %q and %q", pkg, previous, owner)
		}
		inv.packageOwner[pkg] = owner
	}
	return nil
}

func (inv *censusInventory) recordRoot(kind string, root RootIdentity) error {
	if err := inv.recordFile(kind, root.Package, "", root.File); err != nil {
		return err
	}
	inv.roots = append(inv.roots, root)
	return nil
}

func (inv *censusInventory) recordUnit(kind string, unit UnitID) error {
	if err := inv.recordFile(kind, unit.Package, unit.Owner, unit.File); err != nil {
		return err
	}
	inv.units = append(inv.units, unit)
	return nil
}

// checkLookups refuses facts that disagree with an exact authenticated
// pass-one lookup. Declared-owner rows are keyed by the declared module path
// and may legitimately omit a package whose effective owner is a replacement,
// so only effective-owner rows assert the effective package ownership carried
// by census unit identities.
func (inv *censusInventory) checkLookups(build VerifiedBuild) error {
	for _, result := range build.Lookups() {
		if membership := result.Membership; membership != nil {
			switch {
			case membership.Row.Package != nil:
				row := membership.Row.Package
				if owner, ok := inv.packageOwner[row.ImportPath]; ok && owner != row.Owner {
					return fmt.Errorf("census owner %q contradicts the pass-one package owner %q for package %q",
						owner, row.Owner, row.ImportPath)
				}
			case membership.Row.File != nil:
				row := membership.Row.File
				if digest, ok := inv.packagePathDigest[row.Package+"\x00"+row.Path]; ok && digest != row.Digest {
					return fmt.Errorf("census selected-file digest contradicts the pass-one selected file for package %q path %q",
						row.Package, row.Path)
				}
			case membership.Row.Owner != nil:
				if membership.Key.Kind != LookupRootedOwnerEffective {
					break
				}
				row := membership.Row.Owner
				for _, unit := range inv.units {
					if unit.Owner != row.ModulePath {
						continue
					}
					listed := false
					for _, pkg := range row.Packages {
						if pkg.ImportPath == unit.Package {
							listed = true
							break
						}
					}
					if !listed {
						return fmt.Errorf("census package %q contradicts the pass-one effective owner of module %q",
							unit.Package, row.ModulePath)
					}
				}
				for _, pkg := range row.Packages {
					if owner, ok := inv.packageOwner[pkg.ImportPath]; ok && owner != row.ModulePath {
						return fmt.Errorf("census owner %q contradicts the pass-one effective owner %q for package %q",
							owner, row.ModulePath, pkg.ImportPath)
					}
				}
			}
			continue
		}
		if result.Nonmembership == nil {
			continue
		}
		key := result.Nonmembership.Key
		switch key.Kind {
		case LookupPackage:
			for _, root := range inv.roots {
				if root.Package == key.Key {
					return fmt.Errorf("census root package %q contradicts a pass-one nonmembership", key.Key)
				}
			}
			for _, unit := range inv.units {
				if unit.Package == key.Key {
					return fmt.Errorf("census unit package %q contradicts a pass-one nonmembership", key.Key)
				}
			}
		case LookupSelectedFile:
			for _, root := range inv.roots {
				if root.Package == key.Package && root.File.Path == key.Key {
					return fmt.Errorf("census root file %q contradicts a pass-one nonmembership", key.Key)
				}
			}
			for _, unit := range inv.units {
				if unit.Package == key.Package && unit.File.Path == key.Key {
					return fmt.Errorf("census unit file %q contradicts a pass-one nonmembership", key.Key)
				}
			}
		case LookupRootedOwnerEffective:
			for _, unit := range inv.units {
				if unit.Owner == key.Key {
					return fmt.Errorf("census owner %q contradicts a pass-one nonmembership", key.Key)
				}
			}
		}
	}
	return nil
}

// validateCensusInventory rejects contradictory or ambiguous package, file and
// owner identities before any selected event is exposed. The same checks apply
// to every identity embedded in an authenticated event row, including root
// initializers, successor targets, calls, formal slots, scheduling and value
// references.
func validateCensusInventory(statement CensusFactStatement, build VerifiedBuild, rootEvents, unitEvents map[string][]EventRow) error {
	inventory := newCensusInventory(statement)
	for _, root := range statement.Roots {
		if err := inventory.recordRoot("root", root.Root); err != nil {
			return err
		}
	}
	for _, unit := range statement.Units {
		if err := inventory.recordUnit("unit", unit.Unit); err != nil {
			return err
		}
	}
	recordRoot := func(root RootIdentity) error { return inventory.recordRoot("event root", root) }
	recordUnit := func(unit UnitID) error { return inventory.recordUnit("event unit", unit) }
	for _, root := range statement.Roots {
		events, ok := rootEvents[rootIdentityKey(root.Root)]
		if !ok {
			continue
		}
		for _, event := range events {
			if event.Root != nil && rootIdentityKey(event.Root.Root) != rootIdentityKey(root.Root) {
				return fmt.Errorf("root event identity does not match its signed root bucket")
			}
			if err := walkCensusEventIdentities(event, recordRoot, recordUnit); err != nil {
				return err
			}
		}
	}
	for _, unit := range statement.Units {
		events, ok := unitEvents[unitIDKey(unit.Unit)]
		if !ok {
			continue
		}
		for _, event := range events {
			if err := walkCensusEventIdentities(event, recordRoot, recordUnit); err != nil {
				return err
			}
		}
	}
	return inventory.checkLookups(build)
}

// walkCensusEventIdentities visits every root and unit identity embedded in one
// signed event body. Symbol references carry no file or owner identity and are
// left to rule checking.
func walkCensusEventIdentities(event EventRow, rootFn func(RootIdentity) error, unitFn func(UnitID) error) error {
	switch {
	case event.Root != nil:
		if err := rootFn(event.Root.Root); err != nil {
			return err
		}
		for _, transfer := range event.Root.Initialization {
			if err := unitFn(transfer.Target.Unit); err != nil {
				return err
			}
			if err := walkCensusValueSource(transfer.Source, unitFn); err != nil {
				return err
			}
		}
	case event.Successor != nil:
		if err := unitFn(event.Successor.To); err != nil {
			return err
		}
		if event.Successor.Predicate != nil {
			return unitFn(event.Successor.Predicate.Value.Unit)
		}
	case event.Call != nil:
		return walkCensusCallIdentities(&event.Call.ReturnTo, event.Call.Arguments, event.Call.FormalSlots, unitFn)
	case event.Dispatch != nil:
		return walkCensusCallIdentities(nil, event.Dispatch.Arguments, event.Dispatch.FormalSlots, unitFn)
	case event.Callable != nil:
		return unitFn(event.Callable.Value.Unit)
	case event.Callback != nil:
		for _, unit := range []UnitID{event.Callback.Registration, event.Callback.Value.Unit, event.Callback.Target} {
			if err := unitFn(unit); err != nil {
				return err
			}
		}
		return walkCensusCallIdentities(nil, event.Callback.Arguments, event.Callback.FormalSlots, unitFn)
	case event.Schedule != nil:
		if err := unitFn(event.Schedule.Call); err != nil {
			return err
		}
		for _, values := range [][]ValueRef{event.Schedule.CapturedReads, event.Schedule.LaterReads} {
			for _, value := range values {
				if err := unitFn(value.Unit); err != nil {
					return err
				}
			}
		}
	case event.Write != nil:
		if err := unitFn(event.Write.Target.Unit); err != nil {
			return err
		}
		return walkCensusValueSource(event.Write.Value, unitFn)
	case event.Escape != nil:
		return unitFn(event.Escape.Value.Unit)
	case event.Invalidation != nil:
		return unitFn(event.Invalidation.Value.Unit)
	}
	return nil
}

func walkCensusCallIdentities(returnTo *UnitID, arguments []ValueRef, slots []FormalSlot, unitFn func(UnitID) error) error {
	if returnTo != nil {
		if err := unitFn(*returnTo); err != nil {
			return err
		}
	}
	for _, argument := range arguments {
		if err := unitFn(argument.Unit); err != nil {
			return err
		}
	}
	for _, slot := range slots {
		if err := unitFn(slot.Source.Unit); err != nil {
			return err
		}
		if err := unitFn(slot.Target); err != nil {
			return err
		}
		if err := unitFn(slot.Destination.Unit); err != nil {
			return err
		}
	}
	return nil
}

func walkCensusValueSource(source ValueSource, unitFn func(UnitID) error) error {
	if source.Source == nil {
		return nil
	}
	return unitFn(source.Source.Unit)
}

// verifyCensusBuckets recomputes every supplied complete bucket and returns
// detached event rows keyed by signed root/unit identity. An opening that names
// no signed commitment is rejected; unopened buckets simply stay absent.
func verifyCensusBuckets(statement CensusFactStatement, openings []TableOpening) (map[string][]EventRow, map[string][]EventRow, error) {
	roots := make(map[string]RootCommitment, len(statement.Roots))
	for _, commitment := range statement.Roots {
		roots[rootIdentityKey(commitment.Root)] = commitment
	}
	units := make(map[string]UnitCommitment, len(statement.Units))
	for _, commitment := range statement.Units {
		units[unitIDKey(commitment.Unit)] = commitment
	}
	rootEvents := make(map[string][]EventRow, len(openings))
	unitEvents := make(map[string][]EventRow, len(openings))
	for _, opening := range openings {
		switch opening.Table {
		case TableRootEvents:
			if opening.Root == nil {
				return nil, nil, fmt.Errorf("root event bucket is missing its root identity")
			}
			key := rootIdentityKey(*opening.Root)
			commitment, ok := roots[key]
			if !ok {
				return nil, nil, fmt.Errorf("root event bucket has no signed event commitment")
			}
			if _, exists := rootEvents[key]; exists {
				return nil, nil, fmt.Errorf("root event bucket is opened more than once")
			}
			if err := VerifyEventBucket(commitment.Events, opening); err != nil {
				return nil, nil, fmt.Errorf("root event bucket: %w", err)
			}
			events, err := openingEventRows(opening)
			if err != nil {
				return nil, nil, err
			}
			rootEvents[key] = events
		case TableUnitEvents:
			if opening.Unit == nil {
				return nil, nil, fmt.Errorf("unit event bucket is missing its unit identity")
			}
			key := unitIDKey(*opening.Unit)
			commitment, ok := units[key]
			if !ok {
				return nil, nil, fmt.Errorf("unit event bucket has no signed event commitment")
			}
			if _, exists := unitEvents[key]; exists {
				return nil, nil, fmt.Errorf("unit event bucket is opened more than once")
			}
			if err := VerifyEventBucket(commitment.Events, opening); err != nil {
				return nil, nil, fmt.Errorf("unit event bucket: %w", err)
			}
			events, err := openingEventRows(opening)
			if err != nil {
				return nil, nil, err
			}
			unitEvents[key] = events
		default:
			return nil, nil, fmt.Errorf("census certificate carries a non-event opening table %q", opening.Table)
		}
	}
	return rootEvents, unitEvents, nil
}

func openingEventRows(opening TableOpening) ([]EventRow, error) {
	events := make([]EventRow, len(opening.Leaves))
	for i := range opening.Leaves {
		if opening.Leaves[i].Event == nil {
			return nil, fmt.Errorf("event bucket leaf %d carries no event row", i)
		}
		if opening.Leaves[i].Event.Index != i {
			return nil, fmt.Errorf("event bucket leaf %d carries event index %d", i, opening.Leaves[i].Event.Index)
		}
		events[i] = cloneEventRow(*opening.Leaves[i].Event)
	}
	return events, nil
}

func cloneCensusFactStatement(statement CensusFactStatement) CensusFactStatement {
	out := statement
	out.Roots = append([]RootCommitment(nil), statement.Roots...)
	out.Units = make([]UnitCommitment, len(statement.Units))
	for i, unit := range statement.Units {
		out.Units[i] = UnitCommitment{Unit: cloneUnitID(unit.Unit), Events: unit.Events}
	}
	out.SelectedFiles = append([]SelectedFileBinding(nil), statement.SelectedFiles...)
	return out
}

func cloneEventRows(rows []EventRow) []EventRow {
	if rows == nil {
		return nil
	}
	out := make([]EventRow, len(rows))
	for i := range rows {
		out[i] = cloneEventRow(rows[i])
	}
	return out
}
