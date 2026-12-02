package triage

// This file owns the evidence-acquisition.v4 identity and archive policy.
//
// v1-v3 keyed an observation by its local id (optionally owner/session). That
// is not unique: the same det-0002 can be an investigator listener census, a
// blind entrypoint probe and an acquisition listener probe. v4 keys every
// observation by the full tuple
//
//	(run/attempt, session, role/phase, canonical tool, local observation id)
//
// The acquisition-owned archive stores exactly the probes this acquisition
// ran, keyed by that tuple and by payload SHA-256. Reused role records stay in
// their manifest-bound role archives and are referenced, never copied or
// relabeled. A same tuple with different bytes or metadata is an integrity
// error, not a second observation.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
)

// AcquisitionRolePool is one manifest-bound role session's observations plus
// the identity the archive/manifest assigned it. The pool is the only source
// of ownership for reused role records; tool payload text never supplies it.
type AcquisitionRolePool struct {
	Owner        VerificationRole
	SessionRole  SessionRole
	Phase        SessionPhase
	SessionID    string
	RunID        string
	Attempt      int
	Observations []RecordedObservation
}

// KeyFor returns the full identity of one observation in this pool. A
// recorded Key must agree with the pool identity; it is never overwritten.
func (p AcquisitionRolePool) KeyFor(obs RecordedObservation) (ObservationKey, error) {
	if strings.TrimSpace(string(p.Owner)) == "" || strings.TrimSpace(p.SessionID) == "" {
		return ObservationKey{}, errors.New("acquisition role pool lacks an owner or session")
	}
	key := ObservationKey{
		RunID: firstNonEmpty(obs.RunID, p.RunID), Attempt: firstNonZero(obs.Attempt, p.Attempt),
		SessionID: p.SessionID, Role: p.SessionRole, Phase: p.Phase,
		Tool: obs.Tool, ObservationID: obs.ID,
	}
	if obs.Key != nil {
		if *obs.Key != key {
			return ObservationKey{}, fmt.Errorf("observation %q carries a key that disagrees with its owning session", obs.ID)
		}
	}
	if !key.Complete() {
		return ObservationKey{}, fmt.Errorf("observation %q has an incomplete identity", obs.ID)
	}
	if obs.SessionID != "" && obs.SessionID != p.SessionID {
		return ObservationKey{}, fmt.Errorf("observation %q belongs to session %q, not %q", obs.ID, obs.SessionID, p.SessionID)
	}
	if obs.Role != "" && obs.Role != p.Owner {
		return ObservationKey{}, fmt.Errorf("observation %q belongs to role %q, not %s", obs.ID, obs.Role, p.Owner)
	}
	return key, nil
}

// Observations returns copies attributed with the pool's owner/session and
// full key. The copies are analysis input only; role archives are written
// from their own session artifacts and are never rewritten by this call.
func (p AcquisitionRolePool) ObservationsWithKeys() ([]RecordedObservation, error) {
	out := make([]RecordedObservation, 0, len(p.Observations))
	for _, obs := range p.Observations {
		key, err := p.KeyFor(obs)
		if err != nil {
			return nil, err
		}
		copy := obs
		copy.Role = p.Owner
		copy.SessionID = p.SessionID
		if copy.RunID == "" {
			copy.RunID = p.RunID
		}
		if copy.Attempt == 0 {
			copy.Attempt = p.Attempt
		}
		copy.Key = &key
		out = append(out, copy)
	}
	return out, nil
}

func firstNonZero(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

// normalizeAcquisitionRolePools flattens every manifest-bound pool into
// full-key observation copies and rejects a duplicated identity with
// different bytes.
func normalizeAcquisitionRolePools(pools []AcquisitionRolePool) ([]RecordedObservation, error) {
	var out []RecordedObservation
	seen := map[string]RecordedObservation{}
	for _, pool := range pools {
		observations, err := pool.ObservationsWithKeys()
		if err != nil {
			return nil, err
		}
		for _, obs := range observations {
			key := obs.Key.String()
			if existing, ok := seen[key]; ok {
				if existing.DataSHA256 != obs.DataSHA256 || existing.Status != obs.Status || existing.Tool != obs.Tool {
					return nil, fmt.Errorf("observation %q has conflicting bytes or metadata under one identity", obs.ID)
				}
				continue
			}
			seen[key] = obs
			out = append(out, obs)
		}
	}
	return out, nil
}

// canonicalObservationArguments returns the canonical JSON request that
// produced an observation. Object keys are sorted by encoding/json; the bytes
// are what the executed call and archive entry must agree on.
func canonicalObservationArguments(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, fmt.Errorf("arguments do not decode: %w", err)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("arguments do not marshal canonically: %w", err)
	}
	return canonical, nil
}

func canonicalArgumentsEqual(a, b json.RawMessage) bool {
	ca, err := canonicalObservationArguments(a)
	if err != nil {
		return false
	}
	cb, err := canonicalObservationArguments(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ca, cb)
}

// canonicalAcquisitionRefs sorts by the complete key and rejects a repeated
// key. Different keys with equal payload bytes remain distinct observations.
func canonicalAcquisitionRefs(refs []ReachabilityObservationRef) ([]ReachabilityObservationRef, error) {
	out := append([]ReachabilityObservationRef(nil), refs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	seen := map[string]ReachabilityObservationRef{}
	deduped := out[:0]
	for _, ref := range out {
		key := ref.Key()
		if existing, ok := seen[key]; ok {
			if existing.PayloadHash != ref.PayloadHash || existing.Tool != ref.Tool || existing.Status != ref.Status {
				return nil, fmt.Errorf("observation %q has conflicting bytes or metadata under one identity", ref.ID)
			}
			continue
		}
		seen[key] = ref
		deduped = append(deduped, ref)
	}
	return append([]ReachabilityObservationRef(nil), deduped...), nil
}

// validateV4Bindings checks the v4-only record fields that do not need an
// archive: the run namespace, the pinned scope and the executed-call join.
func (a EvidenceAcquisition) validateV4Bindings() error {
	if strings.TrimSpace(a.RunID) == "" {
		return errors.New("v4 acquisition run_id is required")
	}
	if a.Scope == nil {
		return errors.New("v4 acquisition scope is required")
	}
	if err := validateAcquisitionScope(a); err != nil {
		return err
	}
	executed := 0
	var sourceBytes int64
	seenCallKeys := map[string]bool{}
	for passIndex, pass := range a.Passes {
		if pass.Number != passIndex+1 {
			return fmt.Errorf("v4 acquisition pass %d is recorded at position %d", pass.Number, passIndex+1)
		}
		for _, call := range pass.Calls {
			if call.Pass != pass.Number {
				return fmt.Errorf("v4 acquisition call %s declares pass %d inside pass %d", call.Tool, call.Pass, pass.Number)
			}
			if call.Executed {
				executed++
				if call.Status == string(ToolStatusOK) {
					sourceBytes += call.Bytes
				}
			}
			canonicalArguments, err := canonicalObservationArguments(call.Arguments)
			if err != nil {
				return fmt.Errorf("acquisition call %s: %w", call.Tool, err)
			}
			if got := hashBytes(canonicalArguments); got != call.ArgumentsSHA256 {
				return fmt.Errorf("acquisition call %s has an arguments hash that does not match its canonical bytes", call.Tool)
			}
			previousKey := ""
			for _, key := range call.Keys {
				if !key.Valid() {
					return fmt.Errorf("acquisition call %s carries an incomplete serviced key", call.Tool)
				}
				if previousKey != "" && key.String() <= previousKey {
					return fmt.Errorf("acquisition call %s serviced keys are not canonically sorted and unique", call.Tool)
				}
				previousKey = key.String()
			}
			if call.Executed && strings.TrimSpace(call.ObservationID) != "" {
				if call.ObservationKey == nil {
					return fmt.Errorf("v4 acquisition call %s does not carry the full observation key", call.Tool)
				}
				if !call.ObservationKey.Complete() {
					return fmt.Errorf("v4 acquisition call %s has an incomplete observation key", call.Tool)
				}
				if call.ObservationKey.ObservationID != call.ObservationID || call.ObservationKey.Tool != call.Tool {
					return fmt.Errorf("v4 acquisition call %s observation key does not match the executed call", call.Tool)
				}
				if call.ObservationKey.RunID != a.RunID || call.ObservationKey.SessionID != a.AcquisitionSessionID ||
					call.ObservationKey.Role != SessionRoleAcquisition || call.ObservationKey.Phase != SessionPhaseAcquisition {
					return fmt.Errorf("v4 acquisition call %s observation key is not owned by the acquisition run/session", call.Tool)
				}
				if strings.TrimSpace(call.DataSHA256) == "" {
					return fmt.Errorf("v4 acquisition call %s has no payload hash", call.Tool)
				}
				key := call.ObservationKey.String()
				if seenCallKeys[key] {
					return fmt.Errorf("v4 acquisition call %s repeats one observation identity", call.Tool)
				}
				seenCallKeys[key] = true
			} else if call.ObservationKey != nil {
				return fmt.Errorf("v4 acquisition call %s carries an observation key without an executed observation", call.Tool)
			}
		}
	}
	if executed != a.Calls {
		return fmt.Errorf("v4 acquisition records %d executed calls but its passes contain %d", a.Calls, executed)
	}
	if sourceBytes != a.SourceBytes {
		return fmt.Errorf("v4 acquisition records %d source bytes but its executed calls contain %d", a.SourceBytes, sourceBytes)
	}
	return nil
}

func validateAcquisitionScope(a EvidenceAcquisition) error {
	scope := a.Scope
	if scope == nil {
		return errors.New("acquisition scope is missing")
	}
	if scope.AdvisoryDigest != a.AdvisoryDigest || (scope.AdvisoryDigest == "" && scope.RequirementBindingHash == "") {
		return errors.New("acquisition scope advisory digest does not match the record")
	}
	if scope.FindingID != "" && a.FindingID != "" && scope.FindingID != a.FindingID {
		return errors.New("acquisition scope finding does not match the record")
	}
	if scope.SnapshotHash != "" && a.SnapshotHash != "" && scope.SnapshotHash != a.SnapshotHash {
		return errors.New("acquisition scope snapshot does not match the record")
	}
	if scope.AffectedEntry != a.AdvisoryEntry {
		return errors.New("acquisition scope affected entry does not match the record")
	}
	if scope.EffectiveBuildHash != a.EffectiveBuildHash {
		return errors.New("acquisition scope effective build does not match the record")
	}
	targetIdentity := ""
	if a.RequestedTarget != nil {
		targetIdentity = hashCanonical(*a.RequestedTarget)
	}
	if scope.TargetIdentity != targetIdentity {
		return errors.New("acquisition scope target identity does not match the record")
	}
	profileDigest := ""
	if a.RequestedProfileIdentity != nil {
		profileDigest = profileDigestOf(a.RequestedProfileIdentity)
	}
	if scope.ProfileDigest != profileDigest {
		return errors.New("acquisition scope profile digest does not match the record")
	}
	return nil
}

// buildAcquisitionArchiveV4 selects only the observations the acquisition ran
// and keeps reused role records out of the acquisition archive. Every selected
// reference must resolve by full key; there is no id-only fallback.
func buildAcquisitionArchiveV4(acq EvidenceAcquisition, observations []RecordedObservation) (ObservationArchive, EvidenceAcquisition, error) {
	archive := ObservationArchive{
		SchemaVersion: AcquisitionObservationArchiveSchemaVersion,
		Payloads:      map[string]json.RawMessage{},
	}
	if acq.AcquisitionOwner != VerificationRoleAcquisition || strings.TrimSpace(acq.AcquisitionSessionID) == "" || strings.TrimSpace(acq.RunID) == "" {
		return archive, acq, errors.New("v4 acquisition archive requires the run, owner and session")
	}
	byKey := map[string]RecordedObservation{}
	for _, obs := range observations {
		if obs.Key == nil {
			continue
		}
		if !obs.Key.Complete() {
			return archive, acq, fmt.Errorf("acquisition observation %q has an incomplete key", obs.ID)
		}
		if obs.Key.ObservationID != obs.ID || obs.Key.Tool != obs.Tool {
			return archive, acq, fmt.Errorf("acquisition observation %q key does not match its entry", obs.ID)
		}
		key := obs.Key.String()
		if existing, ok := byKey[key]; ok {
			if existing.DataSHA256 != obs.DataSHA256 || existing.Status != obs.Status ||
				existing.Completeness != obs.Completeness || existing.Scope != obs.Scope ||
				!canonicalArgumentsEqual(existing.Arguments, obs.Arguments) {
				return archive, acq, fmt.Errorf("acquisition observation %q has conflicting bytes or metadata under one identity", obs.ID)
			}
			continue
		}
		byKey[key] = obs
	}
	refs := append([]ReachabilityObservationRef(nil), acq.ObservationRefs...)
	refs = append(refs, acquisitionFindingRefs(acq.Findings)...)
	canonical, err := canonicalAcquisitionRefs(refs)
	if err != nil {
		return archive, acq, err
	}
	selected := make([]RecordedObservation, 0, len(canonical))
	for _, ref := range canonical {
		if !ref.FullKey() {
			return archive, acq, fmt.Errorf("v4 acquisition witness %q lacks the full observation identity", ref.ID)
		}
		obs, ok := byKey[ref.ObservationKey().String()]
		if !ok {
			return archive, acq, fmt.Errorf("acquisition witness %q is missing from the recorded observations", ref.ID)
		}
		if strings.TrimSpace(obs.DataSHA256) == "" {
			return archive, acq, fmt.Errorf("acquisition witness %q has no payload hash", ref.ID)
		}
		if ref.PayloadHash != obs.DataSHA256 || ref.Tool != obs.Tool || ref.Status != obs.Status {
			return archive, acq, fmt.Errorf("acquisition witness %q does not match its recorded observation", ref.ID)
		}
		if obs.Role != ref.Owner || obs.SessionID != ref.SessionID {
			return archive, acq, fmt.Errorf("acquisition witness %q owner/session does not match its recorded observation", ref.ID)
		}
		if ref.Owner != VerificationRoleAcquisition {
			// Reused role records remain in their original archive. They are
			// referenced here, never copied or relabeled.
			continue
		}
		if ref.RunID != acq.RunID || ref.SessionID != acq.AcquisitionSessionID ||
			ref.SessionRole != SessionRoleAcquisition || ref.Phase != SessionPhaseAcquisition {
			return archive, acq, fmt.Errorf("acquisition witness %q is not owned by the acquisition run/session", ref.ID)
		}
		if len(obs.Payload) == 0 {
			return archive, acq, fmt.Errorf("acquisition witness %q has no payload to archive", ref.ID)
		}
		arguments, aerr := canonicalObservationArguments(obs.Arguments)
		if aerr != nil {
			return archive, acq, aerr
		}
		if len(arguments) == 0 {
			return archive, acq, fmt.Errorf("acquisition witness %q has no canonical producing arguments", ref.ID)
		}
		obs.Key = ptrObservationKey(ref.ObservationKey())
		obs.Arguments = arguments
		archive.projectPayload(&obs)
		selected = append(selected, obs)
	}
	archive.Observations = selected
	acq.ObservationRefs = canonical
	acq.Requirements = CanonicalPrerequisiteRequirements(acq.Requirements)
	acq.RequirementSetHash = CanonicalPrerequisiteRequirementsHash(acq.Requirements)
	acq.ProfileAbsent = acq.RequestedProfileIdentity == nil
	acq.TargetAbsent = acq.RequestedTarget == nil
	acq.EffectiveBuildAbsent = strings.TrimSpace(acq.EffectiveBuildHash) == ""
	acq.ScopedArguments = dedupeSortedStrings(acq.ScopedArguments)
	acq.CanonicalArguments = make([]string, len(acq.ScopedArguments))
	copy(acq.CanonicalArguments, acq.ScopedArguments)
	acq.Findings = CanonicalAcquisitionFindings(acq.Findings)
	acq.FindingsHash = CanonicalAcquisitionFindingsHash(acq.Findings)
	acq.ArchiveHash = CanonicalAcquisitionArchiveHash(archive)
	acq.Hash = CanonicalAcquisitionHash(acq)
	if err := acq.Validate(); err != nil {
		return archive, acq, err
	}
	return archive, acq, nil
}

func acquisitionFindingRefs(findings []AcquisitionFinding) []ReachabilityObservationRef {
	var refs []ReachabilityObservationRef
	for _, finding := range findings {
		refs = append(refs, finding.ObservationRefs...)
	}
	return refs
}

func ptrObservationKey(key ObservationKey) *ObservationKey { return &key }

// validateAcquisitionArchiveV4 resolves every decisive reference in its
// owning archive. Acquisition-owned entries must match an executed call and
// its canonical arguments; reused references must resolve in the role pool
// that owns them, and must not appear in the acquisition archive.
func validateAcquisitionArchiveV4(acq EvidenceAcquisition, archive ObservationArchive, rolePools ...[]RecordedObservation) error {
	if archive.SchemaVersion != AcquisitionObservationArchiveSchemaVersion {
		return fmt.Errorf("acquisition archive schema %q is not %s", archive.SchemaVersion, AcquisitionObservationArchiveSchemaVersion)
	}
	if got := CanonicalAcquisitionArchiveHash(archive); got != acq.ArchiveHash {
		return fmt.Errorf("acquisition archive hash %s does not match the record %s", got, acq.ArchiveHash)
	}
	// Acquisition-owned entries: full key, one payload, no relabeling.
	owned := map[string]RecordedObservation{}
	for _, obs := range archive.Observations {
		if obs.Key == nil || !obs.Key.Complete() {
			return fmt.Errorf("acquisition archive observation %q has no complete v4 key", obs.ID)
		}
		if obs.Key.ObservationID != obs.ID || obs.Key.Tool != obs.Tool {
			return fmt.Errorf("acquisition archive observation %q key does not match its entry", obs.ID)
		}
		if obs.Role != VerificationRoleAcquisition || obs.SessionID != acq.AcquisitionSessionID || obs.RunID != acq.RunID ||
			obs.Key.RunID != acq.RunID || obs.Key.SessionID != acq.AcquisitionSessionID ||
			obs.Key.Role != SessionRoleAcquisition || obs.Key.Phase != SessionPhaseAcquisition {
			return fmt.Errorf("acquisition archive observation %q is not owned by the acquisition run/session", obs.ID)
		}
		if strings.TrimSpace(obs.DataSHA256) == "" {
			return fmt.Errorf("acquisition archive observation %q has no payload hash", obs.ID)
		}
		payload, ok := archive.Payloads[obs.DataSHA256]
		if !ok || len(payload) == 0 {
			return fmt.Errorf("acquisition archive observation %q has no payload table entry", obs.ID)
		}
		if !payloadDigestMatches(payload, obs.DataSHA256) {
			return fmt.Errorf("acquisition archive observation %q payload does not match its hash", obs.ID)
		}
		if obs.Tool == evidencetools.RootedOperationCensusTool &&
			len(payload) > evidencetools.MaxSerializedProofObservationBytes {
			return fmt.Errorf("acquisition archive observation %q exceeds the %d-byte proof-observation cap",
				obs.ID, evidencetools.MaxSerializedProofObservationBytes)
		}
		if obs.Tool == evidencetools.RootedLauncherCensusTool &&
			len(compactPayload(payload)) > evidencetools.MaxSerializedProofObservationBytes {
			return fmt.Errorf("acquisition archive observation %q exceeds the %d-byte proof-observation cap",
				obs.ID, evidencetools.MaxSerializedProofObservationBytes)
		}
		arguments, err := canonicalObservationArguments(obs.Arguments)
		if err != nil {
			return fmt.Errorf("acquisition archive observation %q: %w", obs.ID, err)
		}
		if len(arguments) == 0 {
			return fmt.Errorf("acquisition archive observation %q has no producing arguments", obs.ID)
		}
		key := obs.Key.String()
		if existing, ok := owned[key]; ok {
			if existing.DataSHA256 != obs.DataSHA256 || !canonicalArgumentsEqual(existing.Arguments, obs.Arguments) {
				return fmt.Errorf("acquisition archive repeats observation %q with different bytes", obs.ID)
			}
			return fmt.Errorf("acquisition archive repeats observation %q", obs.ID)
		}
		owned[key] = obs
	}
	// Reused role records: resolve in the owning pool only.
	role := map[string]RecordedObservation{}
	for _, pool := range rolePools {
		for _, obs := range pool {
			if obs.Key == nil || !obs.Key.Complete() {
				return fmt.Errorf("role observation %q has no complete owning identity", obs.ID)
			}
			key := obs.Key.String()
			if existing, ok := role[key]; ok {
				if existing.DataSHA256 != obs.DataSHA256 || existing.Status != obs.Status || existing.Tool != obs.Tool {
					return fmt.Errorf("role observation %q has conflicting bytes or metadata under one identity", obs.ID)
				}
				continue
			}
			role[key] = obs
		}
	}
	calls := map[string]AcquisitionCall{}
	for _, pass := range acq.Passes {
		for _, call := range pass.Calls {
			if !call.Executed || call.ObservationKey == nil {
				continue
			}
			key := call.ObservationKey.String()
			if existing, ok := calls[key]; ok {
				if existing.Tool != call.Tool || existing.DataSHA256 != call.DataSHA256 ||
					!canonicalArgumentsEqual(existing.Arguments, call.Arguments) {
					return fmt.Errorf("acquisition calls disagree under one observation identity %q", call.ObservationID)
				}
				return fmt.Errorf("acquisition calls repeat observation identity %q", call.ObservationID)
			}
			calls[key] = call
		}
	}
	selectedOwned := 0
	for _, ref := range acq.ObservationRefs {
		if !ref.FullKey() {
			return fmt.Errorf("v4 acquisition witness %q lacks the full observation identity", ref.ID)
		}
		key := ref.ObservationKey().String()
		if ref.Owner == VerificationRoleAcquisition {
			obs, ok := owned[key]
			if !ok {
				return fmt.Errorf("acquisition witness %q is missing from the acquisition archive", ref.ID)
			}
			selectedOwned++
			call, ok := calls[key]
			if !ok {
				return fmt.Errorf("acquisition witness %q does not match any executed call", ref.ID)
			}
			if call.Tool != ref.Tool || call.Status != ref.Status || call.DataSHA256 != ref.PayloadHash {
				return fmt.Errorf("acquisition witness %q does not match its executed call", ref.ID)
			}
			if !canonicalArgumentsEqual(call.Arguments, obs.Arguments) {
				return fmt.Errorf("acquisition witness %q producing arguments do not match its executed call", ref.ID)
			}
			if call.Tool == evidencetools.RootedOperationCensusTool {
				payload := compactPayload(archive.Payloads[obs.DataSHA256])
				if int64(len(payload)) != call.Bytes || call.Bytes > AcquisitionMaxSourceBytes {
					return fmt.Errorf("acquisition witness %q byte count does not match its canonical resolved payload", ref.ID)
				}
			}
			if call.Tool == evidencetools.RootedLauncherCensusTool {
				payload := compactPayload(archive.Payloads[obs.DataSHA256])
				if call.Bytes != int64(len(payload)) {
					return fmt.Errorf("acquisition witness %q byte count does not match its canonical resolved payload", ref.ID)
				}
			}
			continue
		}
		obs, ok := role[key]
		if !ok {
			return fmt.Errorf("reused acquisition witness %q does not resolve in its owning role archive", ref.ID)
		}
		if _, copied := owned[key]; copied {
			return fmt.Errorf("reused role record %q was copied into the acquisition archive", ref.ID)
		}
		if obs.Role != ref.Owner || obs.SessionID != ref.SessionID || obs.Tool != ref.Tool ||
			obs.DataSHA256 != ref.PayloadHash || obs.Status != ref.Status {
			return fmt.Errorf("reused acquisition witness %q does not match its owning role record", ref.ID)
		}
	}
	if selectedOwned != len(owned) {
		return fmt.Errorf("acquisition archive carries %d entries but %d are selected", len(owned), selectedOwned)
	}
	// Every decisive finding reference must be selected and resolve above.
	for i, finding := range acq.Findings {
		if finding.Qualified && len(finding.ObservationRefs) == 0 {
			return fmt.Errorf("v4 acquisition finding %d is qualified without a supporting observation", i)
		}
		for _, ref := range finding.ObservationRefs {
			resolved := false
			for _, selected := range acq.ObservationRefs {
				if selected.Key() == ref.Key() && selected.PayloadHash == ref.PayloadHash {
					resolved = true
					break
				}
			}
			if !resolved {
				return fmt.Errorf("acquisition finding %d witness %q is not in the selected witness set", i, ref.ID)
			}
		}
	}
	return nil
}

func observationKeyForRecorded(obs RecordedObservation) ObservationKey {
	if obs.Key != nil {
		return *obs.Key
	}
	return ObservationKey{
		RunID: obs.RunID, Attempt: obs.Attempt, SessionID: obs.SessionID,
		Tool: obs.Tool, ObservationID: obs.ID,
	}
}

// observationIdentityKey is the one identity string an observation carries in
// ingress and archive maps. Records produced before v4 carry a partial key;
// they are never merged with a complete key.
func observationIdentityKey(obs RecordedObservation) string {
	return observationKeyForRecorded(obs).String()
}

func observationPayloadHash(obs RecordedObservation) string {
	if strings.TrimSpace(obs.DataSHA256) != "" {
		return obs.DataSHA256
	}
	sum := sha256.Sum256(compactPayload(obs.Payload))
	return hex.EncodeToString(sum[:])
}

// sameObservationIdentity reports whether a recorded observation is exactly
// the one a reference names. It is the one match rule used by archive
// selection, call/argument lookup and replay.
func sameObservationIdentity(obs RecordedObservation, ref ReachabilityObservationRef) bool {
	if ref.FullKey() {
		return observationKeyForRecorded(obs).String() == ref.ObservationKey().String()
	}
	return obs.Role == ref.Owner && obs.SessionID == ref.SessionID && obs.Tool == ref.Tool && obs.ID == ref.ID
}
