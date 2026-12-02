package triage

// This file owns the staged evidence-acquisition.v5 rooted build lane. It
// stages exactly one private pass-one `rooted-build-attestation` response,
// verifies it against the independently prepared request and trust policy,
// charges only the exact accepted envelope bytes, and commits the observation
// reference, in-memory qualification and finding projection together.
//
// The lane is deliberately narrower than EvidenceAcquisition:
//
//   - one pass-one call, no pass-two call and no fallback tool;
//   - the canonical signed proof envelope is the only archived payload;
//   - a refused or corrupt candidate leaves no observation, source-byte
//     charge or selection reference;
//   - a verified signed gap is retained as a typed gap with its exact bytes
//     but grants no lookup and no pass-two input.
//
// The legacy v1-v4 readers, writers and hashes are untouched. The v5 record
// here is not registered with EvidenceAcquisition.SchemaValid and is not
// attached to Runner.acquireEvidence or the portable decision writer.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedBuildAcquisitionPolicyVersion is the closed acquisition policy this
// record was produced under. It is a record identity, not an authorization
// bit.
const RootedBuildAcquisitionPolicyVersion = "rooted-build-acquisition.v1"

// rootedAcquisitionArtifactMaxBytes bounds one encoded record or archive
// before strict decoding. The archive embeds exactly one 128 KiB proof
// envelope; the allowance leaves room for the allowlisted identity and
// argument projection without permitting an unbounded artifact.
const rootedAcquisitionArtifactMaxBytes = 512 << 10

// RootedAcquisitionStopReason is the closed outcome vocabulary of one staged
// rooted pass-one acquisition.
type RootedAcquisitionStopReason string

const (
	// RootedAcquisitionQualified: a complete signed selection was verified
	// and committed; the selection reference may identify a future pass-two
	// input.
	RootedAcquisitionQualified RootedAcquisitionStopReason = "QUALIFIED"
	// RootedAcquisitionTypedGap: the worker returned a verified signed gap.
	// Its exact bytes were retained but it exposes no lookup.
	RootedAcquisitionTypedGap RootedAcquisitionStopReason = "TYPED_GAP"
	// RootedAcquisitionBudgetExhausted: the finding reservation could not
	// execute or charge the one call.
	RootedAcquisitionBudgetExhausted RootedAcquisitionStopReason = "BUDGET_EXHAUSTED"
	// RootedAcquisitionUnavailable: no worker or no proof envelope exists.
	RootedAcquisitionUnavailable RootedAcquisitionStopReason = "UNAVAILABLE"
	// RootedAcquisitionInterrupted: the caller, reservation or 60-second
	// deadline expired before an observation could be committed.
	RootedAcquisitionInterrupted RootedAcquisitionStopReason = "INTERRUPTED"
	// RootedAcquisitionWireLimit: the exact envelope or its typed statement
	// exceeded the frozen proof bound.
	RootedAcquisitionWireLimit RootedAcquisitionStopReason = "WIRE_LIMIT"
	// RootedAcquisitionInvalidCandidate: bytes were returned but did not pass
	// independent qualification. The record is not a usable artifact.
	RootedAcquisitionInvalidCandidate RootedAcquisitionStopReason = "INVALID_CANDIDATE"
)

func (r RootedAcquisitionStopReason) valid() bool {
	switch r {
	case RootedAcquisitionQualified, RootedAcquisitionTypedGap,
		RootedAcquisitionBudgetExhausted, RootedAcquisitionUnavailable,
		RootedAcquisitionInterrupted, RootedAcquisitionWireLimit,
		RootedAcquisitionInvalidCandidate:
		return true
	}
	return false
}

// ErrRootedAcquisitionIntegrity reports a candidate that claimed success (or
// returned a proof envelope) but failed independent qualification. It is an
// integrity failure, not a typed gap and not a reason to try another reader.
var ErrRootedAcquisitionIntegrity = errors.New("rooted acquisition candidate failed integrity qualification")

// errRootedAcquisitionDeadline is the private commit-boundary refusal used by
// the deadline-aware source-byte charge. It is checked while the finding
// budget lock is held so no accepted byte is incremented after the caller,
// reservation or 60-second deadline expired.
var errRootedAcquisitionDeadline = errors.New("rooted acquisition deadline expired")

// rootedAcquisitionCommitBoundaryHook is the deterministic test seam invoked
// after every witness/archive/hash check and immediately before the final
// deadline-aware byte charge. Production leaves it nil.
var rootedAcquisitionCommitBoundaryHook func()

// RootedBuildSelectionReference is the in-memory verified selection identity.
// Only a reference produced from a fully verified complete statement may
// identify a future pass-two input. It carries no payload and no authority.
type RootedBuildSelectionReference struct {
	Observation     ObservationKey
	EnvelopeDigest  string
	StatementDigest string
}

func (r RootedBuildSelectionReference) valid() bool {
	return r.Observation.Complete() &&
		isLowerHexDigest(r.EnvelopeDigest) && isLowerHexDigest(r.StatementDigest)
}

func observationKeyFromRooted(identity rootedproof.ObservationIdentity) ObservationKey {
	return ObservationKey{
		RunID: identity.RunID, Attempt: identity.Attempt, SessionID: identity.SessionID,
		Role: SessionRole(identity.Role), Phase: SessionPhase(identity.Phase),
		Tool: identity.Tool, ObservationID: identity.ObservationID,
	}
}

func isLowerHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		if !isLowerHex(value[i]) {
			return false
		}
	}
	return true
}

func isLowerHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
}

// RootedAcquisitionRecord is the staged evidence-acquisition.v5 receipt. It
// carries the schema and policy, the pinned scope, case/request digests, the
// attempt namespace, the pass/call log, the exact accepted byte count, full
// observation references, typed residuals and the rederived finding/record
// hashes. It never carries a captured source object or an arbitrary error
// string.
type RootedAcquisitionRecord struct {
	SchemaVersion        string `json:"schema_version"`
	Policy               string `json:"policy"`
	ArchiveSchemaVersion string `json:"archive_schema_version"`
	ArchiveHash          string `json:"archive_hash"`
	FindingID            string `json:"finding_id"`
	// Scope is the exact independent prerequisite scope the facts were
	// derived under.
	Scope         PrerequisiteScope `json:"scope"`
	CaseDigest    string            `json:"case_digest"`
	RequestDigest string            `json:"request_digest"`
	Attempt       int               `json:"attempt"`
	Passes        []AcquisitionPass `json:"passes"`
	Calls         int               `json:"calls"`
	// SourceBytes is the exact accepted proof-envelope byte count. It is
	// never a preview, an estimate or a source-capture size.
	SourceBytes         int64                        `json:"source_bytes"`
	StopReason          RootedAcquisitionStopReason  `json:"stop_reason"`
	MissingMeasurements []string                     `json:"missing_measurements,omitempty"`
	Residuals           []rootedproof.Residual       `json:"residuals,omitempty"`
	Findings            []AcquisitionFinding         `json:"findings,omitempty"`
	FindingsHash        string                       `json:"findings_hash"`
	ObservationRefs     []ReachabilityObservationRef `json:"observation_refs,omitempty"`
	Hash                string                       `json:"hash"`

	// Facts are the rederived, non-serialized prerequisite facts. They are
	// rebuilt only by BuildRootedBuildWitness or RederiveRootedBuildFindings;
	// a serialized record never supplies them.
	Facts []ReachabilityFact `json:"-"`
	// Selection exists only for a verified complete selection and is
	// rebuilt on rederivation. It is never a portable authorization token.
	Selection *RootedBuildSelectionReference `json:"-"`
}

// RootedAcquisitionArchiveEntry is one allowlisted archive v3 entry: the full
// observation key, the exact canonical producing request and the digest and
// length of the proof payload stored in the archive's payload table. There is
// no generic RecordedObservation, source span, role pool or private handle.
type RootedAcquisitionArchiveEntry struct {
	Key           ObservationKey  `json:"key"`
	Arguments     json.RawMessage `json:"arguments"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Bytes         int64           `json:"bytes"`
}

// RootedAcquisitionArchive is the staged acquisition-observation-archive.v3
// shape: full keys and canonical arguments plus a digest-addressed table of
// canonical proof envelopes. It deliberately does not reuse the historical
// ObservationArchive type.
type RootedAcquisitionArchive struct {
	SchemaVersion string                          `json:"schema_version"`
	Entries       []RootedAcquisitionArchiveEntry `json:"entries"`
	Payloads      map[string]json.RawMessage      `json:"payloads"`
}

func newRootedAcquisitionArchive() RootedAcquisitionArchive {
	return RootedAcquisitionArchive{
		SchemaVersion: AcquisitionObservationArchiveSchemaVersionV3,
		Entries:       []RootedAcquisitionArchiveEntry{},
		Payloads:      map[string]json.RawMessage{},
	}
}

// CanonicalRootedAcquisitionArchiveHash is the archive identity the v5
// record binds. Payloads are hashed in their compact canonical form so a
// formatting-only reload does not change the evidence identity.
func CanonicalRootedAcquisitionArchiveHash(a RootedAcquisitionArchive) string {
	normalized := normalizeRootedAcquisitionArchive(a)
	return hashCanonical(normalized)
}

func normalizeRootedAcquisitionArchive(a RootedAcquisitionArchive) RootedAcquisitionArchive {
	out := a
	if out.Entries == nil {
		out.Entries = []RootedAcquisitionArchiveEntry{}
	} else {
		out.Entries = append([]RootedAcquisitionArchiveEntry(nil), out.Entries...)
		for i := range out.Entries {
			out.Entries[i].Arguments = append(json.RawMessage(nil), out.Entries[i].Arguments...)
		}
	}
	out.Payloads = make(map[string]json.RawMessage, len(a.Payloads))
	for digest, payload := range a.Payloads {
		out.Payloads[digest] = append(json.RawMessage(nil), compactPayload(payload)...)
	}
	return out
}

// CanonicalRootedAcquisitionRecordHash is the record self identity. The
// in-memory facts and selection reference are excluded: both are rederived
// from the archived proof, never trusted from a record.
func CanonicalRootedAcquisitionRecordHash(r RootedAcquisitionRecord) string {
	r.Hash = ""
	r.Facts = nil
	r.Selection = nil
	return hashCanonical(r)
}

// rejectDuplicateJSONMembers refuses duplicate object members at any depth
// before typed decoding. encoding/json otherwise keeps the last member and
// silently accepts two different canonical encodings of one artifact. Keys are
// compared case-folded because encoding/json matches field names
// case-insensitively.
func rejectDuplicateJSONMembers(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanDuplicateJSONValue(decoder, 0); err != nil {
		return fmt.Errorf("rooted acquisition artifact JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("rooted acquisition artifact carries trailing content")
	}
	return nil
}

func scanDuplicateJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("rooted acquisition artifact JSON is nested too deeply")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("rooted acquisition artifact object key is not a string")
			}
			// encoding/json matches field names with Unicode simple folding,
			// so a non-ASCII key such as "entrieſ" can alias "entries" while
			// strings.ToLower leaves it distinct. The v5 record/archive field
			// vocabulary is ASCII-only; reject every non-ASCII object key
			// before duplicate detection or typed decoding.
			for i := range len(key) {
				if key[i] >= 0x80 {
					return fmt.Errorf("non-ASCII object member %q", key)
				}
			}
			folded := strings.ToLower(key)
			if seen[folded] {
				return fmt.Errorf("duplicate object member %q", key)
			}
			seen[folded] = true
			if err := scanDuplicateJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("rooted acquisition artifact object is unterminated")
		}
	case '[':
		for decoder.More() {
			if err := scanDuplicateJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("rooted acquisition artifact array is unterminated")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
	return nil
}

// EncodeRootedAcquisitionRecord validates and encodes one v5 record.
func EncodeRootedAcquisitionRecord(record RootedAcquisitionRecord) ([]byte, error) {
	if err := record.Validate(); err != nil {
		return nil, err
	}
	record.Facts = nil
	record.Selection = nil
	return json.Marshal(record)
}

// DecodeRootedAcquisitionRecord strictly decodes one v5 record. Unknown
// fields, trailing content and any schema other than v5 are refused.
func DecodeRootedAcquisitionRecord(raw []byte) (RootedAcquisitionRecord, error) {
	var record RootedAcquisitionRecord
	if len(raw) > rootedAcquisitionArtifactMaxBytes {
		return record, errors.New("rooted acquisition record exceeds the artifact byte bound")
	}
	if err := rejectDuplicateJSONMembers(raw); err != nil {
		return record, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return record, fmt.Errorf("rooted acquisition record: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return record, errors.New("rooted acquisition record carries trailing content")
	}
	if err := record.Validate(); err != nil {
		return record, err
	}
	return record, nil
}

// EncodeRootedAcquisitionArchive validates and encodes one v3 archive. A
// noncanonical argument or payload is refused rather than repaired.
func EncodeRootedAcquisitionArchive(archive RootedAcquisitionArchive) ([]byte, error) {
	if err := archive.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(normalizeRootedAcquisitionArchive(archive))
}

// DecodeRootedAcquisitionArchive strictly decodes one v3 archive and
// resolves every entry against its digest-addressed payload.
func DecodeRootedAcquisitionArchive(raw []byte) (RootedAcquisitionArchive, error) {
	var archive RootedAcquisitionArchive
	if len(raw) > rootedAcquisitionArtifactMaxBytes {
		return archive, errors.New("rooted acquisition archive exceeds the artifact byte bound")
	}
	if err := rejectDuplicateJSONMembers(raw); err != nil {
		return archive, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&archive); err != nil {
		return archive, fmt.Errorf("rooted acquisition archive: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return archive, errors.New("rooted acquisition archive carries trailing content")
	}
	if err := archive.Validate(); err != nil {
		return archive, err
	}
	return normalizeRootedAcquisitionArchive(archive), nil
}

// Validate checks the archive's closed shape and internal digest linkage. It
// does not verify any signature or trust anchor.
func (a RootedAcquisitionArchive) Validate() error {
	if a.SchemaVersion != AcquisitionObservationArchiveSchemaVersionV3 {
		return fmt.Errorf("rooted acquisition archive schema_version must be %s", AcquisitionObservationArchiveSchemaVersionV3)
	}
	entries := a.Entries
	if entries == nil {
		return errors.New("rooted acquisition archive entries must be an array")
	}
	if a.Payloads == nil {
		return errors.New("rooted acquisition archive payloads must be a table")
	}
	seenKeys := map[string]bool{}
	referenced := map[string]bool{}
	for i, entry := range entries {
		if !entry.Key.Complete() {
			return fmt.Errorf("rooted acquisition archive entry %d has no complete observation key", i)
		}
		identity := entry.Key.String()
		if seenKeys[identity] {
			return fmt.Errorf("rooted acquisition archive repeats observation %q", entry.Key.ObservationID)
		}
		seenKeys[identity] = true
		censusEntry := entry.Key.Tool == RootedCensusCertificateTool || entry.Key.Tool == "rooted-census"
		var buildRequest rootedproof.BuildRequest
		var censusRequest rootedproof.CensusRequest
		var canonicalArguments []byte
		var err error
		switch entry.Key.Tool {
		case RootedBuildAttestationTool:
			buildRequest, err = rootedproof.DecodeBuildRequest(entry.Arguments)
			if err == nil {
				canonicalArguments, err = rootedproof.EncodeCanonical(buildRequest)
			}
		case RootedCensusCertificateTool, "rooted-census":
			// "rooted-census" is the frozen golden-vector tool id. Production
			// writes RootedCensusCertificateTool; both carry the same closed
			// census request/certificate schemas.
			censusRequest, err = rootedproof.DecodeCensusRequest(entry.Arguments)
			if err == nil {
				canonicalArguments, err = rootedproof.EncodeCensusCanonical(censusRequest)
			}
		default:
			return fmt.Errorf("rooted acquisition archive entry %d carries an unsupported tool %q", i, entry.Key.Tool)
		}
		if err != nil {
			return fmt.Errorf("rooted acquisition archive entry %d arguments are not a canonical request: %w", i, err)
		}
		if !bytes.Equal(canonicalArguments, entry.Arguments) {
			return fmt.Errorf("rooted acquisition archive entry %d arguments are not canonical", i)
		}
		if !isLowerHexDigest(entry.PayloadSHA256) {
			return fmt.Errorf("rooted acquisition archive entry %d has an invalid payload digest", i)
		}
		payload, ok := a.Payloads[entry.PayloadSHA256]
		if !ok {
			return fmt.Errorf("rooted acquisition archive entry %d references an absent payload", i)
		}
		if referenced[entry.PayloadSHA256] {
			return fmt.Errorf("rooted acquisition archive repeats payload %s", entry.PayloadSHA256)
		}
		referenced[entry.PayloadSHA256] = true
		if censusEntry {
			certificate, err := rootedproof.DecodeCensusCertificate(payload)
			if err != nil {
				return fmt.Errorf("rooted acquisition archive entry %d payload is not a canonical census certificate: %w", i, err)
			}
			canonicalPayload, err := rootedproof.EncodeCensusCanonical(certificate)
			if err != nil || !bytes.Equal(canonicalPayload, payload) {
				return fmt.Errorf("rooted acquisition archive entry %d payload is not canonical", i)
			}
			statement := certificate.FactStatement.Statement
			if certificate.Variant != censusRequest.Variant ||
				statement.ProducingCall.Observation != censusRequest.Observation ||
				entry.Key != observationKeyFromRooted(statement.ProducingCall.Observation) {
				return fmt.Errorf("rooted acquisition archive entry %d census payload does not bind its canonical arguments", i)
			}
			if entry.Key.Tool == RootedCensusCertificateTool {
				requestDigest, err := rootedproof.CensusRequestDigest(censusRequest)
				if err != nil || statement.RequestDigest != requestDigest {
					return fmt.Errorf("rooted acquisition archive entry %d production census payload does not bind its request digest", i)
				}
			}
		} else {
			attestation, err := rootedproof.DecodeBuildAttestation(payload)
			if err != nil {
				return fmt.Errorf("rooted acquisition archive entry %d payload is not a canonical build attestation: %w", i, err)
			}
			canonicalPayload, err := rootedproof.EncodeCanonical(attestation)
			if err != nil || !bytes.Equal(canonicalPayload, payload) {
				return fmt.Errorf("rooted acquisition archive entry %d payload is not canonical", i)
			}
			requestDigest, err := rootedproof.BuildRequestDigest(buildRequest)
			if err != nil {
				return fmt.Errorf("rooted acquisition archive entry %d request digest: %w", i, err)
			}
			if attestation.Variant != buildRequest.Variant ||
				attestation.Statement.RequestDigest != requestDigest ||
				attestation.Statement.Observation != buildRequest.Observation {
				return fmt.Errorf("rooted acquisition archive entry %d payload does not bind its canonical arguments", i)
			}
		}
		if hashBytes(payload) != entry.PayloadSHA256 {
			return fmt.Errorf("rooted acquisition archive entry %d payload does not match its digest", i)
		}
		if int64(len(payload)) != entry.Bytes || entry.Bytes <= 0 {
			return fmt.Errorf("rooted acquisition archive entry %d length does not match its payload", i)
		}
	}
	for digest := range a.Payloads {
		if !isLowerHexDigest(digest) {
			return fmt.Errorf("rooted acquisition archive carries an invalid payload digest %q", digest)
		}
		if !referenced[digest] {
			return fmt.Errorf("rooted acquisition archive carries unreferenced payload %s", digest)
		}
	}
	return nil
}

// Validate checks the record's closed shape, call/ref join and recorded
// hashes. It does not consult an archive, a worker or a trust policy.
func (r RootedAcquisitionRecord) Validate() error {
	if r.SchemaVersion != EvidenceAcquisitionSchemaVersionV5 {
		return fmt.Errorf("rooted acquisition schema_version must be %s", EvidenceAcquisitionSchemaVersionV5)
	}
	if r.Policy != RootedBuildAcquisitionPolicyVersion {
		return fmt.Errorf("rooted acquisition policy must be %s", RootedBuildAcquisitionPolicyVersion)
	}
	if r.ArchiveSchemaVersion != AcquisitionObservationArchiveSchemaVersionV3 {
		return fmt.Errorf("rooted acquisition archive schema must be %s", AcquisitionObservationArchiveSchemaVersionV3)
	}
	if !isLowerHexDigest(r.ArchiveHash) {
		return errors.New("rooted acquisition archive hash is invalid")
	}
	if strings.TrimSpace(r.FindingID) == "" {
		return errors.New("rooted acquisition finding_id is required")
	}
	if r.Scope.FindingID != r.FindingID || strings.TrimSpace(r.Scope.AdvisoryDigest) == "" ||
		strings.TrimSpace(r.Scope.TargetIdentity) == "" {
		return errors.New("rooted acquisition scope is incomplete or names a foreign finding")
	}
	if !isLowerHexDigest(r.CaseDigest) || !isLowerHexDigest(r.RequestDigest) ||
		!isLowerHexDigest(r.FindingsHash) {
		return errors.New("rooted acquisition case/request digests are invalid")
	}
	if r.Attempt <= 0 {
		return errors.New("rooted acquisition attempt must be positive")
	}
	if !r.StopReason.valid() {
		return fmt.Errorf("invalid rooted acquisition stop reason %q", r.StopReason)
	}
	if err := validateRootedAcquisitionPassLog(r.Passes, r.StopReason); err != nil {
		return err
	}
	if err := validateSortedUniqueText(r.MissingMeasurements, "missing measurements"); err != nil {
		return err
	}
	if r.Residuals != nil {
		if err := validateRootedAcquisitionResiduals(r.Residuals); err != nil {
			return err
		}
	}
	canonical := CanonicalAcquisitionFindings(r.Findings)
	if hashCanonical(canonical) != hashCanonical(r.Findings) {
		return errors.New("rooted acquisition findings are not canonical")
	}
	if r.FindingsHash != CanonicalAcquisitionFindingsHash(r.Findings) {
		return errors.New("rooted acquisition findings hash does not match its content")
	}
	executed, acceptedBytes, err := rootedAcquisitionCallUsage(r.Passes)
	if err != nil {
		return err
	}
	if executed != r.Calls {
		return errors.New("rooted acquisition call count does not match its pass log")
	}
	if acceptedBytes != r.SourceBytes {
		return errors.New("rooted acquisition source-byte count does not match its accepted call")
	}
	if err := validateRootedAcquisitionRefs(r); err != nil {
		return err
	}
	switch r.StopReason {
	case RootedAcquisitionQualified:
		if r.Calls != 1 || len(r.ObservationRefs) != 1 || r.SourceBytes <= 0 || len(r.Residuals) != 0 {
			return errors.New("qualified rooted acquisition requires one successful call, one observation and no residuals")
		}
		if len(r.MissingMeasurements) != 0 {
			return errors.New("qualified rooted acquisition must not carry missing measurements")
		}
	case RootedAcquisitionTypedGap:
		if r.Calls != 1 || len(r.ObservationRefs) != 1 || r.SourceBytes <= 0 || len(r.Residuals) == 0 {
			return errors.New("typed rooted gap requires one successful call, one retention reference and typed residuals")
		}
		if !equalStringSlices(r.MissingMeasurements, rootedResidualMeasurements(r.Residuals)) {
			return errors.New("typed rooted gap missing measurements do not match its residuals")
		}
	case RootedAcquisitionInvalidCandidate:
		if len(r.ObservationRefs) != 0 || r.SourceBytes != 0 || len(r.Residuals) != 0 || len(r.MissingMeasurements) != 0 {
			return errors.New("a refused rooted candidate must not retain an observation or source bytes")
		}
	default:
		if len(r.ObservationRefs) != 0 || r.SourceBytes != 0 || len(r.Residuals) != 0 || len(r.Findings) != 0 {
			return errors.New("an unsuccessful rooted acquisition must not retain evidence")
		}
		if len(r.MissingMeasurements) == 0 {
			return errors.New("an unsuccessful rooted acquisition requires a missing measurement")
		}
	}
	if r.Hash != CanonicalRootedAcquisitionRecordHash(r) {
		return errors.New("rooted acquisition hash does not match its content")
	}
	return nil
}

func validateSortedUniqueText(values []string, name string) error {
	for i, value := range values {
		if strings.TrimSpace(value) == "" || value != strings.TrimSpace(value) {
			return fmt.Errorf("%s contain an empty or noncanonical value", name)
		}
		if i > 0 && values[i-1] >= value {
			return fmt.Errorf("%s are not sorted with unique values", name)
		}
	}
	return nil
}

func validateRootedAcquisitionPassLog(passes []AcquisitionPass, stop RootedAcquisitionStopReason) error {
	if len(passes) != 2 || passes[0].Number != 1 || passes[1].Number != 2 {
		return errors.New("rooted acquisition requires exactly pass 1 and pass 2")
	}
	if len(passes[1].Calls) != 0 {
		return errors.New("rooted pass two must not carry a call")
	}
	switch stop {
	case RootedAcquisitionQualified, RootedAcquisitionTypedGap, RootedAcquisitionInvalidCandidate:
		if len(passes[0].Calls) != 1 {
			return errors.New("rooted pass-one call log does not match the recorded outcome")
		}
	default:
		if len(passes[0].Calls) > 1 {
			return errors.New("rooted pass-one call log carries an extra failed call")
		}
	}
	for i, call := range passes[0].Calls {
		if call.Pass != 1 || call.Tool != RootedBuildAttestationTool {
			return fmt.Errorf("rooted acquisition call %d carries a foreign pass or tool", i)
		}
		if call.Duplicate || call.Error != "" || call.Refused != "" {
			return fmt.Errorf("rooted acquisition call %d carries free-form or duplicate state", i)
		}
		if !call.Executed {
			return fmt.Errorf("rooted acquisition call %d is not executed", i)
		}
		if call.Status != string(ToolStatusOK) && call.Status != string(ToolStatusError) {
			return fmt.Errorf("rooted acquisition call %d carries an unsupported status", i)
		}
		if completeSelectionStop(stop) && call.Status != string(ToolStatusOK) {
			return fmt.Errorf("rooted acquisition call %d did not complete successfully", i)
		}
		if (stop == RootedAcquisitionInvalidCandidate || !completeSelectionStop(stop)) &&
			call.Status != string(ToolStatusError) {
			return fmt.Errorf("refused rooted acquisition call %d is not marked refused", i)
		}
		arguments, err := canonicalObservationArguments(call.Arguments)
		if err != nil {
			return fmt.Errorf("rooted acquisition call %d arguments: %w", i, err)
		}
		if !bytes.Equal(arguments, call.Arguments) {
			return fmt.Errorf("rooted acquisition call %d arguments are not canonical", i)
		}
		request, err := rootedproof.DecodeBuildRequest(call.Arguments)
		if err != nil {
			return fmt.Errorf("rooted acquisition call %d arguments are not a canonical build request: %w", i, err)
		}
		canonicalRequest, err := rootedproof.EncodeCanonical(request)
		if err != nil || !bytes.Equal(canonicalRequest, call.Arguments) {
			return fmt.Errorf("rooted acquisition call %d arguments are not the canonical build request", i)
		}
		if call.ArgumentsSHA256 != hashBytes(arguments) {
			return fmt.Errorf("rooted acquisition call %d arguments hash does not match its arguments", i)
		}
		for j, key := range call.Keys {
			if !key.Valid() {
				return fmt.Errorf("rooted acquisition call %d serviced key %d is invalid", i, j)
			}
			if j > 0 && call.Keys[j-1].String() >= key.String() {
				return fmt.Errorf("rooted acquisition call %d serviced keys are not sorted with unique identities", i)
			}
		}
		if call.Status != string(ToolStatusOK) {
			if call.ObservationID != "" || call.ObservationKey != nil ||
				call.DataSHA256 != "" || call.Bytes != 0 {
				return fmt.Errorf("refused rooted acquisition call %d retains an observation", i)
			}
			continue
		}
		if call.Bytes <= 0 || !isLowerHexDigest(call.DataSHA256) ||
			call.ObservationKey == nil || !call.ObservationKey.Complete() ||
			call.ObservationID != call.ObservationKey.ObservationID {
			return fmt.Errorf("successful rooted call %d is missing its observation or exact byte count", i)
		}
	}
	return nil
}

func completeSelectionStop(stop RootedAcquisitionStopReason) bool {
	return stop == RootedAcquisitionQualified || stop == RootedAcquisitionTypedGap
}

func rootedAcquisitionCallUsage(passes []AcquisitionPass) (int, int64, error) {
	var executed int
	var accepted int64
	for _, pass := range passes {
		for _, call := range pass.Calls {
			if !call.Executed {
				continue
			}
			executed++
			if call.Status != string(ToolStatusOK) {
				continue
			}
			if call.Bytes <= 0 || !isLowerHexDigest(call.DataSHA256) ||
				call.ObservationKey == nil || !call.ObservationKey.Complete() ||
				call.ObservationID != call.ObservationKey.ObservationID {
				return 0, 0, errors.New("successful rooted call is missing its observation or exact byte count")
			}
			accepted += call.Bytes
		}
	}
	return executed, accepted, nil
}

func validateRootedAcquisitionRefs(r RootedAcquisitionRecord) error {
	if len(r.ObservationRefs) > 1 {
		return errors.New("rooted acquisition carries more than one observation reference")
	}
	if len(r.ObservationRefs) == 0 {
		return nil
	}
	ref := r.ObservationRefs[0]
	if !ref.FullKey() {
		return errors.New("rooted acquisition observation reference has no complete key")
	}
	if ref.Tool != RootedBuildAttestationTool || ref.Owner != VerificationRoleAcquisition ||
		ref.Status != string(ToolStatusOK) {
		return errors.New("rooted acquisition observation reference has a foreign identity")
	}
	switch r.StopReason {
	case RootedAcquisitionQualified:
		if ref.Completeness != evidencetools.CompletenessComplete {
			return errors.New("a qualified rooted observation must carry complete coverage")
		}
	case RootedAcquisitionTypedGap:
		if ref.Completeness == evidencetools.CompletenessComplete {
			return errors.New("a typed rooted gap must not claim complete coverage")
		}
	}
	var matched []AcquisitionCall
	for _, pass := range r.Passes {
		for _, call := range pass.Calls {
			if !call.Executed || call.Status != string(ToolStatusOK) || call.ObservationKey == nil {
				continue
			}
			if call.ObservationKey.String() == ref.ObservationKey().String() {
				matched = append(matched, call)
			}
		}
	}
	if len(matched) != 1 {
		return errors.New("rooted acquisition reference does not resolve to exactly one successful call")
	}
	call := matched[0]
	if call.ObservationID != ref.ID || call.DataSHA256 != ref.PayloadHash || call.Bytes <= 0 {
		return errors.New("rooted acquisition reference does not match its producing call")
	}
	return nil
}

func validateRootedAcquisitionResiduals(residuals []rootedproof.Residual) error {
	previous := ""
	for i, residual := range residuals {
		if residual.Reason == "" || residual.MissingMeasurement == "" {
			return fmt.Errorf("rooted acquisition residual %d has no reason or missing measurement", i)
		}
		key := rootedAcquisitionResidualKey(residual)
		if key == "" {
			return fmt.Errorf("rooted acquisition residual %d uses an unsupported scope", i)
		}
		if i > 0 && previous >= key {
			return errors.New("rooted acquisition residuals are not sorted with unique scopes")
		}
		previous = key
	}
	return nil
}

func rootedAcquisitionResidualKey(residual rootedproof.Residual) string {
	scope := residual.Scope
	switch {
	case scope.Branch != nil:
		branch := scope.Branch
		return string(residual.Reason) + "\x00branch\x00" + strings.Join([]string{
			branch.AdvisoryDigest, fmt.Sprintf("%d", branch.AffectedEntryIndex),
			branch.AffectedEntry, branch.TargetIdentity, branch.ProfileDigest,
			branch.Branch, string(branch.Premise), branch.Subject,
		}, "\x00") + "\x00" + string(residual.MissingMeasurement)
	case scope.Lookup != nil:
		lookup := scope.Lookup
		return string(residual.Reason) + "\x00lookup\x00" + string(lookup.Kind) + "\x00" +
			lookupProjection(lookup) + "\x00" + string(residual.MissingMeasurement)
	default:
		return ""
	}
}

func lookupProjection(key *rootedproof.LookupKey) string {
	if key.Kind == rootedproof.LookupSelectedFile {
		return key.Package + "\x00" + key.Key
	}
	return key.Key
}

// AcquireRootedBuild stages, verifies and commits exactly one pass-one
// rooted-build response. It uses the earliest caller, reservation or
// 60-second deadline and charges the call budget when the worker is invoked;
// source bytes are charged only after the exact envelope has passed every
// independent check. A verified gap is retained with its exact bytes but
// carries no selection reference. A candidate that claims a completed
// measurement but fails qualification returns ErrRootedAcquisitionIntegrity
// and leaves no observation, bytes or selection reference.
func AcquireRootedBuild(ctx context.Context, client evidencetools.RootedMeasurementClient,
	pins RootedCasePins, policy rootedproof.TrustPolicy, budget *FindingBudget,
) (RootedAcquisitionRecord, RootedAcquisitionArchive, error) {
	return acquireRootedBuild(ctx, client, pins, policy, budget, nil)
}

// acquireRootedBuild is the shared-reservation implementation. A nil shared
// reservation makes this function reserve and release one acquisition
// allocation exactly like the public wrapper. A non-nil reservation is consumed
// in place: pass one charges it but never reserves or releases it, so a
// two-pass caller owns one finding-wide reservation across both passes.
func acquireRootedBuild(ctx context.Context, client evidencetools.RootedMeasurementClient,
	pins RootedCasePins, policy rootedproof.TrustPolicy, budget *FindingBudget,
	shared *AcquisitionReservation,
) (RootedAcquisitionRecord, RootedAcquisitionArchive, error) {
	archive := newRootedAcquisitionArchive()
	record := RootedAcquisitionRecord{
		SchemaVersion:        EvidenceAcquisitionSchemaVersionV5,
		Policy:               RootedBuildAcquisitionPolicyVersion,
		ArchiveSchemaVersion: AcquisitionObservationArchiveSchemaVersionV3,
		FindingID:            pins.PlanInput.FindingID,
		Scope:                prerequisiteScopeFor(pins.PlanInput),
		CaseDigest:           pins.CaseDigest,
		RequestDigest:        pins.RequestDigest,
		Attempt:              pins.Request.Observation.Attempt,
		Passes:               []AcquisitionPass{{Number: 1}, {Number: 2}},
		StopReason:           RootedAcquisitionUnavailable,
		FindingsHash:         CanonicalAcquisitionFindingsHash(nil),
	}
	record.ArchiveHash = CanonicalRootedAcquisitionArchiveHash(archive)
	call := AcquisitionCall{
		Pass: 1, Tool: RootedBuildAttestationTool,
		Arguments:       append(json.RawMessage(nil), pins.CanonicalRequest...),
		ArgumentsSHA256: hashBytes(pins.CanonicalRequest),
		Keys:            rootedAcquisitionServicedKeys(pins),
	}

	if err := validateRootedAcquisitionPins(pins); err != nil {
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID := pins.Request.Observation.SessionID
	reservation := AcquisitionReservation{}
	if shared != nil {
		reservation = *shared
		if reservation.SessionID != sessionID {
			record.Hash = CanonicalRootedAcquisitionRecordHash(record)
			return record, archive, fmt.Errorf(
				"rooted acquisition: shared reservation belongs to session %q, request session is %q",
				reservation.SessionID, sessionID)
		}
	} else {
		var err error
		reservation, err = budget.ReserveAcquisition(sessionID, AcquisitionMaxCalls, AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
		if err != nil {
			record.StopReason = RootedAcquisitionBudgetExhausted
			record.MissingMeasurements = []string{"the finding budget has no remaining acquisition allowance"}
			record.Hash = CanonicalRootedAcquisitionRecordHash(record)
			return record, archive, nil
		}
		defer budget.ReleaseAcquisition(reservation.SessionID)
	}

	deadline := time.Now().Add(AcquisitionMaxDuration)
	if reservation.Deadline.Before(deadline) {
		deadline = reservation.Deadline
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if !deadline.After(time.Now()) {
		record.StopReason = RootedAcquisitionInterrupted
		record.MissingMeasurements = []string{"the rooted acquisition deadline expired before the measurement"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	if client == nil {
		record.StopReason = RootedAcquisitionUnavailable
		record.MissingMeasurements = []string{"no rooted measurement worker is configured"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	allowance := rootedAcquisitionEnvelopeAllowance(reservation)
	if allowance <= 0 {
		record.StopReason = RootedAcquisitionBudgetExhausted
		record.MissingMeasurements = []string{"the finding budget reserves no proof-envelope bytes"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	if err := budget.chargeRootedAcquisitionCall(ctx, reservation, deadline); err != nil {
		if errors.Is(err, errRootedAcquisitionDeadline) {
			record.StopReason = RootedAcquisitionInterrupted
			record.MissingMeasurements = []string{"the rooted acquisition deadline expired before the measurement"}
		} else {
			record.StopReason = RootedAcquisitionBudgetExhausted
			record.MissingMeasurements = []string{"the finding budget refused the rooted measurement call"}
		}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	record.Calls = 1
	call.Executed = true
	record.Passes[0].Calls = []AcquisitionCall{call}

	callCtx, cancel := context.WithDeadline(ctx, deadline)
	envelope, measureErr := client.MeasureRootedBuild(callCtx, pins.CanonicalRequest, allowance)
	cancel()

	if deadlineErr := rootedAcquisitionDeadlineError(ctx, deadline); deadlineErr != "" {
		record.StopReason = RootedAcquisitionInterrupted
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{deadlineErr}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	if measureErr != nil {
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		switch {
		case errors.Is(measureErr, evidencetools.ErrRootedEnvelopeTooLarge):
			if allowance < rootedproof.MaxWireBytes {
				record.StopReason = RootedAcquisitionBudgetExhausted
				record.MissingMeasurements = []string{"the worker refused the proof envelope as larger than the remaining reservation"}
			} else {
				record.StopReason = RootedAcquisitionWireLimit
				record.MissingMeasurements = []string{"the worker refused the proof envelope as larger than the proof bound"}
			}
		default:
			record.StopReason = RootedAcquisitionUnavailable
			record.MissingMeasurements = []string{"the rooted measurement worker returned no proof envelope"}
		}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	if len(envelope) == 0 {
		record.StopReason = RootedAcquisitionUnavailable
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{"the rooted measurement worker returned no proof envelope"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	if int64(len(envelope)) > allowance || int64(len(envelope)) > rootedproof.MaxWireBytes {
		record.StopReason = RootedAcquisitionWireLimit
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{"the proof envelope exceeds the frozen acquisition byte allowance"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	attestation, err := rootedproof.DecodeBuildAttestation(envelope)
	if err != nil {
		return rootedAcquisitionIntegrityRefusal(record, archive, fmt.Errorf("proof envelope does not decode: %w", err))
	}
	typed, err := rootedproof.EncodeCanonical(attestation.Statement)
	if err != nil {
		return rootedAcquisitionIntegrityRefusal(record, archive, fmt.Errorf("signed statement does not encode: %w", err))
	}
	if len(typed) > evidencetools.MaxTypedProofPayloadBytes {
		record.StopReason = RootedAcquisitionWireLimit
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{"the typed build statement exceeds the proof-payload byte bound"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	verified, err := rootedproof.VerifyBuildAttestation(pins.Request, policy, envelope)
	if err != nil {
		return rootedAcquisitionIntegrityRefusal(record, archive, fmt.Errorf("built attestation does not verify: %w", err))
	}
	if deadlineErr := rootedAcquisitionDeadlineError(ctx, deadline); deadlineErr != "" {
		record.StopReason = RootedAcquisitionInterrupted
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{deadlineErr}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	ref := rootedBuildObservationRef(pins.Request.Observation, verified.EnvelopeDigest(), rootedBuildRefCompleteness(verified))
	witness, err := BuildRootedBuildWitness(pins, verified, ref)
	if err != nil {
		return rootedAcquisitionIntegrityRefusal(record, archive, fmt.Errorf("signed selection does not project: %w", err))
	}
	if verified.Outcome() == rootedproof.BuildComplete && witness.Selection == nil {
		return rootedAcquisitionIntegrityRefusal(record, archive, errors.New("complete selection carries no verified selection reference"))
	}
	if int64(len(envelope)) > reservation.MaxSourceBytes {
		record.StopReason = RootedAcquisitionBudgetExhausted
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.MissingMeasurements = []string{"the accepted proof envelope exceeds the remaining source-byte reservation"}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	committed := record
	if verified.Outcome() == rootedproof.BuildGap {
		committed.StopReason = RootedAcquisitionTypedGap
		committed.Residuals = verified.Residuals()
		committed.MissingMeasurements = rootedResidualMeasurements(committed.Residuals)
	} else {
		committed.StopReason = RootedAcquisitionQualified
		committed.Findings = witness.Findings
		committed.FindingsHash = CanonicalAcquisitionFindingsHash(committed.Findings)
		committed.Facts = witness.Facts
		committed.Selection = witness.Selection
	}
	committed.Passes[0].Calls[0].Status = string(ToolStatusOK)
	observation := observationKeyFromRooted(pins.Request.Observation)
	committed.Passes[0].Calls[0].ObservationID = observation.ObservationID
	committed.Passes[0].Calls[0].ObservationKey = ptrObservationKey(observation)
	committed.Passes[0].Calls[0].DataSHA256 = verified.EnvelopeDigest()
	committed.Passes[0].Calls[0].Bytes = int64(len(envelope))
	committed.ObservationRefs = []ReachabilityObservationRef{ref}
	committed.SourceBytes = int64(len(envelope))
	committedArchive := RootedAcquisitionArchive{
		SchemaVersion: AcquisitionObservationArchiveSchemaVersionV3,
		Entries: []RootedAcquisitionArchiveEntry{{
			Key:           observationKeyFromRooted(pins.Request.Observation),
			Arguments:     append(json.RawMessage(nil), pins.CanonicalRequest...),
			PayloadSHA256: verified.EnvelopeDigest(),
			Bytes:         int64(len(envelope)),
		}},
		Payloads: map[string]json.RawMessage{verified.EnvelopeDigest(): append(json.RawMessage(nil), envelope...)},
	}
	committed.ArchiveHash = CanonicalRootedAcquisitionArchiveHash(committedArchive)
	if err := committedArchive.Validate(); err != nil {
		return rootAcquisitionRefusedRecord(record, archive, err)
	}
	committed.Hash = CanonicalRootedAcquisitionRecordHash(committed)
	if err := committed.Validate(); err != nil {
		return rootAcquisitionRefusedRecord(record, archive, err)
	}
	// Every witness, archive and hash check above has completed. Re-check the
	// commit boundary and charge the exact accepted bytes under the budget
	// lock; no accepted byte is incremented after the deadline expires.
	if rootedAcquisitionCommitBoundaryHook != nil {
		rootedAcquisitionCommitBoundaryHook()
	}
	if deadlineErr := rootedAcquisitionDeadlineError(ctx, deadline); deadlineErr != "" {
		record.StopReason = RootedAcquisitionInterrupted
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.Passes[0].Calls[0].ObservationID = ""
		record.Passes[0].Calls[0].ObservationKey = nil
		record.Passes[0].Calls[0].DataSHA256 = ""
		record.Passes[0].Calls[0].Bytes = 0
		record.MissingMeasurements = []string{deadlineErr}
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	err = budget.chargeRootedAcquisitionSourceBytes(ctx, reservation, int64(len(envelope)), deadline)
	if err != nil {
		if errors.Is(err, errRootedAcquisitionDeadline) {
			record.StopReason = RootedAcquisitionInterrupted
			record.MissingMeasurements = []string{"the rooted acquisition deadline expired at the commit boundary"}
		} else {
			record.StopReason = RootedAcquisitionBudgetExhausted
			record.MissingMeasurements = []string{"the finding budget refused the accepted proof-envelope bytes"}
		}
		record.Passes[0].Calls[0].Status = string(ToolStatusError)
		record.Passes[0].Calls[0].ObservationID = ""
		record.Passes[0].Calls[0].ObservationKey = nil
		record.Passes[0].Calls[0].DataSHA256 = ""
		record.Passes[0].Calls[0].Bytes = 0
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, archive, nil
	}
	return committed, committedArchive, nil
}

// chargeRootedAcquisitionCall is the deadline-aware dispatch charge. It
// resolves the exact allocation token, then checks the caller context and the
// shared deadline under the finding-budget lock before recording the executed
// call, so a cancelled attempt or a stale token leaves no call behind.
func (b *FindingBudget) chargeRootedAcquisitionCall(ctx context.Context, reservation AcquisitionReservation,
	deadline time.Time,
) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.acquisitionTokenLocked(reservation)
	if err != nil {
		return err
	}
	if ctx != nil && ctx.Err() != nil {
		return errRootedAcquisitionDeadline
	}
	if deadline.IsZero() || !deadline.After(time.Now()) {
		return errRootedAcquisitionDeadline
	}
	return b.chargeAcquisitionAllocationCallLocked(alloc)
}

// chargeRootedAcquisitionSourceBytes is the deadline-aware commit charge for
// the rooted lane. The exact allocation token and deadline are checked under
// the same finding-budget lock that increments the accepted-byte counters.
func (b *FindingBudget) chargeRootedAcquisitionSourceBytes(ctx context.Context, reservation AcquisitionReservation,
	n int64, deadline time.Time,
) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureInitLocked()
	alloc, err := b.acquisitionTokenLocked(reservation)
	if err != nil {
		return err
	}
	if ctx != nil && ctx.Err() != nil {
		return errRootedAcquisitionDeadline
	}
	if deadline.IsZero() || !deadline.After(time.Now()) {
		return errRootedAcquisitionDeadline
	}
	if n <= 0 {
		return nil
	}
	return b.chargeAcquisitionAllocationSourceBytesLocked(alloc, n)
}

func rootAcquisitionRefusedRecord(record RootedAcquisitionRecord, archive RootedAcquisitionArchive,
	err error,
) (RootedAcquisitionRecord, RootedAcquisitionArchive, error) {
	record.StopReason = RootedAcquisitionInvalidCandidate
	record.Facts = nil
	record.Selection = nil
	record.ObservationRefs = nil
	record.SourceBytes = 0
	record.Residuals = nil
	record.Findings = nil
	record.FindingsHash = CanonicalAcquisitionFindingsHash(nil)
	record.MissingMeasurements = nil
	for i := range record.Passes {
		for j := range record.Passes[i].Calls {
			if record.Passes[i].Calls[j].Executed {
				record.Passes[i].Calls[j].Status = string(ToolStatusError)
				record.Passes[i].Calls[j].ObservationKey = nil
				record.Passes[i].Calls[j].ObservationID = ""
				record.Passes[i].Calls[j].DataSHA256 = ""
				record.Passes[i].Calls[j].Bytes = 0
			}
		}
	}
	empty := newRootedAcquisitionArchive()
	record.ArchiveHash = CanonicalRootedAcquisitionArchiveHash(empty)
	record.Hash = CanonicalRootedAcquisitionRecordHash(record)
	return record, empty, fmt.Errorf("%w: %v", ErrRootedAcquisitionIntegrity, err)
}

func rootedAcquisitionIntegrityRefusal(record RootedAcquisitionRecord, archive RootedAcquisitionArchive,
	err error,
) (RootedAcquisitionRecord, RootedAcquisitionArchive, error) {
	return rootAcquisitionRefusedRecord(record, archive, err)
}

func rootedBuildObservationRef(observation rootedproof.ObservationIdentity, envelopeDigest string,
	completeness evidencetools.Completeness,
) ReachabilityObservationRef {
	return ReachabilityObservationRef{
		ID: observation.ObservationID, Tool: observation.Tool,
		Owner: VerificationRoleAcquisition, SessionID: observation.SessionID,
		RunID: observation.RunID, Attempt: observation.Attempt,
		SessionRole: SessionRole(observation.Role), Phase: SessionPhase(observation.Phase),
		PayloadHash: envelopeDigest, Status: string(ToolStatusOK),
		Completeness: completeness,
		Scope:        "pinned rooted pass-one build selection",
	}
}

func rootedBuildRefCompleteness(verified rootedproof.VerifiedBuild) evidencetools.Completeness {
	if verified.Outcome() == rootedproof.BuildComplete {
		return evidencetools.CompletenessComplete
	}
	return evidencetools.CompletenessUnknown
}

func rootedAcquisitionEnvelopeAllowance(reservation AcquisitionReservation) int64 {
	allowance := reservation.MaxSourceBytes
	if allowance > AcquisitionMaxSourceBytes {
		allowance = AcquisitionMaxSourceBytes
	}
	if allowance > rootedproof.MaxWireBytes {
		allowance = rootedproof.MaxWireBytes
	}
	return allowance
}

func rootedAcquisitionDeadlineError(ctx context.Context, deadline time.Time) string {
	if ctx != nil && ctx.Err() != nil {
		return "the rooted acquisition was cancelled before an observation could be committed"
	}
	if !deadline.After(time.Now()) {
		return "the rooted acquisition deadline expired before an observation could be committed"
	}
	return ""
}

func rootedResidualMeasurements(residuals []rootedproof.Residual) []string {
	out := make([]string, 0, len(residuals))
	for _, residual := range residuals {
		out = append(out, string(residual.Reason)+":"+string(residual.MissingMeasurement))
	}
	return dedupeSortedStrings(out)
}

func rootedAcquisitionServicedKeys(pins RootedCasePins) []PrerequisiteKey {
	keys := make([]PrerequisiteKey, 0, len(pins.Request.Inputs.ServicedKeys))
	for _, key := range pins.Request.Inputs.ServicedKeys {
		index := key.AffectedEntryIndex
		keys = append(keys, PrerequisiteKey{
			AdvisoryDigest: key.AdvisoryDigest, AffectedEntry: key.AffectedEntry,
			AffectedEntryIndex: &index, TargetIdentity: key.TargetIdentity,
			ProfileDigest: key.ProfileDigest, Branch: key.Branch,
			Premise: PrerequisitePremiseKind(key.Premise), Subject: key.Subject,
		})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	return keys
}

func validateRootedAcquisitionPins(pins RootedCasePins) error {
	if len(pins.CanonicalRequest) == 0 {
		return errors.New("rooted acquisition requires the exact canonical request")
	}
	request, err := rootedproof.DecodeBuildRequest(pins.CanonicalRequest)
	if err != nil {
		return fmt.Errorf("rooted acquisition request does not decode: %w", err)
	}
	canonical, err := rootedproof.EncodeCanonical(request)
	if err != nil || !bytes.Equal(canonical, pins.CanonicalRequest) {
		return errors.New("rooted acquisition request is not canonical")
	}
	digest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		return err
	}
	if pins.RequestDigest != digest {
		return errors.New("rooted acquisition request digest does not match the canonical request")
	}
	if pins.RequestDigest != rootedproofRequestDigest(pins.Request) {
		return errors.New("rooted acquisition in-memory request does not match the canonical request")
	}
	if pins.Observation != request.Observation || pins.Variant != request.Variant {
		return errors.New("rooted acquisition pins do not bind the request observation and variant")
	}
	if pins.PlanInput.FindingID == "" || pins.PlanInput.RequirementBinding == nil || pins.PlanInput.ReleaseScope == nil {
		return errors.New("rooted acquisition pins lack the independent case binding")
	}
	if pins.Request.Case.FindingID != pins.PlanInput.FindingID {
		return errors.New("rooted acquisition request does not bind the pinned finding")
	}
	if !observationKeyFromRooted(pins.Observation).Complete() {
		return errors.New("rooted acquisition observation key is not complete")
	}
	if pins.CaseDigest == "" {
		return errors.New("rooted acquisition case digest is missing")
	}
	return nil
}

func rootedproofRequestDigest(request rootedproof.BuildRequest) string {
	digest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		return ""
	}
	return digest
}

// RederiveRootedBuildFindings verifies one staged v5 artifact against
// independent case pins and trust policy. It strictly joins the exact
// successful call, observation reference, canonical arguments, payload hash
// and payload length, re-verifies the signature and openings, and reruns the
// build witness. The rederived findings and reference must equal the recorded
// projection; extra archive material is refused.
func RederiveRootedBuildFindings(record RootedAcquisitionRecord, archive RootedAcquisitionArchive,
	pins RootedCasePins, policy rootedproof.TrustPolicy,
) (RootedAcquisitionRecord, error) {
	// A record may have been copied with stale in-memory projections. They
	// are never trusted and are repopulated only after a successful
	// rederivation.
	record.Facts = nil
	record.Selection = nil
	if err := record.Validate(); err != nil {
		return record, err
	}
	if err := archive.Validate(); err != nil {
		return record, err
	}
	if record.ArchiveSchemaVersion != archive.SchemaVersion ||
		record.ArchiveHash != CanonicalRootedAcquisitionArchiveHash(archive) {
		return record, errors.New("rooted acquisition record does not bind the supplied archive")
	}
	if record.StopReason != RootedAcquisitionQualified && record.StopReason != RootedAcquisitionTypedGap {
		return record, errors.New("rooted acquisition record has no successful pass-one observation to rederive")
	}
	if err := validateRootedAcquisitionPins(pins); err != nil {
		return record, err
	}
	if record.CaseDigest != pins.CaseDigest || record.RequestDigest != pins.RequestDigest ||
		record.Attempt != pins.Request.Observation.Attempt ||
		record.FindingID != pins.PlanInput.FindingID ||
		hashCanonical(record.Scope) != hashCanonical(prerequisiteScopeFor(pins.PlanInput)) {
		return record, errors.New("rooted acquisition record is bound to a different case, request, attempt or scope")
	}
	var successful []AcquisitionCall
	for _, pass := range record.Passes {
		for _, call := range pass.Calls {
			if call.Executed && call.Status == string(ToolStatusOK) {
				if call.Tool != RootedBuildAttestationTool || call.Pass != 1 {
					return record, errors.New("rooted acquisition successful call is not the pass-one build measurement")
				}
				successful = append(successful, call)
			}
		}
	}
	if len(successful) != 1 {
		return record, errors.New("rooted acquisition does not carry exactly one successful pass-one call")
	}
	call := successful[0]
	if call.ObservationKey == nil || !call.ObservationKey.Complete() ||
		call.ObservationKey.String() != observationKeyFromRooted(pins.Request.Observation).String() {
		return record, errors.New("rooted acquisition successful call names a foreign observation")
	}
	if call.ObservationID != pins.Request.Observation.ObservationID ||
		!bytes.Equal(call.Arguments, pins.CanonicalRequest) ||
		call.ArgumentsSHA256 != hashBytes(pins.CanonicalRequest) {
		return record, errors.New("rooted acquisition successful call does not bind the exact request")
	}
	if !equalPrerequisiteKeys(call.Keys, rootedAcquisitionServicedKeys(pins)) {
		return record, errors.New("rooted acquisition successful call does not carry the exact pinned serviced keys")
	}
	if len(record.ObservationRefs) != 1 ||
		record.ObservationRefs[0].ObservationKey().String() != call.ObservationKey.String() ||
		record.ObservationRefs[0].PayloadHash != call.DataSHA256 ||
		record.ObservationRefs[0].ID != call.ObservationID {
		return record, errors.New("rooted acquisition record reference does not resolve to its producing call")
	}
	ref := record.ObservationRefs[0]

	if len(archive.Entries) != 1 || len(archive.Payloads) != 1 {
		return record, errors.New("rooted acquisition archive carries missing or extra material")
	}
	entry := archive.Entries[0]
	if entry.Key.String() != call.ObservationKey.String() ||
		entry.PayloadSHA256 != call.DataSHA256 || entry.Bytes != call.Bytes ||
		!bytes.Equal(entry.Arguments, call.Arguments) {
		return record, errors.New("rooted acquisition archive entry does not join its producing call")
	}
	payload, ok := archive.Payloads[call.DataSHA256]
	if !ok {
		return record, errors.New("rooted acquisition archive does not carry the accepted payload")
	}
	envelope := compactPayload(payload)
	if int64(len(envelope)) != call.Bytes || hashBytes(envelope) != call.DataSHA256 {
		return record, errors.New("rooted acquisition archived payload does not match its recorded digest and length")
	}
	if int64(len(envelope)) > rootedproof.MaxWireBytes {
		return record, errors.New("rooted acquisition archived payload exceeds the proof-envelope bound")
	}
	attestation, err := rootedproof.DecodeBuildAttestation(envelope)
	if err != nil {
		return record, fmt.Errorf("rooted acquisition archived payload does not decode: %w", err)
	}
	typed, err := rootedproof.EncodeCanonical(attestation.Statement)
	if err != nil {
		return record, err
	}
	if len(typed) > evidencetools.MaxTypedProofPayloadBytes {
		return record, errors.New("rooted acquisition archived statement exceeds the typed proof-payload bound")
	}
	verified, err := rootedproof.VerifyBuildAttestation(pins.Request, policy, envelope)
	if err != nil {
		return record, fmt.Errorf("%w: %v", ErrRootedAcquisitionIntegrity, err)
	}
	if !rootedResidualsEqual(record.Residuals, verified.Residuals()) {
		return record, errors.New("rooted acquisition typed residuals do not match the signed statement")
	}
	expectedRef := rootedBuildObservationRef(pins.Request.Observation, verified.EnvelopeDigest(), rootedBuildRefCompleteness(verified))
	if !rootedAcquisitionRefsEqual(ref, expectedRef) {
		return record, errors.New("rooted acquisition observation reference does not match the rederived producing observation")
	}
	witness, err := BuildRootedBuildWitness(pins, verified, expectedRef)
	if err != nil {
		return record, fmt.Errorf("%w: %v", ErrRootedAcquisitionIntegrity, err)
	}
	if verified.Outcome() == rootedproof.BuildGap {
		if record.StopReason != RootedAcquisitionTypedGap || record.Selection != nil ||
			len(record.Findings) != 0 {
			return record, errors.New("rooted acquisition gap record carries a completion projection")
		}
		record.Facts = nil
		record.Selection = nil
		record.Hash = CanonicalRootedAcquisitionRecordHash(record)
		return record, nil
	}
	if record.StopReason != RootedAcquisitionQualified || witness.Selection == nil {
		return record, errors.New("rooted acquisition complete record is not qualified")
	}
	if hashCanonical(CanonicalAcquisitionFindings(record.Findings)) != hashCanonical(CanonicalAcquisitionFindings(witness.Findings)) {
		return record, errors.New("rooted acquisition recorded findings do not match the rederived projection")
	}
	if record.FindingsHash != CanonicalAcquisitionFindingsHash(witness.Findings) {
		return record, errors.New("rooted acquisition findings hash does not match the rederived projection")
	}
	if len(record.ObservationRefs) != 1 || !rootedAcquisitionRefsEqual(record.ObservationRefs[0], expectedRef) {
		return record, errors.New("rooted acquisition observation reference changed during rederivation")
	}
	record.Facts = witness.Facts
	record.Selection = witness.Selection
	return record, nil
}

func equalPrerequisiteKeys(a, b []PrerequisiteKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].String() != b[i].String() {
			return false
		}
	}
	return true
}

func rootedAcquisitionRefsEqual(a, b ReachabilityObservationRef) bool {
	return a.Key() == b.Key() && a.PayloadHash == b.PayloadHash &&
		a.Status == b.Status && a.Completeness == b.Completeness && a.Scope == b.Scope
}

func rootedResidualsEqual(a, b []rootedproof.Residual) bool {
	left, err := rootedproof.EncodeCanonical(a)
	if err != nil {
		return false
	}
	right, err := rootedproof.EncodeCanonical(b)
	if err != nil {
		return false
	}
	return bytes.Equal(left, right)
}
