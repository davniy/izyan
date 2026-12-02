package rootedproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Domain labels for domain-separated digests and signatures. Each input is the
// ASCII label, one NUL byte, then the canonical wire bytes. The labels are
// deliberately distinct so a request digest, a signed statement and a table
// node can never be confused for one another.
const (
	DomainBuildRequest    = "rooted-build-request.v1"
	DomainBuildStatement  = "rooted-build-statement.v1"
	DomainCensusRequest   = "rooted-census-request.v1"
	DomainCensusFacts     = "rooted-census-facts.v1"
	DomainCensusProof     = "rooted-census-proof.v1"
	DomainCensusBatch     = "rooted-census-batch.v1"
	DomainCensusScope     = "rooted-census-scope.v1"
	DomainBuildProof      = "rooted-build-proof.v1"
	DomainLauncherCommand = "rooted-launcher-command.v1"
	DomainTableLeaf       = "rooted-table-leaf.v1"
	DomainTableNode       = "rooted-table-node.v1"
	DomainTableRoot       = "rooted-table-root.v1"
	DomainTableEmpty      = "rooted-table-empty.v1"
	TrustPolicySchema     = "rooted-measurement-trust.v1"
	StatementKindBuild    = "build-selection"
	StatementKindCensus   = "census-facts"
	trustPolicyMaxEpochs  = 1024
	trustPolicyMaxRules   = 64
)

// TrustEpoch is one immutable authorization scope. The tuple
// (epoch, key ID, public key, statement kind, normalization version) is the
// unit of trust. There is no issuance or expiry field: policy revisions
// explicitly add or remove rows, and verification never consults a clock.
// A policy that lists a historical epoch keeps accepting it until an operator
// supplies a revised policy.
type TrustEpoch struct {
	Epoch         string `json:"epoch"`
	KeyID         string `json:"key_id"`
	PublicKey     string `json:"public_key"`
	StatementKind string `json:"statement_kind"`
	Normalization string `json:"normalization"`
}

func (e TrustEpoch) validate() error {
	if err := validText("epoch", e.Epoch, 128); err != nil {
		return err
	}
	if err := validToken("key_id", e.KeyID, 128); err != nil {
		return err
	}
	if err := validPublicKey("public_key", e.PublicKey); err != nil {
		return err
	}
	switch e.StatementKind {
	case StatementKindBuild:
		if e.Normalization != SelectionSemantics {
			return fmt.Errorf("build-selection epoch requires normalization %q", SelectionSemantics)
		}
	case StatementKindCensus:
		if e.Normalization != FactsNormalization {
			return fmt.Errorf("census-facts epoch requires normalization %q", FactsNormalization)
		}
	default:
		return fmt.Errorf("unknown statement kind %q", e.StatementKind)
	}
	return nil
}

func trustEpochLess(a, b TrustEpoch) bool {
	if a.Epoch != b.Epoch {
		return a.Epoch < b.Epoch
	}
	if a.KeyID != b.KeyID {
		return a.KeyID < b.KeyID
	}
	if a.StatementKind != b.StatementKind {
		return a.StatementKind < b.StatementKind
	}
	if a.Normalization != b.Normalization {
		return a.Normalization < b.Normalization
	}
	return a.PublicKey < b.PublicKey
}

// TrustPolicy is the independently configured measurement trust policy. It is
// decoded from bytes supplied by the verifier's own configuration source; it
// is never read from an attestation, a receipt or an environment variable
// controlled by the measured run.
type TrustPolicy struct {
	Schema     string       `json:"schema"`
	Epochs     []TrustEpoch `json:"epochs"`
	ProofRules []string     `json:"proof_rules"`
}

// Validate checks the closed trust policy shape and epoch/key/rule joins.
func (p TrustPolicy) Validate() error { return p.validate() }

func (p TrustPolicy) validate() error {
	if p.Schema != TrustPolicySchema {
		return fmt.Errorf("unsupported trust policy schema %q", p.Schema)
	}
	if len(p.Epochs) == 0 {
		return fmt.Errorf("trust policy requires at least one epoch")
	}
	if len(p.Epochs) > trustPolicyMaxEpochs {
		return fmt.Errorf("trust policy has too many epochs")
	}
	if err := checkSortedUnique("trust epochs", p.Epochs, trustEpochLess, true); err != nil {
		return err
	}
	keys := make(map[string]string, len(p.Epochs))
	hasCensusEpoch := false
	for _, epoch := range p.Epochs {
		if err := epoch.validate(); err != nil {
			return err
		}
		if epoch.StatementKind == StatementKindCensus {
			hasCensusEpoch = true
		}
		if previous, ok := keys[epoch.KeyID]; ok && previous != epoch.PublicKey {
			return fmt.Errorf("key ID %q is bound to more than one public key", epoch.KeyID)
		}
		keys[epoch.KeyID] = epoch.PublicKey
	}
	if len(p.ProofRules) > trustPolicyMaxRules {
		return fmt.Errorf("trust policy has too many proof rules")
	}
	if err := checkSortedUniqueStrings("proof_rules", p.ProofRules, false); err != nil {
		return err
	}
	for _, rule := range p.ProofRules {
		if rule != CensusRules {
			return fmt.Errorf("unsupported proof rule version %q", rule)
		}
	}
	if hasCensusEpoch && !p.AcceptsProofRule(CensusRules) {
		return fmt.Errorf("census-facts epoch requires accepted proof rule %q", CensusRules)
	}
	return nil
}

// AcceptsProofRule reports whether the policy trusts a proof-rule version.
// Build-only policies legitimately carry no proof rules.
func (p TrustPolicy) AcceptsProofRule(version string) bool {
	for _, rule := range p.ProofRules {
		if rule == version {
			return true
		}
	}
	return false
}

// DecodeTrustPolicy strictly decodes one canonical, independently supplied
// trust policy. It performs no file, network or environment access.
func DecodeTrustPolicy(raw []byte) (TrustPolicy, error) {
	var policy TrustPolicy
	if err := decodeCanonical(raw, &policy); err != nil {
		return TrustPolicy{}, fmt.Errorf("trust policy: %w", err)
	}
	return policy, nil
}

// authorizedKey returns the public key for an exact epoch scope. Every scope
// component must match: a key authorized for one epoch, statement kind or
// normalization version cannot sign another.
func (p TrustPolicy) authorizedKey(epoch, keyID, statementKind, normalization string) (ed25519.PublicKey, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	for _, candidate := range p.Epochs {
		if candidate.Epoch != epoch || candidate.KeyID != keyID {
			continue
		}
		if candidate.StatementKind != statementKind || candidate.Normalization != normalization {
			continue
		}
		raw, err := hex.DecodeString(candidate.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trust epoch %q has an invalid public key", epoch)
		}
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("trust epoch %q does not authorize key %q for statement %q normalization %q",
		epoch, keyID, statementKind, normalization)
}

func validPublicKey(name, value string) error {
	if len(value) != 2*ed25519.PublicKeySize {
		return fmt.Errorf("%s must be a %d-character lowercase Ed25519 public key", name, 2*ed25519.PublicKeySize)
	}
	for i := range len(value) {
		if !isLowerHex(value[i]) {
			return fmt.Errorf("%s must be a %d-character lowercase Ed25519 public key", name, 2*ed25519.PublicKeySize)
		}
	}
	return nil
}

// domainInput builds label || NUL || payload.
func domainInput(domain string, payload []byte) []byte {
	input := make([]byte, 0, len(domain)+1+len(payload))
	input = append(input, domain...)
	input = append(input, 0)
	return append(input, payload...)
}

func domainDigest(domain string, payload []byte) [sha256.Size]byte {
	return sha256.Sum256(domainInput(domain, payload))
}

// LauncherCommandDigest returns the exact command_digest preimage digest for a
// private ordered argv. The preimage is:
//
//	ASCII "rooted-launcher-command.v1" || 0x00 || EncodeCanonical(argv)
//
// EncodeCanonical renders the argv as a JSON array of strings, preserving
// argument boundaries and order with the same canonical string escaping as
// the rest of the wire contract. The private argv itself never appears on the
// wire. At least argv[0] must be nonempty, and every argument must be valid
// UTF-8 so independent encoders derive the same bytes.
func LauncherCommandDigest(command []string) (string, error) {
	if len(command) == 0 {
		return "", fmt.Errorf("launcher command must contain argv[0]")
	}
	if command[0] == "" {
		return "", fmt.Errorf("launcher command argv[0] must not be empty")
	}
	for i, arg := range command {
		if !utf8.ValidString(arg) {
			return "", fmt.Errorf("launcher command argument %d is not valid UTF-8", i)
		}
	}
	raw, err := EncodeCanonical(command)
	if err != nil {
		return "", fmt.Errorf("canonical launcher command: %w", err)
	}
	digest := domainDigest(DomainLauncherCommand, raw)
	return hex.EncodeToString(digest[:]), nil
}

// BuildRequestDigest returns the domain-separated SHA-256 digest of the exact
// canonical pass-one request. The signer and any independent verifier derive
// it from their own copy of the request.
func BuildRequestDigest(request BuildRequest) (string, error) {
	if err := request.validate(); err != nil {
		return "", err
	}
	raw, err := EncodeCanonical(request)
	if err != nil {
		return "", err
	}
	digest := domainDigest(DomainBuildRequest, raw)
	return hex.EncodeToString(digest[:]), nil
}

// BuildStatementSigningInput returns the exact Ed25519 message for a pass-one
// selection statement: the ASCII domain label, one NUL byte, and the canonical
// statement bytes.
func BuildStatementSigningInput(statement BuildStatement) ([]byte, error) {
	if err := statement.validate(); err != nil {
		return nil, err
	}
	raw, err := EncodeCanonical(statement)
	if err != nil {
		return nil, err
	}
	return domainInput(DomainBuildStatement, raw), nil
}

// BuildProofIdentity returns the domain-separated digest of the canonical
// pass-one opening set. It names a proof payload without conferring trust in
// it.
func BuildProofIdentity(openings []TableOpening) (string, error) {
	if openings == nil {
		return "", fmt.Errorf("proof openings must be an array")
	}
	if err := validateBuildOpeningShape(openings); err != nil {
		return "", err
	}
	raw, err := EncodeCanonical(openings)
	if err != nil {
		return "", err
	}
	digest := domainDigest(DomainBuildProof, raw)
	return hex.EncodeToString(digest[:]), nil
}

// BuildEnvelopeDigest returns the plain SHA-256 of the exact accepted envelope
// bytes. This is the observation transport join; it is not a trust anchor and
// does not prove who produced the bytes.
func BuildEnvelopeDigest(envelope []byte) string {
	digest := sha256.Sum256(envelope)
	return hex.EncodeToString(digest[:])
}

// CensusRequestDigest returns the domain-separated SHA-256 digest of the exact
// canonical pass-two request. The signer and any independent verifier derive
// it from their own copy of the request.
func CensusRequestDigest(request CensusRequest) (string, error) {
	if err := request.validate(); err != nil {
		return "", err
	}
	raw, err := EncodeCensusCanonical(request)
	if err != nil {
		return "", err
	}
	digest := domainDigest(DomainCensusRequest, raw)
	return hex.EncodeToString(digest[:]), nil
}

// CensusRequestDigestFromCanonical returns the same digest as
// CensusRequestDigest for a caller that has already produced the exact
// canonical request bytes. Verification still binds the signed response to the
// expected request digest, so a mismatched canonical encoding cannot pass.
func CensusRequestDigestFromCanonical(request CensusRequest, canonical []byte) (string, error) {
	if err := request.validate(); err != nil {
		return "", err
	}
	if len(canonical) == 0 {
		return "", fmt.Errorf("canonical census request is empty")
	}
	digest := domainDigest(DomainCensusRequest, canonical)
	return hex.EncodeToString(digest[:]), nil
}

// CensusBatchDigest returns the domain-separated digest of the exact frozen
// batch body, excluding its own digest field. Provisioning and the worker
// derive it independently so a caller cannot change the serviced/lookup key
// set while keeping an accepted digest.
func CensusBatchDigest(batch CensusBatch) (string, error) {
	probe := batch
	probe.Digest = strings.Repeat("0", 64)
	if err := probe.validate(); err != nil {
		return "", err
	}
	body := struct {
		ServicedKeys    []BranchKey `json:"serviced_keys"`
		LookupKeys      []LookupKey `json:"lookup_keys"`
		AffectedIndices []int       `json:"affected_indices"`
	}{
		ServicedKeys:    batch.ServicedKeys,
		LookupKeys:      batch.LookupKeys,
		AffectedIndices: batch.AffectedIndices,
	}
	raw, err := EncodeCensusCanonical(body)
	if err != nil {
		return "", err
	}
	digest := domainDigest(DomainCensusBatch, raw)
	return hex.EncodeToString(digest[:]), nil
}

// CensusScopeDigest binds the complete pass-two variant body: the frozen
// batch, the exact operation selectors, and the exact launcher catalogue and
// configuration. Provisioning and the worker derive it independently, so an
// accepted certificate cannot swap an empty catalogue or a different selector
// set into the same batch digest.
func CensusScopeDigest(request CensusRequest) (string, error) {
	if err := request.validate(); err != nil {
		return "", err
	}
	body := struct {
		Batch     CensusBatch            `json:"batch"`
		Operation *OperationCensusInputs `json:"operation,omitempty"`
		Launcher  *LauncherCensusInputs  `json:"launcher,omitempty"`
	}{Batch: request.Batch, Operation: request.Operation, Launcher: request.Launcher}
	raw, err := EncodeCensusCanonical(body)
	if err != nil {
		return "", err
	}
	digest := domainDigest(DomainCensusScope, raw)
	return hex.EncodeToString(digest[:]), nil
}

// CensusFactSigningInput returns the exact Ed25519 message for a pass-two fact
// statement: the ASCII domain label, one NUL byte, and the canonical statement
// bytes. The census wire ceiling applies, not the pass-one envelope budget.
func CensusFactSigningInput(statement CensusFactStatement) ([]byte, error) {
	if err := statement.validate(); err != nil {
		return nil, err
	}
	raw, err := EncodeCensusCanonical(statement)
	if err != nil {
		return nil, err
	}
	return domainInput(DomainCensusFacts, raw), nil
}

// CensusFactSigningInputLive returns the same domain-separated Ed25519
// message under the private live ceiling. For a statement within the portable
// limit the bytes are identical to CensusFactSigningInput; the live variant
// only exists so a locally verified, non-replayable certificate may carry a
// statement larger than the portable 960 KiB hard limit.
func CensusFactSigningInputLive(statement CensusFactStatement) ([]byte, error) {
	if err := statement.validate(); err != nil {
		return nil, err
	}
	raw, err := EncodeCensusCanonicalLive(statement)
	if err != nil {
		return nil, err
	}
	return domainInput(DomainCensusFacts, raw), nil
}

func verifyStatementSignature(statement BuildStatement, publicKey ed25519.PublicKey, signatureHex string) error {
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("statement signature is not a valid Ed25519 signature")
	}
	message, err := BuildStatementSigningInput(statement)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, message, signature) {
		return fmt.Errorf("statement signature does not verify under the authorized key")
	}
	return nil
}

// LauncherCatalogueDigest is the canonical digest of one exact reviewed
// launcher catalogue. The wire pins a 64-hex digest; the worker and triage
// derive it from the same canonical row bytes.
func LauncherCatalogueDigest(rows []LauncherCatalogueRow) (string, error) {
	if err := checkSortedUnique("launcher catalogue", rows, launcherCatalogueLess, false); err != nil {
		return "", err
	}
	for _, row := range rows {
		if err := row.validate(); err != nil {
			return "", err
		}
	}
	raw, err := EncodeCanonical(rows)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
