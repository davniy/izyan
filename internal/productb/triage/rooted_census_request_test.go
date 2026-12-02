package triage

import (
	"bytes"
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func TestRootedCensusRequestDeterministic(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedLauncherCase(t))
	if err != nil {
		t.Fatalf("pins: %v", err)
	}
	envelopeDigest := hashBytes([]byte("rooted-pass-one-envelope"))
	statementDigest := hashBytes([]byte("rooted-pass-one-statement"))
	first, err := rootedCensusRequestFromPins(pins, pins.Variant, pins.RequestDigest,
		pins.Request.Observation, envelopeDigest, statementDigest)
	if err != nil {
		t.Fatalf("census request: %v", err)
	}
	second, err := rootedCensusRequestFromPins(pins, pins.Variant, pins.RequestDigest,
		pins.Request.Observation, envelopeDigest, statementDigest)
	if err != nil {
		t.Fatalf("second census request: %v", err)
	}
	firstRaw, err := rootedproof.EncodeCensusCanonical(first)
	if err != nil {
		t.Fatal(err)
	}
	secondRaw, err := rootedproof.EncodeCensusCanonical(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatal("census request derivation is not deterministic")
	}
	observation, err := PrepareRootedCensusObservation(pins)
	if err != nil {
		t.Fatal(err)
	}
	if first.Observation != observation {
		t.Fatalf("request observation %+v does not match pre-pass-one derivation %+v", first.Observation, observation)
	}
	provision, err := PrepareRootedCensusProvision(pins)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := rootedproof.CensusScopeDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	if provision.Observation != first.Observation || provision.CallID != first.Observation.ObservationID ||
		provision.CaseDigest != first.CaseDigest || provision.BatchDigest != first.Batch.Digest ||
		provision.ScopeDigest != scope {
		t.Fatalf("provision = %+v, request = %+v, scope=%s", provision, first, scope)
	}
	other, err := rootedCensusRequestFromPins(pins, pins.Variant, pins.RequestDigest,
		pins.Request.Observation, hashBytes([]byte("other-envelope")), hashBytes([]byte("other-statement")))
	if err != nil {
		t.Fatal(err)
	}
	if other.Observation != first.Observation {
		t.Fatal("pass-one digests changed the pre-provisioned pass-two observation identity")
	}
	if other.PassOneEnvelopeDigest == first.PassOneEnvelopeDigest {
		t.Fatal("pass-one envelope digest was not carried in the request")
	}
	if first.Observation.Tool != RootedCensusCertificateTool ||
		first.Observation.ObservationID == "" ||
		first.Observation.Attempt != pins.Request.Observation.Attempt ||
		first.Observation.RunID != pins.Request.Observation.RunID ||
		first.Observation.SessionID != pins.Request.Observation.SessionID {
		t.Fatalf("census observation = %+v", first.Observation)
	}
	if first.Launcher == nil || len(first.Launcher.Catalogue) != len(pins.Batch.Catalogue) ||
		first.Launcher.AuthorityDigest != pins.Batch.AuthorityDigest ||
		first.Launcher.CatalogueDigest != pins.Batch.CatalogueDigest {
		t.Fatalf("launcher body = %+v", first.Launcher)
	}
	digest, err := rootedproof.CensusBatchDigest(first.Batch)
	if err != nil || digest != first.Batch.Digest {
		t.Fatalf("batch digest = %s, want %s (%v)", digest, first.Batch.Digest, err)
	}
	if _, err := rootedproof.CensusScopeDigest(first); err != nil {
		t.Fatalf("scope digest: %v", err)
	}
	// The frozen batch is launcher-only; an operation request cannot reuse it.
	if _, err := rootedCensusRequestFromPins(pins, rootedproof.VariantOperation, pins.RequestDigest,
		pins.Request.Observation, envelopeDigest, statementDigest); err == nil {
		t.Fatal("launcher-frozen batch was reused for an operation census")
	}
}

func TestRootedCensusRequestArgumentProfile(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedLauncherCase(t))
	if err != nil {
		t.Fatal(err)
	}
	commandDigest, err := rootedproof.LauncherCommandDigest([]string{"gitleaks", "detect", "--http", "--canary-token-9f1d"})
	if err != nil {
		t.Fatal(err)
	}
	envelopeDigest := hashBytes([]byte("rooted-pass-one-envelope"))
	statementDigest := hashBytes([]byte("rooted-pass-one-statement"))

	argument := pins
	argument.Batch.Configuration.Mode = rootedproof.ConfigurationSourceArgumentSelect
	argument.Batch.Configuration.Digest = hashBytes([]byte("argument-configuration"))
	argument.Request.Configuration = argument.Batch.Configuration
	argument.Batch.CommandDigest = commandDigest
	request, err := rootedCensusRequestFromPins(argument, argument.Variant, argument.RequestDigest,
		argument.Request.Observation, envelopeDigest, statementDigest)
	if err != nil {
		t.Fatalf("argument census request: %v", err)
	}
	if request.Launcher == nil || request.Launcher.Configuration.Mode != rootedproof.ConfigurationSourceArgumentSelect ||
		request.Launcher.Configuration.CommandDigest != commandDigest {
		t.Fatalf("launcher configuration = %+v", request.Launcher)
	}
	if _, err := rootedproof.CensusScopeDigest(request); err != nil {
		t.Fatalf("argument scope digest: %v", err)
	}

	mixed := argument
	mixed.Request.Configuration = pins.Request.Configuration
	if _, err := rootedCensusRequestFromPins(mixed, mixed.Variant, mixed.RequestDigest,
		mixed.Request.Observation, envelopeDigest, statementDigest); err == nil {
		t.Fatal("defaults pass-one request was paired with an argument-selection batch")
	}

	defaultsWithCommand := pins
	defaultsWithCommand.Batch.CommandDigest = commandDigest
	if _, err := rootedCensusRequestFromPins(defaultsWithCommand, defaultsWithCommand.Variant,
		defaultsWithCommand.RequestDigest, defaultsWithCommand.Request.Observation,
		envelopeDigest, statementDigest); err == nil {
		t.Fatal("source defaults accepted a command digest")
	}

	argumentWithoutCommand := argument
	argumentWithoutCommand.Batch.CommandDigest = ""
	if _, err := rootedCensusRequestFromPins(argumentWithoutCommand, argumentWithoutCommand.Variant,
		argumentWithoutCommand.RequestDigest, argumentWithoutCommand.Request.Observation,
		envelopeDigest, statementDigest); err == nil {
		t.Fatal("argument selection accepted a missing command digest")
	}
}
