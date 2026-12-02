package triage

// This file derives the exact pass-two census request from independently
// pinned case inputs and a verified complete pass-one build. It never reads a
// probe response, an interim finding, a tool status or an admission set.

import (
	"errors"
	"fmt"
	"slices"

	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

const (
	// RootedCensusCertificateTool is the canonical pass-two tool id.
	RootedCensusCertificateTool    = "rooted-census-certificate"
	rootedPassTwoObservationPrefix = "rooted-pass-two-"
)

// PrepareRootedCensusRequest builds the one deterministic pass-two request for
// the pinned case and the verified complete pass-one build. The producing
// observation and CallID are allocated here, before dispatch, and are stable
// for the same case/attempt.
func PrepareRootedCensusRequest(pins RootedCasePins, build rootedproof.VerifiedBuild) (rootedproof.CensusRequest, error) {
	if !build.Valid() {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: pass-one build is not independently verified")
	}
	if build.Outcome() != rootedproof.BuildComplete {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: pass one is not a complete build")
	}
	if build.Variant() != pins.Variant {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: pass-one variant does not match the pinned case")
	}
	if build.RequestDigest() != pins.RequestDigest || build.Observation() != pins.Request.Observation {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: pass-one build is bound to a foreign request")
	}
	return rootedCensusRequestFromPins(pins, build.Variant(), build.RequestDigest(),
		build.Observation(), build.EnvelopeDigest(), build.StatementDigest())
}

func rootedCensusBody(pins RootedCasePins, batch rootedproof.CensusBatch) (*rootedproof.OperationCensusInputs, *rootedproof.LauncherCensusInputs, error) {
	switch pins.Variant {
	case rootedproof.VariantOperation:
		if pins.Request.Operation == nil ||
			!slices.Equal(pins.Batch.RequirementHashes, pins.Request.Operation.RequirementHashes) {
			return nil, nil, errors.New("rooted census request: operation requirements do not match the pass-one build request")
		}
		selectors := make([]rootedproof.OperationSelector, len(pins.Batch.OperationSelectors))
		for i, selector := range pins.Batch.OperationSelectors {
			selectors[i] = rootedproof.OperationSelector{
				Package: selector.Package, Receiver: selector.Receiver,
				Pointer: selector.Pointer, Member: selector.Member,
			}
		}
		return &rootedproof.OperationCensusInputs{
			RequirementHashes: append([]string(nil), pins.Batch.RequirementHashes...),
			Selectors:         selectors,
		}, nil, nil
	case rootedproof.VariantLauncher:
		if pins.Request.Launcher == nil ||
			pins.Batch.AuthorityDigest != pins.Request.Launcher.AuthorityDigest ||
			pins.Batch.CatalogueDigest != pins.Request.Launcher.CatalogueDigest {
			return nil, nil, errors.New("rooted census request: launcher authority/catalogue does not match the pass-one build request")
		}
		symbols := make([]goanalysis.LauncherSymbol, len(pins.Batch.Catalogue))
		for i, row := range pins.Batch.Catalogue {
			symbols[i] = goanalysis.LauncherSymbol{
				Package: row.Package, Receiver: row.Receiver, Pointer: row.Pointer, Member: row.Member,
			}
		}
		catalogueDigest, err := rootedCatalogueDigest(symbols)
		if err != nil || catalogueDigest != pins.Batch.CatalogueDigest {
			return nil, nil, errors.New("rooted census request: frozen catalogue does not match its digest")
		}
		configuration := rootedproof.LauncherConfiguration{
			Mode: pins.Batch.Configuration.Mode, Digest: pins.Batch.Configuration.Digest,
		}
		switch configuration.Mode {
		case rootedproof.ConfigurationSourceDefaultsOnly:
			if pins.Batch.CommandDigest != "" {
				return nil, nil, errors.New("rooted census request: source defaults must not carry a command digest")
			}
		case rootedproof.ConfigurationSourceArgumentSelect:
			if !isLowerHexDigest(pins.Batch.CommandDigest) {
				return nil, nil, errors.New("rooted census request: argument selection requires the provisioned command digest")
			}
			configuration.CommandDigest = pins.Batch.CommandDigest
		default:
			return nil, nil, fmt.Errorf("rooted census request: unsupported launcher configuration mode %q", configuration.Mode)
		}
		return nil, &rootedproof.LauncherCensusInputs{
			AuthorityDigest: pins.Batch.AuthorityDigest, CatalogueDigest: pins.Batch.CatalogueDigest,
			Catalogue:          append([]rootedproof.LauncherCatalogueRow(nil), pins.Batch.Catalogue...),
			AuthorizedBranches: append([]rootedproof.BranchKey{}, pins.Batch.ServicedKeys...),
			Configuration:      configuration,
		}, nil
	default:
		return nil, nil, fmt.Errorf("rooted census request: unsupported variant %q", pins.Variant)
	}
}

// PrepareRootedCensusObservation derives the deterministic pass-two
// observation and CallID from independently pinned case/attempt inputs. It is
// usable before pass one, so the worker can be provisioned with the exact
// identity; the signed census request still carries the completed pass-one
// envelope and statement digests.
func PrepareRootedCensusObservation(pins RootedCasePins) (rootedproof.ObservationIdentity, error) {
	if pins.CaseDigest == "" || pins.RequestDigest == "" || pins.Variant == "" {
		return rootedproof.ObservationIdentity{}, errors.New("rooted census observation: pinned case identity is incomplete")
	}
	observationID := rootedPassTwoObservationPrefix + hashCanonical(struct {
		Schema             string              `json:"schema"`
		CaseDigest         string              `json:"case_digest"`
		Variant            rootedproof.Variant `json:"variant"`
		BuildRequestDigest string              `json:"build_request_digest"`
		RunID              string              `json:"run_id"`
		Attempt            int                 `json:"attempt"`
		SessionID          string              `json:"session_id"`
	}{
		Schema: "rooted-pass-two-observation.v2", CaseDigest: pins.CaseDigest, Variant: pins.Variant,
		BuildRequestDigest: pins.RequestDigest, RunID: pins.Observation.RunID,
		Attempt: pins.Observation.Attempt, SessionID: pins.Observation.SessionID,
	})[:24]
	return rootedproof.ObservationIdentity{
		RunID: pins.Observation.RunID, Attempt: pins.Observation.Attempt,
		SessionID: pins.Observation.SessionID, Role: pins.Observation.Role,
		Phase: pins.Observation.Phase, Tool: RootedCensusCertificateTool,
		ObservationID: observationID,
	}, nil
}

// RootedCensusProvision is the pre-pass-one worker provisioning tuple. It is
// derived from pinned inputs only, so the worker can be configured before the
// completed pass-one digests exist.
type RootedCensusProvision struct {
	Observation rootedproof.ObservationIdentity
	CallID      string
	CaseDigest  string
	BatchDigest string
	ScopeDigest string
}

// PrepareRootedCensusProvision derives the worker's expected pass-two
// identity, batch digest and complete scope digest before pass one.
func PrepareRootedCensusProvision(pins RootedCasePins) (RootedCensusProvision, error) {
	var out RootedCensusProvision
	observation, err := PrepareRootedCensusObservation(pins)
	if err != nil {
		return out, err
	}
	batch := rootedproof.CensusBatch{
		ServicedKeys:    append([]rootedproof.BranchKey{}, pins.Batch.ServicedKeys...),
		LookupKeys:      append([]rootedproof.LookupKey{}, pins.Batch.LookupKeys...),
		AffectedIndices: append([]int{}, pins.Batch.AffectedIndices...),
	}
	batch.Digest, err = rootedproof.CensusBatchDigest(batch)
	if err != nil {
		return out, err
	}
	operation, launcher, err := rootedCensusBody(pins, batch)
	if err != nil {
		return out, err
	}
	probe := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: pins.Variant,
		Observation: observation, BuildRequestDigest: pins.RequestDigest,
		CaseDigest: pins.CaseDigest, PassOneObservation: pins.Request.Observation,
		PassOneEnvelopeDigest:  hashBytes([]byte("provisional-pass-one-envelope")),
		PassOneStatementDigest: hashBytes([]byte("provisional-pass-one-statement")),
		Batch:                  batch, Operation: operation, Launcher: launcher,
	}
	scope, err := rootedproof.CensusScopeDigest(probe)
	if err != nil {
		return out, err
	}
	return RootedCensusProvision{
		Observation: observation, CallID: observation.ObservationID,
		CaseDigest: pins.CaseDigest, BatchDigest: batch.Digest, ScopeDigest: scope,
	}, nil
}

func rootedCensusRequestFromPins(pins RootedCasePins, variant rootedproof.Variant,
	buildRequestDigest string, passOneObservation rootedproof.ObservationIdentity,
	passOneEnvelopeDigest, passOneStatementDigest string,
) (rootedproof.CensusRequest, error) {
	if variant != pins.Variant || pins.Batch.Variant != variant || pins.Request.Variant != variant {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: variant does not match the pinned case and frozen batch")
	}
	if pins.Batch.Configuration != pins.Request.Configuration {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: launcher configuration does not match the pass-one build request")
	}
	observation, err := PrepareRootedCensusObservation(pins)
	if err != nil {
		return rootedproof.CensusRequest{}, err
	}
	if observation.Attempt != pins.Observation.Attempt {
		return rootedproof.CensusRequest{}, errors.New("rooted census request: attempt drifted from the pinned case")
	}
	batch := rootedproof.CensusBatch{
		ServicedKeys:    append([]rootedproof.BranchKey{}, pins.Batch.ServicedKeys...),
		LookupKeys:      append([]rootedproof.LookupKey{}, pins.Batch.LookupKeys...),
		AffectedIndices: append([]int{}, pins.Batch.AffectedIndices...),
	}
	digest, err := rootedproof.CensusBatchDigest(batch)
	if err != nil {
		return rootedproof.CensusRequest{}, fmt.Errorf("rooted census request: batch digest: %w", err)
	}
	batch.Digest = digest
	request := rootedproof.CensusRequest{
		Schema: rootedproof.SchemaCensusRequest, Variant: variant,
		Observation: observation, BuildRequestDigest: buildRequestDigest,
		CaseDigest: pins.CaseDigest, PassOneObservation: passOneObservation,
		PassOneEnvelopeDigest: passOneEnvelopeDigest, PassOneStatementDigest: passOneStatementDigest,
		Batch: batch,
	}
	operation, launcher, err := rootedCensusBody(pins, batch)
	if err != nil {
		return rootedproof.CensusRequest{}, err
	}
	request.Operation = operation
	request.Launcher = launcher
	if _, err := rootedproof.CensusRequestDigest(request); err != nil {
		return rootedproof.CensusRequest{}, fmt.Errorf("rooted census request: %w", err)
	}
	return request, nil
}
