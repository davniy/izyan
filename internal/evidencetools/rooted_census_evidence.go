package evidencetools

// This file owns the live pass-two evidence seam: one canonical census
// request is measured by a provisioned census client, strictly verified
// against the complete pass-one build, and checked into a derived result. It
// performs no reservation accounting; the acquisition lane supplies the one
// attempt reservation and deadline.

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/davniy/izyan/internal/rootedproof"
)

// rootedCensusPreparedHook is a test-only seam that runs after request
// preparation and before the final pre-dispatch cancellation check.
var rootedCensusPreparedHook func()

// RootedCensusEvidence is one verified, checked pass-two result. It carries no
// admission or finding; the triage projection consumes the derived result.
type RootedCensusEvidence struct {
	Request          rootedproof.CensusRequest
	CanonicalRequest []byte
	Envelope         []byte
	Facts            rootedproof.VerifiedCensusFacts
	Result           rootedproof.CensusResult
}

// AcquireRootedCensusEvidence measures and verifies exactly one portable
// pass-two request. The request must bind the same pass-one build as
// buildRequest, and the producing call must name the request observation.
func AcquireRootedCensusEvidence(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, nil, build, call, policy, options, maxReturnedBytes, false, nil)
}

// AcquireRootedCensusEvidencePrepared is the portable variant for a caller
// that already canonicalized and budgeted the exact request bytes. An empty
// canonicalRequest falls back to encoding here.
func AcquireRootedCensusEvidencePrepared(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest, canonicalRequest []byte,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, canonicalRequest, build, call, policy, options, maxReturnedBytes, false, nil)
}

// AcquireRootedCensusEvidencePreparedWithDispatch is the portable prepared
// variant with a last-moment dispatch hook. The hook runs after request
// preparation and the final cancellation check, immediately before the worker
// is invoked. A hook error prevents the dispatch; a nil hook keeps the
// existing behaviour.
func AcquireRootedCensusEvidencePreparedWithDispatch(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest, canonicalRequest []byte,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64, beforeDispatch func() error,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, canonicalRequest, build, call, policy, options, maxReturnedBytes, false, beforeDispatch)
}

// AcquireRootedCensusEvidenceLive is the private, explicitly non-replayable
// live variant. It measures and verifies under the live ceiling but preserves
// every request, call, build, policy, signature, inventory and complete-bucket
// check. The returned evidence is not a portable package and must not be
// published or rederived as one.
func AcquireRootedCensusEvidenceLive(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, nil, build, call, policy, options, maxReturnedBytes, true, nil)
}

// AcquireRootedCensusEvidencePreparedLive is the live variant for a caller
// that already canonicalized and budgeted the exact request bytes.
func AcquireRootedCensusEvidencePreparedLive(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest, canonicalRequest []byte,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, canonicalRequest, build, call, policy, options, maxReturnedBytes, true, nil)
}

// AcquireRootedCensusEvidencePreparedLiveWithDispatch is the live prepared
// variant with the same last-moment dispatch hook as the portable variant.
func AcquireRootedCensusEvidencePreparedLiveWithDispatch(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest, canonicalRequest []byte,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64, beforeDispatch func() error,
) (RootedCensusEvidence, error) {
	return acquireRootedCensusEvidence(ctx, client, buildRequest, request, canonicalRequest, build, call, policy, options, maxReturnedBytes, true, beforeDispatch)
}

func acquireRootedCensusEvidence(ctx context.Context, client RootedCensusMeasurementClient,
	buildRequest rootedproof.BuildRequest, request rootedproof.CensusRequest, preparedCanonical []byte,
	build rootedproof.VerifiedBuild, call rootedproof.CallIdentity,
	policy rootedproof.TrustPolicy, options rootedproof.CensusRuleOptions,
	maxReturnedBytes int64, live bool, beforeDispatch func() error,
) (RootedCensusEvidence, error) {
	var out RootedCensusEvidence
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		return out, errors.New("rooted census evidence: no census measurement client")
	}
	if maxReturnedBytes <= 0 || (!live && maxReturnedBytes > rootedproof.MaxCensusWireBytes) ||
		(live && maxReturnedBytes > rootedproof.RootedCensusLiveBytes) {
		return out, ErrRootedCensusTooLarge
	}
	if !build.Valid() || build.Outcome() != rootedproof.BuildComplete {
		return out, errors.New("rooted census evidence: pass-one build is not independently verified complete")
	}
	buildDigest, err := rootedproof.BuildRequestDigest(buildRequest)
	if err != nil || buildDigest != build.RequestDigest() || buildDigest != request.BuildRequestDigest {
		return out, errors.New("rooted census evidence: request is not bound to the verified pass-one build")
	}
	if call.Observation != request.Observation || call.CallID == "" {
		return out, errors.New("rooted census evidence: producing call does not name the request observation")
	}
	canonical := append([]byte(nil), preparedCanonical...)
	if len(canonical) == 0 {
		var err error
		canonical, err = rootedproof.EncodeCensusCanonical(request)
		if err != nil {
			return out, fmt.Errorf("rooted census evidence: request encoding: %w", err)
		}
	}
	if len(preparedCanonical) == 0 {
		if _, err := rootedproof.CensusRequestDigest(request); err != nil {
			return out, fmt.Errorf("rooted census evidence: request: %w", err)
		}
	} else if _, err := rootedproof.CensusRequestDigestFromCanonical(request, canonical); err != nil {
		return out, fmt.Errorf("rooted census evidence: request: %w", err)
	}
	if rootedCensusPreparedHook != nil {
		rootedCensusPreparedHook()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if beforeDispatch != nil {
		if err := beforeDispatch(); err != nil {
			return out, err
		}
	}
	envelope, err := client.MeasureRootedCensus(ctx, canonical, maxReturnedBytes)
	if err != nil {
		return out, err
	}
	if len(envelope) == 0 || int64(len(envelope)) > maxReturnedBytes {
		return out, errors.New("rooted census evidence: worker returned no bounded certificate")
	}
	verify := rootedproof.VerifyCensusFacts
	if live {
		verify = rootedproof.VerifyCensusFactsLive
	}
	facts, err := verify(request, call, build, policy, envelope)
	if err != nil {
		return out, fmt.Errorf("rooted census evidence: certificate: %w", err)
	}
	result, err := rootedproof.CheckCensusWithOptions(ctx, buildRequest, request, facts, options)
	if err != nil {
		return out, fmt.Errorf("rooted census evidence: checker: %w", err)
	}
	return RootedCensusEvidence{
		Request: request, CanonicalRequest: canonical, Envelope: envelope,
		Facts: facts, Result: result,
	}, nil
}

// RederiveRootedCensusEvidence verifies the pass-one build and pass-two census
// envelopes independently and rederives the same checked result. It performs
// no worker call, filesystem read, selection lookup or model access.
func RederiveRootedCensusEvidence(ctx context.Context,
	buildRequest rootedproof.BuildRequest, buildEnvelope []byte,
	censusRequestBytes, censusEnvelope []byte,
	call rootedproof.CallIdentity, policy rootedproof.TrustPolicy,
	options rootedproof.CensusRuleOptions,
) (RootedCensusEvidence, error) {
	var out RootedCensusEvidence
	if ctx == nil {
		ctx = context.Background()
	}
	if len(buildEnvelope) == 0 || len(censusEnvelope) == 0 {
		return out, errors.New("rooted census rederive: both envelopes are required")
	}
	build, err := rootedproof.VerifyBuildAttestation(buildRequest, policy, buildEnvelope)
	if err != nil {
		return out, err
	}
	if build.Outcome() != rootedproof.BuildComplete {
		return out, errors.New("rooted census rederive: pass-one build is not complete")
	}
	request, err := rootedproof.DecodeCensusRequest(censusRequestBytes)
	if err != nil {
		return out, err
	}
	canonical, err := rootedproof.EncodeCensusCanonical(request)
	if err != nil {
		return out, err
	}
	if !bytes.Equal(canonical, censusRequestBytes) {
		return out, errors.New("rooted census rederive: request bytes are not canonical")
	}
	if call.Observation != request.Observation || call.CallID == "" {
		return out, errors.New("rooted census rederive: producing call does not name the request observation")
	}
	facts, err := rootedproof.VerifyCensusFacts(request, call, build, policy, censusEnvelope)
	if err != nil {
		return out, err
	}
	result, err := rootedproof.CheckCensusWithOptions(ctx, buildRequest, request, facts, options)
	if err != nil {
		return out, err
	}
	return RootedCensusEvidence{
		Request: request, CanonicalRequest: canonical, Envelope: censusEnvelope,
		Facts: facts, Result: result,
	}, nil
}
