package triage

import (
	"context"
	"fmt"
)

// VerifyChallengeEvidence evaluates the frozen candidate's claim-check
// propositions against the challenge session's independently recorded
// observations. It deliberately does not reuse the candidate's evidence ids:
// those belong to the investigator session. The proposition (predicate,
// subject, parameters, expected polarity) is preserved; each assertion's
// local evidence references are cleared so the verifier consumes the
// challenge-owned witnesses instead of mislabelling investigator citations as
// challenge evidence. Only concrete contradictions are intended for
// aggregation; callers must not replace the preliminary report with this
// report wholesale.
func VerifyChallengeEvidence(
	ctx context.Context,
	verifier ClaimVerifier,
	base ClaimVerificationRequest,
	candidate AgentAssessment,
	challengeSessionID string,
	challengeObservations []RecordedObservation,
) (VerificationReport, error) {
	if verifier == nil {
		return VerificationReport{}, fmt.Errorf("challenge verification requires a deterministic verifier")
	}
	if challengeSessionID == "" {
		return VerificationReport{}, fmt.Errorf("challenge verification requires the challenge session id")
	}
	runID := base.ChallengeObservationRunID
	if runID == "" {
		runID = challengeSessionID
	}
	view := candidate
	view.Evidence = nil
	observations := make([]RecordedObservation, 0, len(challengeObservations))
	evidenceRefs := make([]string, 0, len(challengeObservations))
	for i, obs := range challengeObservations {
		if obs.ID == "" {
			continue
		}
		if obs.RunID == "" {
			obs.RunID = runID
		}
		if obs.SessionID == "" {
			obs.SessionID = challengeSessionID
		}
		id := fmt.Sprintf("challenge-witness-%d", i+1)
		view.Evidence = append(view.Evidence, EvidenceRef{
			ID: id, Kind: "observation", Locator: "obs:" + obs.ID,
		})
		evidenceRefs = append(evidenceRefs, id)
		observations = append(observations, obs)
	}
	view.ClaimCheckAssertions = make([]ClaimCheckAssertion, len(candidate.ClaimCheckAssertions))
	for i, assertion := range candidate.ClaimCheckAssertions {
		assertion.EvidenceRefs = append([]string(nil), evidenceRefs...)
		view.ClaimCheckAssertions[i] = assertion
	}
	req := ClaimVerificationRequest{
		FindingID:        base.FindingID,
		SnapshotHash:     base.SnapshotHash,
		BuildContext:     base.BuildContext,
		BuildContextHash: base.BuildContextHash,
		Snapshot:         base.Snapshot,
		Dependency:       base.Dependency,
		Investigator: ClaimVerificationRole{
			Role:         VerificationRoleInvestigator,
			SessionID:    challengeSessionID,
			RunID:        runID,
			Assessment:   view,
			Observations: observations,
		},
	}
	if base.ChallengeObservationRunID == "" {
		// Historical callers used the witness's recorded context. A live
		// role with an independent run pin keeps the case's target digest.
		for _, obs := range challengeObservations {
			if obs.BuildContextHash != "" {
				req.BuildContextHash = obs.BuildContextHash
				break
			}
		}
	}
	report, err := verifier.VerifyClaims(ctx, req)
	if err != nil {
		return VerificationReport{}, fmt.Errorf("challenge evidence verification: %w", err)
	}
	// A contradiction must name the challenge-owned witness that produced it.
	// The verifier may leave the evidence list empty when the assertion had
	// no local citation; fill it from the challenge archive rather than
	// dropping the contradiction.
	if len(report.Contradictions) > 0 && len(challengeObservations) > 0 {
		ids := make([]string, 0, len(challengeObservations))
		for _, obs := range challengeObservations {
			if obs.ID != "" {
				ids = append(ids, obs.ID)
			}
		}
		for i := range report.Contradictions {
			if len(report.Contradictions[i].EvidenceRefs) == 0 && len(ids) > 0 {
				report.Contradictions[i].EvidenceRefs = append([]string(nil), ids...)
			}
		}
		report = NewVerificationReport(report.FindingID, report.SnapshotHash, report.BuildContext, report.Checks, report.Contradictions)
	}
	return report, nil
}

// MergeChallengeContradictions keeps the preliminary report's checks and
// role-qualified findings intact and appends challenge-derived concrete
// contradictions. A candidate claim/assertion link is preserved and resolved
// to the preliminary report's owner when that check exists, so publication can
// find the typed source premise without relabelling the challenge witness.
// The preliminary report remains the artifact the reviewer saw; the merged
// report is the final resolution input.
func MergeChallengeContradictions(base, challenge VerificationReport) VerificationReport {
	out := base
	seen := make(map[string]bool, len(base.Contradictions))
	for _, c := range base.Contradictions {
		seen[c.ID] = true
	}
	// matchOwner resolves the assessment object named by a challenge
	// contradiction to the owner already present in the preliminary report.
	// The claim/assertion link is preserved: publication resolves the typed
	// source premise through it rather than matching a bare id across role
	// namespaces. An owner is attached only when it names a check in this
	// report, so the merged report remains valid; the challenge session is
	// never relabelled as the owner of a candidate assertion.
	matchOwner := func(role VerificationRole, claimID, assertionID string) *VerificationOwner {
		for i := range out.Checks {
			check := out.Checks[i]
			if check.Assertion.ID != assertionID || check.Assertion.ClaimID != claimID {
				continue
			}
			if role != "" && check.Owner.Role != role {
				continue
			}
			owner := check.Owner
			return &owner
		}
		return nil
	}
	add := func(id, summary, claimID, assertionID string, refs []string) {
		if id == "" || summary == "" || len(refs) == 0 || seen[id] {
			return
		}
		seen[id] = true
		contradiction := VerificationContradiction{
			ID:           id,
			Summary:      "challenge evidence: " + summary,
			EvidenceRefs: append([]string(nil), refs...),
			ClaimID:      claimID,
			AssertionID:  assertionID,
		}
		if claimID != "" || assertionID != "" {
			contradiction.Owner = matchOwner(VerificationRoleInvestigator, claimID, assertionID)
			summary += " (candidate claim " + claimID + ", assertion " + assertionID + ")"
			contradiction.Summary = "challenge evidence: " + summary
		}
		out.Contradictions = append(out.Contradictions, contradiction)
	}
	for _, c := range challenge.Contradictions {
		add("challenge-evidence:"+c.ID, c.Summary, c.ClaimID, c.AssertionID, c.EvidenceRefs)
	}
	for _, check := range challenge.Checks {
		if check.Status != ClaimCheckContradicted {
			continue
		}
		// Challenge checks are evaluated from the frozen candidate
		// (investigator) assertions: keep the claim and assertion link so
		// publication can resolve the typed source premise instead of
		// matching a bare id across role namespaces.
		add("challenge-check:"+check.Assertion.ID,
			fmt.Sprintf("challenge observation contradicts assertion %q", check.Assertion.ID),
			check.Assertion.ClaimID, check.Assertion.ID, check.EvidenceRefs)
	}
	return NewVerificationReport(base.FindingID, base.SnapshotHash, base.BuildContext, base.Checks, out.Contradictions)
}
