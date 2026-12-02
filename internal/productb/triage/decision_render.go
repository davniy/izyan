package triage

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RenderDecisionMarkdown renders decision.md — the human action card of a
// decision-package.v3. The card is ordered for a person, not for a CI job:
// the proposed action and its instruction come first, then the causal
// rationale and the model's judgment, the decisive measured/proved facts,
// the explicitly labelled interpretations, the assumptions, unknowns and
// computed support, what would change the recommendation, the Accept/Reject
// instructions, and only then the separately labelled deterministic machine
// disposition. The full audit detail — every provider fact, machine
// predicate, proof, policy evaluation and provenance pin — stays inside a
// collapsed section so the main body never requires reading it.
//
// The card is a pure function of the package: it never invents or repairs
// values and never mixes the axes — a machine dismissal is never presented
// as a human action, and a human proposal is never presented as a machine
// result or a machine-safe verdict.
func RenderDecisionMarkdown(pkg DecisionPackage) []byte {
	if plan := pkg.HumanReviewPlan; plan != nil && (len(plan.Variables) > 0 || plan.Readiness == string(HumanBranchNotDecisionReady)) {
		return renderHumanBranchMarkdown(pkg)
	}
	return renderPhase1DecisionMarkdown(pkg)
}

// renderPhase1DecisionMarkdown is frozen for version-specific v3 playback.
func renderPhase1DecisionMarkdown(pkg DecisionPackage) []byte {
	var b strings.Builder
	m := pkg.MachineDisposition
	action := pkg.ProposedAction
	fmt.Fprintf(&b, "# Triage action package: %s\n\n", orDash(pkg.FindingID))
	fmt.Fprintf(&b, "- Execution mode: %s\n", orDash(pkg.ExecutionMode))
	fmt.Fprintf(&b, "- Run: %s\n", orDash(pkg.RunID))
	fmt.Fprintf(&b, "- Support level: %s\n", orDash(string(pkg.Support.Level)))

	b.WriteString("\n## Proposed action (human)\n\n")
	fmt.Fprintf(&b, "**Proposed action:** %s\n\n", orDash(string(action.Kind)))
	fmt.Fprintf(&b, "**Instruction:** %s\n\n", orDash(action.Instruction))
	fmt.Fprintf(&b, "- Applies to: %s\n", orDash(action.Scope))
	if len(action.RecordIDs) > 0 {
		fmt.Fprintf(&b, "- Records considered: %s\n", strings.Join(action.RecordIDs, ", "))
	}

	b.WriteString("\n## Why this action\n\n")
	if action.Rationale != "" {
		fmt.Fprintf(&b, "%s\n\n", action.Rationale)
	} else {
		b.WriteString("No causal rationale was recorded for this action.\n\n")
	}
	if len(action.DecisiveClaimIDs) > 0 {
		fmt.Fprintf(&b, "- Decisive premises: %s\n", strings.Join(action.DecisiveClaimIDs, ", "))
	}

	b.WriteString("\n### Model judgment (investigation opinion, not a machine verdict)\n\n")
	fmt.Fprintf(&b, "- Verdict: %s\n", orDash(string(pkg.Judgment.Verdict)))
	if pkg.Judgment.Summary != "" {
		fmt.Fprintf(&b, "- Summary: %s\n", pkg.Judgment.Summary)
	}
	if pkg.Judgment.Mechanism != "" {
		fmt.Fprintf(&b, "- Mechanism: %s\n", pkg.Judgment.Mechanism)
	}

	// The recorded scope is what the conclusion actually covers. It is
	// rendered from the package scope, never from the model's record_ids:
	// a model-named record that the run never captured cannot widen it.
	b.WriteString("\n## Decision scope\n\n")
	switch pkg.Scope.Boundary {
	case DecisionBoundaryExactRecords:
		fmt.Fprintf(&b, "- Scope boundary: %s — the conclusion is bound to the captured record(s) below and makes no CVE-wide statement.\n", pkg.Scope.Boundary)
	default:
		fmt.Fprintf(&b, "- Scope boundary: %s — no advisory record with a recorded digest was captured; the conclusion rests on the input material only and makes no record-scoped or CVE-wide claim.\n", orDash(pkg.Scope.Boundary))
	}
	if pkg.Scope.SnapshotHash != "" {
		fmt.Fprintf(&b, "- Pinned snapshot: %s\n", pkg.Scope.SnapshotHash)
	} else {
		b.WriteString("- Pinned snapshot: none recorded; the source snapshot is not pinned.\n")
	}
	if len(pkg.Scope.RequestedIDs) > 0 {
		fmt.Fprintf(&b, "- Requested ids: %s\n", strings.Join(pkg.Scope.RequestedIDs, ", "))
	}
	if len(pkg.Scope.Records) == 0 {
		b.WriteString("- Captured records: none with a recorded digest.\n")
	} else {
		b.WriteString("- Captured records:\n")
		for _, rec := range pkg.Scope.Records {
			fmt.Fprintf(&b, "  - `%s` (sha256 `%s`)\n", orDash(rec.ID), orDash(rec.SHA256))
		}
	}
	if len(pkg.Scope.OpenBoundaries) == 0 {
		b.WriteString("- Open boundaries: none recorded.\n")
	} else {
		b.WriteString("- Open boundaries:\n")
		for _, boundary := range pkg.Scope.OpenBoundaries {
			fmt.Fprintf(&b, "  - %s\n", boundary)
		}
	}

	b.WriteString("\n## Decisive measured and proved facts\n\n")
	measured := 0
	for _, pr := range pkg.Premises {
		if pr.Basis == PremiseMeasured || pr.Basis == PremiseProved {
			measured++
			writePremiseMarkdown(&b, pr)
		}
	}
	if measured == 0 {
		b.WriteString("None recorded: no decisive premise was established as measured or proved.\n")
	}

	b.WriteString("\n## Interpretations (model reasoning, not measured facts)\n\n")
	interpreted := 0
	for _, pr := range pkg.Premises {
		if pr.Basis == PremiseInterpreted {
			interpreted++
			writePremiseMarkdown(&b, pr)
		}
	}
	if interpreted == 0 {
		b.WriteString("None recorded.\n")
	}

	b.WriteString("\n## Assumptions, unknowns and support\n\n")
	fmt.Fprintf(&b, "- **Support level:** %s\n", orDash(string(pkg.Support.Level)))
	if len(pkg.Support.ProofIDs) > 0 {
		fmt.Fprintf(&b, "- Admitted proofs grounding the action: %s\n", strings.Join(pkg.Support.ProofIDs, ", "))
	}
	for _, r := range pkg.Support.Reasons {
		fmt.Fprintf(&b, "- %s\n", r)
	}

	b.WriteString("\n### Assumptions and unresolved premises\n\n")
	open := 0
	for _, pr := range pkg.Premises {
		switch pr.Basis {
		case PremiseAssumed, PremiseUnresolved, PremiseConflicting:
			open++
			writePremiseMarkdown(&b, pr)
		}
	}
	if open == 0 {
		b.WriteString("None recorded.\n")
	}

	b.WriteString("\n### Recorded unknowns\n\n")
	if len(pkg.Unknowns) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, u := range pkg.Unknowns {
		if u.ID != "" {
			fmt.Fprintf(&b, "- `%s` — %s\n", u.ID, orDash(u.Description))
		} else {
			fmt.Fprintf(&b, "- %s\n", orDash(u.Description))
		}
		if u.Reason != "" {
			fmt.Fprintf(&b, "  - reason: %s\n", u.Reason)
		}
	}

	b.WriteString("\n### Counterarguments considered\n\n")
	if len(pkg.Counterarguments) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, ca := range pkg.Counterarguments {
		fmt.Fprintf(&b, "- `%s` — %s\n", orDash(ca.ID), orDash(ca.Statement))
		if ca.Response != "" {
			fmt.Fprintf(&b, "  - response: %s\n", ca.Response)
		} else {
			b.WriteString("  - response: none recorded; the objection stays open.\n")
		}
	}

	b.WriteString("\n## What changes this recommendation\n\n")
	if len(action.ReconsiderWhen) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, r := range action.ReconsiderWhen {
		fmt.Fprintf(&b, "- %s\n", r)
	}

	b.WriteString("## Accept or reject this proposal (human decision)\n\n")
	b.WriteString("The decision applies to the exact proposal above and binds to this package's canonical hash. It is recorded as its own immutable entry and never rewrites this card, the recorded judgment or the machine disposition. Recording needs no model credentials and no network access.\n\n")
	comment := ""
	if pkg.SchemaVersion != DecisionPackageSchemaVersion {
		comment = " --reason <text>"
	}
	fmt.Fprintf(&b, "- Accept:\n\n    izyan triage --record-decision <run-directory> --decision accept --actor <identity>%s\n\n", comment)
	fmt.Fprintf(&b, "- Reject:\n\n    izyan triage --record-decision <run-directory> --decision reject --actor <identity>%s\n\n", comment)
	if pkg.SchemaVersion == DecisionPackageSchemaVersion {
		b.WriteString("An optional --reason comment may be supplied; no technical narrative is required.\n\n")
	}
	b.WriteString("Accepting records a person's decision and nothing more: it never becomes a machine verdict, an admitted proof, an automatic reduction, a Product A authority decision or a negative VEX statement.\n")

	b.WriteString("\n## Machine disposition (deterministic)\n\n")
	fmt.Fprintf(&b, "**Machine recommendation:** %s\n\n", orDash(string(m.Recommendation)))
	fmt.Fprintf(&b, "- Automation: %s\n", orDash(string(m.Automation)))
	fmt.Fprintf(&b, "- Arbitration: %s\n", orDash(m.Arbitration))
	if m.Arbitration == ArbitrationDivergeHuman {
		b.WriteString("- The model judgment and the machine rules diverge; the machine layer withholds the reduction and the proposed action above stands unchanged.\n")
	}
	if m.Baseline == nil {
		b.WriteString("- Baseline: none recorded (no severity metadata was available; no severity or priority is synthesized).\n")
	} else {
		fmt.Fprintf(&b, "- Baseline severity: %s\n", orDash(m.Baseline.Severity))
		fmt.Fprintf(&b, "- Baseline priority: %s\n", orDash(m.Baseline.Priority))
		fmt.Fprintf(&b, "- Baseline disposition: %s\n", orDash(string(m.Baseline.Disposition)))
		fmt.Fprintf(&b, "- Baseline source: %s\n", orDash(m.Baseline.Source))
	}
	fmt.Fprintf(&b, "- Profile id: %s\n", orDash(m.RecommendedProfile.ID))
	if m.RecommendedProfile.DisplayName != "" {
		fmt.Fprintf(&b, "- Profile name: %s\n", m.RecommendedProfile.DisplayName)
	}
	if len(m.Demotions) > 0 {
		b.WriteString("- Machine demotion record:\n")
		for _, d := range m.Demotions {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
	}

	b.WriteString("\n### Machine rationale\n\n")
	if m.Rationale.Summary != "" {
		fmt.Fprintf(&b, "%s\n", m.Rationale.Summary)
	}
	for _, r := range m.Rationale.Reasoning {
		fmt.Fprintf(&b, "- %s\n", r)
	}
	for _, basis := range m.Rationale.Basis {
		fmt.Fprintf(&b, "- basis: %s\n", basis)
	}
	if m.Rationale.Summary == "" && len(m.Rationale.Reasoning) == 0 && len(m.Rationale.Basis) == 0 {
		b.WriteString("None recorded.\n")
	}

	b.WriteString("\n## Audit detail\n\n")
	b.WriteString("<details>\n<summary>Expand for the full recorded detail: verified facts, proofs, machine predicates, technical assessment, CI policy and provenance</summary>\n\n")

	b.WriteString("### Verified facts\n\n")
	if len(pkg.Facts) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, f := range pkg.Facts {
		fmt.Fprintf(&b, "- `%s` — %s %s — `%s` (scope: %s)\n",
			orDash(f.ID), orDash(f.Kind), orDash(f.Status), orDash(f.Subject), orDash(f.Scope))
		if len(f.Provenance) > 0 {
			fmt.Fprintf(&b, "  - provenance: %s\n", strings.Join(f.Provenance, ", "))
		}
		for _, ref := range f.EvidenceRefs {
			fmt.Fprintf(&b, "  - evidence: %s\n", ref)
		}
	}

	if len(pkg.FalsifierProofs) > 0 {
		b.WriteString("\n### Falsifier proofs (deterministic checkers)\n\n")
		fmt.Fprintf(&b, "Report hash: %s\n\n", orDash(pkg.Audit.FalsifierHash))
		for _, pr := range pkg.FalsifierProofs {
			fmt.Fprintf(&b, "- **%s** — %s\n", orDash(pr.ID), orDash(string(pr.Status)))
			fmt.Fprintf(&b, "  - Kind: %s\n", orDash(string(pr.Kind)))
			fmt.Fprintf(&b, "  - Basis: %s (mandatory: %t)\n", orDash(string(pr.Basis)), pr.Mandatory)
			fmt.Fprintf(&b, "  - Condition: %s\n", orDash(pr.ConditionID))
			if pr.RuleID != "" {
				fmt.Fprintf(&b, "  - Rule: %s@%s\n", orDash(pr.RuleID), orDash(pr.RuleVersion))
			}
			fmt.Fprintf(&b, "  - Coverage: %s\n", orDash(pr.Coverage.Completeness))
			if pr.Reason != "" {
				fmt.Fprintf(&b, "  - Reason: %s\n", pr.Reason)
			}
			if len(pr.EvidenceRefs) > 0 {
				fmt.Fprintf(&b, "  - Evidence: %s\n", strings.Join(pr.EvidenceRefs, ", "))
			}
			for _, tr := range pr.History {
				fmt.Fprintf(&b, "  - Transition: %s -> %s (%s)\n", orDash(string(tr.From)), orDash(string(tr.To)), orDash(tr.Reason))
			}
		}
	}

	b.WriteString("\n### Machine residual assumptions\n\n")
	if len(m.ResidualAssumptions) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, c := range m.ResidualAssumptions {
		fmt.Fprintf(&b, "- `%s` — status %s — `%s` — scope %s — effect %s\n",
			orDash(c.ID), orDash(string(c.Status)), predicateJSON(c.Predicate), orDash(c.Scope), orDash(c.Effect))
		for _, p := range c.Provenance {
			fmt.Fprintf(&b, "  - provenance: %s\n", p)
		}
	}

	b.WriteString("\n### Machine reassessment triggers\n\n")
	if len(m.ReassessmentTriggers) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, tr := range m.ReassessmentTriggers {
		fmt.Fprintf(&b, "- `%s` — state %s — when `%s` — effect %s\n",
			orDash(tr.ID), orDash(string(tr.State)), predicateJSON(tr.When), orDash(tr.Effect))
	}

	b.WriteString("\n### Conditional profiles (recorded, not applied)\n\n")
	if len(m.ConditionalProfiles) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, cp := range m.ConditionalProfiles {
		fmt.Fprintf(&b, "- `%s` — applicability %s — `%s` — expected disposition %s\n",
			orDash(cp.Profile), orDash(string(cp.Applicability.Status)),
			predicateJSON(cp.Applicability.Predicate), orDash(string(cp.ExpectedDisposition)))
	}

	b.WriteString("\n### Technical assessment\n\n")
	fmt.Fprintf(&b, "- Status: %s\n", orDash(pkg.TechnicalAssessment.Status))
	fmt.Fprintf(&b, "- Fact validation: %s\n", orDash(pkg.TechnicalAssessment.FactValidation))
	if pkg.TechnicalAssessment.BudgetResult != "" {
		fmt.Fprintf(&b, "- Budget result: %s\n", pkg.TechnicalAssessment.BudgetResult)
	}
	if pkg.TechnicalAssessment.StabilityResult != "" {
		fmt.Fprintf(&b, "- Stability result: %s\n", pkg.TechnicalAssessment.StabilityResult)
	}
	if len(pkg.TechnicalAssessment.Limitations) > 0 {
		b.WriteString("- Limitations:\n")
		for _, lim := range pkg.TechnicalAssessment.Limitations {
			fmt.Fprintf(&b, "  - %s\n", lim)
		}
	}

	b.WriteString("\n### CI policy evaluation\n\n")
	for _, f := range []FailOn{FailOnUnchanged, FailOnLowSupport, FailOnConditional, FailOnUnverifiedDisposition} {
		state := "clear"
		if PackagePolicyHit(pkg, f) {
			state = "trips"
		}
		fmt.Fprintf(&b, "- --fail-on %s → %s\n", f, state)
	}

	b.WriteString("\n### Provenance (audit)\n\n")
	fmt.Fprintf(&b, "- ticket_hash: %s\n", orDash(pkg.Audit.TicketHash))
	fmt.Fprintf(&b, "- config_hash: %s\n", orDash(pkg.Audit.ConfigHash))
	fmt.Fprintf(&b, "- selected_ref: %s\n", orDash(pkg.Audit.SelectedRef))
	fmt.Fprintf(&b, "- resolved_commit: %s\n", orDash(pkg.Audit.ResolvedCommit))
	fmt.Fprintf(&b, "- snapshot_hash: %s\n", orDash(pkg.Audit.SnapshotHash))
	fmt.Fprintf(&b, "- advisory_source: %s\n", orDash(pkg.Audit.AdvisorySource))
	fmt.Fprintf(&b, "- advisory_hash: %s\n", orDash(pkg.Audit.AdvisoryHash))
	fmt.Fprintf(&b, "- ruleset_hash: %s\n", orDash(pkg.Audit.RulesetHash))
	fmt.Fprintf(&b, "- prompt_hash: %s\n", orDash(pkg.Audit.PromptHash))
	if tc := pkg.Audit.Toolchain; tc != (ToolchainAudit{}) {
		fmt.Fprintf(&b, "- toolchain: version=%s mode=%s release_version=%s release_source=%s\n",
			orDash(tc.Version), orDash(tc.Mode), orDash(tc.ReleaseVersion), orDash(tc.ReleaseSource))
	}
	if l := pkg.Audit.Limits; l != (BudgetConfig{}) {
		fmt.Fprintf(&b, "- limits: max_llm_steps=%d max_tool_calls=%d max_source_bytes=%d timeout_seconds=%d max_output_tokens=%d\n",
			l.MaxLLMSteps, l.MaxToolCalls, l.MaxSourceBytes, l.TimeoutSeconds, l.MaxOutputTokens)
	}
	if s := pkg.Audit.Stage0; s != (Stage0Provenance{}) {
		fmt.Fprintf(&b, "- stage0: input_hash=%s proposal_hash=%s source=%s ref=%s commit=%s snapshot_hash=%s advisory_hash=%s\n",
			orDash(s.InputHash), orDash(s.ProposalHash), orDash(s.SourceID), orDash(s.Ref),
			orDash(s.Commit), orDash(s.SnapshotHash), orDash(s.AdvisoryHash))
	}

	b.WriteString("\n</details>\n")
	return []byte(b.String())
}

func renderHumanBranchMarkdown(pkg DecisionPackage) []byte {
	var b strings.Builder
	p := pkg.HumanReviewPlan
	fmt.Fprintf(&b, "# Triage prepared decisions: %s\n\n**Human review readiness:** %s\n\n", pkg.FindingID, p.Readiness)
	if p.Readiness == string(HumanBranchNotDecisionReady) {
		b.WriteString("**Proposed action: KEEP_OPEN.** This package does not supply a complete decision within the human-work bounds. Do not perform additional investigation to repair it.\n\n")
	} else {
		b.WriteString("Answer the declared environment questions, select the matching prepared branch, then Accept or Reject. No source reading, tool run or new investigation is required. These are human-owned deployment premises, never code facts or machine-safe verdicts.\n\n")
	}
	b.WriteString("## Environment questions (verbatim)\n\n")
	for _, v := range p.Variables {
		if v.Required {
			fmt.Fprintf(&b, "- **%s:** %s Allowed answers: %s.\n", v.ID, v.Question, strings.Join(v.AllowedValues, ", "))
		} else {
			fmt.Fprintf(&b, "- Recorded dimension %s: %s (not a human question).\n", v.ID, strings.Join(v.AllowedValues, ", "))
		}
	}
	b.WriteString("\nRecord answers offline (at most two distinct --answer variables); valid recorded answers are retained and are not asked again:\n\n    izyan triage --record-decision <run-directory> --actor <identity>")
	for _, v := range p.Variables {
		if v.Required {
			fmt.Fprintf(&b, " --answer %s=<allowed-value>", v.ID)
		}
	}
	b.WriteString("\n\nThe CLI selects the prepared branch automatically and prints copy-safe Accept/Reject commands containing --projection-hash <presented-hash>. Use that hash for a later --decision accept or --decision reject: a changed answer selection is rejected instead of silently accepting an unseen proposal. Alternatively, name every answer explicitly together with --decision in one invocation (without --projection-hash). --reason is an optional comment. No model credentials or additional technical provenance are needed.\n")
	b.WriteString("\n## Mandatory first-screen premises\n\n")
	if len(p.MandatoryPremiseIDs) > MaxMandatoryPremises {
		fmt.Fprintf(&b, "The decisive closure requires %d premises, exceeding the bound of seven. No decisive facts were trimmed; see full recorded detail below.\n", len(p.MandatoryPremiseIDs))
	} else {
		premises := map[string]DecisionPremise{}
		for _, branch := range p.Branches {
			for _, pr := range branch.Premises {
				premises[pr.ClaimID] = pr
			}
		}
		for _, id := range p.MandatoryPremiseIDs {
			if pr, ok := premises[id]; ok {
				fmt.Fprintf(&b, "- `%s` [%s]: %s\n", id, pr.Basis, pr.Statement)
			} else {
				fmt.Fprintf(&b, "- `%s`: branch-local human-owned environment condition; unknown keeps the finding open.\n", id)
			}
		}
	}
	b.WriteString("\n## Prepared conditional decisions\n\n")
	for _, branch := range p.Branches {
		fmt.Fprintf(&b, "### %s — %s\n\n- Assignments: `%s`\n- Judgment (opinion): %s — %s\n- Proposed action (human): **%s**\n- Instruction: %s\n- Rationale: %s\n- Support: %s (not machine authority)\n", branch.ID, branch.Status, assignmentKey(branch.Assignments), branch.Judgment.Verdict, branch.Judgment.Summary, branch.Action.Kind, branch.Action.Instruction, branch.Action.Rationale, branch.Support.Level)
		for _, l := range branch.Limitations {
			fmt.Fprintf(&b, "- Limitation: %s\n", l)
		}
		fmt.Fprintf(&b, "- Reconsider when: %s\n\n", strings.Join(branch.Action.ReconsiderWhen, "; "))
	}
	b.WriteString("## Human decision\n\nAccept or Reject the matching prepared branch. ACCEPT_ENVIRONMENTAL_MITIGATION is contextual only: it never means CLOSE_NOT_AFFECTED or CLOSE_NO_EXPLOIT_PATH and never changes Product A, necessity, completeness, corpus closure or VEX.\n\n<details>\n<summary>Full recorded premises and machine diagnostics (not additional mandatory human work)</summary>\n\n")
	b.Write(renderPhase1DecisionMarkdown(pkg))
	for _, branch := range p.Branches {
		fmt.Fprintf(&b, "\n### %s premise closure\n\n", branch.ID)
		for _, pr := range branch.Premises {
			writePremiseMarkdown(&b, pr)
		}
	}
	b.WriteString("\n</details>\n")
	return []byte(b.String())
}

// writePremiseMarkdown renders one decisive premise with its computed
// basis, the proposition the record itself establishes, and the source
// metadata that travels with it. The model statement is echoed verbatim.
func writePremiseMarkdown(b *strings.Builder, pr DecisionPremise) {
	fmt.Fprintf(b, "- **`%s`** (%s) — %s\n", orDash(pr.ClaimID), orDash(string(pr.Basis)), orDash(pr.Statement))
	if pr.EstablishedProposition != "" {
		fmt.Fprintf(b, "  - established by the record: %s\n", pr.EstablishedProposition)
	}
	fmt.Fprintf(b, "  - subject: %s; scope: %s\n", orDash(pr.Subject), orDash(pr.Scope))
	if pr.Completeness != "" {
		fmt.Fprintf(b, "  - completeness: %s\n", pr.Completeness)
	}
	if pr.Owner != "" {
		fmt.Fprintf(b, "  - owner: %s\n", pr.Owner)
	}
	if len(pr.SourceRefs) > 0 {
		fmt.Fprintf(b, "  - sources: %s\n", strings.Join(pr.SourceRefs, ", "))
	}
	if len(pr.SourceDigests) > 0 {
		fmt.Fprintf(b, "  - source digests: %s\n", strings.Join(pr.SourceDigests, ", "))
	}
	if len(pr.OpenBoundaries) > 0 {
		fmt.Fprintf(b, "  - open boundaries: %s\n", strings.Join(pr.OpenBoundaries, ", "))
	}
	for _, r := range pr.Reasons {
		fmt.Fprintf(b, "  - %s\n", r)
	}
}

// predicateJSON renders a machine predicate as canonical compact JSON —
// the same encoding decision.json stores, so the card stays machine-diffable.
func predicateJSON(p Predicate) string {
	data, err := json.Marshal(p)
	if err != nil {
		return p.Op
	}
	return string(data)
}

// RenderAgentDecisionMarkdown renders decision-package.v5. The code-owned
// FinalResolution comes first and is the only authority shown; the
// investigator opinion, sealed blind assessment and adversarial review are
// then preserved as separate opinions, and the deterministic recommendation
// is rendered last as an explicitly non-authoritative diagnostic. It never
// prints a machine automation status: decision-package.v5 has none.
func RenderAgentDecisionMarkdown(p AgentDecisionPackage) []byte {
	if p.SchemaVersion == DecisionPackageV7SchemaVersion && p.Triage != nil {
		return renderV7AgentDecisionMarkdown(p)
	}
	if p.SchemaVersion == DecisionPackageV6SchemaVersion && p.Triage != nil {
		return renderV6AgentDecisionMarkdown(p)
	}
	var b strings.Builder
	r := p.Resolution
	fmt.Fprintf(&b, "# Triage resolution: %s\n\n", orDash(p.FindingID))
	fmt.Fprintf(&b, "- Decision mode: %s\n", orDash(string(p.DecisionMode)))
	fmt.Fprintf(&b, "- Execution mode: %s\n", orDash(p.ExecutionMode))
	fmt.Fprintf(&b, "- Run: %s\n", orDash(p.RunID))

	// The recommendation-only artifact is presented first because it is the
	// actionable advice. It has no authority: FinalResolution below is the
	// only code-owned authority, and it stays separately labelled.
	if p.Recommendation != nil {
		b.WriteString(renderRecommendationMarkdown(*p.Recommendation))
	}

	b.WriteString("\n## Final resolution (code-owned)\n\n")
	fmt.Fprintf(&b, "- Outcome: **%s**\n", orDash(string(r.Outcome)))
	if r.Outcome == ResolutionOutcomeDecided {
		fmt.Fprintf(&b, "- Verdict: **%s**\n", orDash(string(r.Verdict)))
		fmt.Fprintf(&b, "- Action: **%s**\n", orDash(string(r.Action)))
	} else {
		b.WriteString("- Verdict: none — this outcome publishes no final safe verdict.\n")
		fmt.Fprintf(&b, "- Action: %s\n", orDash(string(r.Action)))
	}
	fmt.Fprintf(&b, "- Authority: %s\n", orDash(string(r.Authority)))
	fmt.Fprintf(&b, "- Authorized for dispatch: %t\n", r.Authorized)
	if len(r.ReasonCodes) > 0 {
		fmt.Fprintf(&b, "- Reason codes: %s\n", strings.Join(r.ReasonCodes, ", "))
	}
	if len(r.DecisiveClaimIDs) > 0 {
		fmt.Fprintf(&b, "- Decisive claims: %s\n", strings.Join(r.DecisiveClaimIDs, ", "))
	}
	if r.Outcome != ResolutionOutcomeDecided {
		b.WriteString("\nThis is an abstention or terminal failure, not a not-affected or no-exploit-path statement. The material below is preserved for the human reviewer.\n")
	}

	b.WriteString("\n## Recorded scope\n\n")
	switch p.Scope.Boundary {
	case DecisionBoundaryExactRecords:
		fmt.Fprintf(&b, "- Boundary: %s — the conclusion is bound to the captured record(s) below.\n", p.Scope.Boundary)
	case "":
		b.WriteString("- Boundary: none recorded.\n")
	default:
		fmt.Fprintf(&b, "- Boundary: %s\n", p.Scope.Boundary)
	}
	if p.Scope.SnapshotHash != "" {
		fmt.Fprintf(&b, "- Pinned snapshot: %s\n", p.Scope.SnapshotHash)
	}
	if len(p.Scope.RequestedIDs) > 0 {
		fmt.Fprintf(&b, "- Requested ids: %s\n", strings.Join(p.Scope.RequestedIDs, ", "))
	}
	for _, record := range p.Scope.Records {
		fmt.Fprintf(&b, "- Captured record `%s` (sha256 `%s`)\n", orDash(record.ID), orDash(record.SHA256))
	}
	for _, boundary := range p.Scope.OpenBoundaries {
		fmt.Fprintf(&b, "- Open boundary: %s\n", boundary)
	}

	if p.Resolution.Outcome == ResolutionOutcomeHumanRequired {
		b.Write(renderHumanRequiredPacketMarkdown(p))
	}

	if p.Judgment != nil {
		b.WriteString("\n## Investigator opinion (preserved, not rewritten)\n\n")
		fmt.Fprintf(&b, "- Verdict: %s\n", orDash(string(p.Judgment.Verdict)))
		if p.Judgment.Summary != "" {
			fmt.Fprintf(&b, "- Summary: %s\n", p.Judgment.Summary)
		}
		if p.Judgment.Mechanism != "" {
			fmt.Fprintf(&b, "- Mechanism: %s\n", p.Judgment.Mechanism)
		}
	}

	if p.ProposedAction != nil {
		b.WriteString("\n## Proposed action (human)\n\n")
		fmt.Fprintf(&b, "- Action: **%s**\n", orDash(string(p.ProposedAction.Kind)))
		fmt.Fprintf(&b, "- Instruction: %s\n", orDash(p.ProposedAction.Instruction))
		fmt.Fprintf(&b, "- Rationale: %s\n", orDash(p.ProposedAction.Rationale))
		if len(p.ProposedAction.ReconsiderWhen) > 0 {
			fmt.Fprintf(&b, "- Reconsider when: %s\n", strings.Join(p.ProposedAction.ReconsiderWhen, "; "))
		}
		if p.HumanReviewPlan != nil {
			fmt.Fprintf(&b, "- Human review readiness: %s\n", p.HumanReviewPlan.Readiness)
		}
	}

	b.WriteString("\n## Appendix: linked opinions and verification\n\n")
	fmt.Fprintf(&b, "- Investigator assessment hash: %s\n", orDash(r.InvestigatorAssessmentHash))
	fmt.Fprintf(&b, "- Blind assessment hash: %s\n", orDash(r.BlindAssessmentHash))
	fmt.Fprintf(&b, "- Adversarial review hash: %s\n", orDash(r.AdversarialReviewHash))
	fmt.Fprintf(&b, "- Verification report hash: %s\n", orDash(r.VerificationReportHash))

	if len(r.ResidualRisks) > 0 {
		b.WriteString("\n## Residual risks\n\n")
		for _, risk := range r.ResidualRisks {
			fmt.Fprintf(&b, "- %s\n", risk)
		}
	}
	if len(r.ReassessmentTriggers) > 0 {
		b.WriteString("\n## Reassessment triggers\n\n")
		for _, trigger := range r.ReassessmentTriggers {
			fmt.Fprintf(&b, "- %s\n", trigger)
		}
	}

	if p.DeterministicAssessment != nil {
		d := p.DeterministicAssessment
		b.WriteString("\n## Deterministic diagnostic (no authority)\n\n")
		b.WriteString("This recommendation is a cross-check only. It cannot authorize, veto or rewrite the final resolution, and decision-package.v5 publishes no machine automation field.\n\n")
		fmt.Fprintf(&b, "- Recommendation: %s\n", orDash(string(d.Recommendation)))
		fmt.Fprintf(&b, "- Arbitration: %s\n", orDash(d.Arbitration))
		fmt.Fprintf(&b, "- Profile: %s\n", orDash(d.RecommendedProfile.ID))
		for _, demotion := range d.Demotions {
			fmt.Fprintf(&b, "- Demotion: %s\n", demotion)
		}
		if d.Baseline == nil {
			b.WriteString("- Baseline: none recorded.\n")
		} else {
			fmt.Fprintf(&b, "- Baseline severity: %s; priority: %s; source: %s\n",
				orDash(d.Baseline.Severity), orDash(d.Baseline.Priority), orDash(d.Baseline.Source))
		}
	}

	if len(p.Premises) > 0 {
		b.WriteString("\n## Decisive premises\n\n")
		for _, premise := range p.Premises {
			writePremiseMarkdown(&b, premise)
		}
	}
	if len(p.Unknowns) > 0 {
		b.WriteString("\n## Recorded unknowns\n\n")
		for _, unknown := range p.Unknowns {
			fmt.Fprintf(&b, "- %s\n", orDash(unknown.Description))
		}
	}
	if len(p.Counterarguments) > 0 {
		b.WriteString("\n## Counterarguments considered\n\n")
		for _, ca := range p.Counterarguments {
			fmt.Fprintf(&b, "- `%s` — %s\n", orDash(ca.ID), orDash(ca.Statement))
			if ca.Response == "" {
				b.WriteString("  - response: none recorded; the objection stays open.\n")
			} else {
				fmt.Fprintf(&b, "  - response: %s\n", ca.Response)
			}
		}
	}
	return []byte(b.String())
}

// renderV6AgentDecisionMarkdown is the human first screen of
// decision-package.v6. It presents one answer, then scope, material
// assumptions and limitations, confidence, at most one optional action, and
// the operational authority last. Raw opinions, resolution internals, gate
// codes and the full fact set are confined to the audit-detail section.
func renderV6AgentDecisionMarkdown(p AgentDecisionPackage) []byte {
	var b strings.Builder
	t := p.Triage
	fmt.Fprintf(&b, "# Triage answer: %s\n\n", orDash(p.FindingID))
	fmt.Fprintf(&b, "Exploitability: **%s**\n", ExploitabilityLabel(t.Exploitability))
	fmt.Fprintf(&b, "Scope: %s\n", triageScopeLine(*t, p))
	if len(t.Assumptions) > 0 {
		var parts []string
		for _, assumption := range t.Assumptions {
			parts = append(parts, fmt.Sprintf("%s [%s]", assumption.Condition, assumption.Status))
		}
		fmt.Fprintf(&b, "Assumptions: %s\n", strings.Join(parts, "; "))
	}
	if len(t.Limitations) > 0 {
		fmt.Fprintf(&b, "Limitations: %s\n", strings.Join(t.Limitations, "; "))
	}
	if t.Exploitability == ExploitabilityInconclusive {
		fmt.Fprintf(&b, "Reason: %s\n", t.Reason)
	} else {
		fmt.Fprintf(&b, "Confidence: %s\n", t.Confidence)
	}

	if p.Recommendation != nil && p.Recommendation.RecommendationKind != "" {
		fmt.Fprintf(&b, "Recommended action: %s\n", p.Recommendation.Instruction)
	}

	b.WriteString("\n")
	switch {
	case p.Resolution.Authorized:
		fmt.Fprintf(&b, "Authority: %s — an operational action was authorized for this decision.\n", orDash(string(p.Resolution.Authority)))
	case p.Resolution.Authority == ResolutionAuthorityNone || p.Resolution.Authority == "":
		b.WriteString("Authority: No automated action authorized.\n")
	default:
		fmt.Fprintf(&b, "Authority: %s — no action was authorized.\n", orDash(string(p.Resolution.Authority)))
	}

	b.WriteString("\n## Audit detail\n\n")
	b.WriteString("<details><summary>Recorded evidence and operational diagnostics</summary>\n\n")
	fmt.Fprintf(&b, "- Basis: %s\n- Reason: %s\n- Confidence rationale: %s\n", t.Basis, t.Reason, t.ConfidenceReason)
	if len(t.EvidenceRefs) > 0 {
		fmt.Fprintf(&b, "- Evidence: %s\n", strings.Join(t.EvidenceRefs, ", "))
	}
	b.WriteString("### Resolution (operational, not the primary answer)\n\n")
	fmt.Fprintf(&b, "- Outcome: %s\n", orDash(string(p.Resolution.Outcome)))
	fmt.Fprintf(&b, "- Operational action: %s\n", orDash(string(p.Resolution.Action)))
	fmt.Fprintf(&b, "- Authority: %s; authorized for dispatch: %t\n", orDash(string(p.Resolution.Authority)), p.Resolution.Authorized)
	if len(p.Resolution.ReasonCodes) > 0 {
		fmt.Fprintf(&b, "- Reason codes: %s\n", strings.Join(p.Resolution.ReasonCodes, ", "))
	}
	if len(p.Resolution.DecisiveClaimIDs) > 0 {
		fmt.Fprintf(&b, "- Decisive claims: %s\n", strings.Join(p.Resolution.DecisiveClaimIDs, ", "))
	}
	b.WriteString("- The resolution outcome, action, gate codes and raw opinions are operational audit detail; they are not the exploitability answer.\n")

	b.WriteString("\n### Recorded scope\n\n")
	if p.Scope.SnapshotHash != "" {
		fmt.Fprintf(&b, "- Pinned snapshot: %s\n", p.Scope.SnapshotHash)
	}
	if len(p.Scope.RequestedIDs) > 0 {
		fmt.Fprintf(&b, "- Requested ids: %s\n", strings.Join(p.Scope.RequestedIDs, ", "))
	}
	for _, record := range p.Scope.Records {
		fmt.Fprintf(&b, "- Captured record `%s` (sha256 `%s`)\n", orDash(record.ID), orDash(record.SHA256))
	}
	if p.Triage.Scope.CoverageReason != "" {
		fmt.Fprintf(&b, "- Coverage: %s — %s\n", p.Triage.Scope.Coverage, p.Triage.Scope.CoverageReason)
	}
	for _, mismatch := range p.Triage.Scope.Mismatches {
		fmt.Fprintf(&b, "- Target mismatch: %s\n", mismatch)
	}

	if p.Resolution.Outcome == ResolutionOutcomeHumanRequired {
		b.Write(renderHumanRequiredPacketMarkdown(p))
	}

	if p.Resolution.Outcome == ResolutionOutcomeHumanRequired {
		b.Write(renderHumanRequiredPacketMarkdown(p))
	}
	if p.Judgment != nil {
		b.WriteString("\n### Investigator opinion (preserved, not rewritten)\n\n")
		fmt.Fprintf(&b, "- Verdict: %s\n", orDash(string(p.Judgment.Verdict)))
		if p.Judgment.Summary != "" {
			fmt.Fprintf(&b, "- Summary: %s\n", p.Judgment.Summary)
		}
		if p.Judgment.Mechanism != "" {
			fmt.Fprintf(&b, "- Mechanism: %s\n", p.Judgment.Mechanism)
		}
	}
	if p.ProposedAction != nil {
		b.WriteString("\n### Proposed action (human, preserved)\n\n")
		fmt.Fprintf(&b, "- Action: %s\n", orDash(string(p.ProposedAction.Kind)))
		fmt.Fprintf(&b, "- Instruction: %s\n", orDash(p.ProposedAction.Instruction))
		fmt.Fprintf(&b, "- Rationale: %s\n", orDash(p.ProposedAction.Rationale))
	}
	if p.Recommendation != nil {
		b.WriteString("\n### Recommendation diagnostics (no authority)\n\n")
		fmt.Fprintf(&b, "- Basis: %s\n", orDash(string(p.Recommendation.DecisionBasis)))
		fmt.Fprintf(&b, "- Triage answer hash: `%s`\n", orDash(p.Recommendation.TriageHash))
		if p.Recommendation.Dependency != nil {
			dep := p.Recommendation.Dependency
			fmt.Fprintf(&b, "- Dependency: `%s@%s`; result: %s; affected ranges: `%s`\n",
				orDash(dep.ModulePath), orDash(dep.ObservedVersion), orDash(string(dep.Result)),
				DependencyVersionRangeString(dep.AffectedRanges))
		}
		if len(p.Recommendation.ReachabilityFacts) > 0 {
			b.WriteString("\n### Typed reachability facts (measurements, not verdicts)\n\n")
			for _, fact := range p.Recommendation.ReachabilityFacts {
				fmt.Fprintf(&b, "- `%s` subject=`%s` provenance=%s coverage=%s qualified=%t release_bound=%t",
					fact.Kind, orDash(fact.Subject), orDash(string(fact.TargetProvenance)),
					orDash(string(fact.Coverage)), fact.Qualified, fact.ReleaseBound)
				if fact.Reason != "" {
					fmt.Fprintf(&b, " — %s", fact.Reason)
				}
				b.WriteString("\n")
			}
		}
	}

	if p.DeterministicAssessment != nil {
		d := p.DeterministicAssessment
		b.WriteString("\n### Deterministic diagnostic (no authority)\n\n")
		fmt.Fprintf(&b, "- Recommendation: %s\n", orDash(string(d.Recommendation)))
		fmt.Fprintf(&b, "- Arbitration: %s\n", orDash(d.Arbitration))
		fmt.Fprintf(&b, "- Profile: %s\n", orDash(d.RecommendedProfile.ID))
		for _, demotion := range d.Demotions {
			fmt.Fprintf(&b, "- Demotion: %s\n", demotion)
		}
	}
	b.WriteString("\n</details>\n")
	return []byte(b.String())
}

func triageScopeLine(t TriageAnswer, p AgentDecisionPackage) string {
	analyzed := triageTargetLine(t.Scope.Analyzed)
	if t.Basis == TriageBasisCallPathAbsent || t.Scope.Requested.Kind == TriageTargetDeployment && t.Scope.Analyzed.Kind == TriageTargetReleaseBuild {
		analyzed += "; static Go call graph"
	}
	advisory := strings.Join(p.Scope.RequestedIDs, ", ")
	if advisory != "" {
		analyzed += " for " + advisory
	}
	if t.Scope.Coverage != TriageCoverageCovered {
		return "Requested " + triageTargetLine(t.Scope.Requested) + ". Available evidence: " + analyzed +
			"; coverage " + string(t.Scope.Coverage) + "."
	}
	if p.Recommendation != nil && p.Recommendation.Dependency != nil {
		dep := p.Recommendation.Dependency
		if dep.ManifestPath != "" && dep.ObservedVersion != "" && dep.VersionBasis == DependencyBasisDeclaredRequirement {
			analyzed += "; " + dep.ManifestPath + " declares " + dep.ModulePath + " " + dep.ObservedVersion
		}
	}
	return analyzed + "; coverage " + string(t.Scope.Coverage) + "."
}

func triageTargetLine(t TriageTarget) string {
	switch t.Kind {
	case TriageTargetSourceSnapshot:
		if t.SnapshotHash == "" {
			return "pinned source snapshot (unidentified)"
		}
		return "pinned source snapshot " + t.SnapshotHash
	case TriageTargetDeployment:
		if t.DeploymentID != "" {
			return "deployment " + t.DeploymentID
		}
		return "deployment"
	case TriageTargetReleaseBuild:
		parts := []string{"pinned release build " + orDash(t.Entrypoint)}
		if t.Build != nil {
			parts = append(parts, buildTargetSummary(t.Build))
		}
		if t.RecipeBuildID != "" {
			parts = append(parts, "recipe "+t.RecipeBuildID)
		}
		return strings.Join(parts, ", ")
	}
	return "unidentified target"
}

// renderTriageDecisionMarkdown renders the primary exploitability decision
// before the recommendation action. It carries no authority; the separate
// FinalResolution remains the only dispatch surface.
func renderTriageDecisionMarkdown(r RecommendationArtifact) string {
	var b strings.Builder
	b.WriteString("\n## Triage decision (primary)\n\n")
	fmt.Fprintf(&b, "- Exploitability: **%s**\n", orDash(string(r.Exploitability)))
	fmt.Fprintf(&b, "- Decision action: **%s**\n", orDash(string(r.DecisionAction)))
	fmt.Fprintf(&b, "- Basis: %s\n", orDash(string(r.DecisionBasis)))
	fmt.Fprintf(&b, "- Confidence: %s\n", orDash(string(r.ExploitabilityConfidence)))
	fmt.Fprintf(&b, "- Scope: %s\n", orDash(r.ExploitabilityScope))
	if len(r.ExploitabilityEvidenceRefs) > 0 {
		fmt.Fprintf(&b, "- Evidence references: %s\n", strings.Join(r.ExploitabilityEvidenceRefs, ", "))
	}
	if raw := r.RawOpinions; raw != nil {
		fmt.Fprintf(&b, "- Raw opinions: investigator=%s (%s)", orDash(string(raw.InvestigatorVerdict)), orDash(string(raw.InvestigatorConfidence)))
		if raw.BlindVerdict != "" {
			fmt.Fprintf(&b, "; blind=%s (%s)", orDash(string(raw.BlindVerdict)), orDash(string(raw.BlindConfidence)))
		}
		if raw.ChallengeDecision != "" {
			fmt.Fprintf(&b, "; challenge=%s/%s (%s)", orDash(string(raw.ChallengeDecision)), orDash(string(raw.ChallengeVerdict)), orDash(string(raw.ChallengeConfidence)))
		}
		b.WriteString("\n")
	}
	if len(r.ExploitabilityLimitations) > 0 {
		b.WriteString("- Limitations:\n")
		for _, limitation := range r.ExploitabilityLimitations {
			fmt.Fprintf(&b, "  - %s\n", limitation)
		}
	}
	if len(r.ReachabilityFacts) > 0 {
		b.WriteString("- Reachability facts (typed measurements, not verdicts):\n")
		for _, fact := range r.ReachabilityFacts {
			fmt.Fprintf(&b, "  - `%s` subject=`%s` provenance=%s scope=%s coverage=%s qualified=%t",
				fact.Kind, orDash(fact.Subject), orDash(string(fact.TargetProvenance)),
				orDash(fact.ScanScope), orDash(string(fact.Coverage)), fact.Qualified)
			if fact.Reason != "" {
				fmt.Fprintf(&b, " — %s", fact.Reason)
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("\nThis triage decision is not an authority or a dispatch action. Raw model opinions are preserved above and are never rewritten by it.\n")
	return b.String()
}

// renderRecommendationMarkdown renders the primary triage decision and the
// non-dispatchable recommendation with its hypothetical alternatives. It
// never prints resolution authority or an outbox action.
func renderRecommendationMarkdown(r RecommendationArtifact) string {
	var b strings.Builder
	b.WriteString(renderTriageDecisionMarkdown(r))
	b.WriteString("\n## Recommendation (non-dispatchable)\n\n")
	b.WriteString("This is a verified recommendation for a human next step. It is not a verdict, authority, authorization or dispatch action; FinalResolution below is the only authority.\n\n")
	fmt.Fprintf(&b, "- Recommendation: **%s**\n", orDash(string(r.RecommendationKind)))
	fmt.Fprintf(&b, "- Instruction: %s\n", orDash(r.Instruction))
	fmt.Fprintf(&b, "- Rationale: %s\n", orDash(r.Rationale))
	fmt.Fprintf(&b, "- Investigator assessment hash: `%s`\n", orDash(r.InvestigatorAssessmentHash))
	fmt.Fprintf(&b, "- Verification report hash: `%s`\n", orDash(r.VerificationReportHash))
	fmt.Fprintf(&b, "- Pinned snapshot: `%s`\n", orDash(r.SnapshotHash))
	if len(r.DecisiveEvidenceRefs) > 0 {
		fmt.Fprintf(&b, "- Decisive evidence references: %s\n", strings.Join(r.DecisiveEvidenceRefs, ", "))
	}
	if dep := r.Dependency; dep != nil {
		b.WriteString("\n### Pinned dependency fact\n\n")
		fmt.Fprintf(&b, "- Advisory: `%s` (digest `%s`), entry `%s`\n", orDash(dep.AdvisoryID), orDash(dep.AdvisoryDigest), orDash(dep.AffectedEntry))
		fmt.Fprintf(&b, "- Module: `%s`; observed version: `%s`; version basis: **%s**\n", orDash(dep.ModulePath), orDash(dep.ObservedVersion), orDash(string(dep.VersionBasis)))
		fmt.Fprintf(&b, "- Affected ranges: `%s`; result: **%s**\n", DependencyVersionRangeString(dep.AffectedRanges), orDash(string(dep.Result)))
		if dep.ManifestPath != "" {
			fmt.Fprintf(&b, "- Manifest: `%s` (digest `%s`, span `%s`)\n", dep.ManifestPath, orDash(dep.ManifestDigest), orDash(dep.ManifestSpan))
		}
		if dep.BuildHash != "" {
			fmt.Fprintf(&b, "- Build evidence hash: `%s`\n", dep.BuildHash)
		}
		if dep.Result == DependencyRangeInRange && dep.VersionBasis == DependencyBasisDeclaredRequirement {
			b.WriteString("- A declared requirement is not proof of the shipped binary; this fact supports the source recommendation, not an instance verdict.\n")
		}
	}
	if len(r.ReassessmentTriggers) > 0 {
		b.WriteString("\n- Reassessment triggers:\n")
		for _, trigger := range r.ReassessmentTriggers {
			fmt.Fprintf(&b, "  - %s\n", trigger)
		}
	}
	if len(r.ConditionalAlternatives) > 0 {
		b.WriteString("\n### Conditional alternatives (hypothetical until observed)\n\n")
		for _, alt := range r.ConditionalAlternatives {
			fmt.Fprintf(&b, "- **%s** — `%s`\n", alt.Predicate, alt.ID)
			fmt.Fprintf(&b, "  - hypothetical: %t; proposed action: **%s**\n", alt.Hypothetical, orDash(string(alt.ActionKind)))
			fmt.Fprintf(&b, "  - instruction: %s\n", orDash(alt.Instruction))
			fmt.Fprintf(&b, "  - rationale: %s\n", orDash(alt.Rationale))
			if len(alt.EvidenceRefs) > 0 {
				fmt.Fprintf(&b, "  - evidence refs: %s\n", strings.Join(alt.EvidenceRefs, ", "))
			}
		}
		b.WriteString("\nThese alternatives are presentation only. They are neither observed instance facts nor a grant of dispatch authority; an accepted alternative remains a human decision.\n")
	}
	return b.String()
}

// renderHumanRequiredPacketMarkdown renders the self-contained handoff for a
// HUMAN_REQUIRED decision-package.v5. It exposes the decisive uncertainty or
// conflict, the exact references that decision rests on, the alternatives
// already prepared in code and one bounded question. It never asks a person
// to repeat the investigation and never presents an answer or acceptance as
// machine proof, verdict or authority.
func renderHumanRequiredPacketMarkdown(p AgentDecisionPackage) []byte {
	var b strings.Builder
	r := p.Resolution
	b.WriteString("\n## Human review packet (prepared material, not a machine result)\n\n")
	b.WriteString("This outcome withholds automatic authority. A person is asked only to review the material below and record a bounded answer or Accept/Reject. Do not repeat the investigation, read additional sources, run tools, or perform a technical follow-up as part of answering. No answer creates a machine proof, a verdict, an automatic authority or an executable action, and no recorded human decision rewrites this package.\n\n")

	b.WriteString("### Decisive uncertainty or conflict\n\n")
	if len(r.ReasonCodes) == 0 {
		b.WriteString("- No reason code was recorded; the terminal resolution itself is the only recorded uncertainty signal.\n")
	}
	for _, code := range r.ReasonCodes {
		fmt.Fprintf(&b, "- `%s` — %s\n", code, humanReasonExplanation(code))
	}
	if r.Action == ResolutionActionObtainEvidence {
		b.WriteString("- The resolution requests evidence operationally, but this packet assigns no investigation. Answer from the prepared material; do not start a new evidence search.\n")
	}
	if len(r.ResidualRisks) > 0 {
		b.WriteString("\n**Recorded residual risks or unresolved statements**\n\n")
		for _, risk := range r.ResidualRisks {
			fmt.Fprintf(&b, "- %s\n", risk)
		}
	}
	if len(p.Unknowns) > 0 {
		b.WriteString("\n**Recorded unknowns**\n\n")
		for _, unknown := range p.Unknowns {
			if unknown.ID != "" {
				fmt.Fprintf(&b, "- `%s` — %s\n", unknown.ID, orDash(unknown.Description))
			} else {
				fmt.Fprintf(&b, "- %s\n", orDash(unknown.Description))
			}
			if unknown.Reason != "" {
				fmt.Fprintf(&b, "  - reason: %s\n", unknown.Reason)
			}
		}
	}
	unresolved := 0
	for _, pr := range p.Premises {
		switch pr.Basis {
		case PremiseUnresolved, PremiseConflicting, PremiseAssumed:
			unresolved++
			fmt.Fprintf(&b, "\n- Decisive premise `%s` [%s] — %s\n", orDash(pr.ClaimID), orDash(string(pr.Basis)), orDash(pr.Statement))
			for _, reason := range pr.Reasons {
				fmt.Fprintf(&b, "  - %s\n", reason)
			}
		}
	}
	if unresolved == 0 && len(p.Unknowns) == 0 && len(r.ResidualRisks) == 0 {
		b.WriteString("- No separate premise, unknown or residual-risk record was attached; the reason codes above are the complete recorded disagreement.\n")
	}
	counter := 0
	for _, ca := range p.Counterarguments {
		if ca.Response != "" {
			continue
		}
		counter++
		fmt.Fprintf(&b, "\n- Unresolved counterargument `%s` — %s\n", orDash(ca.ID), orDash(ca.Statement))
	}
	if counter > 0 {
		b.WriteString("\nThe counterarguments above have no recorded response. They are handed to the reviewer as the concrete conflict to judge, not as an assignment to investigate further.\n")
	}

	b.WriteString("\n### Exact references\n\n")
	fmt.Fprintf(&b, "- Decision package hash: `%s`\n", CanonicalAgentDecisionPackageHash(p))
	fmt.Fprintf(&b, "- Investigator assessment hash: `%s`\n", orDash(r.InvestigatorAssessmentHash))
	fmt.Fprintf(&b, "- Sealed blind assessment hash: `%s`\n", orDash(r.BlindAssessmentHash))
	fmt.Fprintf(&b, "- Adversarial review hash: `%s`\n", orDash(r.AdversarialReviewHash))
	fmt.Fprintf(&b, "- Verification report hash: `%s`\n", orDash(r.VerificationReportHash))
	if p.Scope.SnapshotHash != "" {
		fmt.Fprintf(&b, "- Pinned snapshot: `%s`\n", p.Scope.SnapshotHash)
	}
	for _, record := range p.Scope.Records {
		fmt.Fprintf(&b, "- Captured record `%s` (sha256 `%s`)\n", orDash(record.ID), orDash(record.SHA256))
	}
	if len(p.Scope.OpenBoundaries) > 0 {
		fmt.Fprintf(&b, "- Open boundaries: %s\n", strings.Join(p.Scope.OpenBoundaries, "; "))
	}
	if len(r.DecisiveClaimIDs) > 0 {
		fmt.Fprintf(&b, "- Decisive claims: %s\n", strings.Join(r.DecisiveClaimIDs, ", "))
	}
	for _, pr := range p.Premises {
		fmt.Fprintf(&b, "- Premise `%s` [%s] — subject: %s; scope: %s\n", orDash(pr.ClaimID), orDash(string(pr.Basis)), orDash(pr.Subject), orDash(pr.Scope))
		if len(pr.SourceRefs) > 0 {
			fmt.Fprintf(&b, "  - exact sources: %s\n", strings.Join(pr.SourceRefs, ", "))
		}
		if len(pr.SourceDigests) > 0 {
			fmt.Fprintf(&b, "  - source digests: %s\n", strings.Join(pr.SourceDigests, ", "))
		}
	}

	b.WriteString("\n### Prepared alternatives\n\n")
	plan := p.HumanReviewPlan
	if plan == nil {
		b.WriteString("No prepared branch plan is attached. The preserved alternatives are:\n\n")
		if p.ProposedAction != nil {
			fmt.Fprintf(&b, "- **%s** — %s\n", orDash(string(p.ProposedAction.Kind)), orDash(p.ProposedAction.Instruction))
			fmt.Fprintf(&b, "  - rationale: %s\n", orDash(p.ProposedAction.Rationale))
		} else {
			b.WriteString("- The preserved proposed action is not recorded.\n")
		}
		b.WriteString("- **KEEP_OPEN** — the conservative alternative: keep the finding open without a reduction.\n")
		fmt.Fprintf(&b, "- The recorded review projection is `%s` and stays KEEP_OPEN; it cannot be mistaken for a prepared reduction.\n", HumanPackageOnlyBranchID)
	} else {
		questions := requiredHumanQuestions(*plan)
		if len(questions) > 0 {
			b.WriteString("**Focused question:** which declared environment applies to the analyzed deployment? Answer every required dimension below (at most two) with one listed value. Selecting answers only selects a branch that is already prepared; it does not create a fact, a proof or authority.\n\n")
			for _, v := range questions {
				fmt.Fprintf(&b, "- **%s:** %s\n", v.ID, orDash(v.Question))
				fmt.Fprintf(&b, "  - allowed answers: %s\n", strings.Join(v.AllowedValues, ", "))
				if questionAllowsUnknown(v) {
					b.WriteString("  - `unknown` is an allowed answer: it records that the reviewer does not know, and the prepared branch keeps the finding open. It is not a request for more investigation.\n")
				}
				if len(v.DerivedFrom) > 0 {
					fmt.Fprintf(&b, "  - derived from: %s\n", strings.Join(v.DerivedFrom, ", "))
				}
			}
		} else {
			b.WriteString("**Focused question:** do you Accept or Reject the prepared alternative below? No environment question is requested.\n\n")
		}
		if plan.Readiness == string(HumanBranchNotDecisionReady) {
			b.WriteString("Human review readiness is NOT_DECISION_READY. No prepared reduction is available; the conservative action stays KEEP_OPEN. Do not investigate to repair this packet — record Accept, Reject or a conservative keep-open decision from the material shown.\n\n")
		}
		for _, branch := range plan.Branches {
			fmt.Fprintf(&b, "- **%s** (%s) — assignments `%s`\n", branch.ID, branch.Status, assignmentKey(branch.Assignments))
			fmt.Fprintf(&b, "  - prepared action: **%s** — %s\n", branch.Action.Kind, orDash(branch.Action.Instruction))
			fmt.Fprintf(&b, "  - rationale: %s\n", orDash(branch.Action.Rationale))
			fmt.Fprintf(&b, "  - support: %s (human-assumed branch conditions are not machine proof)\n", orDash(string(branch.Support.Level)))
			for _, limitation := range branch.Limitations {
				fmt.Fprintf(&b, "  - limitation: %s\n", limitation)
			}
			if len(branch.Action.ReconsiderWhen) > 0 {
				fmt.Fprintf(&b, "  - reconsider when: %s\n", strings.Join(branch.Action.ReconsiderWhen, "; "))
			}
		}
		if plan.Readiness != string(HumanBranchNotDecisionReady) && len(plan.MandatoryPremiseIDs) > MaxMandatoryPremises {
			b.WriteString("\nThe human first-screen premise bound was exceeded. That bound applies to this card only, never to the automatic investigation's premise graph; no decisive fact was removed.\n")
		}
	}

	b.WriteString("\n### Record the human answer (offline)\n\n")
	b.WriteString("Recorded answers and Accept/Reject are append-only human artifacts. They are measured as review work, never as machine proof or automatic authority.\n\n")
	b.WriteString("1. Start the review session (prints the session id used below):\n\n    izyan triage --record-decision <run-directory> --actor <identity> --review-start\n\n")
	if plan != nil {
		questions := requiredHumanQuestions(*plan)
		if len(questions) > 0 {
			b.WriteString("2. Record the prepared environment answers (at most two distinct variables):\n\n")
			for _, v := range questions {
				fmt.Fprintf(&b, "    izyan triage --record-decision <run-directory> --actor <identity> --answer %s=<%s>\n", v.ID, strings.Join(v.AllowedValues, "|"))
			}
			b.WriteString("\n3. Copy the printed Accept/Reject command containing `--projection-hash`; it binds the decision to the selected prepared branch and rejects a changed selection:\n\n")
			b.WriteString("    izyan triage --record-decision <run-directory> --actor <identity> --decision accept --projection-hash <printed-hash>\n")
			b.WriteString("    izyan triage --record-decision <run-directory> --actor <identity> --decision reject --projection-hash <printed-hash>\n\n")
			b.WriteString("4. Finish the measured review session:\n\n    izyan triage --record-decision <run-directory> --actor <identity> --review-finish --review-session <printed-session-id>\n\n")
			b.WriteString("Accepted or rejected answers select only the matching prepared branch. A human environment assertion never substantiates or proves the action, and a human decision never creates a machine verdict.\n")
		} else {
			b.WriteString("2. Accept or reject the prepared alternative:\n\n    izyan triage --record-decision <run-directory> --actor <identity> --decision accept\n    izyan triage --record-decision <run-directory> --actor <identity> --decision reject\n\n")
			b.WriteString("3. Finish the measured review session:\n\n    izyan triage --record-decision <run-directory> --actor <identity> --review-finish --review-session <printed-session-id>\n\n")
			b.WriteString("Accepting is a human decision only. It never becomes a machine verdict, an admitted proof, an automatic reduction, VEX authority or an executable action.\n")
		}
	} else {
		b.WriteString("2. Accept or reject the prepared alternative:\n\n    izyan triage --record-decision <run-directory> --actor <identity> --decision accept\n    izyan triage --record-decision <run-directory> --actor <identity> --decision reject\n\n")
		b.WriteString("3. Finish the measured review session:\n\n    izyan triage --record-decision <run-directory> --actor <identity> --review-finish --review-session <printed-session-id>\n\n")
		b.WriteString("Accepting is a human decision only. It never becomes a machine verdict, an admitted proof, an automatic reduction, VEX authority or an executable action.\n")
	}
	return []byte(b.String())
}

// humanReasonExplanation describes a recorded resolution reason code for a
// person. It never upgrades a diagnostic code into a verdict; an unknown code
// is echoed verbatim rather than guessed.
func humanReasonExplanation(code string) string {
	switch code {
	case ReasonHumanReviewRequired:
		return "the automatic gate withheld authority and produced this human handoff"
	case ReasonInvestigatorInconclusive:
		return "the investigator did not reach a definite conclusion"
	case ReasonInvestigatorConfidence:
		return "the investigator's confidence was below the automatic threshold"
	case ReasonBlindDisagreement:
		return "the sealed blind reviewer reached a different material conclusion"
	case ReasonBlindConfidence:
		return "the sealed blind reviewer's confidence was below the automatic threshold"
	case ReasonMaterialUncertainty:
		return "a material uncertainty, unresolved remainder or open reviewer finding was recorded"
	case ReasonUnresolvedPremise:
		return "a decisive premise remained materially unresolved"
	case ReasonNegativeArgumentMissing:
		return "a negative conclusion lacked the required structured negative argument"
	case ReasonReviewerNotAccept:
		return "the adversarial reviewer did not ACCEPT the frozen conclusion"
	case ReasonReviewerConfidence:
		return "the adversarial reviewer's confidence was below the automatic threshold"
	case ReasonReviewerVerdictMismatch:
		return "the adversarial reviewer's verdict disagreed with the frozen investigator conclusion"
	case ReasonDisconfirmationMissing:
		return "the mandatory evidence-bound disconfirmation attempt was missing"
	case ReasonConcreteContradiction:
		return "a concrete contradiction remained after verification"
	case ReasonResidualCounterexample:
		return "a disconfirmation attempt found a counterexample or remained inconclusive"
	case ReasonVerifiedMandatoryFalsifier:
		return "a checker-minted mandatory falsifier proved the affected function unreachable"
	case ReasonProofOverridesDisagreement:
		return "the verified falsifier replaced blind/reviewer disagreement; the recorded model opinions remain visible"
	case ReasonUnresolvedCounterargument:
		return "a declared counterargument has no recorded response"
	case ReasonDecisiveEvidenceInvalid:
		return "a decisive evidence assertion was invalid"
	case ReasonTechnicalFailure:
		return "a technical failure terminated the automatic path"
	case ReasonInputUnavailable:
		return "exact required input was unavailable"
	default:
		return "recorded resolution reason (no additional interpretation was recorded)"
	}
}

// renderV7AgentDecisionMarkdown is the human first screen of
// decision-package.v7. ANSWERED prints the binary exploitability; every other
// state prints Assessment: STATUS and never an implied YES/NO. Scope,
// evidence class, assumptions, limitations, the exact missing measurement
// and the operational authority follow as separate fields.
func renderV7AgentDecisionMarkdown(p AgentDecisionPackage) []byte {
	var b strings.Builder
	t := p.Triage
	fmt.Fprintf(&b, "# Triage answer: %s\n\n", orDash(p.FindingID))
	if t.Status == TriageStatusAnswered {
		fmt.Fprintf(&b, "Exploitability: **%s**\n", ExploitabilityLabel(t.Exploitability))
	} else {
		fmt.Fprintf(&b, "Assessment: **%s**\n", t.Status)
	}
	if t.Status == TriageStatusAnswered {
		fmt.Fprintf(&b, "Evidence class: %s\n", t.EvidenceClass)
	}
	fmt.Fprintf(&b, "Scope: %s\n", triageScopeLineV7(*t, p))
	if len(t.Assumptions) > 0 {
		var parts []string
		for _, assumption := range t.Assumptions {
			parts = append(parts, fmt.Sprintf("%s [%s]", assumption.Condition, assumption.Status))
		}
		fmt.Fprintf(&b, "Assumptions: %s\n", strings.Join(parts, "; "))
	}
	if len(t.Limitations) > 0 {
		fmt.Fprintf(&b, "Limitations: %s\n", strings.Join(t.Limitations, "; "))
	}
	if t.Status == TriageStatusAnswered {
		fmt.Fprintf(&b, "Confidence: %s\n", t.Confidence)
		fmt.Fprintf(&b, "Reason: %s\n", t.Reason)
	} else {
		fmt.Fprintf(&b, "Reason: %s\n", t.Reason)
		if len(t.MissingMeasurements) > 0 {
			fmt.Fprintf(&b, "Missing measurement: %s\n", strings.Join(t.MissingMeasurements, "; "))
		}
		if t.StopReason != "" {
			fmt.Fprintf(&b, "Stop reason: %s\n", t.StopReason)
		}
	}
	if p.Acquisition != nil && len(p.Acquisition.Passes) > 0 {
		fmt.Fprintf(&b, "Bounded acquisition: %d pass(es), %d executed call(s), %d byte(s), stop %s\n",
			len(p.Acquisition.Passes), p.Acquisition.Calls, p.Acquisition.SourceBytes, orDash(p.Acquisition.StopReason))
	}

	if p.Recommendation != nil && p.Recommendation.RecommendationKind != "" {
		fmt.Fprintf(&b, "Recommended action: %s\n", p.Recommendation.Instruction)
	}

	b.WriteString("\n")
	switch {
	case p.Resolution.Authorized:
		fmt.Fprintf(&b, "Authority: %s — an operational action was authorized for this decision.\n", orDash(string(p.Resolution.Authority)))
	case p.Resolution.Authority == ResolutionAuthorityNone || p.Resolution.Authority == "":
		b.WriteString("Authority: No automated action authorized.\n")
	default:
		fmt.Fprintf(&b, "Authority: %s — no action was authorized.\n", orDash(string(p.Resolution.Authority)))
	}

	b.WriteString("\n## Audit detail\n\n")
	b.WriteString("<details><summary>Recorded evidence and operational diagnostics</summary>\n\n")
	fmt.Fprintf(&b, "- Status: %s\n- Basis: %s\n- Reason: %s\n- Confidence rationale: %s\n",
		t.Status, t.Basis, t.Reason, t.ConfidenceReason)
	if p.TechnicalAssessment.BudgetResult != "" {
		fmt.Fprintf(&b, "- Budget result: %s\n", p.TechnicalAssessment.BudgetResult)
	}
	if len(t.EvidenceRefs) > 0 {
		fmt.Fprintf(&b, "- Evidence: %s\n", strings.Join(t.EvidenceRefs, ", "))
	}
	b.WriteString("### Resolution (operational, not the primary answer)\n\n")
	fmt.Fprintf(&b, "- Outcome: %s\n", orDash(string(p.Resolution.Outcome)))
	fmt.Fprintf(&b, "- Operational action: %s\n", orDash(string(p.Resolution.Action)))
	fmt.Fprintf(&b, "- Authority: %s; authorized for dispatch: %t\n", orDash(string(p.Resolution.Authority)), p.Resolution.Authorized)
	if len(p.Resolution.ReasonCodes) > 0 {
		fmt.Fprintf(&b, "- Reason codes: %s\n", strings.Join(p.Resolution.ReasonCodes, ", "))
	}
	if p.Acquisition != nil {
		b.WriteString("\n### Evidence acquisition\n\n")
		for _, pass := range p.Acquisition.Passes {
			fmt.Fprintf(&b, "- Pass %d: %d call(s)\n", pass.Number, len(pass.Calls))
			for _, call := range pass.Calls {
				status := call.Status
				if call.Duplicate {
					status = "duplicate-skipped"
				}
				if call.Refused != "" && !call.Duplicate {
					status = "refused: " + call.Refused
				}
				fmt.Fprintf(&b, "  - %s %s — %s\n", call.Tool, string(call.Arguments), orDash(status))
			}
		}
		for _, finding := range p.Acquisition.Findings {
			fmt.Fprintf(&b, "- Measurement %s `%s` qualified=%t — %s\n", finding.Kind, orDash(finding.Subject), finding.Qualified, finding.Detail)
		}
	}
	if p.Resolution.Outcome == ResolutionOutcomeHumanRequired {
		b.Write(renderHumanRequiredPacketMarkdown(p))
	}
	if p.Judgment != nil {
		b.WriteString("\n### Investigator opinion (preserved, not rewritten)\n\n")
		fmt.Fprintf(&b, "- Verdict: %s\n", orDash(string(p.Judgment.Verdict)))
		if p.Judgment.Summary != "" {
			fmt.Fprintf(&b, "- Summary: %s\n", p.Judgment.Summary)
		}
	}
	if p.ProposedAction != nil {
		b.WriteString("\n### Proposed action (human, preserved)\n\n")
		fmt.Fprintf(&b, "- Action: %s\n", orDash(string(p.ProposedAction.Kind)))
		fmt.Fprintf(&b, "- Instruction: %s\n", orDash(p.ProposedAction.Instruction))
		fmt.Fprintf(&b, "- Rationale: %s\n", orDash(p.ProposedAction.Rationale))
	}
	if p.Recommendation != nil {
		b.WriteString("\n### Recommendation diagnostics (no authority)\n\n")
		fmt.Fprintf(&b, "- Basis: %s\n", orDash(string(p.Recommendation.DecisionBasis)))
		fmt.Fprintf(&b, "- Triage answer hash: `%s`\n", orDash(p.Recommendation.TriageHash))
	}
	b.WriteString("\n</details>\n")
	return []byte(b.String())
}

func triageScopeLineV7(t TriageAnswer, p AgentDecisionPackage) string {
	analyzed := triageTargetLine(t.Scope.Analyzed)
	advisory := strings.Join(p.Scope.RequestedIDs, ", ")
	if advisory != "" {
		analyzed += " for " + advisory
	}
	if t.Scope.Coverage != TriageCoverageCovered {
		return "Requested " + triageTargetLine(t.Scope.Requested) + ". Available evidence: " + analyzed +
			"; coverage " + string(t.Scope.Coverage) + "."
	}
	if p.Recommendation != nil && p.Recommendation.Dependency != nil {
		dep := p.Recommendation.Dependency
		if dep.ManifestPath != "" && dep.ObservedVersion != "" && dep.VersionBasis == DependencyBasisDeclaredRequirement {
			analyzed += "; " + dep.ManifestPath + " declares " + dep.ModulePath + " " + dep.ObservedVersion
		}
	}
	return analyzed + "; coverage " + string(t.Scope.Coverage) + "."
}
