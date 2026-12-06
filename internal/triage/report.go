package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	decisionJSONName = "decision.json"
	decisionMDName   = "decision.md"
	vexJSONName      = "vex.json"
	transcriptName   = "transcript.jsonl"
)

// isTriageTranscript identifies only the transcript artifacts owned by triage.
func isTriageTranscript(name string) bool {
	return name == transcriptName || (strings.HasPrefix(name, "transcript-fallback-") && strings.HasSuffix(name, ".jsonl"))
}

// clearTriageArtifacts invalidates the previous run before publishing any new
// observations. A case output directory belongs to one run at a time.
func clearTriageArtifacts(dir string) error {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("triage: read previous artifacts: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		switch name {
		case decisionJSONName, decisionMDName, vexJSONName, "diagnostic.md", "diagnostic-review.json":
		default:
			if !isTriageTranscript(name) {
				continue
			}
		}
		if entry.IsDir() {
			return fmt.Errorf("triage: artifact path %s is a directory", name)
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("triage: remove previous artifact %s: %w", name, err)
		}
	}
	return nil
}

// WriteReport writes decision.json, decision.md and vex.json into dir.
func WriteReport(dir string, d *Decision) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("triage: report directory is empty")
	}
	if d == nil {
		return fmt.Errorf("triage: decision is nil")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("triage: create report directory: %w", err)
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("triage: encode %s: %w", decisionJSONName, err)
	}
	if err := os.WriteFile(filepath.Join(dir, decisionJSONName), append(raw, '\n'), 0o644); err != nil {
		return fmt.Errorf("triage: write %s: %w", decisionJSONName, err)
	}
	if err := os.WriteFile(filepath.Join(dir, decisionMDName), []byte(decisionMarkdown(d)), 0o644); err != nil {
		return fmt.Errorf("triage: write %s: %w", decisionMDName, err)
	}
	vex, err := json.MarshalIndent(vexDocumentFor(d), "", "  ")
	if err != nil {
		return fmt.Errorf("triage: encode %s: %w", vexJSONName, err)
	}
	if err := os.WriteFile(filepath.Join(dir, vexJSONName), append(vex, '\n'), 0o644); err != nil {
		return fmt.Errorf("triage: write %s: %w", vexJSONName, err)
	}
	return nil
}

// WriteTranscript writes the chat turns of one session as JSON lines next to
// the decision, so a reader can see what the model was shown and what it
// replied. The first line is the user prompt; system text is not stored.
func WriteTranscript(dir string, messages []Message) error {
	return writeTranscriptFile(dir, transcriptName, messages)
}

// WriteFallbackTranscript writes one second investigator's turns next to the
// decision. The name carries the investigator's list position and model, so
// parallel investigators never overwrite each other.
func WriteFallbackTranscript(dir string, index int, model string, messages []Message) error {
	return writeTranscriptFile(dir, fallbackTranscriptFileName(index, model), messages)
}

// fallbackTranscriptFileName names one investigator's transcript. Path
// separators and spaces in the model name become underscores, so a model
// identifier never escapes the report directory.
func fallbackTranscriptFileName(index int, model string) string {
	name := strings.TrimSpace(model)
	name = strings.NewReplacer("/", "_", `\`, "_", " ", "_").Replace(name)
	if name == "" {
		name = "unknown"
	}
	return fmt.Sprintf("transcript-fallback-%d-%s.jsonl", index, name)
}

func writeTranscriptFile(dir, name string, messages []Message) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("triage: report directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("triage: create report directory: %w", err)
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, m := range messages {
		if err := enc.Encode(m); err != nil {
			return fmt.Errorf("triage: encode %s: %w", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("triage: write %s: %w", name, err)
	}
	return nil
}

// actionFor renders the one-line human action for a decision.
func actionFor(d *Decision) string {
	switch d.Verdict {
	case VerdictExploitable:
		return "Patch: update the affected module to a fixed version and re-check the call site."
	case VerdictNotAffected:
		return fmt.Sprintf("Close the ticket: %s is verified by the cited measurements.", d.Category)
	default:
		var reasons []string
		for _, r := range d.Policy.Reasons {
			if r = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(r), ".")); r != "" {
				reasons = append(reasons, r)
			}
		}
		if len(reasons) == 0 && strings.TrimSpace(d.Error) != "" {
			reasons = append(reasons, strings.TrimSpace(strings.TrimSuffix(d.Error, ".")))
		}
		if len(reasons) == 0 {
			return "Needs human review: no policy reasons recorded."
		}
		return "Needs human review: " + strings.Join(reasons, "; ") + "."
	}
}

func decisionMarkdown(d *Decision) string {
	var b strings.Builder
	cve := nonEmpty(d.Case.CVE, "unknown")
	verdict := d.Verdict
	if verdict == "" {
		verdict = VerdictUnknown
	}
	category := d.Category
	if category == "" {
		category = CategoryUncertain
	}
	fmt.Fprintf(&b, "# %s — %s (%s)\n\n", cve, verdict, category)
	if summary := strings.TrimSpace(d.Summary); summary != "" {
		b.WriteString(summary)
		b.WriteString("\n\n")
	}
	if d.Case.RepoPath != "" {
		fmt.Fprintf(&b, "Case: `%s`", d.Case.RepoPath)
		if d.Case.Commit != "" {
			fmt.Fprintf(&b, " at `%s`", d.Case.Commit)
		}
		b.WriteString("\n\n")
	}
	if d.Error != "" {
		fmt.Fprintf(&b, "**Error:** %s\n\n", markdownInline(d.Error))
	}
	if d.Warning != "" {
		fmt.Fprintf(&b, "**Warning:** %s\n\n", markdownInline(d.Warning))
	}
	fmt.Fprintf(&b, "**Action:** %s\n\n", actionFor(d))
	if len(d.Policy.Basis) > 0 {
		fmt.Fprintf(&b, "Basis: %s\n\n", strings.Join(d.Policy.Basis, ", "))
	}

	b.WriteString("## Evidence\n\n")
	b.WriteString("| # | claim | check | scope | status | reason |\n")
	b.WriteString("|---|-------|-------|-------|--------|--------|\n")
	if len(d.Claims) == 0 {
		b.WriteString("| _none_ | | | | | |\n")
	}
	for i, c := range d.Claims {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			id = fmt.Sprintf("c%d", i+1)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			markdownCell(id), markdownCell(c.Statement), markdownCell(string(c.Check)),
			markdownCell(string(c.Scope)), markdownCell(string(c.Status)), markdownCell(c.Reason))
	}

	b.WriteString("\n## Open questions\n\n")
	if len(d.OpenQuestions) == 0 {
		b.WriteString("_None._\n")
	} else {
		for _, q := range d.OpenQuestions {
			if q = strings.TrimSpace(q); q != "" {
				fmt.Fprintf(&b, "- %s\n", markdownInline(q))
			}
		}
	}

	if len(d.Fallbacks) > 0 {
		b.WriteString("\n## Second investigators\n\n")
		b.WriteString("| model | category | accepted | reasons / error |\n")
		b.WriteString("|---|---|---|---|\n")
		for _, fb := range d.Fallbacks {
			var detail []string
			for _, r := range fb.Reasons {
				if r = strings.TrimSpace(r); r != "" {
					detail = append(detail, r)
				}
			}
			if fb.Error != "" {
				detail = append(detail, fb.Error)
			}
			if len(detail) == 0 {
				detail = append(detail, "_none_")
			}
			fmt.Fprintf(&b, "| %s | %s | %t | %s |\n",
				markdownCell(nonEmpty(fb.Model.Requested, "(unknown)")),
				markdownCell(nonEmpty(string(fb.Category), "(none)")),
				fb.Accepted,
				markdownCell(strings.Join(detail, "; ")))
		}
		// A conflict publishes nothing, so the primary's evidence table does
		// not carry either proof. Each accepted investigator gets its own
		// evidence table so the reader can find both.
		if fallbackConflict(d.Fallbacks) {
			for i, fb := range d.Fallbacks {
				if !fb.Accepted {
					continue
				}
				fmt.Fprintf(&b, "\n### Second investigator %d: %s (%s, %s)\n\n", i,
					markdownCell(nonEmpty(fb.Model.Requested, "(unknown)")),
					markdownCell(nonEmpty(string(fb.Category), "(none)")),
					markdownCell(nonEmpty(string(fb.Verdict), "(none)")))
				writeFallbackEvidence(&b, fb.Claims)
			}
		}
	}

	b.WriteString("\n## Measurement\n\n")
	fmt.Fprintf(&b, "- model: requested=%s returned=%s\n",
		nonEmpty(d.Model.Requested, "(unknown)"), nonEmpty(d.Model.Returned, "(unknown)"))
	fmt.Fprintf(&b, "- llm calls: %d\n", d.Usage.LLMCalls)
	fmt.Fprintf(&b, "- tool calls: %d\n", d.Usage.ToolCalls)
	fmt.Fprintf(&b, "- tokens: prompt=%d completion=%d total=%d\n",
		d.Usage.PromptTokens, d.Usage.CompletionTokens, d.Usage.TotalTokens)
	fmt.Fprintf(&b, "- elapsed: %d ms (scan %d, model %d, second investigators %d)\n",
		d.ElapsedMS, d.Timing.ScanMS, d.Timing.ModelMS, d.Timing.FallbackMS)
	fmt.Fprintf(&b, "- slowest model call: %d ms\n", d.Usage.SlowestCallMS)
	if verified, ok := measurementGateVerified(d); ok {
		fmt.Fprintf(&b, "- gate_verified: %t\n", verified)
	}
	if quotes, ok := measurementControlOnPath(d); ok {
		fmt.Fprintf(&b, "- control_on_path: %s\n", strings.Join(quotes, ", "))
	}
	return b.String()
}

// writeFallbackEvidence renders one investigator's verified claims after a
// conflicting second-investigator table. The citation column keeps the
// observation ids that the published Evidence table does not show.
func writeFallbackEvidence(b *strings.Builder, claims []Claim) {
	b.WriteString("| # | claim | check | scope | status | citations | reason |\n")
	b.WriteString("|---|-------|-------|-------|--------|-----------|--------|\n")
	if len(claims) == 0 {
		b.WriteString("| _none_ | | | | | | |\n")
		return
	}
	for i, c := range claims {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			id = fmt.Sprintf("c%d", i+1)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n",
			markdownCell(id), markdownCell(c.Statement), markdownCell(string(c.Check)),
			markdownCell(string(c.Scope)), markdownCell(string(c.Status)),
			markdownCell(strings.Join(c.Observations, ", ")), markdownCell(c.Reason))
	}
}

// measurementGateVerified reports the runtime gate annotation when the verdict
// rests on a verified quote in a requires_* answer. The policy never reads the
// annotation; this is for the human reader.
func measurementGateVerified(d *Decision) (bool, bool) {
	if d == nil || !d.Policy.Accepted || !requiresGate(d.Category) {
		return false, false
	}
	found := false
	for _, c := range d.Claims {
		if c.Status != StatusVerified || c.Check != CheckQuote || !quoteSubjectOK(c.Subject) {
			continue
		}
		found = true
		if c.GateVerified {
			return true, true
		}
	}
	return false, found
}

// measurementControlOnPath lists the verified control quotes of an accepted
// control-category answer with their runtime path annotation. The policy never
// reads the annotation; the report shows it so a reader can tell "the quoted
// code is on the reaching path" from "the investigator judges that it blocks
// this vulnerability".
func measurementControlOnPath(d *Decision) ([]string, bool) {
	if d == nil || !d.Policy.Accepted || !annotatesControlQuote(d.Category) {
		return nil, false
	}
	var out []string
	for i, c := range d.Claims {
		if c.Status != StatusVerified || c.Check != CheckQuote || !quoteSubjectOK(c.Subject) {
			continue
		}
		id := strings.TrimSpace(c.ID)
		if id == "" {
			id = fmt.Sprintf("c%d", i+1)
		}
		out = append(out, fmt.Sprintf("%s (%s) = %t", id, c.Subject, c.ControlOnPath))
	}
	return out, len(out) > 0
}

func markdownCell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:400], "") + "…"
	}
	return s
}

func markdownInline(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// --- OpenVEX 0.2.0 -------------------------------------------------------

type vexDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Tooling    string         `json:"tooling,omitempty"`
	Statements []vexStatement `json:"statements"`
}

type vexStatement struct {
	Vulnerability   vexVulnerability `json:"vulnerability"`
	Products        []vexProduct     `json:"products"`
	Status          string           `json:"status"`
	Justification   string           `json:"justification,omitempty"`
	ImpactStatement string           `json:"impact_statement,omitempty"`
	ActionStatement string           `json:"action_statement,omitempty"`
}

type vexVulnerability struct {
	Name string `json:"name"`
}

type vexProduct struct {
	ID string `json:"@id"`
}

func vexDocumentFor(d *Decision) vexDocument {
	now := time.Now().UTC().Format(time.RFC3339)
	product := vexProductID(d)
	cve := nonEmpty(d.Case.CVE, "unknown")
	sum := sha256.Sum256([]byte(cve + "|" + product + "|" + now))
	st := vexStatement{
		Vulnerability: vexVulnerability{Name: cve},
		Products:      []vexProduct{{ID: product}},
	}
	switch d.Verdict {
	case VerdictExploitable:
		st.Status = "affected"
		st.ActionStatement = actionFor(d)
	case VerdictNotAffected:
		st.Status = "not_affected"
		st.Justification = vexJustification(d.Category)
		st.ImpactStatement = vexImpact(d)
	default:
		st.Status = "under_investigation"
		st.ImpactStatement = vexImpact(d)
	}
	return vexDocument{
		Context:   "https://openvex.dev/ns/v0.2.0",
		ID:        "https://izyan.dev/vex/" + hex.EncodeToString(sum[:16]),
		Author:    "izyan triage",
		Timestamp: now,
		Version:   1,
		Tooling:   "izyan " + SchemaVersion,
		Statements: []vexStatement{
			st,
		},
	}
}

func vexProductID(d *Decision) string {
	name := strings.TrimSpace(d.Case.MainModule)
	if name == "" {
		name = "unknown-product"
	}
	if commit := strings.TrimSpace(d.Case.Commit); commit != "" {
		return "pkg:golang/" + name + "@" + commit
	}
	return "pkg:golang/" + name
}

func vexImpact(d *Decision) string {
	if d.Verdict == VerdictNotAffected {
		if s := strings.TrimSpace(d.Summary); s != "" {
			return s
		}
	}
	if s := strings.TrimSpace(d.Error); s != "" {
		return s
	}
	if len(d.Policy.Reasons) > 0 {
		return strings.Join(d.Policy.Reasons, "; ")
	}
	return strings.TrimSpace(d.Summary)
}

// vexJustification maps the accepted category onto the OpenVEX justification
// vocabulary. Empty for categories that cannot carry a not_affected status.
func vexJustification(c Category) string {
	switch c {
	case CategoryCodeNotPresent, CategoryFalsePositive:
		return "component_not_present"
	case CategoryCodeNotReachable,
		CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment:
		return "vulnerable_code_not_in_execute_path"
	case CategoryCompilerProtected, CategoryRuntimeProtected,
		CategoryPerimeterProtected, CategoryMitigatingControlProtected:
		return "vulnerable_code_cannot_be_controlled_by_adversary"
	}
	return ""
}
