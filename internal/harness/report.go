package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// OpenVEXContext is the OpenVEX v0.2.0 JSON-LD context URI.
	OpenVEXContext = "https://openvex.dev/ns/v0.2.0"

	DecisionMarkdownFile = "decision.md"
	OpenVEXFile          = "openvex.json"
)

type openVEXDoc struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Statements []openVEXStatement `json:"statements"`
}

type openVEXStatement struct {
	Vulnerability   openVEXVulnerability `json:"vulnerability"`
	Products        []openVEXComponent   `json:"products"`
	Subcomponents   []openVEXComponent   `json:"subcomponents,omitempty"`
	Status          string               `json:"status"`
	Justification   string               `json:"justification,omitempty"`
	ImpactStatement string               `json:"impact_statement,omitempty"`
	ActionStatement string               `json:"action_statement,omitempty"`
}

type openVEXVulnerability struct {
	ID      string   `json:"@id,omitempty"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

type openVEXComponent struct {
	ID string `json:"@id"`
}

// RenderOpenVEX projects Step 2 Facts and Step 4/5 Verdict into a strict
// OpenVEX v0.2.0 JSON document.
//
// Safety invariant (false-safe = 0):
//   - "not_affected" is emitted ONLY when verdict.DeterministicClosure is true
//     and FinalVerdict is NOT_AFFECTED or NO_EXPLOIT_PATH_FOUND.
//   - "affected" is emitted for EXPLOITABLE.
//   - Everything else (NEEDS_ENV_CONFIRMATION, UNKNOWN, or any non-deterministic
//     negative) maps strictly to "under_investigation" with an action_statement
//     and NO justification field.
func RenderOpenVEX(facts Facts, verdict Verdict, now time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	advisoryID := strings.TrimSpace(verdict.AdvisoryID)
	if advisoryID == "" {
		advisoryID = strings.TrimSpace(facts.Advisory.ID)
	}
	st := openVEXStatement{
		Vulnerability: openVEXVulnerability{
			ID:      vexVulnURI(advisoryID),
			Name:    advisoryID,
			Aliases: facts.Advisory.Aliases,
		},
		Products: []openVEXComponent{{ID: vexProductPURL(facts)}},
	}
	if sub := vexSubcomponentPURL(facts); sub != "" {
		st.Subcomponents = []openVEXComponent{{ID: sub}}
	}

	reason := strings.TrimSpace(verdict.Reason)
	vexStatus, vexJust := ComputeVEXStatus(facts, verdict)
	st.Status = vexStatus
	st.Justification = vexJust
	switch vexStatus {
	case VEXStatusNotAffected, VEXStatusAffected:
		st.ImpactStatement = reason
	default:
		switch {
		case strings.TrimSpace(verdict.ExternalQuestion) != "":
			st.ActionStatement = "Operator confirmation required: " + strings.TrimSpace(verdict.ExternalQuestion)
		case reason != "":
			st.ActionStatement = "Manual review required: " + reason
		default:
			st.ActionStatement = "Analysis inconclusive — manual review required"
		}
	}

	docID := strings.TrimSpace(verdict.CaseID)
	if docID == "" {
		docID = strings.TrimSpace(facts.CaseID)
	}
	if docID == "" {
		docID = advisoryID
	}
	doc := openVEXDoc{
		Context:    OpenVEXContext,
		ID:         fmt.Sprintf("urn:izyan:triage:%s:openvex", sanitizeURNPart(docID)),
		Author:     "izyan",
		Timestamp:  now.Format(time.RFC3339),
		Version:    1,
		Statements: []openVEXStatement{st},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// RenderDecisionMarkdown renders a self-contained, tracker-ready Markdown report
// preserving deterministic measurements, safety guards, demotion history,
// verbatim code citations, and optional sterile critic review.
func RenderDecisionMarkdown(facts Facts, verdict Verdict, analysis *Result) string {
	var b strings.Builder

	advisoryID := strings.TrimSpace(verdict.AdvisoryID)
	if advisoryID == "" {
		advisoryID = strings.TrimSpace(facts.Advisory.ID)
	}
	vexStatus, vexJust := ComputeVEXStatus(facts, verdict)
	fmt.Fprintf(&b, "# Vulnerability Triage: `%s` — **%s** (`%s`)\n\n", advisoryID, vexStatus, verdict.FinalVerdict)

	// Compact metadata summary table.
	b.WriteString("| Field | Value |\n")
	b.WriteString("| --- | --- |\n")
	if cid := firstNonEmpty(verdict.CaseID, facts.CaseID); cid != "" {
		fmt.Fprintf(&b, "| Case ID | `%s` |\n", mdEscapeCell(cid))
	}
	fmt.Fprintf(&b, "| Advisory | `%s`", mdEscapeCell(advisoryID))
	if len(facts.Advisory.Aliases) > 0 {
		fmt.Fprintf(&b, " (%s)", mdEscapeCell(strings.Join(facts.Advisory.Aliases, ", ")))
	}
	b.WriteString(" |\n")
	if facts.Advisory.Summary != "" {
		fmt.Fprintf(&b, "| Summary | %s |\n", mdEscapeCell(strings.TrimSpace(facts.Advisory.Summary)))
	}
	productLabel := firstNonEmpty(facts.Product.MainModule, facts.Product.Component, filepath.Base(facts.RepoDir))
	if facts.Product.Component != "" && facts.Product.MainModule != "" && facts.Product.Component != facts.Product.MainModule {
		productLabel = fmt.Sprintf("%s (%s)", facts.Product.Component, facts.Product.MainModule)
	}
	if facts.Product.Commit != "" {
		productLabel += "@" + facts.Product.Commit
	}
	if productLabel != "" {
		fmt.Fprintf(&b, "| Product | `%s` |\n", mdEscapeCell(productLabel))
	}
	if facts.Product.GoVersion != "" {
		fmt.Fprintf(&b, "| Go Version | `%s` |\n", mdEscapeCell(facts.Product.GoVersion))
	}
	if facts.Product.GOOS != "" || facts.Product.GOARCH != "" {
		plat := facts.Product.GOOS + "/" + facts.Product.GOARCH
		if len(facts.Product.BuildTags) > 0 {
			plat += " (tags: " + strings.Join(facts.Product.BuildTags, ",") + ")"
		}
		fmt.Fprintf(&b, "| Build Target | `%s` |\n", mdEscapeCell(plat))
	}
	if len(facts.Product.TargetPackages) > 0 {
		fmt.Fprintf(&b, "| Target Packages | `%s` (%s) |\n", mdEscapeCell(strings.Join(facts.Product.TargetPackages, ", ")), mdEscapeCell(orUnknown(facts.Product.ScanScope)))
	}
	if facts.Product.BinaryMember != "" {
		fmt.Fprintf(&b, "| Shipped Binary | `%s` (`%s`, %d deps) |\n", mdEscapeCell(facts.Product.BinaryMember), mdEscapeCell(facts.Product.BinaryGoVersion), facts.Product.BinaryDepsCount)
	}
	if sc := facts.Product.SourceConfirmation; sc != nil {
		status := fmt.Sprintf("confirmed (%d/%d deps matched)", sc.DepsMatched, sc.DepsChecked)
		if !sc.Confirmed {
			status = fmt.Sprintf("MISMATCH (%d conflict(s))", len(sc.Conflicts))
		}
		fmt.Fprintf(&b, "| Binary-Source Match | %s |\n", mdEscapeCell(status))
	}
	if facts.Product.DepVersion != "" {
		fmt.Fprintf(&b, "| Dependency | `%s` |\n", mdEscapeCell(facts.Product.DepVersion))
	}
	fmt.Fprintf(&b, "| OpenVEX Status | **%s**", mdEscapeCell(vexStatus))
	if vexJust != "" {
		fmt.Fprintf(&b, " (`%s`)", mdEscapeCell(vexJust))
	}
	b.WriteString(" |\n")
	triageTier := strings.TrimSpace(verdict.TriageTier)
	if triageTier == "" {
		triageTier = ComputeTriageTier(facts, verdict)
	}
	fmt.Fprintf(&b, "| Triage Tier | `%s` |\n", mdEscapeCell(triageTier))
	fmt.Fprintf(&b, "| Verdict | **%s**", verdict.FinalVerdict)
	if verdict.DeterministicClosure {
		fmt.Fprintf(&b, " (deterministic: `%s`)", mdEscapeCell(verdict.ClosureBasis))
	} else if verdict.DemotedFrom != "" {
		fmt.Fprintf(&b, " (demoted from `%s`)", mdEscapeCell(verdict.DemotedFrom))
	}
	b.WriteString(" |\n")
	if verdict.Critic != nil {
		fmt.Fprintf(&b, "| Independent Critic | `%s`", mdEscapeCell(verdict.Critic.Verdict))
		if verdict.Critic.Mode != "" {
			fmt.Fprintf(&b, " (%s)", mdEscapeCell(verdict.Critic.Mode))
		}
		if verdict.Critic.Model != "" {
			fmt.Fprintf(&b, " (`%s`)", mdEscapeCell(verdict.Critic.Model))
		}
		b.WriteString(" |\n")
	}
	b.WriteString("\n")

	// Decision & rationale.
	b.WriteString("## Decision & Rationale\n\n")
	if strings.TrimSpace(verdict.Reason) != "" {
		fmt.Fprintf(&b, "%s\n\n", strings.TrimSpace(verdict.Reason))
	}
	if verdict.DemotedFrom != "" {
		b.WriteString("### Demotion History\n\n")
		fmt.Fprintf(&b, "- **Proposed assessment:** `%s`\n", verdict.DemotedFrom)
		fmt.Fprintf(&b, "- **Final verdict:** `%s`\n", verdict.FinalVerdict)
		if verdict.DemotionReason != "" {
			fmt.Fprintf(&b, "- **Demotion reason:** %s\n", verdict.DemotionReason)
		}
		for _, pe := range verdict.ProofGateErrors {
			fmt.Fprintf(&b, "- **Proof gate error:** %s\n", pe)
		}
		b.WriteString("\n")
	}

	// Action required / operator question.
	if verdict.ExternalQuestion != "" || verdict.FinalVerdict == VerdictExploitable || verdict.FinalVerdict == VerdictUnknown {
		b.WriteString("## Action Required\n\n")
		switch {
		case verdict.ExternalQuestion != "":
			fmt.Fprintf(&b, "- **Confirm deployment/runtime condition:** %s\n\n", strings.TrimSpace(verdict.ExternalQuestion))
		case verdict.FinalVerdict == VerdictExploitable:
			b.WriteString("- Upgrade the affected dependency to a fixed version or apply a verified mitigation.\n\n")
		case triageTier == TriageTierLikelyNotAffected:
			b.WriteString("- Low-priority verification: independent adversarial critic agreed with the investigator's non-exploitability rationale, but no deterministic Go falsifier closed the case (OpenVEX remains `under_investigation`).\n\n")
		default:
			b.WriteString("- Manual security review required: deterministic checks did not prove non-exploitability.\n\n")
		}
	}

	// Deterministic checks & safety guards.
	b.WriteString("## Deterministic Measurements\n\n")
	if facts.Product.ModulePresent != "" || facts.Product.VersionAffected != "" || facts.Product.PackagePresent != "" || facts.Product.BuildRelevant != "" {
		fmt.Fprintf(&b, "- **Affected chain:** module_present=`%s`, version_affected=`%s`, package_present=`%s`, build_relevant=`%s`\n",
			orUnknown(facts.Product.ModulePresent),
			orUnknown(facts.Product.VersionAffected),
			orUnknown(facts.Product.PackagePresent),
			orUnknown(facts.Product.BuildRelevant),
		)
	}
	if facts.DeploymentContext != nil && !facts.DeploymentContext.IsEmpty() {
		dc := facts.DeploymentContext
		var parts []string
		if dc.TargetOS != "" {
			parts = append(parts, "target_os="+dc.TargetOS)
		}
		if dc.NetworkExposure != "" {
			parts = append(parts, "network_exposure="+dc.NetworkExposure)
		}
		if dc.IngressAuth != "" {
			parts = append(parts, "ingress_auth="+dc.IngressAuth)
		}
		if len(dc.EnabledFeatures) > 0 {
			parts = append(parts, "enabled_features="+strings.Join(dc.EnabledFeatures, ","))
		}
		if len(dc.DisabledFeatures) > 0 {
			parts = append(parts, "disabled_features="+strings.Join(dc.DisabledFeatures, ","))
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, "- **Deployment context:** %s\n", strings.Join(parts, "; "))
		}
		if dc.Notes != "" {
			fmt.Fprintf(&b, "- **Deployment notes:** %s\n", dc.Notes)
		}
	}
	if facts.Product.GovulncheckNote != "" {
		fmt.Fprintf(&b, "- **govulncheck:** %s\n", facts.Product.GovulncheckNote)
	}
	if len(facts.CallSites) > 0 {
		fmt.Fprintf(&b, "- **Measured product call sites (%d):**\n", len(facts.CallSites))
		for _, cs := range facts.CallSites {
			line := fmt.Sprintf("  - `%s`", cs.Label())
			if cs.Function != "" {
				line += fmt.Sprintf(" in `%s`", cs.Function)
			}
			if cs.Symbol != "" {
				line += fmt.Sprintf(" -> `%s`", cs.Symbol)
			}
			if cs.Source != "" {
				line += fmt.Sprintf(" (%s)", cs.Source)
			}
			b.WriteString(line + "\n")
		}
	}
	for _, fl := range facts.Deterministic {
		fmt.Fprintf(&b, "- **Fact `%s`:** %s\n", fl.ID, fl.Text)
	}
	if len(verdict.GuardNotes) > 0 {
		b.WriteString("- **Active safety guards:**\n")
		for _, g := range verdict.GuardNotes {
			fmt.Fprintf(&b, "  - %s\n", g)
		}
	}
	b.WriteString("\n")

	// Grounded code evidence.
	if analysis != nil && analysis.Submission != nil {
		sub := analysis.Submission
		b.WriteString("## Grounded Code Evidence\n\n")
		if sub.Entrypoint != "" {
			fmt.Fprintf(&b, "- **Entrypoint:** %s\n", sub.Entrypoint)
		}
		if sub.InputOrigin != "" {
			fmt.Fprintf(&b, "- **Input origin:** `%s`\n", sub.InputOrigin)
		}
		if sub.MitigationOrGate != "" {
			fmt.Fprintf(&b, "- **Mitigation / gate:** %s\n", sub.MitigationOrGate)
		}
		b.WriteString("\n")
	}
	if len(verdict.Citations) > 0 {
		if analysis == nil || analysis.Submission == nil {
			b.WriteString("## Grounded Code Evidence\n\n")
		}
		for _, c := range verdict.Citations {
			loc := c.File
			if loc != "" && c.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, c.Line)
			}
			if loc != "" {
				fmt.Fprintf(&b, "- `[%s]` `%s`:\n", c.EvID, loc)
			} else {
				fmt.Fprintf(&b, "- `[%s]`:\n", c.EvID)
			}
			b.WriteString("  ```go\n")
			for _, qline := range strings.Split(strings.TrimRight(c.Quote, "\n"), "\n") {
				fmt.Fprintf(&b, "  %s\n", qline)
			}
			b.WriteString("  ```\n")
		}
		b.WriteString("\n")
	}

	// Independent critic pass.
	if verdict.Critic != nil {
		b.WriteString("## Independent Critic Review\n\n")
		if verdict.Critic.Mode != "" {
			fmt.Fprintf(&b, "- **Mode:** `%s`\n", verdict.Critic.Mode)
		}
		fmt.Fprintf(&b, "- **Verdict:** `%s`\n", verdict.Critic.Verdict)
		if verdict.Critic.Gap != "" {
			fmt.Fprintf(&b, "- **Identified gap:** %s\n", verdict.Critic.Gap)
		}
		if verdict.Critic.RefinedQuestion != "" {
			fmt.Fprintf(&b, "- **Refined question:** %s\n", verdict.Critic.RefinedQuestion)
		}
		b.WriteString("\n")
	}

	// Limitations & execution summary.
	b.WriteString("## Limitations & Execution Summary\n\n")
	if len(facts.Limitations) > 0 {
		for _, lim := range facts.Limitations {
			fmt.Fprintf(&b, "- Limitation: %s\n", lim)
		}
	} else {
		b.WriteString("- No deterministic measurement limitations recorded.\n")
	}
	if analysis != nil {
		fmt.Fprintf(&b, "- LLM investigation: model=`%s`, steps=%d, tool_calls=%d, repairs=%d, prompt_tokens=%d (cached=%d), completion_tokens=%d, elapsed=%.1fs\n",
			orUnknown(analysis.Model),
			analysis.Steps,
			analysis.ToolCalls,
			analysis.Repairs,
			analysis.Usage.PromptTokens,
			analysis.Usage.CachedTokens,
			analysis.Usage.CompletionTokens,
			float64(analysis.ElapsedMS)/1000.0,
		)
	} else {
		b.WriteString("- LLM investigation: skipped (0 LLM calls).\n")
	}
	return b.String()
}

// WriteReports writes decision.md and openvex.json into outDir.
func WriteReports(outDir string, facts Facts, verdict Verdict, analysis *Result) (string, string, error) {
	if strings.TrimSpace(outDir) == "" {
		return "", "", fmt.Errorf("harness report: output directory is empty")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	mdPath := filepath.Join(outDir, DecisionMarkdownFile)
	md := RenderDecisionMarkdown(facts, verdict, analysis)
	if err := os.WriteFile(mdPath, []byte(md), 0o644); err != nil {
		return "", "", fmt.Errorf("harness report: write %s: %w", DecisionMarkdownFile, err)
	}
	vexBytes, err := RenderOpenVEX(facts, verdict, time.Now().UTC())
	if err != nil {
		return "", "", fmt.Errorf("harness report: render %s: %w", OpenVEXFile, err)
	}
	vexPath := filepath.Join(outDir, OpenVEXFile)
	if err := os.WriteFile(vexPath, vexBytes, 0o644); err != nil {
		return "", "", fmt.Errorf("harness report: write %s: %w", OpenVEXFile, err)
	}
	return mdPath, vexPath, nil
}

func vexNotAffectedJustification(facts Facts) string {
	switch {
	case facts.Product.ModulePresent == "FALSE":
		return "component_not_present"
	case facts.Product.VersionAffected == "FALSE", facts.Product.PackagePresent == "FALSE":
		return "vulnerable_code_not_present"
	case facts.Product.BuildRelevant == "FALSE":
		return "component_not_present"
	default:
		return "component_not_present"
	}
}

func vexVulnURI(id string) string {
	if strings.HasPrefix(id, "GO-") {
		return "https://pkg.go.dev/vuln/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}

func vexProductPURL(facts Facts) string {
	name := strings.TrimSpace(facts.Product.MainModule)
	if name == "" {
		name = strings.TrimSpace(facts.Product.Component)
	}
	if name == "" {
		name = filepath.Base(strings.TrimSpace(facts.RepoDir))
	}
	if name == "" || name == "." || name == "/" {
		name = "unknown-product"
	}
	purl := "pkg:golang/" + name
	if c := strings.TrimSpace(facts.Product.Commit); c != "" {
		purl += "@" + c
	}
	return purl
}

func vexSubcomponentPURL(facts Facts) string {
	if dep := strings.TrimSpace(facts.Product.DepVersion); dep != "" {
		return "pkg:golang/" + dep
	}
	if mod := strings.TrimSpace(facts.Advisory.Module); mod != "" {
		return "pkg:golang/" + mod
	}
	return ""
}

func sanitizeURNPart(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "case"
	}
	return b.String()
}

func mdEscapeCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.TrimSpace(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func orUnknown(s string) string {
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	return "UNKNOWN"
}
