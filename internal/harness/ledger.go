package harness

import (
	"fmt"
	"path/filepath"
	"strings"
)

const (
	// FactsSchemaVersion identifies serialized Step 2 facts.json artifacts.
	FactsSchemaVersion = "triage-facts/v1"
	// VerdictSchemaVersion identifies serialized Step 4 verdict.json artifacts.
	VerdictSchemaVersion = "triage-verdict/v1"
)

// GuardFlags carries deterministic safety guards and falsifiers measured by
// Go analysis on Step 2. Step 4 (Verify) uses these to enforce false-safe = 0.
type GuardFlags struct {
	MissingCall          bool     `json:"missing_call,omitempty"`
	MissingCallNotes     []string `json:"missing_call_notes,omitempty"`
	DynamicEscape        bool     `json:"dynamic_escape,omitempty"`
	DynamicEscapeNotes   []string `json:"dynamic_escape_notes,omitempty"`
	CodeGenerator        bool     `json:"code_generator,omitempty"`
	CodeGeneratorNotes   []string `json:"code_generator_notes,omitempty"`
	DepCallersUnbounded  bool     `json:"dep_callers_unbounded,omitempty"`
	DepCallerNotes       []string `json:"dep_caller_notes,omitempty"`
	PackageLevelOnly     bool     `json:"package_level_only,omitempty"`
	ZeroProductRefs      bool     `json:"zero_product_refs,omitempty"`
	ZeroRefsReason       string   `json:"zero_refs_reason,omitempty"`
	AllConstantInput     bool     `json:"all_constant_input,omitempty"`
	ConstantInputReason  string   `json:"constant_input_reason,omitempty"`
	AllGoASTUnreferenced bool     `json:"all_go_ast_unreferenced,omitempty"`
	AllGoASTReason       string   `json:"all_go_ast_reason,omitempty"`
}

// Facts is the serializable boundary between deterministic Step 2 (facts)
// and agentic Step 3 (investigate). Everything here comes from Go tools,
// never from an LLM.
type Facts struct {
	SchemaVersion     string             `json:"schema_version,omitempty"`
	CaseID            string             `json:"case_id,omitempty"`
	RepoDir           string             `json:"repo_dir"`
	ContextNote       string             `json:"context_note,omitempty"`
	DeploymentContext *DeploymentContext `json:"deployment_context,omitempty"`
	Advisory          AdvisoryBrief      `json:"advisory"`
	Product           ProductBrief       `json:"product"`
	CallSites         []CallSite         `json:"call_sites,omitempty"`
	Guards            GuardFlags         `json:"guards,omitempty"`
	Deterministic     []FactLine         `json:"deterministic_facts,omitempty"`
	FastPathVerdict   string             `json:"fast_path_verdict,omitempty"`
	FastPathBasis     string             `json:"fast_path_basis,omitempty"`
	FastPathReason    string             `json:"fast_path_reason,omitempty"`
	Limitations       []string           `json:"limitations,omitempty"`
}

// AdvisoryBrief holds the normalized advisory text and affected symbols.
type AdvisoryBrief struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Module   string   `json:"module,omitempty"`
	Packages []string `json:"packages,omitempty"`
	Symbols  []string `json:"symbols,omitempty"`
}

// ProductBrief holds deterministic build/module facts about the target repo.
type ProductBrief struct {
	MainModule           string              `json:"main_module,omitempty"`
	IsLibrary            bool                `json:"is_library,omitempty"`
	Component            string              `json:"component,omitempty"`
	Commit               string              `json:"commit,omitempty"`
	GoVersion            string              `json:"go_version,omitempty"`
	GOOS                 string              `json:"goos,omitempty"`
	GOARCH               string              `json:"goarch,omitempty"`
	BuildTags            []string            `json:"build_tags,omitempty"`
	TargetPackages       []string            `json:"target_packages,omitempty"`
	ScanScope            string              `json:"scan_scope,omitempty"`
	BinaryMember         string              `json:"binary_member,omitempty"`
	BinaryGoVersion      string              `json:"binary_go_version,omitempty"`
	BinaryDepsCount      int                 `json:"binary_deps_count,omitempty"`
	SourceConfirmation   *SourceConfirmation `json:"source_confirmation,omitempty"`
	DepVersion           string              `json:"dep_version,omitempty"`
	SelectedModules      []string            `json:"selected_modules,omitempty"`
	ModulePresent        string              `json:"module_present,omitempty"`
	VersionAffected      string              `json:"version_affected,omitempty"`
	PackagePresent       string              `json:"package_present,omitempty"`
	BuildRelevant        string              `json:"build_relevant,omitempty"`
	GovulncheckMode      string              `json:"govulncheck_mode,omitempty"`
	GovulncheckCovered   bool                `json:"govulncheck_covered,omitempty"`
	GovulncheckReachable bool                `json:"govulncheck_reachable,omitempty"`
	GovulncheckNote      string              `json:"govulncheck_note,omitempty"`
}

// CallSite is a concrete source location registered on L1 that the agent must
// inspect via read_file before closing L2/L3.
type CallSite struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function,omitempty"`
	Symbol   string `json:"symbol,omitempty"`
	Source   string `json:"source,omitempty"`
}

// Label returns canonical "path:line" notation.
func (c CallSite) Label() string {
	return fmt.Sprintf("%s:%d", filepath.ToSlash(strings.TrimSpace(c.File)), c.Line)
}

// FactLine is a pre-measured deterministic fact surfaced in the user brief.
type FactLine struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// ReadRange records an inclusive line window read from a file.
type ReadRange struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

// Observation is one immutable tool execution recorded in the EvidenceLedger.
type Observation struct {
	ID        string     `json:"ev_id"`
	Tool      string     `json:"tool"`
	Args      string     `json:"args"`
	RawOutput string     `json:"raw_output"`
	Tainted   bool       `json:"tainted"`
	Truncated bool       `json:"truncated,omitempty"`
	Error     string     `json:"error,omitempty"`
	ReadRange *ReadRange `json:"read_range,omitempty"`
}

// Citation binds an agent assertion to a recorded observation and verbatim quote.
type Citation struct {
	EvID  string `json:"ev_id"`
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	Quote string `json:"quote"`
}

// Submission is the structured payload submitted through submit_analysis.
// The LLM does NOT decide final VEX status directly; it reports its assessment,
// findings, citations, and (when deployment-dependent) a single yes/no question.
type Submission struct {
	Assessment                string     `json:"assessment"` // exploitable | not_exploitable | needs_env_confirmation | uncertain
	Summary                   string     `json:"summary"`
	Entrypoint                string     `json:"entrypoint"`
	InputOrigin               string     `json:"input_origin"` // untrusted_network | untrusted_input | constant | config_or_env | internal | unknown
	MitigationOrGate          string     `json:"mitigation_or_gate"`
	ExternalQuestion          string     `json:"external_question,omitempty"`
	PreconditionAPI           string     `json:"precondition_api,omitempty"`
	PreconditionAdvisoryQuote string     `json:"precondition_advisory_quote,omitempty"`
	Citations                 []Citation `json:"citations"`
}

// EvidenceLedger owns all tool observations and enforces deterministic gates
// on submit_analysis.
type EvidenceLedger struct {
	entries   []Observation
	byID      map[string]Observation
	callSites []CallSite
}

// NewEvidenceLedger initializes a ledger with the required L1 call sites.
func NewEvidenceLedger(callSites []CallSite) *EvidenceLedger {
	sites := make([]CallSite, 0, len(callSites))
	for _, s := range callSites {
		if strings.TrimSpace(s.File) != "" && s.Line > 0 {
			s.File = filepath.ToSlash(strings.TrimSpace(s.File))
			sites = append(sites, s)
		}
	}
	return &EvidenceLedger{
		byID:      make(map[string]Observation),
		callSites: sites,
	}
}

// Record appends an observation and assigns a stable ev_id.
func (l *EvidenceLedger) Record(obs Observation) Observation {
	obs.ID = fmt.Sprintf("ev-%d", len(l.entries)+1)
	l.entries = append(l.entries, obs)
	l.byID[obs.ID] = obs
	return obs
}

// Entries returns a copy of all recorded observations.
func (l *EvidenceLedger) Entries() []Observation {
	out := make([]Observation, len(l.entries))
	copy(out, l.entries)
	return out
}

// UninspectedCallSites returns L1 call sites not yet covered by a non-tainted read_file.
func (l *EvidenceLedger) UninspectedCallSites() []CallSite {
	var missing []CallSite
	for _, site := range l.callSites {
		if !l.isSiteInspected(site) {
			missing = append(missing, site)
		}
	}
	return missing
}

func (l *EvidenceLedger) isSiteInspected(site CallSite) bool {
	target := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(site.File), "./"))
	for _, obs := range l.entries {
		if obs.Tainted || obs.ReadRange == nil {
			continue
		}
		readFile := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(obs.ReadRange.File), "./"))
		if readFile == target && site.Line >= obs.ReadRange.StartLine && site.Line <= obs.ReadRange.EndLine {
			return true
		}
	}
	return false
}

// ValidateSubmission runs deterministic provenance, quote, taint, and call-site
// accounting checks against a submit_analysis payload.
func (l *EvidenceLedger) ValidateSubmission(sub Submission) []string {
	var errs []string
	switch sub.Assessment {
	case "exploitable", "not_exploitable", "needs_env_confirmation", "uncertain":
	default:
		errs = append(errs, fmt.Sprintf("invalid assessment %q (must be exploitable, not_exploitable, needs_env_confirmation, or uncertain)", sub.Assessment))
	}
	if strings.TrimSpace(sub.Summary) == "" {
		errs = append(errs, "summary must be non-empty")
	}
	if sub.Assessment == "needs_env_confirmation" && strings.TrimSpace(sub.ExternalQuestion) == "" {
		errs = append(errs, "needs_env_confirmation requires a concrete yes/no external_question")
	}

	// Non-uncertain conclusions must inspect registered L1 call sites and cite real evidence.
	// When a repository has many boilerplate call sites (> 8, e.g., dozens of REST handlers),
	// existential assessments (exploitable / needs_env_confirmation) require inspecting at least
	// one registered call site rather than exhausting the step budget reading every handler;
	// negative assessments (not_exploitable) still require full inspection.
	if sub.Assessment != "uncertain" {
		if len(sub.Citations) == 0 {
			errs = append(errs, "at least one citation with ev_id and verbatim quote is required")
		}
		if missing := l.UninspectedCallSites(); len(missing) > 0 {
			inspected := len(l.callSites) - len(missing)
			allowPartial := (sub.Assessment == "exploitable" || sub.Assessment == "needs_env_confirmation") &&
				len(l.callSites) > 8 && inspected > 0
			if !allowPartial {
				shown := missing
				more := 0
				if len(shown) > 10 {
					more = len(shown) - 10
					shown = shown[:10]
				}
				labels := make([]string, len(shown))
				for i, s := range shown {
					labels[i] = s.Label()
				}
				msg := "uninspected call sites must be read via read_file before concluding: " + strings.Join(labels, ", ")
				if more > 0 {
					msg += fmt.Sprintf(" (+%d more)", more)
				}
				errs = append(errs, msg)
			}
		}
	}

	for i, c := range sub.Citations {
		obs, ok := l.byID[strings.TrimSpace(c.EvID)]
		if !ok {
			errs = append(errs, fmt.Sprintf("citation[%d]: unknown ev_id %q", i, c.EvID))
			continue
		}
		if obs.Tainted && sub.Assessment == "not_exploitable" {
			errs = append(errs, fmt.Sprintf("citation[%d]: ev_id %s is tainted (%s) and cannot ground not_exploitable", i, obs.ID, obs.Error))
			continue
		}
		q := normalizeWhitespace(c.Quote)
		if len(q) < 6 {
			errs = append(errs, fmt.Sprintf("citation[%d]: quote %q is too short (need >= 6 chars verbatim from %s)", i, c.Quote, obs.ID))
			continue
		}
		if !quoteMatchesOutput(obs.RawOutput, c.Quote) {
			errs = append(errs, fmt.Sprintf("citation[%d]: quote %q not found verbatim in %s", i, truncateText(c.Quote, 80), obs.ID))
		}
	}
	return errs
}

func quoteMatchesOutput(rawOutput, quote string) bool {
	q := normalizeWhitespace(quote)
	if q == "" {
		return false
	}
	if strings.Contains(normalizeWhitespace(rawOutput), q) {
		return true
	}
	// read_file prefixes each line with "<num>: "; strip those prefixes so
	// multi-line verbatim code quotes still match cleanly without weakening verification.
	return strings.Contains(normalizeWhitespace(stripLineNumbers(rawOutput)), q)
}

func stripLineNumbers(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		colon := strings.Index(line, ": ")
		if colon > 0 && isAllDigits(line[:colon]) {
			lines[i] = line[colon+2:]
		}
	}
	return strings.Join(lines, "\n")
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
