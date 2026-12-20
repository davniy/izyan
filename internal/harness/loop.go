package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMaxSteps   = 12
	defaultMaxRepairs = 2
	// defaultWrapUpReserve triggers forced submit_analysis when ctx deadline is
	// close, preventing slow gateways from aborting an investigation with 0 output.
	defaultWrapUpReserve = 120 * time.Second
)

// RunConfig configures one Step-3 agentic investigation run.
type RunConfig struct {
	SystemPrompt  string        // optional; defaults to DefaultSystemPrompt
	MaxSteps      int           // default 12
	MaxRepairs    int           // default 2
	WrapUpReserve time.Duration // optional override for deadline wrap-up window
	OutDir        string        // optional; writes analysis.json and transcript.jsonl
}

// TranscriptEntry records one message plus optional per-turn telemetry in transcript.jsonl.
type TranscriptEntry struct {
	Step         int     `json:"step,omitempty"`
	FinishReason string  `json:"finish_reason,omitempty"`
	ElapsedMS    int64   `json:"elapsed_ms,omitempty"`
	Usage        *Usage  `json:"usage,omitempty"`
	Message      Message `json:"message"`
}

// Result captures the full output, telemetry, and audit trail of one run.
type Result struct {
	CaseID          string            `json:"case_id,omitempty"`
	AdvisoryID      string            `json:"advisory_id"`
	Model           string            `json:"model,omitempty"`
	Submitted       bool              `json:"submitted"`
	Submission      *Submission       `json:"submission,omitempty"`
	Error           string            `json:"error,omitempty"`
	Steps           int               `json:"steps"`
	ToolCalls       int               `json:"tool_calls"`
	Repairs         int               `json:"repairs"`
	Usage           Usage             `json:"usage"`
	ElapsedMS       int64             `json:"elapsed_ms"`
	Observations    []Observation     `json:"observations,omitempty"`
	ValidationNotes []string          `json:"validation_notes,omitempty"`
	Transcript      []TranscriptEntry `json:"-"`
}

// Runner drives the append-only native tool-calling loop.
type Runner struct {
	Client Completer
}

// Run executes Step 3 (investigate) for facts using the 4 universal tools.
// Message history is strictly append-only to preserve prefix KV-caching.
func (r *Runner) Run(ctx context.Context, facts Facts, cfg RunConfig) (*Result, error) {
	started := time.Now()
	if r == nil || r.Client == nil {
		return nil, errors.New("harness: nil completer")
	}
	tb, err := NewToolBox(facts.RepoDir)
	if err != nil {
		return nil, err
	}
	maxSteps := cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultMaxSteps
	}
	maxRepairs := cfg.MaxRepairs
	if maxRepairs <= 0 {
		maxRepairs = defaultMaxRepairs
	}
	sysPrompt := strings.TrimSpace(cfg.SystemPrompt)
	if sysPrompt == "" {
		sysPrompt = DefaultSystemPrompt
	}

	ledger := NewEvidenceLedger(facts.CallSites)
	tools := ToolDefinitions()
	parallel := true

	messages := []Message{
		{Role: "system", Content: sysPrompt},
		{Role: "user", Content: BuildUserBrief(facts)},
	}
	transcript := []TranscriptEntry{
		{Message: messages[0]},
		{Message: messages[1]},
	}

	res := &Result{
		CaseID:     facts.CaseID,
		AdvisoryID: facts.Advisory.ID,
	}

	defer func() {
		res.ElapsedMS = time.Since(started).Milliseconds()
		res.Observations = ledger.Entries()
		res.Transcript = transcript
		if cfg.OutDir != "" {
			_ = writeRunArtifacts(cfg.OutDir, res)
		}
	}()

	wrapUpReserve := cfg.WrapUpReserve
	if wrapUpReserve <= 0 {
		wrapUpReserve = defaultWrapUpReserve
	}
	if dl, ok := ctx.Deadline(); ok {
		// On short budgets, cap reserve to 25% of total remaining time so step 1-2
		// always get room to inspect files before forcing submission.
		if quarter := time.Until(dl) / 4; quarter > 0 && quarter < wrapUpReserve {
			wrapUpReserve = quarter
		}
	}

	forceSubmit := false
	allowInspectGrace := false
	deadlineWrapUpNoted := false
	// Allow up to maxRepairs grace turns strictly for repairing a rejected
	// submit_analysis on the final step (including reading any missing L1 call
	// sites) so 12 steps of evidence are not wasted on a single validation fix.
	for step := 1; step <= maxSteps+maxRepairs; step++ {
		if step > maxSteps && !forceSubmit && !allowInspectGrace {
			break
		}
		res.Steps = step
		stepsLeft := maxSteps - step
		if stepsLeft < 0 {
			stepsLeft = 0
		}

		// If the caller's deadline is approaching and the agent already gathered
		// evidence, force submit_analysis now rather than timing out mid-search.
		if step > 1 && len(ledger.Entries()) > 0 && !forceSubmit && !allowInspectGrace {
			if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= wrapUpReserve {
				forceSubmit = true
				if !deadlineWrapUpNoted {
					deadlineWrapUpNoted = true
					nudge := Message{
						Role:    "user",
						Content: "Time budget is nearly exhausted. Immediately call submit_analysis using the evidence already collected (use 'needs_env_confirmation' with one concrete yes/no question or 'uncertain' if further verification is needed).",
					}
					messages = append(messages, nudge)
					transcript = append(transcript, TranscriptEntry{Step: step, Message: nudge})
				}
			}
		}

		var toolChoice any = "required"
		if allowInspectGrace {
			// A prior submit_analysis was rejected due to uninspected call sites;
			// keep read_file/grep enabled for this grace turn, then force submit next.
			allowInspectGrace = false
			forceSubmit = true
		} else if stepsLeft == 0 || forceSubmit {
			// Force submission on the final step or after a reasoning-limit truncation / repair.
			toolChoice = map[string]any{
				"type":     "function",
				"function": map[string]string{"name": "submit_analysis"},
			}
			forceSubmit = false
		}

		chatResp, err := r.Client.Chat(ctx, ChatRequest{
			Messages:          messages,
			Tools:             tools,
			ToolChoice:        toolChoice,
			ParallelToolCalls: &parallel,
		})
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		if chatResp.Model != "" {
			res.Model = chatResp.Model
		}
		res.Usage.Add(chatResp.Usage)

		assistantMsg := chatResp.Message
		if assistantMsg.Content == "" && len(assistantMsg.ToolCalls) == 0 {
			assistantMsg.Content = "[no tool call returned; finish_reason=" + chatResp.FinishReason + "]"
		}
		// Append assistant turn untouched for valid tool responses (KV-cache friendly).
		messages = append(messages, assistantMsg)
		turnUsage := chatResp.Usage
		transcript = append(transcript, TranscriptEntry{
			Step:         step,
			FinishReason: chatResp.FinishReason,
			ElapsedMS:    chatResp.ElapsedMS,
			Usage:        &turnUsage,
			Message:      assistantMsg,
		})

		if len(chatResp.Message.ToolCalls) == 0 {
			res.Repairs++
			if res.Repairs > maxRepairs {
				res.Error = "model failed to invoke a tool or submit_analysis"
				return res, errors.New(res.Error)
			}
			nudge := "You must call one of the provided tools (list_files, grep, read_file) or call submit_analysis to finish."
			if chatResp.FinishReason == "length" {
				nudge = "Your previous turn hit the output/reasoning token limit before calling a tool. Stop deliberating and immediately call submit_analysis with your best grounded assessment (use 'exploitable' if the vulnerable mode/path is enabled, or 'needs_env_confirmation'/'uncertain' if deployment-dependent)."
				forceSubmit = true
			}
			userMsg := Message{Role: "user", Content: nudge}
			messages = append(messages, userMsg)
			transcript = append(transcript, TranscriptEntry{Step: step, Message: userMsg})
			continue
		}

		var submitted *Submission
		for _, tc := range chatResp.Message.ToolCalls {
			res.ToolCalls++
			if tc.Function.Name == "submit_analysis" {
				var sub Submission
				if uErr := json.Unmarshal([]byte(tc.Function.Arguments), &sub); uErr != nil {
					res.Repairs++
					msg := fmt.Sprintf("invalid submit_analysis JSON: %v. Fix the arguments and call submit_analysis again.", uErr)
					toolMsg := Message{
						Role:       "tool",
						ToolCallID: tc.ID,
						Name:       tc.Function.Name,
						Content:    msg,
					}
					messages = append(messages, toolMsg)
					transcript = append(transcript, TranscriptEntry{Step: step, Message: toolMsg})
					if res.Repairs > maxRepairs {
						res.Error = msg
						return res, errors.New(msg)
					}
					if stepsLeft == 0 || deadlineWrapUpNoted {
						forceSubmit = true
					}
					continue
				}
				vErrs := ledger.ValidateSubmission(sub)
				if len(vErrs) > 0 {
					res.Repairs++
					res.ValidationNotes = append(res.ValidationNotes, vErrs...)
					hasMissingSites := len(ledger.UninspectedCallSites()) > 0
					var hint string
					switch {
					case hasMissingSites && res.Repairs < maxRepairs && !deadlineWrapUpNoted:
						hint = "Call read_file in parallel for the missing call sites now (or call submit_analysis with assessment='uncertain')."
					case hasMissingSites && (stepsLeft == 0 || deadlineWrapUpNoted):
						hint = "Only submit_analysis is enabled on this final repair turn; if required call sites remain unread, submit assessment='uncertain' with your verified findings so far."
					default:
						hint = "Inspect any missing files or fix citations and call submit_analysis again."
					}
					msg := "submit_analysis rejected by deterministic proof gate:\n- " + strings.Join(vErrs, "\n- ") + "\n" + hint
					toolMsg := Message{
						Role:       "tool",
						ToolCallID: tc.ID,
						Name:       tc.Function.Name,
						Content:    msg,
					}
					messages = append(messages, toolMsg)
					transcript = append(transcript, TranscriptEntry{Step: step, Message: toolMsg})
					if res.Repairs > maxRepairs {
						res.Error = "submit_analysis failed validation after max repairs: " + strings.Join(vErrs, "; ")
						return res, errors.New(res.Error)
					}
					if stepsLeft == 0 || deadlineWrapUpNoted {
						if hasMissingSites && res.Repairs < maxRepairs && !deadlineWrapUpNoted {
							allowInspectGrace = true
							forceSubmit = false
						} else {
							forceSubmit = true
						}
					}
					continue
				}
				submitted = &sub
				toolMsg := Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    "accepted",
				}
				messages = append(messages, toolMsg)
				transcript = append(transcript, TranscriptEntry{Step: step, Message: toolMsg})
				continue
			}

			obs := tb.Execute(ctx, tc.Function.Name, tc.Function.Arguments)
			obs = ledger.Record(obs)
			toolMsg := Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    formatToolOutput(obs, stepsLeft, ledger.UninspectedCallSites()),
			}
			messages = append(messages, toolMsg)
			transcript = append(transcript, TranscriptEntry{Step: step, Message: toolMsg})
		}

		if submitted != nil {
			res.Submitted = true
			res.Submission = submitted
			return res, nil
		}
	}

	res.Error = fmt.Sprintf("step budget exhausted (%d steps) without valid submit_analysis", maxSteps)
	return res, errors.New(res.Error)
}

func writeRunArtifacts(dir string, res *Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	analysisBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "analysis.json"), append(analysisBytes, '\n'), 0o644); err != nil {
		return err
	}
	var lines strings.Builder
	for _, m := range res.Transcript {
		b, mErr := json.Marshal(m)
		if mErr != nil {
			continue
		}
		lines.Write(b)
		lines.WriteByte('\n')
	}
	return os.WriteFile(filepath.Join(dir, "transcript.jsonl"), []byte(lines.String()), 0o644)
}
