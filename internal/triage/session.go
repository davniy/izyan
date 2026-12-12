package triage

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

const (
	defaultMaxToolCalls         = 24
	defaultMaxLLMCalls          = 40
	defaultMaxObservationPrompt = 24 << 10
	// keepRecentObservations bounds the context: older observation results are
	// replaced by a stub so a long tool loop cannot overflow the model window.
	keepRecentObservations = 6
	maxSessionRepairs      = 2
	// maxRepairReasonBytes bounds each repair reason in the log and the
	// terminal error.
	maxRepairReasonBytes = 300
	// forcedFinalWindow is how much of the case deadline must remain before
	// the session tells the model to answer immediately.
	forcedFinalWindow = 60 * time.Second
)

// Forced-finalization budget labels. When a budget is about to run out the
// session appends one instruction to answer with the final turn only; the
// label records which budget triggered it.
const (
	forcedFinalTools = "tool calls exhausted"
	forcedFinalCalls = "model calls exhausted"
	forcedFinalTime  = "time budget exhausted"
)

// finalAnswer is the content of a {"final":{...}} turn.
type finalAnswer struct {
	Category            Category               `json:"category,omitempty"`
	Assessment          semanticAssessment     `json:"assessment,omitempty"`
	DecisiveIssue       string                 `json:"decisive_issue,omitempty"`
	DeploymentCondition string                 `json:"deployment_condition,omitempty"`
	Configuration       *semanticConfiguration `json:"configuration,omitempty"`
	Confidence          string                 `json:"confidence"`
	Summary             string                 `json:"summary"`
	Claims              []Claim                `json:"claims"`
	OpenQuestions       []string               `json:"open_questions"`
}

// turnEnvelope is one assistant turn. Exactly one of Tool and Final is used;
// an unknown or empty tool is a protocol error.
type turnEnvelope struct {
	Tool       string          `json:"tool"`
	Args       map[string]any  `json:"args"`
	Why        string          `json:"why"`
	Final      json.RawMessage `json:"final"`
	Assessment json.RawMessage `json:"assessment"`
}

// session is the mutable state of one bounded tool-call conversation. A
// sessionResult views it; a finished session keeps the transcript and every
// budget so a continuation starts where the previous answer stopped.
type session struct {
	cfg    Config
	env    Env
	system string
	seed   []Observation
	id     string

	messages     []Message
	observations map[string]Observation
	usage        Usage
	model        ModelInfo
	repairs      int
	// lastRepair keeps the most recent unusable-turn reason for the terminal
	// error that ends the session.
	lastRepair string
	// forcedFinal records that the session already demanded the final answer
	// once; a further tool call is then a protocol error.
	forcedFinal bool
	// lastResort records that the session already asked once for a
	// category-only answer after the repair budget ran out.
	lastResort bool
	final      *finalAnswer

	observationPrefix string
	evidenceReview    bool

	maxTools int
	maxCalls int
	maxObs   int
	timeout  time.Duration
}

// sessionResult is everything a session produced, including partial state on
// error so the caller can still report usage.
type sessionResult struct {
	Final        *finalAnswer
	Observations map[string]Observation
	Usage        Usage
	Model        ModelInfo
	Repairs      int
	// ForcedFinal records that the session already demanded the final answer
	// once; a further tool call is then a protocol error.
	ForcedFinal bool

	session *session
}

// Transcript returns the chat turns of the session in order, without the
// system prompt. It lets a reader see what the model was shown and replied.
func (r *sessionResult) Transcript() []Message {
	if r == nil || r.session == nil {
		return nil
	}
	return r.session.messages
}

// runSession drives the bounded tool-call protocol. It returns an error for
// every unrecoverable malformed turn and for a tool call issued after the
// session demanded the final answer; it never invents a final answer.
func runSession(ctx context.Context, cfg Config, env Env, g *ModuleGraph, seed []Observation) (*sessionResult, error) {
	s, err := newSession(cfg, env, g, seed)
	if err != nil {
		return nil, err
	}
	res := &sessionResult{session: s}
	err = s.continueToFinal(ctx, "", false)
	res.refresh()
	return res, err
}

// newSession builds the initial transcript and records the seed observations
// as citable evidence with their original ids. The environment is the one the
// case already measured: a scan taken before the session, and later the lazy
// scan, stay visible to every tool call and replay.
func newSession(cfg Config, env Env, g *ModuleGraph, seed []Observation) (*session, error) {
	if cfg.Completer == nil {
		return nil, fmt.Errorf("triage session: no completer configured")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultCaseTimeout
	}
	maxTools := cfg.MaxToolCalls
	if maxTools <= 0 {
		maxTools = defaultMaxToolCalls
	}
	maxCalls := cfg.MaxLLMCalls
	if maxCalls <= 0 {
		maxCalls = defaultMaxLLMCalls
	}
	maxObs := cfg.MaxObservationBytes
	if maxObs <= 0 {
		maxObs = defaultMaxObservationPrompt
	}
	s := &session{
		cfg:          cfg,
		env:          env,
		id:           "ses_" + rand.Text(),
		system:       BuildSystemPromptFor(env.Shipped),
		seed:         seed,
		observations: map[string]Observation{},
		maxTools:     maxTools,
		maxCalls:     maxCalls,
		maxObs:       maxObs,
		timeout:      timeout,
	}
	for _, o := range seed {
		if strings.TrimSpace(o.ID) == "" {
			continue
		}
		s.observations[o.ID] = o
	}
	s.messages = []Message{{Role: "user", Content: BuildUserPrompt(&cfg, env.Advisory, g, s.seed)}}
	return s, nil
}

// Continue appends feedback to the finished transcript and runs the same
// bounded loop until the next valid final answer. Budgets, repairs and the
// forced-final flag carry over; the new answer replaces Final. On error Final
// keeps the last valid answer and Usage includes the calls already spent.
func (r *sessionResult) Continue(ctx context.Context, feedback string) error {
	if r == nil || r.session == nil {
		return fmt.Errorf("triage session: result is not continuable")
	}
	err := r.session.continueToFinal(ctx, feedback, false)
	r.refresh()
	return err
}

// ContinueFinalOnce appends feedback and allows exactly one completion call,
// which must be the final answer. It shares the session's protocol, budgets,
// accounting and transcript; a tool request, a malformed reply or a budget or
// deadline overrun is an error and never spends a repair turn. Final is
// replaced only by a valid final answer.
func (r *sessionResult) ContinueFinalOnce(ctx context.Context, feedback string) error {
	if r == nil || r.session == nil {
		return fmt.Errorf("triage session: result is not continuable")
	}
	err := r.session.continueToFinal(ctx, feedback, true)
	r.refresh()
	return err
}

// refresh copies the session state into the result view.
func (r *sessionResult) refresh() {
	s := r.session
	r.Final = s.final
	r.Observations = s.observations
	r.Usage = s.usage
	r.Model = s.model
	r.Repairs = s.repairs
	r.ForcedFinal = s.forcedFinal
}

// continueToFinal runs the protocol loop until the model produces a valid
// final answer. A non-empty feedback is appended as one user turn first. In
// singleReply mode the loop makes exactly one completion attempt, which must be
// a valid final answer: a tool request, malformed output or a validation
// failure is returned as an error instead of spending a repair or a tool call.
func (s *session) continueToFinal(ctx context.Context, feedback string, singleReply bool) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	ctx = context.WithValue(ctx, llmSessionIDKey{}, s.id)
	if singleReply {
		// A turn that cannot be attempted must not enter the transcript: the
		// caller keeps the previous answer and reports the overrun.
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("triage session: %w", err)
		}
		if s.usage.LLMCalls >= s.maxCalls {
			return fmt.Errorf("triage session: completion budget exhausted after %d model calls", s.usage.LLMCalls)
		}
	}
	if feedback != "" {
		s.messages = append(s.messages, Message{Role: "user", Content: feedback})
	}

	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("triage session: %w", err)
		}
		if s.usage.LLMCalls >= s.maxCalls {
			return fmt.Errorf("triage session: completion budget exhausted after %d model calls", s.usage.LLMCalls)
		}
		if !singleReply {
			switch {
			case s.usage.LLMCalls == s.maxCalls-1:
				s.forceFinal(forcedFinalCalls)
			case deadlineWithin(ctx, forcedFinalWindow):
				s.forceFinal(forcedFinalTime)
			}
		}

		callStarted := time.Now()
		reply, err := s.cfg.Completer.Complete(ctx, s.system, elideObservations(s.messages, keepRecentObservations))
		if err != nil {
			logf(s.cfg, "triage: model call %d failed after %s", s.usage.LLMCalls+1, time.Since(callStarted).Round(time.Millisecond))
			return fmt.Errorf("triage session: model call %d: %w", s.usage.LLMCalls+1, err)
		}
		s.usage.LLMCalls++
		// A stalled gateway answers after minutes, not seconds; the slowest call
		// says whether the case time went to the model or elsewhere.
		elapsed := time.Since(callStarted)
		logf(s.cfg, "triage: model call %d: %s, %d completion tokens",
			s.usage.LLMCalls, elapsed.Round(time.Millisecond), reply.CompletionTokens)
		if ms := elapsed.Milliseconds(); ms > s.usage.SlowestCallMS {
			s.usage.SlowestCallMS = ms
		}
		s.usage.PromptTokens += reply.PromptTokens
		s.usage.CompletionTokens += reply.CompletionTokens
		s.usage.TotalTokens += reply.TotalTokens
		if reply.RequestedModel != "" {
			s.model.Requested = reply.RequestedModel
		}
		if reply.ReturnedModel != "" {
			s.model.Returned = reply.ReturnedModel
		}
		if reply.ReasoningEffort != "" {
			s.model.ReasoningEffort = reply.ReasoningEffort
		}

		s.messages = append(s.messages, Message{Role: "assistant", Content: reply.Content})
		content := stripReasoningBlocks(reply.Content)
		raw := nativeToolTurn(content)
		if raw == "" {
			raw = extractJSONObject(content)
		} else {
			logf(s.cfg, "triage: normalized native model tool call")
		}
		if raw == "" {
			// A quote with unescaped double quotes breaks the string-aware
			// scanner. The whole reply is still one object from the first to
			// the last brace; try that span before asking for a repair.
			if span := braceSpan(content); span != "" {
				var probe turnEnvelope
				if err := unmarshalLenient(span, &probe); err == nil {
					raw = span
				}
			}
		}
		if raw == "" {
			reason := "reply contains no JSON object"
			if strings.Contains(reply.Content, "{") {
				reason = "reply is not one decodable JSON object; keep every quote a single-line fragment without double quotes or backslashes"
			}
			if singleReply {
				return fmt.Errorf("triage session: final reply: %s", reason)
			}
			if err := s.repair(reason, reply.Content); err != nil {
				return err
			}
			continue
		}
		// Keep only the action as the assistant turn: a model that appends an
		// imagined observation or a second draft must not be fed its own text back.
		s.messages[len(s.messages)-1].Content = raw
		var turn turnEnvelope
		if err := unmarshalLenient(raw, &turn); err != nil {
			if singleReply {
				return fmt.Errorf("triage session: final reply is not valid JSON: %w", err)
			}
			if rerr := s.repair("turn is not valid JSON: "+err.Error()+"; keep every quote a single-line fragment without double quotes or backslashes", reply.Content); rerr != nil {
				return rerr
			}
			continue
		}
		if s.evidenceReview && strings.TrimSpace(turn.Tool) == "" && !hasFinal(turn.Final) && len(turn.Assessment) != 0 {
			turn.Final = json.RawMessage(raw)
		}

		// A turn is exactly one action: either a tool call or the final
		// answer, never both and never a final the policy cannot read.
		if strings.TrimSpace(turn.Tool) != "" && hasFinal(turn.Final) {
			if singleReply {
				return fmt.Errorf("triage session: final reply has both tool and final; exactly one action is required")
			}
			if err := s.repair("turn has both tool and final; reply with exactly one", reply.Content); err != nil {
				return err
			}
			continue
		}
		if hasFinal(turn.Final) {
			var final finalAnswer
			if err := unmarshalLenient(string(turn.Final), &final); err != nil {
				if singleReply {
					return fmt.Errorf("triage session: final answer is invalid: %w", err)
				}
				if rerr := s.repair("final answer is invalid: "+err.Error(), reply.Content); rerr != nil {
					return rerr
				}
				continue
			}
			validateFinal := finalAnswerProblem
			if s.evidenceReview {
				validateFinal = semanticReviewAnswerProblem
			}
			if problem := validateFinal(&final, s.lastResort); problem != "" {
				if singleReply {
					return fmt.Errorf("triage session: final answer: %s", problem)
				}
				if err := s.repair(problem, reply.Content); err != nil {
					return err
				}
				continue
			}
			s.final = &final
			return nil
		}
		if singleReply {
			// A tool request, or a turn with neither action, cannot become the
			// one required final answer, and this mode never executes a tool.
			if strings.TrimSpace(turn.Tool) == "" {
				return fmt.Errorf("triage session: final reply has neither a tool nor a final answer")
			}
			return fmt.Errorf("triage session: final reply requested tool %q; a final answer is required", turn.Tool)
		}

		kind := ObservationKind(strings.TrimSpace(turn.Tool))
		if !knownTool(kind) {
			reason := fmt.Sprintf("unknown tool %q; valid tools are read, search, symbols, modules, toolchain, fixcheck, releasecheck, generated, govulncheck, fetch", turn.Tool)
			if strings.TrimSpace(turn.Tool) == "" {
				reason = "missing tool; reply with a tool call or a final answer"
			}
			if err := s.repair(reason, reply.Content); err != nil {
				return err
			}
			continue
		}
		if s.forcedFinal {
			return fmt.Errorf("triage session: tool call %q after finalization was forced; the final answer is required", turn.Tool)
		}
		if s.usage.ToolCalls >= s.maxTools {
			s.forceFinal(forcedFinalTools)
			continue
		}

		args := turn.Args
		if args == nil {
			args = map[string]any{}
		}
		obs := Observation{
			ID:   fmt.Sprintf("%s-%d", nonEmpty(s.observationPrefix, "obs"), s.usage.ToolCalls+1),
			Kind: kind,
			Args: args,
		}
		result, hash, execErr := ExecuteObservation(ctx, s.env, kind, args)
		if execErr != nil {
			obs.Error = execErr.Error()
		} else {
			obs.Result = result
			obs.Hash = hash
		}
		s.observations[obs.ID] = obs
		s.usage.ToolCalls++
		s.messages = append(s.messages, Message{Role: "user", Content: observationPrompt(obs, s.maxObs)})
		logf(s.cfg, "triage: %s %s (%d bytes)", obs.ID, kind, len(obs.Result))
	}
}

// nativeToolTurn handles a DeepSeek gateway response that uses its native
// tool envelope. Keep only the first call, as the session allows one action
// per turn. The regular tool validator and budgets still apply.
func nativeToolTurn(content string) string {
	const start, end = "<｜DSML｜ calls>", "</｜DSML｜ calls>"
	content = strings.TrimSpace(content)
	if !strings.HasPrefix(content, start) || !strings.HasSuffix(content, end) {
		return ""
	}
	var message struct {
		XMLName xml.Name `xml:"calls"`
		Calls   []struct {
			Name       string `xml:"name,attr"`
			Parameters []struct {
				Name   string `xml:"name,attr"`
				String string `xml:"string,attr"`
				Value  string `xml:",chardata"`
			} `xml:"parameter"`
		} `xml:"invoke"`
	}
	markup := strings.NewReplacer("<｜DSML｜ ", "<", "</｜DSML｜ ", "</").Replace(content)
	if err := xml.Unmarshal([]byte(markup), &message); err != nil || len(message.Calls) == 0 {
		return ""
	}
	call := message.Calls[0]
	args := make(map[string]any, len(call.Parameters))
	for _, parameter := range call.Parameters {
		if _, duplicate := args[parameter.Name]; duplicate || parameter.Name == "" {
			return ""
		}
		switch parameter.String {
		case "true":
			args[parameter.Name] = parameter.Value
		case "false":
			var value any
			if err := json.Unmarshal([]byte(parameter.Value), &value); err != nil {
				return ""
			}
			args[parameter.Name] = value
		default:
			return ""
		}
	}
	encoded, err := json.Marshal(turnEnvelope{Tool: call.Name, Args: args})
	if err != nil {
		return ""
	}
	return string(encoded)
}

// forceFinal appends the one-time instruction that the next model call must be
// the final answer. Later triggers are no-ops: the model gets one warning, and
// a tool call after it is an error.
func (s *session) forceFinal(budget string) {
	if s.forcedFinal {
		return
	}
	s.forcedFinal = true
	s.messages = append(s.messages, Message{Role: "user", Content: forcedFinalMessage(budget)})
}

// forcedFinalMessage renders the budget notice as the same JSON-object wire
// form every other user turn uses.
func forcedFinalMessage(budget string) string {
	raw, err := json.Marshal(map[string]string{
		"budget":      budget,
		"instruction": "Reply now with the final answer only.",
	})
	if err != nil {
		return `{"budget":"` + budget + `","instruction":"Reply now with the final answer only."}`
	}
	return string(raw)
}

// deadlineWithin reports whether ctx has a deadline less than window away.
func deadlineWithin(ctx context.Context, window time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return ok && time.Until(deadline) < window
}

// finalAnswerProblem names the first reason a final answer cannot be accepted
// as a decision proposal. An empty string means the answer is well formed.
// An uncertain answer may carry no claims: the policy maps it to UNKNOWN
// without needing evidence, so demanding a claim would only burn repairs.
// finalAnswerProblem reports why a final answer cannot be read. A category-only
// answer is accepted only after the last-resort turn: the policy then yields
// UNKNOWN with the model's category instead of a failed run.
func finalAnswerProblem(final *finalAnswer, categoryOnly bool) string {
	if !final.Category.Valid() {
		if strings.TrimSpace(string(final.Category)) == "" {
			return "final answer needs a category; use one of " + categoryNames()
		}
		return fmt.Sprintf("final answer category %q is not valid; use one of %s", final.Category, categoryNames())
	}
	if len(final.Claims) == 0 && final.Category != CategoryUncertain && !categoryOnly {
		return "final answer needs at least one claim"
	}
	return ""
}

func categoryNames() string {
	names := make([]string, len(Categories))
	for i, c := range Categories {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}

// repair appends a repair instruction and enforces the repair budget. Every
// issued repair is logged; the terminal error carries the last reason so a
// failed run says what the model kept getting wrong.
func (s *session) repair(reason, content string) error {
	logReason := truncateForPrompt(reason, maxRepairReasonBytes)
	s.lastRepair = logReason
	if s.repairs >= maxSessionRepairs {
		if !s.lastResort {
			// Two undecodable replies in a row: ask once for the smallest
			// valid answer so the run abstains with the model's category
			// instead of failing without one.
			s.lastResort = true
			instruction := lastResortInstruction(logReason)
			if s.evidenceReview {
				instruction = "Reply now with a final answer in the evidence review format. " + logReason
			}
			s.messages = append(s.messages, Message{Role: "user", Content: instruction})
			logf(s.cfg, "triage: last resort: asking for a final answer")
			return nil
		}
		snippet := truncateForPrompt(strings.Join(strings.Fields(content), " "), 160)
		return fmt.Errorf("triage session: model produced an unusable turn after %d repairs: %s (last repair: %s)",
			s.repairs, snippet, logReason)
	}
	s.repairs++
	logf(s.cfg, "triage: repair %d: %s", s.repairs, logReason)
	instruction := repairInstruction(reason)
	if s.evidenceReview {
		instruction = "Correct the previous turn and reply with exactly one tool call or final answer in the evidence review format. " + logReason
	}
	s.messages = append(s.messages, Message{Role: "user", Content: instruction})
	return nil
}

func repairInstruction(reason string) string {
	raw, err := json.Marshal(map[string]any{
		"repair": reason,
		"instruction": "Reply with exactly one JSON object and nothing else: either " +
			`{"tool":"read|search|symbols|modules|toolchain|fixcheck|releasecheck|generated|govulncheck|fetch","args":{...},"why":"..."} ` +
			`or {"final":{"category":"...","confidence":"high|medium|low","summary":"...",` +
			`"claims":[...],"open_questions":[...]}}.`,
	})
	if err != nil {
		return `{"repair":"invalid turn","instruction":"Reply with exactly one JSON object."}`
	}
	return string(raw)
}

func hasFinal(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null"
}

func knownTool(k ObservationKind) bool {
	switch k {
	case KindRead, KindSearch, KindSymbols, KindModules, KindToolchain, KindFixCheck, KindReleaseCheck, KindGenerated, KindGovulncheck, KindFetch:
		return true
	}
	return false
}

// observationPrompt renders one observation as a user turn, bounding the
// result text. The Observation keeps the full canonical result.
func observationPrompt(o Observation, maxResult int) string {
	view := struct {
		ID     string          `json:"id"`
		Kind   ObservationKind `json:"kind"`
		Args   map[string]any  `json:"args"`
		Result string          `json:"result,omitempty"`
		Error  string          `json:"error,omitempty"`
	}{
		ID:    o.ID,
		Kind:  o.Kind,
		Args:  o.Args,
		Error: o.Error,
	}
	if o.Error == "" {
		view.Result = truncateForPrompt(o.Result, maxResult)
	}
	raw, err := json.Marshal(map[string]any{"observation": view})
	if err != nil {
		return `{"observation":{"error":"observation could not be rendered"}}`
	}
	return string(raw)
}

// unmarshalLenient decodes one JSON object, retrying after lenientJSON when
// the reply carries a raw control byte inside a string literal or a trailing
// comma. A successful repair is transparent: it consumes no repair turn.
func unmarshalLenient(raw string, v any) error {
	first := json.Unmarshal([]byte(raw), v)
	if first == nil {
		return nil
	}
	fixed := lenientJSON(raw)
	if fixed == raw {
		return first
	}
	if err := json.Unmarshal([]byte(fixed), v); err != nil {
		return first
	}
	return nil
}

// lenientJSON makes three small-model malformations decodable: raw newlines,
// carriage returns and tabs inside string literals are escaped, a comma before
// a closing brace or bracket is dropped, and a closing-bracket tail that does
// not match the open stack is rewritten to the closers the stack requires.
// Bytes outside strings are otherwise untouched, so a valid object round-trips
// unchanged.
func lenientJSON(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	inString := false
	escaped := false
	for i := range len(raw) {
		c := raw[i]
		if inString {
			switch {
			case escaped:
				escaped = false
				b.WriteByte(c)
			case c == '\\':
				escaped = true
				b.WriteByte(c)
			case c == '"':
				inString = false
				b.WriteByte(c)
			case c == '\n':
				b.WriteString(`\n`)
			case c == '\r':
				b.WriteString(`\r`)
			case c == '\t':
				b.WriteString(`\t`)
			default:
				b.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			b.WriteByte(c)
		case ',':
			j := i + 1
			for j < len(raw) && isJSONSpace(raw[j]) {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return repairBracketTail(b.String())
}

// repairBracketTail rewrites a reply whose first mismatched closing bracket
// starts a tail made only of closers and JSON whitespace: the prefix is kept
// and the open stack's closers are written in reverse order. The result is
// accepted only when it decodes, so a truncation, a mismatch followed by
// payload, or an earlier syntax error is returned unchanged.
func repairBracketTail(raw string) string {
	stack := make([]byte, 0, 8)
	inString := false
	escaped := false
	for i := range len(raw) {
		c := raw[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			if len(stack) > 0 && bracketCloses(stack[len(stack)-1], c) {
				stack = stack[:len(stack)-1]
				continue
			}
			if !closerTailOnly(raw[i:]) {
				return raw
			}
			var b strings.Builder
			b.Grow(len(raw) + len(stack))
			b.WriteString(raw[:i])
			for j := len(stack) - 1; j >= 0; j-- {
				b.WriteByte(bracketCloser(stack[j]))
			}
			candidate := b.String()
			var probe any
			if err := json.Unmarshal([]byte(candidate), &probe); err != nil {
				return raw
			}
			return candidate
		}
	}
	return raw
}

// bracketCloses reports whether closer matches the open bracket.
func bracketCloses(open, closer byte) bool {
	return (open == '{' && closer == '}') || (open == '[' && closer == ']')
}

// bracketCloser returns the closer an open bracket needs.
func bracketCloser(open byte) byte {
	if open == '{' {
		return '}'
	}
	return ']'
}

// closerTailOnly reports whether s is closing brackets and JSON whitespace
// alone: the only tail the bracket repair may replace.
func closerTailOnly(s string) bool {
	for i := range s {
		if c := s[i]; c != '}' && c != ']' && !isJSONSpace(c) {
			return false
		}
	}
	return true
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// stripReasoningBlocks removes inline chain-of-thought before JSON extraction.
// A closed <think...>...</think...> span is dropped anywhere in the reply, tags
// matched case-insensitively. An unclosed block is dropped to the end of its
// paragraph (the first blank line) or to the end of the reply, so a JSON
// answer that follows a malformed block stays readable.
func stripReasoningBlocks(s string) string {
	for {
		start := indexFold(s, "<think")
		if start < 0 {
			return s
		}
		openEnd := strings.IndexByte(s[start:], '>')
		if openEnd < 0 {
			return s[:start]
		}
		rest := s[start+openEnd+1:]
		end := indexFold(rest, "</think")
		if end < 0 {
			tail := rest
			if i := strings.Index(tail, "\n\n"); i >= 0 {
				tail = tail[i+2:]
			} else {
				tail = ""
			}
			return s[:start] + tail
		}
		closeEnd := strings.IndexByte(rest[end:], '>')
		if closeEnd < 0 {
			return s[:start]
		}
		s = s[:start] + rest[end+closeEnd+1:]
	}
}

// indexFold returns the byte index of the first case-insensitive occurrence of
// substr in s, or -1. Tags are ASCII, so a folded scan keeps byte offsets
// aligned even when the reply contains multi-byte text.
func indexFold(s, substr string) int {
	n := len(substr)
	for i := 0; i+n <= len(s); i++ {
		if strings.EqualFold(s[i:i+n], substr) {
			return i
		}
	}
	return -1
}

// extractJSONObject returns the first balanced {...} object in s, honoring
// strings and escapes. It returns "" when no complete object exists or when
// the remainder holds another object: a turn is exactly one JSON object.
func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return ""
	}
	depth := 0
	inString := false
	escaped := false
	end := -1
scan:
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
				break scan
			}
		}
	}
	if end < 0 {
		return ""
	}
	// Anything after the first balanced object is ignored: some models append
	// an imagined observation or a second draft after their action.
	return s[start : end+1]
}

// braceSpan returns the text from the first to the last brace of s, or ""
// when s has no braces.
func braceSpan(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return ""
	}
	return s[start : end+1]
}

// lastResortInstruction is the final attempt to obtain a decodable answer: a
// category and one plain sentence, nothing that can break the JSON.
func lastResortInstruction(reason string) string {
	raw, err := json.Marshal(map[string]string{
		"repair": reason,
		"instruction": "Your last replies could not be decoded. Reply with exactly this JSON and nothing else, " +
			"filling only the category and a one-sentence summary without double quotes: " +
			`{"final":{"category":"<one category name>","confidence":"low","summary":"<one sentence>","claims":[],"open_questions":[]}}`,
	})
	if err != nil {
		return `{"repair":"undecodable reply","instruction":"Reply with a category-only final answer."}`
	}
	return string(raw)
}

// elideObservations returns the transcript as the model should see it: the
// most recent observations in full, older ones as a stub that keeps the id (so
// claims can still cite them) and the byte count. The first user message and
// every non-observation turn are untouched. The transcript itself is not
// modified.
func elideObservations(messages []Message, keep int) []Message {
	if keep < 0 {
		keep = 0
	}
	var obsIdx []int
	for i, m := range messages {
		if m.Role == "user" && strings.HasPrefix(strings.TrimSpace(m.Content), "{\"observation\"") {
			obsIdx = append(obsIdx, i)
		}
	}
	if len(obsIdx) <= keep {
		return messages
	}
	out := make([]Message, len(messages))
	copy(out, messages)
	for _, i := range obsIdx[:len(obsIdx)-keep] {
		id := ""
		var probe struct {
			Observation struct {
				ID string `json:"id"`
			} `json:"observation"`
		}
		if json.Unmarshal([]byte(out[i].Content), &probe) == nil {
			id = probe.Observation.ID
		}
		stub, _ := json.Marshal(map[string]any{
			"observation": map[string]any{
				"id":     id,
				"elided": true,
				"bytes":  len(out[i].Content),
				"note":   "result omitted to bound the context; re-run the tool if you need it again",
			},
		})
		out[i].Content = string(stub)
	}
	return out
}
