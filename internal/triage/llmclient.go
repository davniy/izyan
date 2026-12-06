package triage

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	llmDefaultTimeout   = 300 * time.Second
	llmDefaultMaxTokens = 8000
	llmMaxResponseBytes = 16 << 20
	llmRetryDelay       = time.Second
	llmMaxAttempts      = 3
	llmMaxRetryDelay    = 10 * time.Second
)

// LLMConfig configures the built-in OpenAI-compatible chat client.
type LLMConfig struct {
	BaseURL string
	APIKey  string
	Model   string
	// ReasoningEffort is gateway-specific and sent as the top-level
	// reasoning_effort body field after trimming; empty leaves the gateway
	// default in place.
	ReasoningEffort string
	Timeout         time.Duration
	MaxTokens       int
	InsecureTLS     bool
	NoRedirects     bool // refuse redirects when sending diagnostic artifacts
}

// LoadDotEnv loads KEY=VALUE lines from path into the environment. Blank lines
// and lines starting with '#' are ignored, and surrounding single or double
// quotes are stripped from values. Variables already present in the
// environment are never overridden, including ones set to the empty string.
func LoadDotEnv(path string) error {
	return loadDotEnv(path, false)
}

// LoadDiagnosticDotEnv preserves normal dotenv precedence except that a
// conflicting LLM_BASE_URL is rejected rather than silently ignored.
func LoadDiagnosticDotEnv(path string) error {
	return loadDotEnv(path, true)
}

func loadDotEnv(path string, rejectEndpointConflict bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 {
			first, last := value[0], value[len(value)-1]
			if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
				value = value[1 : len(value)-1]
			}
		}
		if current, set := os.LookupEnv(key); set {
			if rejectEndpointConflict && key == "LLM_BASE_URL" &&
				strings.TrimRight(strings.TrimSpace(current), "/") != strings.TrimRight(strings.TrimSpace(value), "/") {
				return fmt.Errorf("triage diagnostic: LLM_BASE_URL conflicts with dotenv file")
			}
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return nil
}

// LLMConfigFromEnv builds a client config from LLM_* variables. The model
// argument overrides LLM_BUILD_MODEL, which in turn falls back to
// LLM_ANALYZE_MODEL. It fails when no base URL or model can be determined.
func LLMConfigFromEnv(model string) (LLMConfig, error) {
	cfg := LLMConfig{
		BaseURL:         strings.TrimSpace(os.Getenv("LLM_BASE_URL")),
		APIKey:          strings.TrimSpace(os.Getenv("LLM_API_KEY")),
		Model:           strings.TrimSpace(model),
		ReasoningEffort: strings.TrimSpace(os.Getenv("LLM_REASONING_EFFORT")),
		Timeout:         llmDefaultTimeout,
		MaxTokens:       llmDefaultMaxTokens,
		InsecureTLS:     llmTruthy(os.Getenv("LLM_INSECURE_TLS")),
	}
	if cfg.Model == "" {
		cfg.Model = strings.TrimSpace(os.Getenv("LLM_BUILD_MODEL"))
	}
	if cfg.Model == "" {
		cfg.Model = strings.TrimSpace(os.Getenv("LLM_ANALYZE_MODEL"))
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("LLM_TIMEOUT_SEC"))); err == nil && v > 0 {
		cfg.Timeout = time.Duration(v) * time.Second
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("LLM_MAX_TOKENS"))); err == nil && v > 0 {
		cfg.MaxTokens = v
	}
	if cfg.BaseURL == "" || cfg.Model == "" {
		return LLMConfig{}, fmt.Errorf("triage: LLM_BASE_URL and LLM_BUILD_MODEL or LLM_ANALYZE_MODEL are required")
	}
	return cfg, nil
}

func llmTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// llmCompleter is a minimal OpenAI-compatible chat client. It is the only
// network model dependency of the engine.
type llmCompleter struct {
	cfg  LLMConfig
	http *http.Client
}

// NewLLMCompleter returns a Completer backed by an OpenAI-compatible
// /chat/completions endpoint.
func NewLLMCompleter(cfg LLMConfig) Completer {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.ReasoningEffort = strings.TrimSpace(cfg.ReasoningEffort)
	if cfg.Timeout <= 0 {
		cfg.Timeout = llmDefaultTimeout
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = llmDefaultMaxTokens
	}
	tr := &http.Transport{}
	if cfg.InsecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec -- explicit opt-in for internal endpoints
	}
	client := &http.Client{Timeout: cfg.Timeout, Transport: tr}
	if cfg.NoRedirects {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &llmCompleter{cfg: cfg, http: client}
}

type llmChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type llmChatRequest struct {
	Model           string           `json:"model"`
	Messages        []llmChatMessage `json:"messages"`
	Temperature     float64          `json:"temperature"`
	MaxTokens       int              `json:"max_tokens"`
	ReasoningEffort string           `json:"reasoning_effort,omitempty"`
}

type llmChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
		TotalTokens      int64 `json:"total_tokens"`
	} `json:"usage"`
}

func (c *llmCompleter) Complete(ctx context.Context, system string, messages []Message) (reply Reply, err error) {
	defer func() { err = c.redact(err) }()
	if c == nil || c.http == nil {
		return Reply{}, fmt.Errorf("triage: llm completer is not configured")
	}
	if c.cfg.BaseURL == "" {
		return Reply{}, fmt.Errorf("triage: llm completer has no base URL")
	}
	chat := make([]llmChatMessage, 0, len(messages)+1)
	if strings.TrimSpace(system) != "" {
		chat = append(chat, llmChatMessage{Role: "system", Content: system})
	}
	for _, m := range messages {
		chat = append(chat, llmChatMessage{Role: m.Role, Content: m.Content})
	}
	body, err := json.Marshal(llmChatRequest{
		Model:           c.cfg.Model,
		Messages:        chat,
		Temperature:     0,
		MaxTokens:       c.cfg.MaxTokens,
		ReasoningEffort: c.cfg.ReasoningEffort,
	})
	if err != nil {
		return Reply{}, fmt.Errorf("triage: encode llm request: %w", err)
	}
	// Three attempts with growing delay: a shared gateway under load answers
	// late or with 503 far more often than it answers wrongly.
	reply, err = c.do(ctx, body)
	for attempt := 1; err != nil && attempt < llmMaxAttempts; attempt++ {
		if ctx.Err() != nil || !llmRetryable(err) {
			return Reply{}, err
		}
		delay := llmRetryDelayFor(err)
		if d := time.Duration(attempt*attempt) * llmRetryDelay; d > delay {
			delay = d
		}
		if delay > llmMaxRetryDelay {
			delay = llmMaxRetryDelay
		}
		if serr := llmSleep(ctx, delay); serr != nil {
			return Reply{}, serr
		}
		reply, err = c.do(ctx, body)
	}
	return reply, err
}

func (c *llmCompleter) do(ctx context.Context, body []byte) (Reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Reply{}, fmt.Errorf("triage: llm request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Reply{}, &llmTransportError{err: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, llmMaxResponseBytes))
	if err != nil {
		return Reply{}, &llmTransportError{err: fmt.Errorf("read response: %w", err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		delay, ok := llmParseRetryAfter(resp.Header.Get("Retry-After"))
		return Reply{}, &llmHTTPError{
			status:        resp.StatusCode,
			body:          llmSnippet(raw),
			retryAfter:    delay,
			hasRetryAfter: ok,
		}
	}
	var parsed llmChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Reply{}, fmt.Errorf("triage: decode llm response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return Reply{}, fmt.Errorf("triage: llm response has no choices")
	}
	choice := parsed.Choices[0]
	var content string
	if choice.Message.Content != nil {
		content = *choice.Message.Content
	}
	return Reply{
		Content:          content,
		RequestedModel:   c.cfg.Model,
		ReturnedModel:    parsed.Model,
		ReasoningEffort:  c.cfg.ReasoningEffort,
		FinishReason:     choice.FinishReason,
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		TotalTokens:      parsed.Usage.TotalTokens,
	}, nil
}

// redact keeps an API key out of error text while preserving the original
// error when it does not mention the key.
func (c *llmCompleter) redact(err error) error {
	if err == nil || c == nil || c.cfg.APIKey == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, c.cfg.APIKey) {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(msg, c.cfg.APIKey, "[redacted]"))
}

type llmTransportError struct {
	err error
}

func (e *llmTransportError) Error() string { return "triage: llm transport: " + e.err.Error() }

func (e *llmTransportError) Unwrap() error { return e.err }

type llmHTTPError struct {
	status        int
	body          string
	retryAfter    time.Duration
	hasRetryAfter bool
}

func (e *llmHTTPError) Error() string {
	status := fmt.Sprintf("%d %s", e.status, http.StatusText(e.status))
	if e.body == "" {
		return "triage: llm HTTP " + status
	}
	return "triage: llm HTTP " + status + ": " + e.body
}

func llmRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var httpErr *llmHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.status == http.StatusTooManyRequests || httpErr.status >= 500
	}
	var transportErr *llmTransportError
	return errors.As(err, &transportErr)
}

func llmRetryDelayFor(err error) time.Duration {
	var httpErr *llmHTTPError
	if errors.As(err, &httpErr) && httpErr.hasRetryAfter {
		if httpErr.retryAfter > llmMaxRetryDelay {
			return llmMaxRetryDelay
		}
		if httpErr.retryAfter < 0 {
			return 0
		}
		return httpErr.retryAfter
	}
	return llmRetryDelay
}

// llmParseRetryAfter accepts both forms allowed by RFC 9110: delay seconds or
// an HTTP date. The ok result distinguishes an absent/invalid header from an
// explicit zero.
func llmParseRetryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			secs = 0
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

func llmSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func llmSnippet(b []byte) string {
	const max = 512
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
