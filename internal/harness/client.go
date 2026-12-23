package harness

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
	defaultTimeoutSec = 240
	defaultMaxTokens  = 4096
	maxTokensCeiling  = 8192
	maxResponseBytes  = 8 << 20
	maxHTTPRetries    = 3
)

// ClientConfig configures the OpenAI-compatible chat completions client.
type ClientConfig struct {
	BaseURL         string
	APIKey          string
	Model           string
	ReasoningEffort string
	Timeout         time.Duration
	MaxTokens       int
	InsecureTLS     bool
}

// LoadDotEnv loads KEY=VALUE pairs from path without overriding existing env vars.
func LoadDotEnv(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if _, exists := os.LookupEnv(k); exists {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}

// ConfigFromEnv builds ClientConfig from standard LLM_* environment variables.
func ConfigFromEnv(modelOverride string) (ClientConfig, error) {
	cfg := ClientConfig{
		BaseURL:         strings.TrimSpace(os.Getenv("LLM_BASE_URL")),
		APIKey:          strings.TrimSpace(os.Getenv("LLM_API_KEY")),
		Model:           strings.TrimSpace(modelOverride),
		ReasoningEffort: strings.TrimSpace(os.Getenv("LLM_REASONING_EFFORT")),
		Timeout:         defaultTimeoutSec * time.Second,
		MaxTokens:       defaultMaxTokens,
		InsecureTLS:     isTruthy(os.Getenv("LLM_INSECURE_TLS")),
	}
	if cfg.Model == "" {
		cfg.Model = strings.TrimSpace(os.Getenv("LLM_ANALYZE_MODEL"))
	}
	if cfg.Model == "" {
		cfg.Model = strings.TrimSpace(os.Getenv("LLM_BUILD_MODEL"))
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("LLM_TIMEOUT_SEC"))); err == nil && v > 0 {
		cfg.Timeout = time.Duration(v) * time.Second
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("LLM_MAX_TOKENS"))); err == nil && v > 0 {
		cfg.MaxTokens = v
	}
	if cfg.MaxTokens > maxTokensCeiling {
		cfg.MaxTokens = maxTokensCeiling
	}
	if cfg.BaseURL == "" || cfg.Model == "" {
		return ClientConfig{}, errors.New("harness: LLM_BASE_URL and LLM_ANALYZE_MODEL (or LLM_BUILD_MODEL) are required")
	}
	return cfg, nil
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Message is one OpenAI-compatible chat message (append-only in the harness).
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

// ToolCall represents one native function call requested by the model.
type ToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the function name and JSON-encoded arguments.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolDefinition declares one tool in OpenAI function-calling format.
type ToolDefinition struct {
	Type     string       `json:"type"`
	Function FunctionSpec `json:"function"`
}

// FunctionSpec describes a tool's name, purpose, and JSON Schema parameters.
type FunctionSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

// ChatRequest is one model invocation issued by the harness.
type ChatRequest struct {
	Messages          []Message
	Tools             []ToolDefinition
	ToolChoice        any // nil, "auto", "required", or specific tool object
	ParallelToolCalls *bool
	ResponseFormat    any // optional JSON schema response_format
	MaxTokens         int
	ReasoningEffort   string // optional per-request override
}

// Usage captures token accounting including KV-cache hits and reasoning tokens.
type Usage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CachedTokens     int64 `json:"cached_tokens,omitempty"`
	CompletionTokens int64 `json:"completion_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens,omitempty"`
	TotalTokens      int64 `json:"total_tokens"`
}

func (u *Usage) Add(other Usage) {
	u.PromptTokens += other.PromptTokens
	u.CachedTokens += other.CachedTokens
	u.CompletionTokens += other.CompletionTokens
	u.ReasoningTokens += other.ReasoningTokens
	u.TotalTokens += other.TotalTokens
}

// ChatResponse is the parsed assistant message and telemetry from one LLM call.
type ChatResponse struct {
	Model        string
	Message      Message
	FinishReason string
	Usage        Usage
	ElapsedMS    int64
}

// Completer is the minimal model interface used by the agentic loop.
type Completer interface {
	Chat(ctx context.Context, req ChatRequest) (ChatResponse, error)
}

// Client implements Completer against an OpenAI-compatible /chat/completions endpoint.
type Client struct {
	cfg  ClientConfig
	http *http.Client
}

// NewClient constructs a Client from cfg.
func NewClient(cfg ClientConfig) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeoutSec * time.Second
	}
	if cfg.MaxTokens <= 0 || cfg.MaxTokens > maxTokensCeiling {
		cfg.MaxTokens = defaultMaxTokens
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
	}
	if cfg.InsecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // explicit opt-in for internal endpoints
	}
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: cfg.Timeout, Transport: tr},
	}
}

type wireChatRequest struct {
	Model             string           `json:"model"`
	Messages          []Message        `json:"messages"`
	Tools             []ToolDefinition `json:"tools,omitempty"`
	ToolChoice        any              `json:"tool_choice,omitempty"`
	ParallelToolCalls *bool            `json:"parallel_tool_calls,omitempty"`
	ResponseFormat    any              `json:"response_format,omitempty"`
	Temperature       float64          `json:"temperature"`
	MaxTokens         int              `json:"max_tokens"`
	ReasoningEffort   string           `json:"reasoning_effort,omitempty"`
}

type wireChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role      string     `json:"role"`
			Content   *string    `json:"content"`
			ToolCalls []ToolCall `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int64 `json:"prompt_tokens"`
		CompletionTokens    int64 `json:"completion_tokens"`
		TotalTokens         int64 `json:"total_tokens"`
		PromptTokensDetails *struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails *struct {
			ReasoningTokens int64 `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Chat sends a chat completion request with bounded retry on 429/5xx errors.
func (c *Client) Chat(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	if c == nil || c.http == nil {
		return ChatResponse{}, errors.New("harness: client is not configured")
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 || maxTokens > maxTokensCeiling {
		maxTokens = c.cfg.MaxTokens
	}
	reasoningEffort := strings.TrimSpace(req.ReasoningEffort)
	if reasoningEffort == "" {
		reasoningEffort = c.cfg.ReasoningEffort
	}
	payload := wireChatRequest{
		Model:             c.cfg.Model,
		Messages:          req.Messages,
		Tools:             req.Tools,
		ToolChoice:        req.ToolChoice,
		ParallelToolCalls: req.ParallelToolCalls,
		ResponseFormat:    req.ResponseFormat,
		Temperature:       0,
		MaxTokens:         maxTokens,
		ReasoningEffort:   reasoningEffort,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("harness: encode request: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt < maxHTTPRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(attempt*2) * time.Second
			select {
			case <-ctx.Done():
				return ChatResponse{}, ctx.Err()
			case <-time.After(delay):
			}
		}
		resp, retryable, err := c.doOnce(ctx, body)
		if err == nil {
			return resp, nil
		}
		lastErr = c.redactErr(err)
		if !retryable || ctx.Err() != nil {
			return ChatResponse{}, lastErr
		}
	}
	return ChatResponse{}, lastErr
}

func (c *Client) doOnce(ctx context.Context, body []byte) (ChatResponse, bool, error) {
	started := time.Now()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return ChatResponse{}, false, fmt.Errorf("harness: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	httpResp, err := c.http.Do(httpReq)
	if err != nil {
		return ChatResponse{}, true, fmt.Errorf("harness: http post: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err != nil {
		return ChatResponse{}, true, fmt.Errorf("harness: read response: %w", err)
	}
	if httpResp.StatusCode == http.StatusTooManyRequests || httpResp.StatusCode >= 500 {
		return ChatResponse{}, true, fmt.Errorf("harness: http %d: %s", httpResp.StatusCode, truncateText(string(raw), 300))
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return ChatResponse{}, false, fmt.Errorf("harness: http %d: %s", httpResp.StatusCode, truncateText(string(raw), 300))
	}

	var decoded wireChatResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return ChatResponse{}, false, fmt.Errorf("harness: decode response: %w", err)
	}
	if decoded.Error != nil && decoded.Error.Message != "" {
		return ChatResponse{}, false, fmt.Errorf("harness: api error: %s", decoded.Error.Message)
	}
	if len(decoded.Choices) == 0 {
		return ChatResponse{}, false, errors.New("harness: empty choices in response")
	}

	ch := decoded.Choices[0]
	content := ""
	if ch.Message.Content != nil {
		content = *ch.Message.Content
	}
	role := ch.Message.Role
	if role == "" {
		role = "assistant"
	}
	usage := Usage{
		PromptTokens:     decoded.Usage.PromptTokens,
		CompletionTokens: decoded.Usage.CompletionTokens,
		TotalTokens:      decoded.Usage.TotalTokens,
	}
	if decoded.Usage.PromptTokensDetails != nil {
		usage.CachedTokens = decoded.Usage.PromptTokensDetails.CachedTokens
	}
	if decoded.Usage.CompletionTokensDetails != nil {
		usage.ReasoningTokens = decoded.Usage.CompletionTokensDetails.ReasoningTokens
	}
	return ChatResponse{
		Model: decoded.Model,
		Message: Message{
			Role:      role,
			Content:   content,
			ToolCalls: ch.Message.ToolCalls,
		},
		FinishReason: ch.FinishReason,
		Usage:        usage,
		ElapsedMS:    time.Since(started).Milliseconds(),
	}, false, nil
}

func (c *Client) redactErr(err error) error {
	if err == nil || c.cfg.APIKey == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, c.cfg.APIKey) {
		return err
	}
	return errors.New(strings.ReplaceAll(msg, c.cfg.APIKey, "[REDACTED]"))
}

func truncateText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
