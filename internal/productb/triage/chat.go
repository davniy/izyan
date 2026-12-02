package triage

import (
	"context"
	"time"

	"github.com/davniy/izyan/internal/llm"
)

// ChatExchangeClient is the optional provider surface that returns complete
// exchange metadata for every attempt. llm.Client implements it; simple test
// doubles that only implement Chat remain valid and simply record usage as
// unavailable.
type ChatExchangeClient interface {
	ChatExchange(context.Context, llm.ModelRole, string, []llm.ChatMessage, []llm.ToolDefinition) (llm.ChatMessage, string, llm.ChatExchange, error)
}

// ChatOutputLimitClient is the optional provider surface that accepts a
// per-session response-token ceiling. The provider request is bounded before
// traffic, so a provider that omits usage telemetry cannot bypass the cap.
type ChatOutputLimitClient interface {
	ChatExchangeWithMaxTokens(context.Context, llm.ModelRole, string, []llm.ChatMessage, []llm.ToolDefinition, int) (llm.ChatMessage, string, llm.ChatExchange, error)
}

// ChatModelSelector exposes the effective model a client will request for a
// provider role. Session preflight rejects a declared model identity that is
// disconnected from the client's actual request.
type ChatModelSelector interface {
	EffectiveModel(llm.ModelRole) string
}

// ChatAttemptHooks lets one bounded session charge every wire attempt and
// record its provider metadata while the transient-retry policy stays in one
// place. Hooks are invoked exactly once per attempt that reaches the client.
type ChatAttemptHooks struct {
	BeforeAttempt   func() error
	AfterAttempt    func(llm.ChatExchange, error)
	ValidateAttempt func(llm.ChatExchange, error) error
}

// chatWithTransientRetry calls the provider with up to chatMaxAttempts
// attempts: transient failures (transport errors, HTTP 429 and HTTP 5xx)
// retry after chatBackoff, while every other error is terminal on the first
// attempt. sleep injects the backoff wait (nil means time.Sleep-based wait);
// it stays bounded by chatBackoff and aborts when the context ends.
// Intake extraction, ref selection and the bounded agent loop share this
// one retry policy so a transient gateway error can never skip or unbound
// a Stage 0 LLM call.
func chatWithTransientRetry(
	ctx context.Context,
	sleep func(context.Context, time.Duration) error,
	client ChatClient,
	role llm.ModelRole,
	system string,
	messages []llm.ChatMessage,
	defs []llm.ToolDefinition,
) (llm.ChatMessage, string, error) {
	return chatWithTransientRetryHooks(ctx, sleep, client, role, system, messages, defs, 0, ChatAttemptHooks{})
}

// chatWithTransientRetryHooks is chatWithTransientRetry plus per-attempt
// accounting and a per-session response-token ceiling. A BeforeAttempt error
// is terminal: no wire attempt is made and no retry budget is spent.
// AfterAttempt observes every issued attempt, including failed and retried
// ones, so logical exchanges and transient wire attempts are counted
// separately. ValidateAttempt can reject an exchange (for example a provider
// model binding violation) before the retry policy treats it as transient.
func chatWithTransientRetryHooks(
	ctx context.Context,
	sleep func(context.Context, time.Duration) error,
	client ChatClient,
	role llm.ModelRole,
	system string,
	messages []llm.ChatMessage,
	defs []llm.ToolDefinition,
	maxOutputTokens int,
	hooks ChatAttemptHooks,
) (llm.ChatMessage, string, error) {
	for attempt := 0; ; attempt++ {
		if hooks.BeforeAttempt != nil {
			if err := hooks.BeforeAttempt(); err != nil {
				return llm.ChatMessage{}, "", err
			}
		}
		var (
			msg    llm.ChatMessage
			finish string
			ex     llm.ChatExchange
			err    error
		)
		if observed, ok := client.(ChatOutputLimitClient); ok {
			msg, finish, ex, err = observed.ChatExchangeWithMaxTokens(ctx, role, system, messages, defs, maxOutputTokens)
		} else if observed, ok := client.(ChatExchangeClient); ok {
			msg, finish, ex, err = observed.ChatExchange(ctx, role, system, messages, defs)
		} else {
			msg, finish, err = client.Chat(ctx, role, system, messages, defs)
		}
		if hooks.AfterAttempt != nil {
			hooks.AfterAttempt(ex, err)
		}
		if hooks.ValidateAttempt != nil {
			if verr := hooks.ValidateAttempt(ex, err); verr != nil {
				return llm.ChatMessage{}, "", verr
			}
		}
		if err == nil {
			return msg, finish, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return llm.ChatMessage{}, "", ctxErr
		}
		if attempt >= chatMaxAttempts-1 || !isTransientLLMError(err) {
			return llm.ChatMessage{}, "", err
		}
		delay := chatBackoff[attempt]
		if ex.RetryAfterMS > 0 {
			delay = time.Duration(ex.RetryAfterMS) * time.Millisecond
			if delay > 2*time.Minute {
				delay = 2 * time.Minute
			}
		}
		if werr := chatBackoffWait(ctx, sleep, delay); werr != nil {
			return llm.ChatMessage{}, "", werr
		}
	}
}

// chatBackoffWait blocks for the backoff delay, aborting early when the
// context ends; the wake-up reason is the context error, never a silent
// oversleep.
func chatBackoffWait(ctx context.Context, sleep func(context.Context, time.Duration) error, d time.Duration) error {
	if sleep != nil {
		return sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
