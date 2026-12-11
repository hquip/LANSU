package session

import (
	"context"
	"iter"
	"time"
	"xbai/acceptance"
	"xbai/compaction"
	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
	"xbai/transcript"
)

type EventKind string

const (
	KindText       EventKind = "text"
	KindThinking   EventKind = "thinking"
	KindToolUse    EventKind = "tool_use"
	KindToolResult EventKind = "tool_result"
	KindProgress   EventKind = "progress"
	KindRollback   EventKind = "rollback"
	KindSteer      EventKind = "steer"
	KindFollowUp   EventKind = "follow_up"
	KindUsage      EventKind = "usage"
	KindResult     EventKind = "result"
)

type TerminalReason string

const (
	ReasonCompleted         TerminalReason = "completed"
	ReasonBlockingLimit     TerminalReason = "blocking_limit"
	ReasonImageError        TerminalReason = "image_error"
	ReasonModelError        TerminalReason = "model_error"
	ReasonAbortedStreaming  TerminalReason = "aborted_streaming"
	ReasonAbortedTools      TerminalReason = "aborted_tools"
	ReasonPromptTooLong     TerminalReason = "prompt_too_long"
	ReasonStopHookPrevented TerminalReason = "stop_hook_prevented"
	ReasonHookStopped       TerminalReason = "hook_stopped"
	ReasonMaxTurns          TerminalReason = "max_turns"
	ReasonTimeout           TerminalReason = "timeout"
	ReasonAcceptanceFailed  TerminalReason = "acceptance_failed"
)

type Event struct {
	Kind                EventKind
	Text                string
	ToolUse, ToolResult *llm.Part
	Terminal            *Terminal
	Usage               *llm.TokenUsage
}
type Terminal struct {
	Reason   TerminalReason
	Err      error
	Usage    llm.TokenUsage
	Turns    int
	Messages []llm.ChatMessage
	Text     string
	Metrics  *harness.RunMetrics
}
type Settlement struct {
	Prompt         string
	MaxTurns       int
	DisabledTools  []string
	PromptByReason map[TerminalReason]string
}
type QueryDeps struct {
	CallModel     func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
	CallModelSync func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
	NewID         func() string
}
type Options struct {
	ResetToolBatchRepairsOnProgress bool
	// RepeatableTools identifies trusted long-polling tools that may await the
	// same resource across several model turns without triggering loop detection.
	RepeatableTools []string
	// RequireShellSandbox never permits model-selected process execution on the
	// host, even when the caller selected trusted permission mode.
	RequireShellSandbox                                                                                                                                        bool
	ReadRoots                                                                                                                                                  []string
	Provider                                                                                                                                                   llm.RequestProvider
	SystemPrompt                                                                                                                                               []string
	DynamicBoundary                                                                                                                                            int
	Runtime                                                                                                                                                    *RuntimeOptions
	Tools                                                                                                                                                      []tool.Tool
	PipelineAllowedTools                                                                                                                                       []string
	DeferredTools                                                                                                                                              []string
	UnlockSet                                                                                                                                                  *tool.UnlockSet
	CanUseTool                                                                                                                                                 permission.Confirm
	AllowedTools, DisallowedTools                                                                                                                              []string
	PermissionMode                                                                                                                                             permission.Mode
	Hooks                                                                                                                                                      HookRunner
	NativeHooks                                                                                                                                                *hook.Hooks
	Compaction                                                                                                                                                 *compaction.Config
	Compactor                                                                                                                                                  ContextManager
	OnWarn                                                                                                                                                     func(string)
	EnableWebFetch                                                                                                                                             bool
	WebFetchProxy, WebFetchCACert                                                                                                                              string
	WebFetchInsecureTLS                                                                                                                                        bool
	EnableWebSearch                                                                                                                                            bool
	WebSearchBackend, BraveSearchAPIKey, TavilySearchAPIKey, DeepSeekSearchBaseURL, DeepSeekSearchAPIKey, DeepSeekSearchModel, WebSearchProxy, WebSearchCACert string
	WebSearchInsecureTLS                                                                                                                                       bool
	Todos                                                                                                                                                      *tool.TodoStore
	AskUser                                                                                                                                                    tool.AskUserFunc
	SystemReminderFunc                                                                                                                                         func() string
	MaxTurns, MaxTokens, MaxConcurrency                                                                                                                        int
	// EmptyTurnRetries bounds recovery nudges when a normal-stop turn produces
	// neither visible text nor tool calls (e.g. thinking-only turns). Zero
	// defaults to 2; negative values disable recovery.
	EmptyTurnRetries                                                                                                                                           int
	MaxDuration                                                                                                                                                time.Duration
	Settlement                                                                                                                                                 *Settlement
	Temperature                                                                                                                                                *float64
	WorkingDir, SessionID, ToolOutputDir                                                                                                                       string
	MaxToolOutputChars                                                                                                                                         int
	BashEnv                                                                                                                                                    []string
	Transcript                                                                                                                                                 *transcript.Store
	TokenBudget                                                                                                                                                int
	EscalateMaxTokens, DisableBackgroundTasks, NonStreaming, DefaultHashline                                                                                   bool
	ContextBackend, ContextDirectory                                                                                                                           string
	StreamRules                                                                                                                                                []harness.StreamRule
	MaxStreamRollbacks                                                                                                                                         int
	Control                                                                                                                                                    *harness.ControlQueue
	InputControlItemID                                                                                                                                         string
	SelectTurnModel                                                                                                                                            func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision
	TurnModelOverride                                                                                                                                          llm.TurnOverride
	CacheWarming                                                                                                                                               *llm.CacheWarmerConfig
	Deps                                                                                                                                                       QueryDeps
}
type ContextManager interface {
	Pre(context.Context, []llm.ChatMessage, int) []llm.ChatMessage
	Reactive(context.Context, []llm.ChatMessage) ([]llm.ChatMessage, bool)
	IsOverflow(error) bool
}
type ContextView interface {
	View(context.Context, []llm.ChatMessage) []llm.ChatMessage
}

// QueryInput is the explicit native session invocation used by iterator clients.
type QueryInput struct {
	jobs       *tool.ProcessManager
	writer     *transcript.Writer
	acceptance *acceptance.Spec
	Options
	Messages             []llm.ChatMessage
	AgentID              string
	ReadOnly             bool
	ChildName, ChildRole string
}

const NativeBackend = "xbai/harness.Runner"

type HookRunner interface {
	PreToolUse(context.Context, string, []byte) (bool, string, []byte)
	PostToolUse(context.Context, string, []byte, []byte, bool)
	Stop(context.Context, []llm.ChatMessage) (bool, []string, string)
}
