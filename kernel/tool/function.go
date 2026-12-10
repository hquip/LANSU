package tool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

// Definition binds a typed application handler to the one native Tool contract.
// It does not introduce another registry or an alternate execution loop.
type Definition struct {
	Name, Description, Instructions string
	Schema                          map[string]any
	ReadOnly, Concurrent            func(json.RawMessage) bool
	Inspect                         func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult
	Execute                         func(context.Context, json.RawMessage, *ExecutionContext) (Result, error)
	RawInput                        bool
}
type ProgressInfo struct{ Message string }
type Result struct {
	Output   string
	Parts    []llm.Part
	IsError  bool
	Messages []llm.ChatMessage
}

func Text(s string) Result   { return Result{Output: s} }
func Errorf(s string) Result { return Result{Output: s, IsError: true} }
func (r Result) Flatten() string {
	if r.Output != "" {
		return r.Output
	}
	return llm.PlainParts(r.Parts)
}

type Jobs interface{ Close() error }
type ExecutionContext struct {
	WorkingDir, AgentID, ToolUseID, OutputDir string
	ReadRoots                                 []string
	MaxOutputChars                            int
	Env                                       []string
	DefaultHashline                           bool
	RestrictHostSubprocess                    bool
	Emit                                      func(ProgressInfo)
	Tasks                                     Jobs
}
type executionKey struct{}
type resultSinkKey struct{}
type ResultSink func(CallInfo, Result)

func WithExecutionContext(ctx context.Context, execution *ExecutionContext) context.Context {
	return context.WithValue(ctx, executionKey{}, execution)
}
func WithResultSink(ctx context.Context, sink ResultSink) context.Context {
	return context.WithValue(ctx, resultSinkKey{}, sink)
}
func ExecutionFromContext(ctx context.Context) *ExecutionContext {
	base, _ := ctx.Value(executionKey{}).(*ExecutionContext)
	execution := ExecutionContext{}
	if base != nil {
		execution = *base
	}
	call := CallFromContext(ctx)
	if call.ID != "" {
		execution.ToolUseID = call.ID
	}
	if call.SessionID != "" {
		execution.AgentID = call.SessionID
	}
	return &execution
}

type function struct{ definition Definition }

func Define(definition Definition) Tool { return &function{definition: definition} }
func (t *function) Spec() llm.ToolSpec {
	description := t.definition.Description
	if t.definition.Instructions != "" {
		description += "\n\n" + t.definition.Instructions
	}
	return llm.ToolSpec{Name: t.definition.Name, Description: description, Parameters: NormalizeSchema(t.definition.Schema)}
}
func (*function) Active() bool { return false }
func (t *function) EffectsFor(args string) permission.Effects {
	if t.definition.ReadOnly != nil && t.definition.ReadOnly(json.RawMessage(args)) {
		return permission.Effects{permission.EffectRead}
	}
	return permission.Effects{permission.EffectUnknown}
}
func (t *function) IsConcurrencySafe(args string) bool {
	return t.definition.Concurrent != nil && t.definition.Concurrent(json.RawMessage(args))
}
func (t *function) AcceptsRawInput() bool { return t.definition.RawInput }
func (t *function) Inspect(ctx context.Context, args string, pc permission.PolicyContext) permission.CheckResult {
	if t.definition.Inspect == nil {
		return permission.ConfirmAction("approve " + t.definition.Name)
	}
	return t.definition.Inspect(ctx, json.RawMessage(args), pc)
}
func (t *function) Check(ctx context.Context, args string, _ scope.Scope) error {
	return permission.CheckError(t.Inspect(ctx, args, permission.PolicyContext{WorkingDir: ExecutionFromContext(ctx).WorkingDir}))
}
func (t *function) Execute(ctx context.Context, args string, _ scope.Scope) (Result, error) {
	if t.definition.Execute == nil {
		return Result{}, fmt.Errorf("tool handler unavailable")
	}
	return t.definition.Execute(ctx, json.RawMessage(args), ExecutionFromContext(ctx))
}
func (t *function) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	result, err := t.Execute(ctx, args, sc)
	if sink, _ := ctx.Value(resultSinkKey{}).(ResultSink); sink != nil {
		sink(CallFromContext(ctx), result)
	}
	if err != nil {
		return result.Flatten(), err
	}
	if result.IsError {
		return result.Flatten(), &ResultError{Output: result.Flatten()}
	}
	return result.Flatten(), nil
}

type ResultError struct{ Output string }

func (e *ResultError) Error() string { return e.Output }
func Inspect(ctx context.Context, t Tool, args string, pc permission.PolicyContext) permission.CheckResult {
	if v, ok := t.(interface {
		Inspect(context.Context, string, permission.PolicyContext) permission.CheckResult
	}); ok {
		return v.Inspect(ctx, args, pc)
	}
	return permission.CheckResult{}
}
func IsReadOnly(t Tool, input json.RawMessage) bool {
	return permission.IsReadOnly(ToolEffects(t, string(input)))
}
func CallResult(ctx context.Context, t Tool, input json.RawMessage, execution *ExecutionContext) (Result, error) {
	if execution != nil {
		ctx = WithExecutionContext(ctx, execution)
		ctx = WithCallInfo(ctx, CallInfo{ID: execution.ToolUseID, Name: t.Spec().Name, SessionID: execution.AgentID})
	}
	var result Result
	var present bool
	ctx = WithResultSink(ctx, func(_ CallInfo, r Result) { result = r; present = true })
	prepared, err := PrepareArguments(t, string(input))
	if err != nil {
		return Result{}, err
	}
	if err = permission.CheckError(Inspect(ctx, t, prepared, permission.PolicyContext{WorkingDir: ExecutionFromContext(ctx).WorkingDir})); err != nil {
		return Errorf(err.Error()), nil
	}
	output, err := t.Call(ctx, prepared, scope.Scope{})
	if !present {
		result = Text(output)
		result.IsError = err != nil
	}
	var resultError *ResultError
	if errors.As(err, &resultError) {
		err = nil
	}
	return result, err
}

// UnlockSet is shared capability state, not a model-controlled schema registry.
type UnlockSet struct {
	mu    sync.RWMutex
	names map[string]bool
}

func NewUnlockSet(names ...string) *UnlockSet {
	set := &UnlockSet{names: map[string]bool{}}
	set.Add(names...)
	return set
}
func (s *UnlockSet) Add(names ...string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		s.names[name] = true
	}
}
func (s *UnlockSet) Has(name string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}
func (s *UnlockSet) List() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.names))
	for name := range s.names {
		out = append(out, name)
	}
	return out
}

const (
	SearchExtraToolsName = "SearchExtraTools"
	ExecuteExtraToolName = "ExecuteExtraTool"
)

func RenderDeferredToolsBlock(names []string) string {
	if len(names) == 0 {
		return ""
	}
	value := "<available-deferred-tools>\n"
	for _, name := range names {
		value += "- " + name + "\n"
	}
	return value + "</available-deferred-tools>\nDiscover schemas with SearchExtraTools before ExecuteExtraTool. A skill gate is not an authorization bypass."
}

func Instructions(t Tool) string {
	if f, ok := t.(*function); ok {
		return f.definition.Instructions
	}
	return ""
}
func ExecuteHandler(ctx context.Context, args string, sc scope.Scope, handler func(context.Context, json.RawMessage, *ExecutionContext) (Result, error)) (string, error) {
	result, err := handler(ctx, json.RawMessage(args), ExecutionFromContext(ctx))
	if sink, _ := ctx.Value(resultSinkKey{}).(ResultSink); sink != nil {
		sink(CallFromContext(ctx), result)
	}
	if err != nil {
		return result.Flatten(), err
	}
	if result.IsError {
		return result.Flatten(), &ResultError{Output: result.Flatten()}
	}
	return result.Flatten(), nil
}

func PrepareArguments(t Tool, args string) (string, error) {
	if prepare, ok := t.(interface{ PrepareArguments(string) (string, error) }); ok {
		return prepare.PrepareArguments(args)
	}
	return args, nil
}

// LazySpecTool is an optional interface implemented by deferred tools whose
// full input schema is materialized on first discovery or invocation (e.g.
// stdio MCP servers backed by cached tool names/descriptions).
type LazySpecTool interface {
	ResolveSpec(ctx context.Context) (llm.ToolSpec, error)
}

// ResolveSpec returns the tool's full schema, materializing lazy metadata when
// the tool implements LazySpecTool.
func ResolveSpec(ctx context.Context, t Tool) (llm.ToolSpec, error) {
	if t == nil {
		return llm.ToolSpec{}, fmt.Errorf("nil tool")
	}
	if lazy, ok := t.(LazySpecTool); ok {
		return lazy.ResolveSpec(ctx)
	}
	return t.Spec(), nil
}
