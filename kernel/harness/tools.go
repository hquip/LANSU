package harness

import "xbai/tool"

// These aliases keep the runtime API source-compatible while tool owns the
// native registry, effects, built-ins and application tool handlers.
type Tool = tool.Tool
type Registry = tool.Registry
type EffectsTool = tool.EffectsTool
type DynamicEffectsTool = tool.DynamicEffectsTool
type RiskTool = tool.RiskTool
type DynamicRiskTool = tool.DynamicRiskTool
type HTTPGetTool = tool.HTTPGetTool
type HTTPRequestTool = tool.HTTPRequestTool
type HTTPAnalyzeTool = tool.HTTPAnalyzeTool
type BrowserGetTool = tool.BrowserGetTool
type RenderedPage = tool.RenderedPage
type PageRenderer = tool.PageRenderer
type TodoItem = tool.TodoItem
type TodoStore = tool.TodoStore
type TodoWriteTool = tool.TodoWriteTool
type TodoReadTool = tool.TodoReadTool

var (
	NewRegistry               = tool.NewRegistry
	ToolEffects               = tool.ToolEffects
	ToolRisk                  = tool.ToolRisk
	NewHTTPGetTool            = tool.NewHTTPGetTool
	NewHTTPRequestTool        = tool.NewHTTPRequestTool
	NewPentestHTTPRequestTool = tool.NewPentestHTTPRequestTool
	NewHTTPAnalyzeTool        = tool.NewHTTPAnalyzeTool
	NewBrowserGetTool         = tool.NewBrowserGetTool
	NewProxyClient            = tool.NewProxyClient
	URLInScope                = tool.URLInScope
	NewTodoStore              = tool.NewTodoStore
	NewTodoWriteTool          = tool.NewTodoWriteTool
	NewTodoReadTool           = tool.NewTodoReadTool
	FindTodoStore             = tool.FindTodoStore
	invokeTool                = tool.Invoke
)
