package hook

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"xbai/llm"
)

// NoiseReducerOptions configures an AfterTool result denoiser interceptor that
// trims low-signal HTML/CSS/SVG boilerplate and repetitive whitespace from
// oversized tool outputs before they enter model context.
type NoiseReducerOptions struct {
	// MinBytes triggers denoising only when raw output exceeds this threshold (default 4096).
	MinBytes int
	// MaxBytes hard-caps denoised output length with a head+tail slice (0 disables extra cap).
	MaxBytes int
	// ToolAllow optionally limits denoising to matching tool names (empty = all tools).
	ToolAllow []string
}

var (
	reStyleBlock  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reSVGBlock    = regexp.MustCompile(`(?is)<svg\b[^>]*>.*?</svg>`)
	reHTMLComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	reDataURI     = regexp.MustCompile(`data:image/[a-zA-Z0-9.+-]+;base64,[A-Za-z0-9+/=]{128,}`)
	reMultiBlank  = regexp.MustCompile(`\n{3,}`)
)

// NewToolResultNoiseReducer builds a capability-gated Interceptor that reduces
// boilerplate noise in oversized tool outputs while preserving headers, forms,
// JSON payloads, error traces, and inline script logic.
func NewToolResultNoiseReducer(opts NoiseReducerOptions) Interceptor {
	minBytes := opts.MinBytes
	if minBytes <= 0 {
		minBytes = 4096
	}
	allowed := map[string]struct{}{}
	for _, name := range opts.ToolAllow {
		if n := strings.TrimSpace(name); n != "" {
			allowed[n] = struct{}{}
		}
	}
	return Interceptor{
		Name:         "tool-result-noise-reducer",
		Capabilities: []Capability{CapToolResultRewrite},
		RewriteToolResult: func(_ context.Context, call llm.ToolCall, result string) string {
			if len(result) < minBytes {
				return result
			}
			if len(allowed) > 0 {
				if _, ok := allowed[call.Name]; !ok {
					return result
				}
			}
			origLen := len(result)
			cleaned := result
			cleaned = reStyleBlock.ReplaceAllString(cleaned, "<style>/* omitted */</style>")
			cleaned = reSVGBlock.ReplaceAllString(cleaned, "<svg><!-- omitted --></svg>")
			cleaned = reDataURI.ReplaceAllString(cleaned, "data:image/...;base64,[omitted]")
			cleaned = reHTMLComment.ReplaceAllString(cleaned, "")
			cleaned = reMultiBlank.ReplaceAllString(cleaned, "\n\n")
			if opts.MaxBytes > 0 && len(cleaned) > opts.MaxBytes {
				head := opts.MaxBytes * 3 / 4
				tail := opts.MaxBytes - head
				if tail < 0 {
					tail = 0
				}
				cleaned = cleaned[:head] +
					fmt.Sprintf("\n...[denoised: trimmed %d bytes to fit %dB limit]...\n", len(cleaned)-opts.MaxBytes, opts.MaxBytes) +
					cleaned[len(cleaned)-tail:]
			}
			if len(cleaned) < origLen {
				cleaned += fmt.Sprintf("\n[noise-reducer: %d -> %d bytes]", origLen, len(cleaned))
			}
			return cleaned
		},
	}
}
