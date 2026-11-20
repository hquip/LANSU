package cliapp

import (
	"strings"
	"testing"

	policy "xbai/permission"
)

func TestFormatToolCallLineCompactSummarizesAndRedacts(t *testing.T) {
	args := `{"command":"ls -la /var/log","session":"secret-token-xyz"}`

	compactLine := formatToolCallLine("bash", args, policy.Effects{}, false)
	if !strings.HasPrefix(compactLine, "→ bash(") {
		t.Fatalf("compact call line should read → bash(...): %q", compactLine)
	}
	if !strings.Contains(compactLine, "ls -la") {
		t.Fatalf("compact call line dropped the command: %q", compactLine)
	}
	if strings.Contains(compactLine, "secret-token-xyz") {
		t.Fatalf("compact call line leaked a value that must be redacted: %q", compactLine)
	}

	verboseLine := formatToolCallLine("bash", args, policy.Effects{}, true)
	if !strings.Contains(verboseLine, "ls -la") {
		t.Fatalf("verbose call line should show the raw command: %q", verboseLine)
	}
	if strings.Contains(verboseLine, "secret-token-xyz") {
		t.Fatalf("verbose call line must still redact secrets: %q", verboseLine)
	}
}

func TestFormatToolCallLineFallsBackToBareToolName(t *testing.T) {
	// With no informative arguments the compact line is just the tool name — no
	// empty parentheses.
	if got := formatToolCallLine("list_skills", "{}", policy.Effects{}, false); got != "→ list_skills" {
		t.Fatalf("bare compact call line = %q, want → list_skills", got)
	}
	if got := formatToolCallLine("", "{}", policy.Effects{}, false); !strings.Contains(got, "未命名工具") {
		t.Fatalf("empty tool name should be labeled: %q", got)
	}
}

func TestFormatToolResultLineCompactVsVerbose(t *testing.T) {
	compactLine := formatToolResultLine("bash", "line one\nline two\nline three", false)
	if !strings.HasPrefix(compactLine, "  ⎿ ") {
		t.Fatalf("compact result should be indented with ⎿: %q", compactLine)
	}
	if !strings.Contains(compactLine, "共 3 行") {
		t.Fatalf("multi-line compact result should count lines: %q", compactLine)
	}
	if got := formatToolResultLine("bash", "", false); !strings.Contains(got, "无输出") {
		t.Fatalf("empty result should read (无输出): %q", got)
	}
	verboseLine := formatToolResultLine("bash", "hello world", true)
	if !strings.HasPrefix(verboseLine, "← bash: ") {
		t.Fatalf("verbose result should name the tool: %q", verboseLine)
	}
}

func TestFormatToolResultLineRedactsSensitiveOutputInBothModes(t *testing.T) {
	raw := `{"token":"result-secret","message":"safe"}`
	for _, verbose := range []bool{false, true} {
		line := formatToolResultLine("reader", raw, verbose)
		if strings.Contains(line, "result-secret") || !strings.Contains(line, "safe") {
			t.Fatalf("verbose=%v rendered sensitive result: %q", verbose, line)
		}
	}
}

func TestSummarizeToolArgsPrefersInformativeKeysAndTodo(t *testing.T) {
	if got := summarizeToolArgs("read_file", `{"file_path":"/etc/hosts","limit":10}`); !strings.Contains(got, "/etc/hosts") {
		t.Fatalf("summary should surface the path: %q", got)
	}
	todo := `{"items":[{"status":"completed","content":"a"},{"status":"in_progress","content":"重构解析器"},{"status":"pending","content":"c"}]}`
	if got := summarizeToolArgs("todo_write", todo); !strings.Contains(got, "3 项") || !strings.Contains(got, "进行中") || !strings.Contains(got, "重构解析器") {
		t.Fatalf("todo summary = %q, want count + in-progress item", got)
	}
	if got := summarizeToolArgs("noop", "not json"); got == "" {
		t.Fatal("non-JSON args should still yield a one-line summary")
	}
	if got := summarizeToolArgs("noop", "{}"); got != "" {
		t.Fatalf("empty object should summarize to nothing, got %q", got)
	}
}

func TestSummarizeToolResultHandlesJSONAndText(t *testing.T) {
	if got := summarizeToolResult(""); got != "(无输出)" {
		t.Fatalf("empty result = %q, want (无输出)", got)
	}
	if got := summarizeToolResult(`[{"name":"alpha"},{"name":"beta"},{"name":"gamma"},{"name":"delta"}]`); !strings.Contains(got, "4 项") || !strings.Contains(got, "alpha") {
		t.Fatalf("array result should count and name items: %q", got)
	}
	if got := summarizeToolResult(`{"error":"boom","detail":"x"}`); !strings.Contains(got, "error") || !strings.Contains(got, "boom") {
		t.Fatalf("object result should surface the error field: %q", got)
	}
	if got := summarizeToolResult("single line"); got != "single line" {
		t.Fatalf("single-line result = %q, want verbatim", got)
	}
}
