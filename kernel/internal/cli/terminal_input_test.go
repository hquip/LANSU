package cliapp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/term"
)

type interactiveRawCalls struct {
	makeRaw int
	restore int
}

func newTestInteractiveChatReader(t *testing.T, input string, width int) (*interactiveChatReader, *bytes.Buffer, *interactiveRawCalls) {
	t.Helper()
	inFile, err := os.CreateTemp(t.TempDir(), "input-*.tty")
	if err != nil {
		t.Fatal(err)
	}
	outFile, err := os.CreateTemp(t.TempDir(), "output-*.tty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = inFile.Close()
		_ = outFile.Close()
	})

	output := &bytes.Buffer{}
	calls := &interactiveRawCalls{}
	r := &interactiveChatReader{
		in:      bufio.NewReader(strings.NewReader(input)),
		out:     output,
		inFile:  inFile,
		outFile: outFile,
		tty:     true,
		ops: interactiveTerminalOps{
			makeRaw: func(int) (*term.State, error) {
				calls.makeRaw++
				return &term.State{}, nil
			},
			restore: func(int, *term.State) error {
				calls.restore++
				return nil
			},
			getSize: func(int) (int, int, error) {
				return width, 24, nil
			},
		},
	}
	return r, output, calls
}

func TestInteractiveChatReaderRequiresRealTTYFiles(t *testing.T) {
	reader := newInteractiveChatReader(strings.NewReader("/exit\n"), &bytes.Buffer{})
	if reader.available() {
		t.Fatal("buffered streams must not enable ANSI/raw terminal input")
	}
	if _, err := reader.ReadLine(); !errors.Is(err, errInteractiveChatUnavailable) {
		t.Fatalf("unavailable reader error = %v", err)
	}

	inFile, err := os.CreateTemp(t.TempDir(), "regular-input")
	if err != nil {
		t.Fatal(err)
	}
	outFile, err := os.CreateTemp(t.TempDir(), "regular-output")
	if err != nil {
		t.Fatal(err)
	}
	defer inFile.Close()
	defer outFile.Close()
	if regular := newInteractiveChatReader(inFile, outFile); regular.available() {
		t.Fatal("regular files were mistaken for terminals")
	}
}

func TestInteractiveChatReaderCompletesSlashCommandAndRestoresRawMode(t *testing.T) {
	reader, output, calls := newTestInteractiveChatReader(t, "/st\t\r", 100)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "/status" {
		t.Fatalf("completed line = %q, want /status", line)
	}
	if calls.makeRaw != 1 || calls.restore != 1 {
		t.Fatalf("raw lifecycle = make %d restore %d, want 1/1", calls.makeRaw, calls.restore)
	}
	text := output.String()
	for _, want := range []string{"╭", "╰", "查看 x-bai 当前运行状态", "\x1b[2K"} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered output missing %q:\n%q", want, text)
		}
	}
}

func TestInteractiveChatReaderSelectsSuggestionWithArrows(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "/\x1b[B\t\r", 100)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	// The stable registry starts with /help followed by /status.
	if line != "/status" {
		t.Fatalf("selected line = %q, want /status", line)
	}
}

func TestInteractiveChatReaderHidesSuggestionsAfterArgumentWhitespace(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 80)
	if got := reader.suggestions([]rune("/model ")); len(got) != 0 {
		t.Fatalf("argument input still has command-name suggestions: %#v", got)
	}
	if got := reader.suggestions([]rune("/model gpt")); len(got) != 0 {
		t.Fatalf("argument text still has command-name suggestions: %#v", got)
	}
}

func TestInteractiveChatReaderEditsUnicodeByRune(t *testing.T) {
	input := "你a\x1b[D好\x1b[H前\x1b[F\x7f\r"
	reader, _, _ := newTestInteractiveChatReader(t, input, 80)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "前你好" {
		t.Fatalf("edited line = %q, want %q", line, "前你好")
	}
}

func TestInteractiveChatReaderSupportsForwardDelete(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "ab\x1b[D\x1b[3~\r", 80)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "a" {
		t.Fatalf("line after Delete = %q, want a", line)
	}
}

func TestInteractiveChatReaderKeepsInMemoryHistoryAcrossLines(t *testing.T) {
	reader, _, calls := newTestInteractiveChatReader(t, "first\rsecond\r\x1b[A\x1b[A\r", 80)
	for index, want := range []string{"first", "second", "first"} {
		line, err := reader.ReadLine()
		if err != nil {
			t.Fatalf("ReadLine %d: %v", index+1, err)
		}
		if line != want {
			t.Fatalf("ReadLine %d = %q, want %q", index+1, line, want)
		}
	}
	if calls.makeRaw != 3 || calls.restore != 3 {
		t.Fatalf("raw lifecycle across history reads = %d/%d, want 3/3", calls.makeRaw, calls.restore)
	}
}

func TestInteractiveChatReaderCtrlCCancelsOnlyCurrentLine(t *testing.T) {
	reader, output, calls := newTestInteractiveChatReader(t, "discard\x03after\r", 80)
	line, err := reader.ReadLine()
	if err != nil || line != "" {
		t.Fatalf("Ctrl+C result = %q, %v; want empty successful line", line, err)
	}
	line, err = reader.ReadLine()
	if err != nil || line != "after" {
		t.Fatalf("next line = %q, %v; want after", line, err)
	}
	if !strings.Contains(output.String(), "^C\r\n") {
		t.Fatalf("Ctrl+C marker missing from %q", output.String())
	}
	if calls.makeRaw != 2 || calls.restore != 2 {
		t.Fatalf("raw lifecycle = %d/%d, want 2/2", calls.makeRaw, calls.restore)
	}
}

func TestInteractiveChatReaderCtrlDExitsEmptyLineAndDeletesOtherwise(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		reader, _, calls := newTestInteractiveChatReader(t, "\x04", 80)
		_, err := reader.ReadLine()
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Ctrl+D error = %v, want EOF", err)
		}
		if calls.makeRaw != 1 || calls.restore != 1 {
			t.Fatalf("raw lifecycle = %d/%d, want 1/1", calls.makeRaw, calls.restore)
		}
	})
	t.Run("non-empty", func(t *testing.T) {
		reader, _, _ := newTestInteractiveChatReader(t, "ab\x1b[D\x04\r", 80)
		line, err := reader.ReadLine()
		if err != nil {
			t.Fatal(err)
		}
		if line != "a" {
			t.Fatalf("line after Ctrl+D = %q, want a", line)
		}
	})
}

type failingInteractiveReader struct{ err error }

func (r failingInteractiveReader) Read([]byte) (int, error) { return 0, r.err }

func TestInteractiveChatReaderRestoresRawModeAfterReadError(t *testing.T) {
	reader, _, calls := newTestInteractiveChatReader(t, "", 80)
	reader.in = bufio.NewReader(failingInteractiveReader{err: errors.New("fixture read failure")})
	_, err := reader.ReadLine()
	if err == nil || !strings.Contains(err.Error(), "fixture read failure") {
		t.Fatalf("read error = %v", err)
	}
	if calls.makeRaw != 1 || calls.restore != 1 {
		t.Fatalf("raw lifecycle = %d/%d, want 1/1", calls.makeRaw, calls.restore)
	}
}

func TestInteractiveChatReaderReportsRestoreFailure(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "ok\r", 80)
	reader.ops.restore = func(int, *term.State) error { return errors.New("fixture restore failure") }
	line, err := reader.ReadLine()
	if line != "ok" || err == nil || !strings.Contains(err.Error(), "fixture restore failure") {
		t.Fatalf("restore result = line %q error %v", line, err)
	}
}

func TestInteractiveTerminalRenderingTruncatesAndSanitizes(t *testing.T) {
	malicious := chatSlashCommand{
		Name:        "/status\x1b[31m",
		Usage:       "/status\nnext",
		Description: "这是一段很长的描述\x1b[2J不应该换行",
	}
	row := formatInteractiveSuggestion(malicious, false, 22)
	if strings.ContainsRune(row, '\x1b') || strings.ContainsAny(row, "\r\n") {
		t.Fatalf("unselected candidate retained terminal controls: %q", row)
	}
	if width := interactiveDisplayWidth(row); width > 22 {
		t.Fatalf("candidate width = %d, want <= 22: %q", width, row)
	}
	if !strings.Contains(row, "…") {
		t.Fatalf("long candidate was not visibly truncated: %q", row)
	}

	line, cursor := fitInteractiveInputLine(interactiveChatPrompt, []rune("测试abcdefghijklmnopqrstuvwxyz"), 20, 16)
	if width := interactiveDisplayWidth(line); width > 16 {
		t.Fatalf("input line width = %d, want <= 16: %q", width, line)
	}
	if cursor < 0 || cursor > 16 {
		t.Fatalf("cursor column = %d, want 0..16", cursor)
	}
}

func TestInteractiveChatReaderCtrlOTogglesVerboseWithoutLosingLine(t *testing.T) {
	// Ctrl+O (0x0f) is pressed mid-line: the callback must fire exactly once, the
	// one-line notice must be echoed, and the partially typed input ("ab" + "cd")
	// must survive so submitting yields the whole line.
	reader, output, _ := newTestInteractiveChatReader(t, "ab\x0fcd\r", 80)
	toggles := 0
	reader.onToggleVerbose = func() bool {
		toggles++
		return true
	}
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "abcd" {
		t.Fatalf("line after Ctrl+O = %q, want abcd (input must be preserved)", line)
	}
	if toggles != 1 {
		t.Fatalf("onToggleVerbose called %d times, want 1", toggles)
	}
	if !strings.Contains(output.String(), "过程显示：详细") {
		t.Fatalf("Ctrl+O verbose notice missing from output:\n%q", output.String())
	}
}

func TestInteractiveChatReaderCtrlOWithoutCallbackIsSafe(t *testing.T) {
	// With no callback wired (for example a non-chat reader) Ctrl+O must be inert
	// rather than panicking, and must not corrupt the line being edited.
	reader, _, _ := newTestInteractiveChatReader(t, "a\x0fb\r", 80)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "ab" {
		t.Fatalf("line after inert Ctrl+O = %q, want ab", line)
	}
}

func TestReadInteractiveKeyParsesWindowsAndANSINavigation(t *testing.T) {
	tests := []struct {
		name  string
		input string
		kind  interactiveKeyKind
	}{
		{name: "ansi home", input: "\x1b[1~", kind: interactiveKeyHome},
		{name: "ansi end", input: "\x1bOF", kind: interactiveKeyEnd},
		{name: "ansi delete", input: "\x1b[3~", kind: interactiveKeyDelete},
		{name: "windows left", input: "\xe0\x4b", kind: interactiveKeyLeft},
		{name: "windows down", input: "\x00\x50", kind: interactiveKeyDown},
		{name: "ctrl+o toggle verbose", input: "\x0f", kind: interactiveKeyToggleVerbose},
		{name: "shift+tab cycle approval", input: "\x1b[Z", kind: interactiveKeyCycleApproval},
		{name: "kitty shift enter", input: "\x1b[13;2u", kind: interactiveKeyNewline},
		{name: "modify shift enter", input: "\x1b[27;2;13~", kind: interactiveKeyNewline},
		{name: "bare escape", input: "\x1b", kind: interactiveKeyInterrupt},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event, err := readInteractiveKey(bufio.NewReader(strings.NewReader(test.input)))
			if err != nil {
				t.Fatal(err)
			}
			if event.kind != test.kind {
				t.Fatalf("key kind = %v, want %v", event.kind, test.kind)
			}
		})
	}
}

func TestInteractiveChatReaderBracketedPasteStaysOneMultilinePrompt(t *testing.T) {
	reader, output, _ := newTestInteractiveChatReader(t, "\x1b[200~first line\nsecond line\x1b[201~\r", 80)
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "first line\nsecond line" {
		t.Fatalf("bracketed paste line = %q, want one multiline prompt", line)
	}
	if !strings.Contains(output.String(), "second line") {
		t.Fatalf("multiline paste was not rendered: %q", output.String())
	}
}

func TestComposeInputViewSupportsMultilineCursor(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 40)
	rows, cursorRow, cursorColumn := reader.composeInputView([]rune("one\ntwo"), 6, nil, 0, 40)
	if len(rows) != 4 { // top, two input rows, bottom, no status
		t.Fatalf("multiline frame rows = %d: %#v", len(rows), rows)
	}
	if cursorRow != 2 || cursorColumn <= 0 {
		t.Fatalf("cursor = row %d column %d, want second input row", cursorRow, cursorColumn)
	}
	if !strings.Contains(rows[1], "one") || !strings.Contains(rows[2], "two") {
		t.Fatalf("multiline content missing: %#v", rows)
	}
}

func TestInteractiveChatReaderCyclesApprovalWithoutLosingLine(t *testing.T) {
	reader, output, _ := newTestInteractiveChatReader(t, "ab\x1b[Zcd\r", 80)
	cycles := 0
	reader.onCycleApproval = func() string {
		cycles++
		return "auto"
	}
	line, err := reader.ReadLine()
	if err != nil || line != "abcd" {
		t.Fatalf("line after Shift+Tab = %q, %v; want abcd", line, err)
	}
	if cycles != 1 || !strings.Contains(output.String(), "审批模式：auto") {
		t.Fatalf("cycle callback/output = %d/%q", cycles, output.String())
	}
}

func TestInteractiveChatReaderCompletesWorkspaceFileReference(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 80)
	root := t.TempDir()
	reader.workspaceRoot = root
	if err := os.MkdirAll(filepath.Join(root, "internal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal", "app.go"), []byte("package app"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal", "other.txt"), []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, cursor, ok := reader.completeFileReference([]rune("请看 @internal/ap"), len([]rune("请看 @internal/ap")))
	if !ok || string(got) != "请看 @internal/app.go" || cursor != len(got) {
		t.Fatalf("file completion = %q cursor=%d ok=%v", string(got), cursor, ok)
	}
}

func TestInteractiveChatReaderDoesNotCompleteProtectedFileReference(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 80)
	root := t.TempDir()
	reader.workspaceRoot = root
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("API_KEY=x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := reader.completeFileReference([]rune("@.e"), 3); ok {
		t.Fatal("protected file was offered by @ completion")
	}
}

func TestComposeInputViewDrawsRoundedFrame(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 40)

	rows, cursorRow, cursorColumn := reader.composeInputView([]rune("hi"), 2, nil, 0, 40)
	if len(rows) != 3 {
		t.Fatalf("frame should be 3 rows without suggestions/status, got %d: %#v", len(rows), rows)
	}
	if !strings.HasPrefix(rows[0], "╭") || !strings.HasSuffix(rows[0], "╮") {
		t.Fatalf("top border malformed: %q", rows[0])
	}
	if !strings.HasPrefix(rows[2], "╰") || !strings.HasSuffix(rows[2], "╯") {
		t.Fatalf("bottom border malformed: %q", rows[2])
	}
	if cursorRow != 1 {
		t.Fatalf("cursor should sit on the input row, got row %d", cursorRow)
	}
	if got := interactiveDisplayWidth(rows[1]); got != 40 {
		t.Fatalf("input row width = %d, want 40: %q", got, rows[1])
	}
	if !strings.Contains(rows[1], "hi") {
		t.Fatalf("input row lost the typed text: %q", rows[1])
	}
	// The cursor column lands just past the "hi" the user typed.
	if cursorColumn <= 0 || cursorColumn > 40 {
		t.Fatalf("cursor column = %d, want 1..40", cursorColumn)
	}

	// Narrow terminals degrade to a single borderless line.
	narrow, row, _ := reader.composeInputView([]rune("hi"), 2, nil, 0, 10)
	if len(narrow) != 1 || row != 0 || strings.Contains(narrow[0], "╭") {
		t.Fatalf("narrow terminal should degrade to one plain line: %#v", narrow)
	}

	// A status callback adds one dimmed row beneath the frame.
	reader.describeStatus = func() (string, string) { return "left-hint", "right-info" }
	withStatus, _, _ := reader.composeInputView([]rune("hi"), 2, nil, 0, 40)
	if len(withStatus) != 4 {
		t.Fatalf("status line should add a 4th row: %#v", withStatus)
	}
	if !strings.Contains(withStatus[3], "left-hint") || !strings.Contains(withStatus[3], "right-info") {
		t.Fatalf("status row missing content: %q", withStatus[3])
	}
}

func TestFormatInteractiveStatusKeepsPinnedRightWhenTight(t *testing.T) {
	// A long left hint plus a full right status, mirroring the real footer.
	left := "/help · Shift+Enter 换行 · @文件 · Ctrl+O 详略 · Ctrl+C 中断"
	right := "上下文 40% · claude/grok-4.6 · pentest · ask · #25549727"
	describe := func() (string, string) { return left, right }

	// Wide enough: both sides render in full.
	wide := formatInteractiveStatus(describe, 200)
	if !strings.Contains(wide, right) || !strings.Contains(wide, "Ctrl+C 中断") {
		t.Fatalf("wide status dropped content: %q", wide)
	}

	// Tight: the pinned right status must survive whole while the left hint is
	// clipped — not the other way round (the old behaviour dropped the right).
	tight := formatInteractiveStatus(describe, 60)
	if !strings.Contains(tight, right) {
		t.Fatalf("tight row must keep the full pinned status: %q", tight)
	}

	// Very narrow: the static hint is sacrificed entirely, the status head stays.
	veryNarrow := formatInteractiveStatus(describe, 20)
	if strings.Contains(veryNarrow, "Ctrl") {
		t.Fatalf("very narrow row should drop the hint: %q", veryNarrow)
	}
	if !strings.Contains(veryNarrow, "上下文") {
		t.Fatalf("very narrow row lost the pinned status head: %q", veryNarrow)
	}
}
