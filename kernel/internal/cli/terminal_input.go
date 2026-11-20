package cliapp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"xbai/review"
)

const (
	interactiveChatPrompt          = "x-bai > "
	interactiveSuggestionLimit     = 8
	interactiveHistoryLimit        = 200
	interactiveMaxLineRunes        = 1 << 20
	interactiveFallbackWidth       = 80
	interactiveEscapeSequenceLimit = 24
	interactiveFrameMinWidth       = 24
	interactiveMaxPasteBytes       = 4 << 20
)

var errInteractiveChatUnavailable = errors.New("interactive terminal input is unavailable")

// interactiveTerminalOps keeps the operating-system terminal calls behind a
// small seam. Production readers always use x/term; the seam also lets the
// editor state machine be tested without putting the test runner's terminal in
// raw mode.
type interactiveTerminalOps struct {
	makeRaw func(fd int) (*term.State, error)
	restore func(fd int, state *term.State) error
	getSize func(fd int) (width, height int, err error)
}

// interactiveChatReader is a deliberately small, in-process line editor for
// chat mode. It never starts a shell. A reader is reusable so command history
// remains available for the lifetime of the interactive chat session.
type interactiveChatReader struct {
	mu sync.Mutex

	in            *bufio.Reader
	out           io.Writer
	inFile        *os.File
	outFile       *os.File
	tty           bool
	ops           interactiveTerminalOps
	workspaceRoot string

	// onToggleVerbose is invoked when the user presses Ctrl+O at the prompt. It
	// flips the step-output verbosity and returns the new state so the reader can
	// echo a one-line notice without disturbing the line being edited.
	onToggleVerbose func() bool
	// onCycleApproval advances the current session approval mode when the user
	// presses Shift+Tab (the terminal back-tab sequence).
	onCycleApproval func() string

	// describeStatus, when set, supplies the left/right text of the dimmed
	// status line drawn beneath the input frame (for example profile · approval).
	describeStatus func() (left string, right string)

	history           []string
	historyPath       string
	renderedRows      int
	renderedCursorRow int
}

// newInteractiveChatReader returns a reader for the supplied streams. The
// caller must use available before ReadLine and retain its non-TTY fallback.
// Requiring the concrete streams to be terminal-backed *os.File values avoids
// emitting ANSI control sequences into buffers, pipes, logs, or JSON output.
func newInteractiveChatReader(in io.Reader, out io.Writer) *interactiveChatReader {
	r := &interactiveChatReader{
		out: out,
		ops: interactiveTerminalOps{
			makeRaw: term.MakeRaw,
			restore: term.Restore,
			getSize: term.GetSize,
		},
	}
	r.inFile, _ = in.(*os.File)
	r.outFile, _ = out.(*os.File)
	if r.inFile != nil {
		r.in = bufio.NewReader(r.inFile)
	}
	if r.inFile != nil && r.outFile != nil {
		r.tty = term.IsTerminal(int(r.inFile.Fd())) && term.IsTerminal(int(r.outFile.Fd()))
	}
	return r
}

// available reports whether both input and output are real terminals. This is
// intentionally stricter than checking stdin alone: completion rendering must
// never contaminate redirected stdout.
func (r *interactiveChatReader) available() bool {
	return r != nil && r.tty && r.in != nil && r.out != nil && r.inFile != nil && r.outFile != nil
}

// ReadLine switches stdin to raw mode only for the duration of this call. The
// original mode is restored on every return path (including write/read errors
// and panics). Ctrl+C cancels the current line and returns an empty line;
// Ctrl+D exits on an empty line and otherwise performs a forward delete.
func (r *interactiveChatReader) ReadLine() (line string, returnErr error) {
	if !r.available() {
		return "", errInteractiveChatUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	state, err := r.ops.makeRaw(int(r.inFile.Fd()))
	if err != nil {
		return "", fmt.Errorf("enable raw terminal input: %w", err)
	}
	defer func() {
		if restoreErr := r.ops.restore(int(r.inFile.Fd()), state); restoreErr != nil {
			restoreErr = fmt.Errorf("restore terminal input: %w", restoreErr)
			if returnErr == nil {
				returnErr = restoreErr
			} else {
				returnErr = errors.Join(returnErr, restoreErr)
			}
		}
	}()
	// Ask capable terminals to wrap pasted text in bracketed-paste markers.
	// Without this, a multiline paste is indistinguishable from a sequence of
	// Enter presses and would accidentally submit several separate prompts.
	if _, err := io.WriteString(r.out, "\x1b[?2004h"); err != nil {
		return "", fmt.Errorf("enable bracketed paste: %w", err)
	}
	defer func() { _, _ = io.WriteString(r.out, "\x1b[?2004l") }()

	buffer := make([]rune, 0, 128)
	cursor := 0
	selected := 0
	historyPosition := len(r.history)
	var historyDraft []rune

	suggestions := r.suggestions(buffer)
	if err := r.render(buffer, cursor, suggestions, selected); err != nil {
		return "", err
	}

	for {
		event, err := readInteractiveKey(r.in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buffer) == 0 {
					_ = r.finishLine(nil, 0)
					return "", io.EOF
				}
				line = string(buffer)
				if finishErr := r.finishLine(buffer, cursor); finishErr != nil {
					return "", finishErr
				}
				r.remember(line)
				return line, nil
			}
			_ = r.finishLine(buffer, cursor)
			return "", fmt.Errorf("read terminal input: %w", err)
		}

		bufferChanged := false
		switch event.kind {
		case interactiveKeyRune:
			if event.r == utf8.RuneError && event.invalidUTF8 {
				break
			}
			if unicode.IsControl(event.r) || unicode.Is(unicode.Cf, event.r) {
				break
			}
			if len(buffer) >= interactiveMaxLineRunes {
				_, _ = io.WriteString(r.out, "\a")
				break
			}
			buffer = insertInteractiveRune(buffer, cursor, event.r)
			cursor++
			bufferChanged = true

		case interactiveKeyNewline:
			if len(buffer) >= interactiveMaxLineRunes {
				_, _ = io.WriteString(r.out, "\a")
				break
			}
			buffer = insertInteractiveRune(buffer, cursor, '\n')
			cursor++
			bufferChanged = true

		case interactiveKeyPaste:
			pasted := normalizeInteractivePaste(event.text)
			if remaining := interactiveMaxLineRunes - len(buffer); remaining > 0 && len(pasted) > remaining {
				pasted = pasted[:remaining]
			}
			if len(pasted) == 0 {
				break
			}
			buffer = insertInteractiveRunes(buffer, cursor, pasted)
			cursor += len(pasted)
			bufferChanged = true

		case interactiveKeyLeft:
			if cursor > 0 {
				cursor--
			}
		case interactiveKeyRight:
			if cursor < len(buffer) {
				cursor++
			}
		case interactiveKeyHome:
			cursor = 0
		case interactiveKeyEnd:
			cursor = len(buffer)

		case interactiveKeyBackspace:
			if cursor > 0 {
				buffer = deleteInteractiveRune(buffer, cursor-1)
				cursor--
				bufferChanged = true
			}
		case interactiveKeyDelete:
			if cursor < len(buffer) {
				buffer = deleteInteractiveRune(buffer, cursor)
				bufferChanged = true
			}

		case interactiveKeyUp:
			if len(suggestions) > 0 {
				selected--
				if selected < 0 {
					selected = len(suggestions) - 1
				}
			} else if len(r.history) > 0 {
				if historyPosition == len(r.history) {
					historyDraft = append(historyDraft[:0], buffer...)
				}
				if historyPosition > 0 {
					historyPosition--
					buffer = []rune(r.history[historyPosition])
					cursor = len(buffer)
					bufferChanged = true
				}
			}
		case interactiveKeyDown:
			if len(suggestions) > 0 {
				selected = (selected + 1) % len(suggestions)
			} else if historyPosition < len(r.history) {
				historyPosition++
				if historyPosition == len(r.history) {
					buffer = append(buffer[:0], historyDraft...)
				} else {
					buffer = []rune(r.history[historyPosition])
				}
				cursor = len(buffer)
				bufferChanged = true
			}

		case interactiveKeyTab:
			if len(suggestions) > 0 {
				if selected < 0 || selected >= len(suggestions) {
					selected = 0
				}
				completion := suggestions[selected].Name
				if suggestions[selected].RequiresArgument {
					completion += " "
				}
				buffer = []rune(completion)
				cursor = len(buffer)
				bufferChanged = true
			} else if completedBuffer, completedCursor, ok := r.completeFileReference(buffer, cursor); ok {
				buffer = completedBuffer
				cursor = completedCursor
				bufferChanged = true
			}

		case interactiveKeyClear:
			if _, err := io.WriteString(r.out, "\x1b[2J\x1b[H"); err != nil {
				return "", fmt.Errorf("redraw terminal input: %w", err)
			}
			r.renderedRows = 0
			r.renderedCursorRow = 0

		case interactiveKeyToggleVerbose:
			if r.onToggleVerbose != nil {
				verbose := r.onToggleVerbose()
				if err := r.noteInterjection(verboseStepsHint(verbose), buffer, cursor); err != nil {
					return "", err
				}
			}

		case interactiveKeyCycleApproval:
			if r.onCycleApproval != nil {
				mode := r.onCycleApproval()
				if mode != "" {
					if err := r.noteInterjection("⋯ 审批模式："+mode, buffer, cursor); err != nil {
						return "", err
					}
				}
			}

		case interactiveKeyInterrupt:
			if err := r.cancelLine(); err != nil {
				return "", err
			}
			return "", nil

		case interactiveKeyEOF:
			if len(buffer) == 0 {
				if err := r.finishLine(nil, 0); err != nil {
					return "", err
				}
				return "", io.EOF
			}
			if cursor < len(buffer) {
				buffer = deleteInteractiveRune(buffer, cursor)
				bufferChanged = true
			}

		case interactiveKeyEnter:
			line = string(buffer)
			if err := r.finishLine(buffer, cursor); err != nil {
				return "", err
			}
			r.remember(line)
			return line, nil
		}

		if bufferChanged {
			selected = 0
			// Once a recalled line is edited it becomes a new draft rather than
			// silently modifying the stored history entry.
			if historyPosition < len(r.history) && event.kind != interactiveKeyUp && event.kind != interactiveKeyDown {
				historyPosition = len(r.history)
				historyDraft = append(historyDraft[:0], buffer...)
			}
			suggestions = r.suggestions(buffer)
		}
		if selected >= len(suggestions) {
			selected = 0
		}
		if err := r.render(buffer, cursor, suggestions, selected); err != nil {
			return "", err
		}
	}
}

func (r *interactiveChatReader) suggestions(buffer []rune) []chatSlashCommand {
	if len(buffer) == 0 || buffer[0] != '/' {
		return nil
	}
	if len(buffer) > maxChatCommandInputRunes || strings.IndexFunc(string(buffer), unicode.IsSpace) >= 0 {
		return nil
	}
	return chatCommandSuggestions(string(buffer), interactiveSuggestionLimit)
}

// completeFileReference expands the @token immediately before the cursor to a
// workspace-relative file/directory path. It intentionally performs no I/O
// when the token is not @-prefixed, so normal Tab behavior remains unchanged.
func (r *interactiveChatReader) completeFileReference(buffer []rune, cursor int) ([]rune, int, bool) {
	if r == nil || strings.TrimSpace(r.workspaceRoot) == "" {
		return buffer, cursor, false
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(buffer) {
		cursor = len(buffer)
	}
	start := cursor
	for start > 0 && !unicode.IsSpace(buffer[start-1]) {
		start--
	}
	token := string(buffer[start:cursor])
	if !strings.HasPrefix(token, "@") || strings.ContainsAny(token, "\"'<>|;&") {
		return buffer, cursor, false
	}
	raw := strings.TrimPrefix(token, "@")
	if raw == "" {
		raw = ""
	}
	separator := strings.LastIndexAny(raw, "/\\")
	dirPart, prefix := "", raw
	if separator >= 0 {
		dirPart, prefix = raw[:separator+1], raw[separator+1:]
	}
	dirPath := filepath.Join(r.workspaceRoot, filepath.FromSlash(dirPart))
	if !chatPathWithin(r.workspaceRoot, filepath.Clean(dirPath)) {
		return buffer, cursor, false
	}
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return buffer, cursor, false
	}
	matches := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		candidate := filepath.ToSlash(filepath.Join(dirPart, entry.Name()))
		if review.IsReviewExcludedPath(candidate) {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(entry.Name()), strings.ToLower(prefix)) {
			continue
		}
		matches = append(matches, entry.Name())
	}
	if len(matches) == 0 {
		return buffer, cursor, false
	}
	sort.Strings(matches)
	common := matches[0]
	if len(matches) > 1 {
		commonRunes := []rune(common)
		for _, candidate := range matches[1:] {
			candidateRunes := []rune(candidate)
			limit := len(commonRunes)
			if len(candidateRunes) < limit {
				limit = len(candidateRunes)
			}
			index := 0
			for index < limit && unicode.ToLower(commonRunes[index]) == unicode.ToLower(candidateRunes[index]) {
				index++
			}
			commonRunes = commonRunes[:index]
		}
		common = string(commonRunes)
		if len([]rune(common)) <= len([]rune(prefix)) {
			return buffer, cursor, false
		}
	}
	selected := common
	selectedPath := filepath.Join(dirPath, selected)
	if info, statErr := os.Stat(selectedPath); statErr == nil && info.IsDir() {
		selected += string(filepath.Separator)
		selected = filepath.ToSlash(selected)
	}
	replacement := "@" + dirPart + selected
	out := make([]rune, 0, len(buffer)+len(replacement)-len(token))
	out = append(out, buffer[:start]...)
	out = append(out, []rune(replacement)...)
	out = append(out, buffer[cursor:]...)
	return out, start + len([]rune(replacement)), true
}

func (r *interactiveChatReader) remember(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	if len(r.history) > 0 && r.history[len(r.history)-1] == line {
		return
	}
	r.history = append(r.history, line)
	if extra := len(r.history) - interactiveHistoryLimit; extra > 0 {
		copy(r.history, r.history[extra:])
		r.history = r.history[:interactiveHistoryLimit]
	}
	if r.historyPath != "" {
		// History is a convenience feature; a failed preference write must never
		// make an otherwise valid input line fail.
		_ = saveUIHistory(r.historyPath, r.history)
	}
}

func insertInteractiveRune(buffer []rune, cursor int, value rune) []rune {
	buffer = append(buffer, 0)
	copy(buffer[cursor+1:], buffer[cursor:])
	buffer[cursor] = value
	return buffer
}

func insertInteractiveRunes(buffer []rune, cursor int, values []rune) []rune {
	if len(values) == 0 {
		return buffer
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(buffer) {
		cursor = len(buffer)
	}
	out := make([]rune, 0, len(buffer)+len(values))
	out = append(out, buffer[:cursor]...)
	out = append(out, values...)
	out = append(out, buffer[cursor:]...)
	return out
}

func deleteInteractiveRune(buffer []rune, at int) []rune {
	copy(buffer[at:], buffer[at+1:])
	return buffer[:len(buffer)-1]
}

func (r *interactiveChatReader) terminalWidth() int {
	width, _, err := r.ops.getSize(int(r.outFile.Fd()))
	if err != nil || width <= 1 {
		return interactiveFallbackWidth
	}
	return width
}

// render draws the rounded input frame, any slash-command suggestions, and the
// dimmed status line, then settles the cursor on the input row. It always
// leaves the cursor on that row so the next redraw can deterministically erase
// every row it painted.
func (r *interactiveChatReader) render(buffer []rune, cursor int, suggestions []chatSlashCommand, selected int) error {
	rows, cursorRow, cursorColumn := r.composeInputView(buffer, cursor, suggestions, selected, r.terminalWidth())
	return r.paint(rows, cursorRow, cursorColumn)
}

// composeInputView lays out the rounded frame (top border, input row, bottom
// border), then the suggestion rows and a dimmed status line. On a narrow
// terminal it degrades to the original single-line prompt so nothing overflows.
func (r *interactiveChatReader) composeInputView(buffer []rune, cursor int, suggestions []chatSlashCommand, selected, width int) (rows []string, cursorRow, cursorColumn int) {
	lines, activeLine, activeCursor := splitInteractiveBuffer(buffer, cursor)
	if width < interactiveFrameMinWidth {
		for index, lineBuffer := range lines {
			prompt := interactiveChatPrompt
			if index > 0 {
				prompt = strings.Repeat(" ", interactiveDisplayWidth(interactiveChatPrompt))
			}
			lineCursor := 0
			if index == activeLine {
				lineCursor = activeCursor
			}
			line, column := fitInteractiveInputLine(prompt, lineBuffer, lineCursor, width-1)
			rows = append(rows, line)
			if index == activeLine {
				cursorRow = index
				cursorColumn = column
			}
		}
		for index, suggestion := range suggestions {
			rows = append(rows, formatInteractiveSuggestion(suggestion, index == selected, width-1))
		}
		return rows, cursorRow, cursorColumn
	}

	inner := width - 2
	border := strings.Repeat("─", inner)
	rows = append(rows, "╭"+border+"╮")

	const marker = "> "
	firstPrefix := " " + marker
	continuationPrefix := "   "
	avail := inner - interactiveDisplayWidth(firstPrefix) - 1
	if avail < 1 {
		avail = 1
	}
	for index, lineBuffer := range lines {
		prefix := firstPrefix
		if index > 0 {
			prefix = continuationPrefix
		}
		lineCursor := 0
		if index == activeLine {
			lineCursor = activeCursor
		}
		window, windowCursor := interactiveInputWindow(lineBuffer, lineCursor, avail)
		fill := avail - interactiveDisplayWidth(window)
		if fill < 0 {
			fill = 0
		}
		rows = append(rows, "│"+prefix+window+strings.Repeat(" ", fill)+" │")
		if index == activeLine {
			cursorRow = len(rows) - 1
			cursorColumn = 1 + interactiveDisplayWidth(prefix) + windowCursor
		}
	}

	rows = append(rows, "╰"+border+"╯")

	for index, suggestion := range suggestions {
		rows = append(rows, "  "+formatInteractiveSuggestion(suggestion, index == selected, width-3))
	}
	if r.describeStatus != nil {
		if status := formatInteractiveStatus(r.describeStatus, width); status != "" {
			rows = append(rows, status)
		}
	}
	return rows, cursorRow, cursorColumn
}

// paint clears whatever was drawn last, writes the supplied rows top to bottom,
// and settles the cursor on cursorRow at cursorColumn. It records the row count
// and cursor row so the next paint can find and erase these rows.
func (r *interactiveChatReader) paint(rows []string, cursorRow, cursorColumn int) error {
	var output strings.Builder
	r.clearRendered(&output)
	for index, row := range rows {
		if index > 0 {
			output.WriteString("\r\n")
		}
		output.WriteString("\x1b[2K")
		output.WriteString(row)
	}
	if lastRow := len(rows) - 1; lastRow > cursorRow {
		fmt.Fprintf(&output, "\x1b[%dA", lastRow-cursorRow)
	}
	output.WriteByte('\r')
	if cursorColumn > 0 {
		fmt.Fprintf(&output, "\x1b[%dC", cursorColumn)
	}
	if _, err := io.WriteString(r.out, output.String()); err != nil {
		return fmt.Errorf("render terminal input: %w", err)
	}
	r.renderedRows = len(rows)
	r.renderedCursorRow = cursorRow
	return nil
}

// clearRendered moves the cursor from wherever the last paint left it up to the
// first rendered row, erases every row painted last time, and returns to that
// first row's start. renderedRows/renderedCursorRow are left for the caller to
// overwrite.
func (r *interactiveChatReader) clearRendered(output *strings.Builder) {
	output.WriteByte('\r')
	if r.renderedCursorRow > 0 {
		fmt.Fprintf(output, "\x1b[%dA", r.renderedCursorRow)
	}
	for index := 0; index < r.renderedRows; index++ {
		output.WriteString("\x1b[2K")
		if index < r.renderedRows-1 {
			output.WriteString("\r\n")
		}
	}
	if r.renderedRows > 1 {
		fmt.Fprintf(output, "\x1b[%dA", r.renderedRows-1)
	}
	output.WriteByte('\r')
}

// formatInteractiveStatus renders the dimmed status line beneath the frame,
// left/right justified across the width. An empty result means nothing to show.
func formatInteractiveStatus(describe func() (string, string), width int) string {
	left, right := describe()
	left = sanitizeInteractiveTerminalText(left)
	right = sanitizeInteractiveTerminalText(right)
	if left == "" && right == "" {
		return ""
	}
	const indent = "  "
	inner := width - interactiveDisplayWidth(indent)
	if inner < 1 {
		return ""
	}
	leftWidth := interactiveDisplayWidth(left)
	rightWidth := interactiveDisplayWidth(right)
	var body string
	switch {
	case right == "":
		// Only a hint to show: clip it to the available width.
		body = truncateInteractiveDisplay(left, inner)
	case leftWidth+1+rightWidth <= inner:
		// Everything fits: hint on the left, status flush right.
		body = left + strings.Repeat(" ", inner-leftWidth-rightWidth) + right
	case rightWidth >= inner:
		// The pinned status alone fills the row. It is the live information the
		// user needs, so it wins over the static hint: drop the hint and clip
		// the status tail.
		body = truncateInteractiveDisplay(right, inner)
	default:
		// Too wide together, but the status fits: keep the status intact and
		// clip the left hint to whatever space remains before it, so the model
		// and session stay visible instead of the whole right side vanishing.
		trimmedLeft := truncateInteractiveDisplay(left, inner-rightWidth-1)
		gap := inner - interactiveDisplayWidth(trimmedLeft) - rightWidth
		if gap < 1 {
			gap = 1
		}
		body = trimmedLeft + strings.Repeat(" ", gap) + right
	}
	return "\x1b[2m" + indent + body + "\x1b[0m"
}

func (r *interactiveChatReader) finishLine(buffer []rune, cursor int) error {
	var output strings.Builder
	r.clearRendered(&output)
	output.WriteString(r.echoSubmitted(buffer))
	output.WriteString("\r\n")
	if _, err := io.WriteString(r.out, output.String()); err != nil {
		return fmt.Errorf("finish terminal input: %w", err)
	}
	r.renderedRows = 0
	r.renderedCursorRow = 0
	return nil
}

// echoSubmitted renders the just-submitted line as a compact single row so the
// scrollback keeps a tidy record of what was sent rather than the whole frame.
func (r *interactiveChatReader) echoSubmitted(buffer []rune) string {
	text := strings.ReplaceAll(string(buffer), "\n", " ↵ ")
	text = sanitizeInteractiveTerminalText(text)
	if text == "" {
		return "\x1b[2K"
	}
	return "\x1b[2K" + truncateInteractiveDisplay("> "+text, r.terminalWidth()-1)
}

func splitInteractiveBuffer(buffer []rune, cursor int) (lines [][]rune, activeLine, activeCursor int) {
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(buffer) {
		cursor = len(buffer)
	}
	start := 0
	for index := 0; index < cursor; index++ {
		if buffer[index] == '\n' {
			activeLine++
			start = index + 1
		}
	}
	activeCursor = cursor - start
	lineStart := 0
	for index, value := range buffer {
		if value != '\n' {
			continue
		}
		lines = append(lines, buffer[lineStart:index])
		lineStart = index + 1
	}
	lines = append(lines, buffer[lineStart:])
	return lines, activeLine, activeCursor
}

func normalizeInteractivePaste(value string) []rune {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	out := make([]rune, 0, len(value))
	for _, current := range value {
		switch {
		case current == '\n':
			out = append(out, current)
		case current == '\t':
			out = append(out, ' ', ' ', ' ', ' ')
		case unicode.IsControl(current) || unicode.Is(unicode.Cf, current):
			continue
		default:
			out = append(out, current)
		}
	}
	return out
}

func (r *interactiveChatReader) cancelLine() error {
	var output strings.Builder
	r.clearRendered(&output)
	output.WriteString("\x1b[2K^C\r\n")
	if _, err := io.WriteString(r.out, output.String()); err != nil {
		return fmt.Errorf("cancel terminal input: %w", err)
	}
	r.renderedRows = 0
	r.renderedCursorRow = 0
	return nil
}

func formatInteractiveSuggestion(command chatSlashCommand, selected bool, width int) string {
	usage := sanitizeInteractiveTerminalText(command.Usage)
	if usage == "" {
		usage = sanitizeInteractiveTerminalText(command.Name)
	}
	description := sanitizeInteractiveTerminalText(command.Description)
	prefix := "  "
	if selected {
		prefix = "› "
	}
	plain := prefix + usage
	if description != "" {
		plain += "  " + description
	}
	plain = truncateInteractiveDisplay(plain, width)
	if selected {
		return "\x1b[7m" + plain + "\x1b[0m"
	}
	return plain
}

func sanitizeInteractiveTerminalText(value string) string {
	var clean strings.Builder
	clean.Grow(len(value))
	lastSpace := false
	for _, current := range value {
		if current == '\t' || current == '\r' || current == '\n' {
			if !lastSpace {
				clean.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(current) || unicode.Is(unicode.Cf, current) {
			continue
		}
		clean.WriteRune(current)
		lastSpace = current == ' '
	}
	return strings.TrimSpace(clean.String())
}

func fitInteractiveInputLine(prompt string, input []rune, cursor, width int) (line string, cursorColumn int) {
	if width < 1 {
		width = 1
	}
	keepTrailingSpace := strings.HasSuffix(prompt, " ")
	prompt = sanitizeInteractiveTerminalText(prompt)
	if keepTrailingSpace && prompt != "" {
		prompt += " "
	}
	if interactiveDisplayWidth(prompt) >= width {
		prompt = truncateInteractiveDisplay(prompt, maxInt(1, width/2))
	}
	promptWidth := interactiveDisplayWidth(prompt)
	inputWidth := width - promptWidth
	if inputWidth < 0 {
		inputWidth = 0
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(input) {
		cursor = len(input)
	}
	window, inputCursor := interactiveInputWindow(input, cursor, inputWidth)
	return prompt + window, promptWidth + inputCursor
}

func interactiveInputWindow(input []rune, cursor, width int) (string, int) {
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(input) {
		cursor = len(input)
	}
	if width <= 0 || len(input) == 0 {
		return "", 0
	}
	if interactiveRunesWidth(input) <= width {
		return string(input), interactiveRunesWidth(input[:cursor])
	}

	start := 0
	for start < cursor {
		markerWidth := 0
		if start > 0 {
			markerWidth = 1
		}
		if markerWidth+interactiveRunesWidth(input[start:cursor]) <= width {
			break
		}
		start++
	}

	leftMarker := start > 0
	used := 0
	if leftMarker {
		used = 1
	}
	end := start
	for end < len(input) {
		cellWidth := interactiveRuneWidth(input[end])
		if used+cellWidth > width {
			break
		}
		used += cellWidth
		end++
	}
	rightMarker := end < len(input)
	if rightMarker {
		for end > cursor && used+1 > width {
			end--
			used -= interactiveRuneWidth(input[end])
		}
		if used+1 > width {
			rightMarker = false
		}
	}

	var window strings.Builder
	if leftMarker {
		window.WriteRune('…')
	}
	window.WriteString(string(input[start:end]))
	if rightMarker {
		window.WriteRune('…')
	}
	cursorWidth := interactiveRunesWidth(input[start:cursor])
	if leftMarker {
		cursorWidth++
	}
	return window.String(), cursorWidth
}

func truncateInteractiveDisplay(value string, width int) string {
	if width <= 0 {
		return ""
	}
	if interactiveDisplayWidth(value) <= width {
		return value
	}
	if width == 1 {
		return "…"
	}
	limit := width - 1
	used := 0
	var result strings.Builder
	for _, current := range value {
		cellWidth := interactiveRuneWidth(current)
		if used+cellWidth > limit {
			break
		}
		result.WriteRune(current)
		used += cellWidth
	}
	result.WriteRune('…')
	return result.String()
}

func interactiveDisplayWidth(value string) int {
	return interactiveRunesWidth([]rune(value))
}

func interactiveRunesWidth(value []rune) int {
	width := 0
	for _, current := range value {
		width += interactiveRuneWidth(current)
	}
	return width
}

// interactiveRuneWidth is intentionally dependency-free. It covers combining
// marks, CJK, full-width characters, and the emoji ranges commonly encountered
// in prompts. Exact grapheme shaping remains the terminal's responsibility.
func interactiveRuneWidth(value rune) int {
	switch {
	case value == 0 || unicode.IsControl(value), unicode.Is(unicode.Mn, value), unicode.Is(unicode.Me, value), unicode.Is(unicode.Cf, value):
		return 0
	case value >= 0x1100 && (value <= 0x115f ||
		value == 0x2329 || value == 0x232a ||
		(value >= 0x2e80 && value <= 0xa4cf && value != 0x303f) ||
		(value >= 0xac00 && value <= 0xd7a3) ||
		(value >= 0xf900 && value <= 0xfaff) ||
		(value >= 0xfe10 && value <= 0xfe19) ||
		(value >= 0xfe30 && value <= 0xfe6f) ||
		(value >= 0xff00 && value <= 0xff60) ||
		(value >= 0xffe0 && value <= 0xffe6) ||
		(value >= 0x1f300 && value <= 0x1faff) ||
		(value >= 0x20000 && value <= 0x3fffd)):
		return 2
	default:
		return 1
	}
}

type interactiveKeyKind uint8

const (
	interactiveKeyIgnore interactiveKeyKind = iota
	interactiveKeyRune
	interactiveKeyEnter
	interactiveKeyTab
	interactiveKeyBackspace
	interactiveKeyDelete
	interactiveKeyLeft
	interactiveKeyRight
	interactiveKeyUp
	interactiveKeyDown
	interactiveKeyHome
	interactiveKeyEnd
	interactiveKeyInterrupt
	interactiveKeyEOF
	interactiveKeyClear
	interactiveKeyToggleVerbose
	interactiveKeyCycleApproval
	interactiveKeyNewline
	interactiveKeyPaste
)

type interactiveKeyEvent struct {
	kind        interactiveKeyKind
	r           rune
	text        string
	invalidUTF8 bool
}

func readInteractiveKey(input *bufio.Reader) (interactiveKeyEvent, error) {
	first, err := input.ReadByte()
	if err != nil {
		return interactiveKeyEvent{}, err
	}
	switch first {
	case '\r':
		// Pasted CRLF should submit one line rather than an empty second line.
		if input.Buffered() > 0 {
			if next, _ := input.Peek(1); len(next) == 1 && next[0] == '\n' {
				_, _ = input.Discard(1)
			}
		}
		return interactiveKeyEvent{kind: interactiveKeyEnter}, nil
	case '\n':
		return interactiveKeyEvent{kind: interactiveKeyEnter}, nil
	case '\t':
		return interactiveKeyEvent{kind: interactiveKeyTab}, nil
	case 0x03:
		return interactiveKeyEvent{kind: interactiveKeyInterrupt}, nil
	case 0x04:
		return interactiveKeyEvent{kind: interactiveKeyEOF}, nil
	case 0x01:
		return interactiveKeyEvent{kind: interactiveKeyHome}, nil
	case 0x05:
		return interactiveKeyEvent{kind: interactiveKeyEnd}, nil
	case 0x02:
		return interactiveKeyEvent{kind: interactiveKeyLeft}, nil
	case 0x06:
		return interactiveKeyEvent{kind: interactiveKeyRight}, nil
	case 0x10:
		return interactiveKeyEvent{kind: interactiveKeyUp}, nil
	case 0x0e:
		return interactiveKeyEvent{kind: interactiveKeyDown}, nil
	case 0x0c:
		return interactiveKeyEvent{kind: interactiveKeyClear}, nil
	case 0x0f:
		return interactiveKeyEvent{kind: interactiveKeyToggleVerbose}, nil
	case 0x08, 0x7f:
		return interactiveKeyEvent{kind: interactiveKeyBackspace}, nil
	case 0x1b:
		// A lone Escape should be an immediate cancel rather than waiting
		// forever for a second byte. Terminal emulators write CSI sequences as
		// one burst, so buffered bytes are sufficient to distinguish navigation
		// from a standalone Escape without introducing a timing-dependent sleep.
		if input.Buffered() == 0 {
			return interactiveKeyEvent{kind: interactiveKeyInterrupt}, nil
		}
		return readInteractiveEscape(input)
	case 0x00, 0xe0:
		return readInteractiveWindowsExtended(input)
	}

	if first < utf8.RuneSelf {
		return interactiveKeyEvent{kind: interactiveKeyRune, r: rune(first)}, nil
	}
	if err := input.UnreadByte(); err != nil {
		return interactiveKeyEvent{}, err
	}
	value, size, err := input.ReadRune()
	if err != nil {
		return interactiveKeyEvent{}, err
	}
	return interactiveKeyEvent{kind: interactiveKeyRune, r: value, invalidUTF8: value == utf8.RuneError && size == 1}, nil
}

func readInteractiveEscape(input *bufio.Reader) (interactiveKeyEvent, error) {
	second, err := input.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return interactiveKeyEvent{kind: interactiveKeyInterrupt}, nil
		}
		return interactiveKeyEvent{}, err
	}
	if second == 'O' {
		final, err := input.ReadByte()
		if err != nil {
			return interactiveKeyEvent{}, err
		}
		return interactiveEscapeFinal(final, ""), nil
	}
	if second != '[' {
		return interactiveKeyEvent{kind: interactiveKeyIgnore}, nil
	}

	sequence := make([]byte, 0, 8)
	for len(sequence) < interactiveEscapeSequenceLimit {
		current, err := input.ReadByte()
		if err != nil {
			return interactiveKeyEvent{}, err
		}
		if current >= 0x40 && current <= 0x7e {
			if current == '~' {
				primary := string(sequence)
				if separator := strings.IndexByte(primary, ';'); separator >= 0 {
					primary = primary[:separator]
				}
				if primary == "200" {
					text, pasteErr := readInteractiveBracketedPaste(input)
					if pasteErr != nil {
						return interactiveKeyEvent{}, pasteErr
					}
					return interactiveKeyEvent{kind: interactiveKeyPaste, text: text}, nil
				}
			}
			return interactiveEscapeFinal(current, string(sequence)), nil
		}
		sequence = append(sequence, current)
	}
	return interactiveKeyEvent{kind: interactiveKeyIgnore}, nil
}

func interactiveEscapeFinal(final byte, parameters string) interactiveKeyEvent {
	switch final {
	case 'A':
		return interactiveKeyEvent{kind: interactiveKeyUp}
	case 'B':
		return interactiveKeyEvent{kind: interactiveKeyDown}
	case 'C':
		return interactiveKeyEvent{kind: interactiveKeyRight}
	case 'D':
		return interactiveKeyEvent{kind: interactiveKeyLeft}
	case 'H':
		return interactiveKeyEvent{kind: interactiveKeyHome}
	case 'F':
		return interactiveKeyEvent{kind: interactiveKeyEnd}
	case 'Z':
		// xterm/Windows terminals commonly encode Shift+Tab as CSI Z
		// (back-tab).
		return interactiveKeyEvent{kind: interactiveKeyCycleApproval}
	case '~':
		primary := parameters
		if separator := strings.IndexByte(primary, ';'); separator >= 0 {
			primary = primary[:separator]
		}
		switch primary {
		case "13", "13;2":
			if strings.Contains(parameters, ";2") {
				return interactiveKeyEvent{kind: interactiveKeyNewline}
			}
		case "27":
			if strings.Contains(parameters, ";2;13") {
				return interactiveKeyEvent{kind: interactiveKeyNewline}
			}
		case "1", "7":
			return interactiveKeyEvent{kind: interactiveKeyHome}
		case "3":
			return interactiveKeyEvent{kind: interactiveKeyDelete}
		case "4", "8":
			return interactiveKeyEvent{kind: interactiveKeyEnd}
		}
	}
	if final == 'u' && strings.Contains(parameters, ";2") && strings.HasPrefix(parameters, "13") {
		return interactiveKeyEvent{kind: interactiveKeyNewline}
	}
	return interactiveKeyEvent{kind: interactiveKeyIgnore}
}

func readInteractiveBracketedPaste(input *bufio.Reader) (string, error) {
	const end = "\x1b[201~"
	data := make([]byte, 0, 256)
	for len(data) <= interactiveMaxPasteBytes+len(end) {
		value, err := input.ReadByte()
		if err != nil {
			return "", err
		}
		data = append(data, value)
		if bytes.HasSuffix(data, []byte(end)) {
			return string(data[:len(data)-len(end)]), nil
		}
	}
	return "", fmt.Errorf("pasted input exceeds %d bytes", interactiveMaxPasteBytes)
}

func readInteractiveWindowsExtended(input *bufio.Reader) (interactiveKeyEvent, error) {
	scanCode, err := input.ReadByte()
	if err != nil {
		return interactiveKeyEvent{}, err
	}
	switch scanCode {
	case 71:
		return interactiveKeyEvent{kind: interactiveKeyHome}, nil
	case 72:
		return interactiveKeyEvent{kind: interactiveKeyUp}, nil
	case 75:
		return interactiveKeyEvent{kind: interactiveKeyLeft}, nil
	case 77:
		return interactiveKeyEvent{kind: interactiveKeyRight}, nil
	case 79:
		return interactiveKeyEvent{kind: interactiveKeyEnd}, nil
	case 80:
		return interactiveKeyEvent{kind: interactiveKeyDown}, nil
	case 83:
		return interactiveKeyEvent{kind: interactiveKeyDelete}, nil
	default:
		return interactiveKeyEvent{kind: interactiveKeyIgnore}, nil
	}
}

// noteInterjection prints a one-line notice above the current prompt without
// discarding the line being edited. It settles the cursor on the input row,
// clears any candidate rows, emits the notice on its own line, and lets the
// caller's subsequent render redraw the untouched input beneath it.
func (r *interactiveChatReader) noteInterjection(text string, buffer []rune, cursor int) error {
	var output strings.Builder
	r.clearRendered(&output)
	output.WriteString("\x1b[2K")
	output.WriteString(sanitizeInteractiveTerminalText(text))
	output.WriteString("\r\n")
	if _, err := io.WriteString(r.out, output.String()); err != nil {
		return fmt.Errorf("render terminal notice: %w", err)
	}
	r.renderedRows = 0
	r.renderedCursorRow = 0
	return r.render(buffer, cursor, nil, 0)
}

// verboseStepsHint renders the Ctrl+O toggle feedback for either state.
func verboseStepsHint(verbose bool) string {
	if verbose {
		return "⋯ 过程显示：详细（已展开，Ctrl+O 再次折叠）"
	}
	return "⋯ 过程显示：精简（已折叠，Ctrl+O 再次展开）"
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
