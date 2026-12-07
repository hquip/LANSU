// Package hashline implements content-hash-anchored line addressing (LINE#HASH)
// for reliable LLM-driven file reads and atomic edits.
package hashline

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
)

// Edit describes a single content-hash-anchored file mutation.
type Edit struct {
	// Op is one of "replace" (default), "insert_after", "insert_before", or "delete".
	Op string `json:"op,omitempty"`
	// Anchor is a single LINE#HASH anchor (e.g. "42#a3f") for single-line edits or insertions.
	Anchor string `json:"anchor,omitempty"`
	// StartAnchor and EndAnchor define an inclusive LINE#HASH range for replace/delete.
	StartAnchor string `json:"start_anchor,omitempty"`
	EndAnchor   string `json:"end_anchor,omitempty"`
	// Content is the replacement/inserted text. Multi-line strings are split on '\n'.
	Content string `json:"content,omitempty"`
	// Lines is an optional explicit line slice that overrides Content when non-nil.
	Lines []string `json:"lines,omitempty"`
}

// ApplyResult summarizes an atomic hashline edit batch.
type ApplyResult struct {
	Content      string `json:"-"`
	Changed      bool   `json:"changed"`
	AppliedEdits int    `json:"applied_edits"`
	LineCount    int    `json:"line_count"`
	FileSHA256   string `json:"file_sha256"`
}

// HashLine computes the deterministic 3-hex-char content hash for a single line.
// A trailing '\r' is ignored so CRLF and LF files produce identical anchors.
func HashLine(line string) string {
	line = strings.TrimSuffix(line, "\r")
	h := fnv.New32a()
	_, _ = h.Write([]byte(line))
	sum := h.Sum32()
	sum ^= sum >> 16
	return fmt.Sprintf("%03x", sum&0xfff)
}

// Anchor formats a 1-based line number and its line content as "LINE#HASH".
func Anchor(lineNo int, line string) string {
	return fmt.Sprintf("%d#%s", lineNo, HashLine(line))
}

// FileHash returns the first 16 hex characters of the SHA-256 digest of content.
func FileHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:8])
}

// FormatRange annotates lines in [startLine, endLine] (1-based, inclusive) as
// "LINE#HASH|content\n". If startLine <= 0 it defaults to 1; if endLine <= 0 it
// reads through the last line.
func FormatRange(content string, startLine, endLine int) string {
	lines, _, _ := splitFileLines(content)
	if len(lines) == 0 {
		return ""
	}
	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 || endLine > len(lines) {
		endLine = len(lines)
	}
	if startLine > len(lines) || startLine > endLine {
		return ""
	}
	var out strings.Builder
	for lineNo := startLine; lineNo <= endLine; lineNo++ {
		line := lines[lineNo-1]
		fmt.Fprintf(&out, "%d#%s|%s\n", lineNo, HashLine(line), line)
	}
	return out.String()
}

// ParseAnchor parses a "LINE#HASH" anchor. If a model copied the display suffix
// ("LINE#HASH|code..."), everything from '|' onward is safely ignored.
func ParseAnchor(raw string) (line int, hash string, err error) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '|'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	parts := strings.Split(s, "#")
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("invalid hashline anchor %q (expected LINE#HASH, e.g. 12#a3f)", raw)
	}
	lineNo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || lineNo < 1 {
		return 0, "", fmt.Errorf("invalid line number in hashline anchor %q", raw)
	}
	h := strings.ToLower(strings.TrimSpace(parts[1]))
	if len(h) != 3 {
		return 0, "", fmt.Errorf("invalid hash length in hashline anchor %q (expected 3 hex chars)", raw)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return 0, "", fmt.Errorf("invalid hex hash in hashline anchor %q", raw)
		}
	}
	return lineNo, h, nil
}

type resolvedEdit struct {
	index    int
	op       string
	startIdx int // 0-based inclusive line index
	endIdx   int // 0-based inclusive line index (for insert ops, equals anchor line)
	lines    []string
}

// Apply validates and atomically applies a batch of hashline edits to original.
// All anchors are verified against original before any mutation occurs.
func Apply(original string, edits []Edit, expectedFileHash string) (ApplyResult, error) {
	if len(edits) == 0 {
		return ApplyResult{}, errors.New("no hashline edits supplied")
	}
	if expected := strings.ToLower(strings.TrimSpace(expectedFileHash)); expected != "" {
		actual := FileHash(original)
		if !strings.HasPrefix(actual, expected) {
			return ApplyResult{}, fmt.Errorf("file hash mismatch: expected prefix %q, actual %q (file changed since last read)", expected, actual)
		}
	}

	lines, eol, trailingNewline := splitFileLines(original)
	resolved := make([]resolvedEdit, 0, len(edits))

	for i, edit := range edits {
		op := strings.ToLower(strings.TrimSpace(edit.Op))
		if op == "" {
			op = "replace"
		}
		switch op {
		case "replace", "delete", "insert_after", "insert_before":
		default:
			return ApplyResult{}, fmt.Errorf("hashline edit %d: unsupported op %q (want replace, insert_after, insert_before, or delete)", i, edit.Op)
		}

		var startLine, endLine int
		var err error
		switch op {
		case "insert_after", "insert_before":
			anchor := strings.TrimSpace(edit.Anchor)
			if anchor == "" {
				anchor = strings.TrimSpace(edit.StartAnchor)
			}
			if anchor == "" {
				return ApplyResult{}, fmt.Errorf("hashline edit %d (%s): anchor is required", i, op)
			}
			startLine, err = verifyAnchor(lines, anchor, i)
			if err != nil {
				return ApplyResult{}, err
			}
			endLine = startLine
		case "replace", "delete":
			startAnchor := strings.TrimSpace(edit.StartAnchor)
			endAnchor := strings.TrimSpace(edit.EndAnchor)
			if startAnchor == "" && endAnchor == "" {
				anchor := strings.TrimSpace(edit.Anchor)
				if anchor == "" {
					return ApplyResult{}, fmt.Errorf("hashline edit %d (%s): anchor or start_anchor is required", i, op)
				}
				startAnchor = anchor
				endAnchor = anchor
			} else if startAnchor == "" {
				return ApplyResult{}, fmt.Errorf("hashline edit %d (%s): start_anchor is required when end_anchor is set", i, op)
			} else if endAnchor == "" {
				endAnchor = startAnchor
			}
			startLine, err = verifyAnchor(lines, startAnchor, i)
			if err != nil {
				return ApplyResult{}, err
			}
			endLine, err = verifyAnchor(lines, endAnchor, i)
			if err != nil {
				return ApplyResult{}, err
			}
			if startLine > endLine {
				return ApplyResult{}, fmt.Errorf("hashline edit %d: start_anchor line %d exceeds end_anchor line %d", i, startLine, endLine)
			}
		}

		var repl []string
		switch op {
		case "delete":
			repl = nil
		case "replace":
			repl = editReplacementLines(edit, false)
		case "insert_after", "insert_before":
			repl = editReplacementLines(edit, true)
		}

		resolved = append(resolved, resolvedEdit{
			index:    i,
			op:       op,
			startIdx: startLine - 1,
			endIdx:   endLine - 1,
			lines:    repl,
		})
	}

	if err := validateNoConflicts(resolved); err != nil {
		return ApplyResult{}, err
	}

	// Sort bottom-up so applying each edit never shifts indices of remaining edits.
	// When two non-conflicting insertions share the same anchor line, insert_after
	// must run before insert_before.
	sort.SliceStable(resolved, func(i, j int) bool {
		if resolved[i].startIdx != resolved[j].startIdx {
			return resolved[i].startIdx > resolved[j].startIdx
		}
		return opOrder(resolved[i].op) > opOrder(resolved[j].op)
	})

	out := append([]string(nil), lines...)
	for _, r := range resolved {
		switch r.op {
		case "replace", "delete":
			next := make([]string, 0, len(out)-(r.endIdx-r.startIdx+1)+len(r.lines))
			next = append(next, out[:r.startIdx]...)
			next = append(next, r.lines...)
			next = append(next, out[r.endIdx+1:]...)
			out = next
		case "insert_after":
			pos := r.startIdx + 1
			next := make([]string, 0, len(out)+len(r.lines))
			next = append(next, out[:pos]...)
			next = append(next, r.lines...)
			next = append(next, out[pos:]...)
			out = next
		case "insert_before":
			pos := r.startIdx
			next := make([]string, 0, len(out)+len(r.lines))
			next = append(next, out[:pos]...)
			next = append(next, r.lines...)
			next = append(next, out[pos:]...)
			out = next
		}
	}

	rebuilt := joinFileLines(out, eol, trailingNewline || (len(lines) == 0 && len(out) > 0))
	return ApplyResult{
		Content:      rebuilt,
		Changed:      rebuilt != original,
		AppliedEdits: len(resolved),
		LineCount:    len(out),
		FileSHA256:   FileHash(rebuilt),
	}, nil
}

func opOrder(op string) int {
	switch op {
	case "insert_after":
		return 3
	case "replace", "delete":
		return 2
	case "insert_before":
		return 1
	default:
		return 0
	}
}

func validateNoConflicts(edits []resolvedEdit) error {
	for i := 0; i < len(edits); i++ {
		a := edits[i]
		for j := i + 1; j < len(edits); j++ {
			b := edits[j]
			if a.op == "insert_before" && b.op == "insert_after" && a.startIdx == b.startIdx {
				continue
			}
			if a.op == "insert_after" && b.op == "insert_before" && a.startIdx == b.startIdx {
				continue
			}
			if a.op == "insert_before" && b.op == "insert_before" && a.startIdx == b.startIdx {
				return fmt.Errorf("hashline edits %d and %d both insert_before line %d", a.index, b.index, a.startIdx+1)
			}
			if a.op == "insert_after" && b.op == "insert_after" && a.startIdx == b.startIdx {
				return fmt.Errorf("hashline edits %d and %d both insert_after line %d", a.index, b.index, a.startIdx+1)
			}
			if a.startIdx <= b.endIdx && b.startIdx <= a.endIdx {
				return fmt.Errorf("hashline edits %d (%s lines %d-%d) and %d (%s lines %d-%d) overlap",
					a.index, a.op, a.startIdx+1, a.endIdx+1,
					b.index, b.op, b.startIdx+1, b.endIdx+1)
			}
		}
	}
	return nil
}

func verifyAnchor(lines []string, rawAnchor string, editIdx int) (int, error) {
	lineNo, expectedHash, err := ParseAnchor(rawAnchor)
	if err != nil {
		return 0, fmt.Errorf("hashline edit %d: %w", editIdx, err)
	}
	if len(lines) == 0 {
		return 0, fmt.Errorf("hashline edit %d: anchor %q references line %d in empty file", editIdx, rawAnchor, lineNo)
	}
	if lineNo > len(lines) {
		return 0, fmt.Errorf("hashline edit %d: anchor %q out of range (file has %d line(s)); tail:\n%s",
			editIdx, rawAnchor, len(lines), snippetWindow(lines, len(lines)))
	}
	actualLine := lines[lineNo-1]
	actualHash := HashLine(actualLine)
	if actualHash == expectedHash {
		return lineNo, nil
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "hashline edit %d: stale anchor %q — line %d is now %d#%s|%s",
		editIdx, rawAnchor, lineNo, lineNo, actualHash, actualLine)
	if moved := findNearbyHash(lines, lineNo, expectedHash, 25); moved > 0 {
		fmt.Fprintf(&msg, "\nhint: hash %s currently appears at line %d: %d#%s|%s",
			expectedHash, moved, moved, expectedHash, lines[moved-1])
	}
	fmt.Fprintf(&msg, "\ncurrent context:\n%s", snippetWindow(lines, lineNo))
	return 0, errors.New(msg.String())
}

func findNearbyHash(lines []string, centerLine int, hash string, radius int) int {
	for delta := 1; delta <= radius; delta++ {
		if up := centerLine - delta; up >= 1 && up <= len(lines) && HashLine(lines[up-1]) == hash {
			return up
		}
		if down := centerLine + delta; down >= 1 && down <= len(lines) && HashLine(lines[down-1]) == hash {
			return down
		}
	}
	return 0
}

func snippetWindow(lines []string, centerLine int) string {
	start := max(1, centerLine-2)
	end := min(len(lines), centerLine+2)
	var b strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%d#%s|%s\n", i, HashLine(lines[i-1]), lines[i-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

func editReplacementLines(edit Edit, insertBlankOnEmpty bool) []string {
	if edit.Lines != nil {
		out := make([]string, len(edit.Lines))
		for i, l := range edit.Lines {
			out[i] = strings.TrimSuffix(l, "\r")
		}
		return out
	}
	if edit.Content == "" {
		if insertBlankOnEmpty {
			return []string{""}
		}
		return nil
	}
	normalized := strings.ReplaceAll(edit.Content, "\r\n", "\n")
	if normalized == "\n" {
		return []string{""}
	}
	normalized = strings.TrimSuffix(normalized, "\n")
	return strings.Split(normalized, "\n")
}

func splitFileLines(content string) (lines []string, eol string, trailingNewline bool) {
	eol = "\n"
	if content == "" {
		return nil, eol, false
	}
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	trailingNewline = strings.HasSuffix(normalized, "\n")
	if trailingNewline {
		normalized = strings.TrimSuffix(normalized, "\n")
	}
	return strings.Split(normalized, "\n"), eol, trailingNewline
}

func joinFileLines(lines []string, eol string, trailingNewline bool) string {
	if len(lines) == 0 {
		return ""
	}
	if eol == "" {
		eol = "\n"
	}
	out := strings.Join(lines, eol)
	if trailingNewline {
		out += eol
	}
	return out
}
