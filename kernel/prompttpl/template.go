// Package prompttpl loads and renders parameterized slash prompt templates
// stored as Markdown files (e.g. ~/.agent/prompts/*.md and trusted project
// .agent/prompts/*.md). Expansion is single-pass and non-recursive so user
// arguments containing placeholder syntax cannot trigger secondary expansion.
package prompttpl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxTemplateBytes = 256 << 10
	maxTemplateCount = 256
)

// Template represents one parsed Markdown prompt template.
type Template struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	SourcePath  string            `json:"source_path,omitempty"`
	Scope       string            `json:"scope,omitempty"` // "user" | "project"
	ArgNames    []string          `json:"arg_names,omitempty"`
	Defaults    map[string]string `json:"defaults,omitempty"`
	Body        string            `json:"body"`
}

// Registry indexes loaded prompt templates by normalized lowercase name.
type Registry struct {
	templates map[string]Template
}

// NewRegistry returns an empty prompt template registry.
func NewRegistry() *Registry {
	return &Registry{templates: map[string]Template{}}
}

// LoadDir scans dir (non-recursively, plus one level of subdirectories) for
// .md templates and merges them into r. Later LoadDir calls override earlier
// entries of the same name. Missing directories are ignored cleanly.
func (r *Registry) LoadDir(dir, scope string) error {
	if r == nil || strings.TrimSpace(dir) == "" {
		return nil
	}
	if r.templates == nil {
		r.templates = map[string]Template{}
	}
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	var paths []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			rel, relErr := filepath.Rel(dir, path)
			if relErr == nil && rel != "." && strings.Count(rel, string(filepath.Separator)) >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(d.Name()), ".md") {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)
	for _, path := range paths {
		if len(r.templates) >= maxTemplateCount {
			break
		}
		fi, statErr := os.Stat(path)
		if statErr != nil || fi.Size() > maxTemplateBytes {
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		rel, _ := filepath.Rel(dir, path)
		defaultName := defaultTemplateName(rel)
		tpl, parseErr := Parse(defaultName, string(raw))
		if parseErr != nil {
			continue
		}
		tpl.SourcePath = path
		tpl.Scope = scope
		r.templates[strings.ToLower(tpl.Name)] = tpl
	}
	return nil
}

// Register adds or replaces a template in memory.
func (r *Registry) Register(tpl Template) error {
	if r == nil {
		return errors.New("prompt template registry is nil")
	}
	name := normalizeName(tpl.Name)
	if name == "" {
		return errors.New("prompt template name is empty or invalid")
	}
	tpl.Name = name
	if r.templates == nil {
		r.templates = map[string]Template{}
	}
	r.templates[name] = tpl
	return nil
}

// Lookup returns a template by name (with or without leading '/').
func (r *Registry) Lookup(name string) (Template, bool) {
	if r == nil || len(r.templates) == 0 {
		return Template{}, false
	}
	key := normalizeName(strings.TrimPrefix(strings.TrimSpace(name), "/"))
	tpl, ok := r.templates[key]
	return tpl, ok
}

// List returns all registered templates sorted by name.
func (r *Registry) List() []Template {
	if r == nil || len(r.templates) == 0 {
		return nil
	}
	out := make([]Template, 0, len(r.templates))
	for _, tpl := range r.templates {
		out = append(out, tpl)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Expand inspects a slash-prefixed user line (e.g. `/audit auth.go --focus=idor`).
// If the leading token matches a reserved built-in command name (checked without
// leading '/', case-insensitive), Expand returns (nil, "", false, nil) so
// built-in commands can never be shadowed by templates.
func (r *Registry) Expand(input string, reservedNames map[string]struct{}) (*Template, string, bool, error) {
	if r == nil || len(r.templates) == 0 {
		return nil, "", false, nil
	}
	trimmed := strings.TrimSpace(input)
	if !strings.HasPrefix(trimmed, "/") || len(trimmed) < 2 {
		return nil, "", false, nil
	}
	cmdToken, rawArgs := splitLeadingToken(trimmed[1:])
	key := normalizeName(cmdToken)
	if key == "" {
		return nil, "", false, nil
	}
	if reservedNames != nil {
		if _, reserved := reservedNames[key]; reserved {
			return nil, "", false, nil
		}
		if _, reserved := reservedNames["/"+key]; reserved {
			return nil, "", false, nil
		}
	}
	tpl, ok := r.templates[key]
	if !ok {
		return nil, "", false, nil
	}
	rendered, err := tpl.Render(rawArgs)
	if err != nil {
		return &tpl, "", true, err
	}
	return &tpl, rendered, true, nil
}

// Parse reads an optional YAML-like frontmatter header (`--- ... ---`) and the
// Markdown body into a Template.
func Parse(defaultName, raw string) (Template, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	tpl := Template{
		Name:     normalizeName(defaultName),
		Defaults: map[string]string{},
	}
	body := raw
	if strings.HasPrefix(raw, "---\n") {
		if end := strings.Index(raw[4:], "\n---"); end >= 0 {
			header := raw[4 : 4+end]
			rest := raw[4+end+4:]
			rest = strings.TrimPrefix(rest, "\n")
			body = rest
			parseFrontmatter(header, &tpl)
		}
	}
	if tpl.Name == "" {
		return Template{}, errors.New("prompt template missing valid name")
	}
	tpl.Body = strings.TrimSpace(body)
	return tpl, nil
}

func parseFrontmatter(header string, tpl *Template) {
	for _, line := range strings.Split(header, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])
		val = trimMatchingQuotes(val)
		switch key {
		case "name":
			if n := normalizeName(val); n != "" {
				tpl.Name = n
			}
		case "description":
			tpl.Description = val
		case "args", "arguments":
			// Supports: `args: target, focus` or `args: [target, focus]`
			val = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(val, "["), "]"))
			for _, part := range strings.Split(val, ",") {
				item := strings.TrimSpace(trimMatchingQuotes(part))
				if item == "" {
					continue
				}
				if eq := strings.IndexByte(item, '='); eq > 0 {
					argName := strings.TrimSpace(item[:eq])
					argDef := trimMatchingQuotes(strings.TrimSpace(item[eq+1:]))
					if argName != "" {
						tpl.ArgNames = append(tpl.ArgNames, argName)
						tpl.Defaults[argName] = argDef
					}
				} else {
					tpl.ArgNames = append(tpl.ArgNames, item)
				}
			}
		}
	}
}

// Render substitutes placeholders in t.Body using rawArgs in a single left-to-
// right pass. Values inserted from rawArgs are never re-scanned for templates.
//
// Supported placeholders:
//   - $1 .. $N            positional argument (1-indexed; empty if absent)
//   - $@ and $ARGUMENTS   all positional arguments joined by space (or raw args)
//   - ${@:N}              positional args from N onward (1-indexed)
//   - ${@:N:L}            up to L positional args starting from N (1-indexed)
//   - {{key}} / ${key}    named arg (`key=value` / `--key=value` / frontmatter positional mapping)
//   - ${key:-default}     named arg with default fallback when unset or empty
func (t Template) Render(rawArgs string) (string, error) {
	tokens, err := ParseArgs(rawArgs)
	if err != nil {
		return "", err
	}
	named := make(map[string]string, len(t.Defaults)+len(tokens))
	for k, v := range t.Defaults {
		named[strings.ToLower(k)] = v
	}
	positional := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if k, v, isNamed := splitNamedArg(tok); isNamed {
			named[strings.ToLower(k)] = v
			continue
		}
		positional = append(positional, tok)
	}
	for i, argName := range t.ArgNames {
		if i < len(positional) {
			key := strings.ToLower(argName)
			// Positional overrides default, while explicit key=val stays intact if passed before.
			if _, hasDefault := t.Defaults[argName]; hasDefault || named[key] == "" {
				named[key] = positional[i]
			}
		}
	}
	allJoined := strings.Join(positional, " ")
	if allJoined == "" && strings.TrimSpace(rawArgs) != "" && len(named) == 0 {
		allJoined = strings.TrimSpace(rawArgs)
	}
	return renderSinglePass(t.Body, positional, allJoined, named), nil
}

func renderSinglePass(body string, positional []string, allJoined string, named map[string]string) string {
	var out strings.Builder
	out.Grow(len(body) + len(allJoined))
	for i := 0; i < len(body); {
		// Handle {{key}} or {{key:-default}}
		if body[i] == '{' && i+1 < len(body) && body[i+1] == '{' {
			if closeIdx := strings.Index(body[i+2:], "}}"); closeIdx >= 0 {
				expr := strings.TrimSpace(body[i+2 : i+2+closeIdx])
				if val, ok := evalBraceExpr(expr, positional, allJoined, named); ok {
					out.WriteString(val)
					i += 2 + closeIdx + 2
					continue
				}
			}
		}
		if body[i] == '$' && i+1 < len(body) {
			next := body[i+1]
			// Escaped literal $$
			if next == '$' {
				out.WriteByte('$')
				i += 2
				continue
			}
			// $@
			if next == '@' {
				out.WriteString(allJoined)
				i += 2
				continue
			}
			// $ARGUMENTS
			if strings.HasPrefix(body[i+1:], "ARGUMENTS") {
				end := i + 1 + len("ARGUMENTS")
				if end == len(body) || !isIdentChar(body[end]) {
					out.WriteString(allJoined)
					i = end
					continue
				}
			}
			// ${...}
			if next == '{' {
				if closeIdx := strings.IndexByte(body[i+2:], '}'); closeIdx >= 0 {
					expr := body[i+2 : i+2+closeIdx]
					if val, ok := evalBraceExpr(expr, positional, allJoined, named); ok {
						out.WriteString(val)
						i += 2 + closeIdx + 1
						continue
					}
				}
			}
			// $1 .. $99
			if next >= '1' && next <= '9' {
				j := i + 1
				for j < len(body) && body[j] >= '0' && body[j] <= '9' {
					j++
				}
				idx, convErr := strconv.Atoi(body[i+1 : j])
				if convErr == nil && idx >= 1 {
					if idx-1 < len(positional) {
						out.WriteString(positional[idx-1])
					}
					i = j
					continue
				}
			}
		}
		out.WriteByte(body[i])
		i++
	}
	return out.String()
}

func evalBraceExpr(expr string, positional []string, allJoined string, named map[string]string) (string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "", false
	}
	if expr == "@" || expr == "ARGUMENTS" {
		return allJoined, true
	}
	// Slice forms: @:N or @:N:L (1-indexed)
	if strings.HasPrefix(expr, "@:") {
		parts := strings.Split(expr[2:], ":")
		if len(parts) < 1 || len(parts) > 2 {
			return "", false
		}
		start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || start < 1 {
			return "", false
		}
		startIdx := start - 1
		if startIdx >= len(positional) {
			return "", true
		}
		slice := positional[startIdx:]
		if len(parts) == 2 {
			length, lErr := strconv.Atoi(strings.TrimSpace(parts[1]))
			if lErr != nil || length < 0 {
				return "", false
			}
			if length < len(slice) {
				slice = slice[:length]
			}
		}
		return strings.Join(slice, " "), true
	}
	// Default value form: key:-default
	var defaultVal string
	hasDefault := false
	keyExpr := expr
	if idx := strings.Index(expr, ":-"); idx > 0 {
		keyExpr = strings.TrimSpace(expr[:idx])
		defaultVal = expr[idx+2:]
		hasDefault = true
	}
	// Numeric ${1} or ${1:-fallback}
	if idx, err := strconv.Atoi(keyExpr); err == nil && idx >= 1 {
		if idx-1 < len(positional) && positional[idx-1] != "" {
			return positional[idx-1], true
		}
		if hasDefault {
			return defaultVal, true
		}
		return "", true
	}
	if !isValidIdent(keyExpr) {
		return "", false
	}
	if v, ok := named[strings.ToLower(keyExpr)]; ok && v != "" {
		return v, true
	}
	if hasDefault {
		return defaultVal, true
	}
	return "", true
}

// ParseArgs splits a command argument string honoring single quotes, double
// quotes, and backslash escapes inside double quotes / unquoted tokens.
func ParseArgs(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(input) {
				next := input[i+1]
				if next == '"' || next == '\\' || next == '$' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch {
		case c == '\'' || c == '"':
			quote = c
			inToken = true
		case c == '\\' && i+1 < len(input):
			cur.WriteByte(input[i+1])
			inToken = true
			i++
		case unicode.IsSpace(rune(c)):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated %c quote in prompt template arguments", quote)
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func splitNamedArg(token string) (string, string, bool) {
	clean := strings.TrimPrefix(token, "--")
	eq := strings.IndexByte(clean, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := clean[:eq]
	if !isValidIdent(key) {
		return "", "", false
	}
	return key, clean[eq+1:], true
}

func splitLeadingToken(s string) (string, string) {
	for i, r := range s {
		if unicode.IsSpace(r) {
			return s[:i], strings.TrimSpace(s[i:])
		}
	}
	return s, ""
}

func defaultTemplateName(rel string) string {
	rel = filepath.ToSlash(rel)
	rel = strings.TrimSuffix(rel, filepath.Ext(rel))
	rel = strings.ReplaceAll(rel, "/", ":")
	return normalizeName(rel)
}

func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "/")))
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ':'
		if !ok {
			return ""
		}
	}
	return s
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func isValidIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentChar(s[i]) {
			return false
		}
	}
	return true
}

func trimMatchingQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
