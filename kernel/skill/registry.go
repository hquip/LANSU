// Package skills provides a general-purpose registry of local Markdown skills.
package skill

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
	"xbai/internal/filesystem"

	"gopkg.in/yaml.v3"
)

const DefaultMaxBodyBytes = 1024 * 1024

// Skill is the searchable metadata for one Markdown skill. Body content is
// intentionally loaded on demand through Registry.LoadBody.
type Skill struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Version     string         `json:"version,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Root        string         `json:"root,omitempty"`
	Path        string         `json:"path"`
	Relative    string         `json:"relative_path"`
	Meta        map[string]any `json:"meta,omitempty"`
}

type SearchOptions struct {
	Query string
	Tags  []string
	Limit int
}

// Registry is safe for concurrent readers and can be reloaded in place.
type Registry struct {
	mu           sync.RWMutex
	roots        []string
	all          []Skill
	maxBodyBytes int
}

// SetMaxBodyBytes changes the maximum skill file size and reloads the index.
// It is intentionally explicit so callers can apply a configuration limit
// before any skill body is exposed to a model.
func (r *Registry) SetMaxBodyBytes(max int) error {
	if r == nil {
		return errors.New("nil skill registry")
	}
	if max <= 0 {
		max = DefaultMaxBodyBytes
	}
	r.mu.Lock()
	r.maxBodyBytes = max
	r.mu.Unlock()
	return r.Reload()
}

// Load recursively scans zero or more roots for SKILL.md and other .md files.
// Missing roots are ignored so optional user and project skill directories can
// be supplied without pre-creating them.
func Load(roots ...string) (*Registry, error) {
	r := &Registry{roots: append([]string(nil), roots...), maxBodyBytes: DefaultMaxBodyBytes}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload re-scans the configured roots and atomically replaces the index.
func (r *Registry) Reload() error {
	if r == nil {
		return errors.New("nil skill registry")
	}
	r.mu.RLock()
	configured := append([]string(nil), r.roots...)
	maxBodyBytes := r.maxBodyBytes
	r.mu.RUnlock()
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}

	roots, err := normalizeRoots(configured)
	if err != nil {
		return err
	}
	var all []Skill
	seen := map[string]struct{}{}
	for _, root := range roots {
		list, err := scanRoot(root, maxBodyBytes, seen)
		if err != nil {
			return err
		}
		all = append(all, list...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if strings.EqualFold(all[i].Name, all[j].Name) {
			return all[i].ID < all[j].ID
		}
		return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name)
	})

	r.mu.Lock()
	r.roots = roots
	r.all = all
	r.maxBodyBytes = maxBodyBytes
	r.mu.Unlock()
	return nil
}

func (r *Registry) Roots() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.roots...)
}

func (r *Registry) All() []Skill {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return cloneSkills(r.all)
}

// Search performs a case-insensitive search over names, descriptions, tags,
// IDs and relative paths.
func (r *Registry) Search(query string, limit int) []Skill {
	return r.SearchWithOptions(SearchOptions{Query: query, Limit: limit})
}

func (r *Registry) SearchWithOptions(opts SearchOptions) []Skill {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	all := cloneSkills(r.all)
	r.mu.RUnlock()

	query := strings.ToLower(strings.TrimSpace(opts.Query))
	tokens := strings.Fields(query)
	wantedTags := normalizeTags(opts.Tags)
	type scored struct {
		skill Skill
		score int
	}
	rows := make([]scored, 0, len(all))
	for _, skill := range all {
		score, ok := skillScore(skill, query, tokens, wantedTags)
		if ok {
			rows = append(rows, scored{skill: skill, score: score})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].score == rows[j].score {
			return strings.ToLower(rows[i].skill.Name) < strings.ToLower(rows[j].skill.Name)
		}
		return rows[i].score > rows[j].score
	})
	limit := opts.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]Skill, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.skill)
	}
	return out
}

// LoadBody resolves only an already indexed skill. Arbitrary filesystem paths
// are never accepted, and the canonical path is rechecked against its root to
// protect against symlink replacement after a reload.
func (r *Registry) LoadBody(identifier string) (string, error) {
	if r == nil {
		return "", errors.New("nil skill registry")
	}
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return "", errors.New("skill id or name is required")
	}
	r.mu.RLock()
	all := cloneSkills(r.all)
	maxBytes := r.maxBodyBytes
	r.mu.RUnlock()
	match, err := findSkill(all, identifier)
	if err != nil {
		return "", err
	}
	canonical, err := filesystem.Canonical(match.Path)
	if err != nil {
		return "", fmt.Errorf("resolve skill %s: %w", match.ID, err)
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return "", fmt.Errorf("resolve skill %s: %w", match.ID, err)
	}
	if !pathWithin(match.Root, canonical) {
		return "", fmt.Errorf("skill %s resolves outside configured root", match.ID)
	}
	body, err := readMarkdown(canonical, maxBytes)
	if err != nil {
		return "", err
	}
	_, content, err := parseFrontmatter(body)
	if err != nil {
		return "", fmt.Errorf("parse skill %s: %w", match.ID, err)
	}
	var out strings.Builder
	out.Write(content)
	refDir := filepath.Join(filepath.Dir(canonical), "references")
	entries, _ := os.ReadDir(refDir)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			continue
		}
		refPath := filepath.Join(refDir, entry.Name())
		refCanonical, evalErr := filesystem.Canonical(refPath)
		if evalErr != nil {
			continue
		}
		refCanonical, evalErr = filepath.Abs(refCanonical)
		if evalErr != nil || !pathWithin(match.Root, refCanonical) {
			continue
		}
		refBody, readErr := readMarkdown(refCanonical, maxBytes)
		if readErr != nil {
			continue
		}
		block := "\n\n----- references/" + entry.Name() + " -----\n" + string(refBody)
		if out.Len()+len(block) > maxBytes {
			out.WriteString("\n\n...[skill references truncated]")
			break
		}
		out.WriteString(block)
	}
	// Surface Layer-2 evolution learned skill patches under references/learned/*.md
	// as a compact on-demand index (avoiding multi-KB bloat on slim SKILL.md entries).
	learnedDir := filepath.Join(refDir, "learned")
	if learnedEntries, lErr := os.ReadDir(learnedDir); lErr == nil && len(learnedEntries) > 0 {
		sort.Slice(learnedEntries, func(i, j int) bool { return learnedEntries[i].Name() < learnedEntries[j].Name() })
		var idxLines []string
		for _, entry := range learnedEntries {
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
				continue
			}
			refPath := filepath.Join(learnedDir, entry.Name())
			refCanonical, evalErr := filesystem.Canonical(refPath)
			if evalErr != nil {
				continue
			}
			refCanonical, evalErr = filepath.Abs(refCanonical)
			if evalErr != nil || !pathWithin(match.Root, refCanonical) {
				continue
			}
			title := ""
			if refBody, readErr := readMarkdown(refCanonical, 4096); readErr == nil {
				title = firstBodyLine(refBody)
				if r := []rune(title); len(r) > 48 {
					title = string(r[:48]) + "…"
				}
			}
			line := "- references/learned/" + entry.Name()
			if title != "" {
				line += " — " + title
			}
			idxLines = append(idxLines, line)
			if len(idxLines) >= 24 {
				break
			}
		}
		if len(idxLines) > 0 {
			block := "\n\n## Learned References (load on demand via Skill reference param)\n" + strings.Join(idxLines, "\n")
			if out.Len()+len(block) <= maxBytes {
				out.WriteString(block)
			}
		}
	}
	return out.String(), nil
}

func normalizeRoots(configured []string) ([]string, error) {
	seen := map[string]struct{}{}
	var roots []string
	for _, configuredRoot := range configured {
		configuredRoot = strings.TrimSpace(configuredRoot)
		if configuredRoot == "" {
			continue
		}
		abs, err := filepath.Abs(configuredRoot)
		if err != nil {
			return nil, fmt.Errorf("resolve skill root %s: %w", configuredRoot, err)
		}
		info, err := os.Stat(abs)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat skill root %s: %w", configuredRoot, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("skill root is not a directory: %s", configuredRoot)
		}
		if evaluated, err := filesystem.Canonical(abs); err == nil {
			abs = evaluated
		}
		abs = filepath.Clean(abs)
		key := canonicalKey(abs)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		roots = append(roots, abs)
	}
	return roots, nil
}

func scanRoot(root string, maxBytes int, seen map[string]struct{}) ([]Skill, error) {
	var out []Skill
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if strings.EqualFold(entry.Name(), "references") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			return nil
		}
		canonical, err := filesystem.Canonical(path)
		if err != nil {
			return fmt.Errorf("resolve skill file %s: %w", path, err)
		}
		canonical, err = filepath.Abs(canonical)
		if err != nil {
			return err
		}
		canonical = filepath.Clean(canonical)
		if !pathWithin(root, canonical) {
			return fmt.Errorf("skill file resolves outside configured root: %s", path)
		}
		key := canonicalKey(canonical)
		if _, ok := seen[key]; ok {
			return nil
		}
		seen[key] = struct{}{}
		body, err := readMarkdown(canonical, maxBytes)
		if err != nil {
			return err
		}
		skill, err := parseSkill(root, canonical, body)
		if err != nil {
			return err
		}
		out = append(out, skill)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan skill root %s: %w", root, err)
	}
	return out, nil
}

func parseSkill(root, path string, raw []byte) (Skill, error) {
	meta, body, err := parseFrontmatter(raw)
	if err != nil {
		return Skill{}, fmt.Errorf("parse skill %s: %w", path, err)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return Skill{}, err
	}
	rel = filepath.ToSlash(rel)
	name := stringMeta(meta, "name")
	if name == "" {
		if strings.EqualFold(filepath.Base(path), "SKILL.md") {
			name = filepath.Base(filepath.Dir(path))
		} else {
			name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
	}
	description := stringMeta(meta, "description")
	if description == "" {
		description = firstBodyLine(body)
	}
	rootID := sanitizeID(filepath.Base(root)) + "-" + shortHash(canonicalKey(root))
	relID := strings.TrimSuffix(rel, filepath.Ext(rel))
	if strings.EqualFold(filepath.Base(rel), "SKILL.md") {
		relID = filepath.ToSlash(filepath.Dir(rel))
	}
	if relID == "." || relID == "" {
		relID = sanitizeID(name)
	}
	return Skill{
		ID:          rootID + ":" + relID,
		Name:        name,
		Description: description,
		Version:     stringMeta(meta, "version"),
		Tags:        tagsMeta(meta["tags"]),
		Root:        root,
		Path:        path,
		Relative:    rel,
		Meta:        meta,
	}, nil
}

func parseFrontmatter(raw []byte) (map[string]any, []byte, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	meta := map[string]any{}
	if !bytes.HasPrefix(raw, []byte("---\n")) && !bytes.HasPrefix(raw, []byte("---\r\n")) {
		return meta, raw, nil
	}
	lines := bytes.Split(raw, []byte("\n"))
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(strings.TrimSuffix(string(lines[i]), "\r")) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, nil, errors.New("unterminated YAML frontmatter")
	}
	header := bytes.Join(lines[1:end], []byte("\n"))
	if len(bytes.TrimSpace(header)) > 0 {
		if err := yaml.Unmarshal(header, &meta); err != nil {
			return nil, nil, fmt.Errorf("invalid YAML frontmatter: %w", err)
		}
	}
	body := bytes.Join(lines[end+1:], []byte("\n"))
	return meta, body, nil
}

func readMarkdown(path string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open skill %s: %w", path, err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read skill %s: %w", path, err)
	}
	if len(body) > maxBytes {
		return nil, fmt.Errorf("skill %s exceeds %d byte limit", path, maxBytes)
	}
	if !utf8.Valid(body) {
		return nil, fmt.Errorf("skill %s is not valid UTF-8", path)
	}
	return body, nil
}

func findSkill(all []Skill, identifier string) (Skill, error) {
	for _, skill := range all {
		if strings.EqualFold(skill.ID, identifier) || strings.EqualFold(skill.Relative, filepath.ToSlash(identifier)) {
			return skill, nil
		}
	}
	var matches []Skill
	for _, skill := range all {
		if strings.EqualFold(skill.Name, identifier) {
			matches = append(matches, skill)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		ids := make([]string, 0, len(matches))
		for _, skill := range matches {
			ids = append(ids, skill.ID)
		}
		return Skill{}, fmt.Errorf("skill name %q is ambiguous; use one of: %s", identifier, strings.Join(ids, ", "))
	}
	return Skill{}, fmt.Errorf("skill %q not found", identifier)
}

func skillScore(skill Skill, query string, tokens, wantedTags []string) (int, bool) {
	name := strings.ToLower(skill.Name)
	description := strings.ToLower(skill.Description)
	id := strings.ToLower(skill.ID)
	relative := strings.ToLower(skill.Relative)
	tags := normalizeTags(skill.Tags)
	if len(wantedTags) > 0 {
		for _, wanted := range wantedTags {
			if !containsString(tags, wanted) {
				return 0, false
			}
		}
	}
	if query == "" {
		return len(wantedTags) * 20, true
	}
	score := 0
	if name == query {
		score += 100
	} else if strings.Contains(name, query) {
		score += 50
	}
	if containsString(tags, query) {
		score += 45
	}
	for _, token := range tokens {
		matched := false
		switch {
		case name == token:
			score += 30
			matched = true
		case strings.Contains(name, token):
			score += 18
			matched = true
		case containsString(tags, token):
			score += 16
			matched = true
		case strings.Contains(description, token):
			score += 8
			matched = true
		case strings.Contains(id, token) || strings.Contains(relative, token):
			score += 5
			matched = true
		}
		if !matched {
			return 0, false
		}
	}
	return score, score > 0
}

func cloneSkills(in []Skill) []Skill {
	out := make([]Skill, len(in))
	for i, skill := range in {
		out[i] = skill
		out[i].Tags = append([]string(nil), skill.Tags...)
		if skill.Meta != nil {
			out[i].Meta = make(map[string]any, len(skill.Meta))
			for key, value := range skill.Meta {
				out[i].Meta[key] = value
			}
		}
	}
	return out
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || filepath.IsAbs(rel) || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func canonicalKey(path string) string {
	return strings.ToLower(filepath.Clean(path))
}

func stringMeta(meta map[string]any, key string) string {
	value, ok := meta[key]
	if !ok {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func tagsMeta(value any) []string {
	switch typed := value.(type) {
	case []string:
		return normalizeTags(typed)
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			values = append(values, fmt.Sprint(item))
		}
		return normalizeTags(values)
	case string:
		return normalizeTags(strings.FieldsFunc(typed, func(r rune) bool { return r == ',' || r == ';' }))
	default:
		return nil
	}
}

func normalizeTags(tags []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func firstBodyLine(body []byte) string {
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "#"))
		if line == "" {
			continue
		}
		if len(line) > 200 {
			line = line[:200]
		}
		return line
	}
	return ""
}

func sanitizeID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var out strings.Builder
	lastDash := false
	for _, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
		if valid {
			out.WriteRune(char)
			lastDash = false
		} else if !lastDash && out.Len() > 0 {
			out.WriteByte('-')
			lastDash = true
		}
	}
	result := strings.Trim(out.String(), "-")
	if result == "" {
		return "skills"
	}
	return result
}

func shortHash(value string) string {
	sum := sha256Bytes([]byte(value))
	return fmt.Sprintf("%x", sum[:4])
}

func sha256Bytes(value []byte) [32]byte {
	return sha256.Sum256(value)
}
