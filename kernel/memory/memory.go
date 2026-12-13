// Package memory stores small, project-scoped lessons for future agent runs.
// The on-disk format is append-friendly JSONL and deliberately does not depend
// on any security-pipeline stage vocabulary.
package memory

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	DefaultQueryLimit = 8
	MaxCategoryLength = 64
	MaxEntryBytes     = 256 * 1024

	StatusActive     = "active"
	StatusDraft      = "draft"
	StatusDeprecated = "deprecated"
)

var BuiltinCategories = []string{"code", "debug", "project", "security", "tool", "misc"}

// Entry is one reusable lesson. Content is canonical; Lesson is retained as a
// compatibility alias for older JSONL records and callers.
type Entry struct {
	ID          string         `json:"id"`
	Time        time.Time      `json:"time"`
	UpdatedAt   time.Time      `json:"updated_at,omitempty"`
	Project     string         `json:"project,omitempty"`
	Category    string         `json:"category"`
	Status      string         `json:"status,omitempty"`
	Version     int            `json:"version,omitempty"`
	Title       string         `json:"title,omitempty"`
	Content     string         `json:"content,omitempty"`
	Lesson      string         `json:"lesson,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Source      string         `json:"source,omitempty"`
	Trust       float64        `json:"trust,omitempty"`
	Hits        int            `json:"hits,omitempty"`
	Success     int            `json:"success,omitempty"`
	Failure     int            `json:"failure,omitempty"`
	LastUsed    time.Time      `json:"last_used,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	Quality     float64        `json:"quality,omitempty"`
	SuccessRate float64        `json:"success_rate,omitempty"`
}

// ParseStatus validates and normalizes an entry lifecycle status.
func ParseStatus(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StatusActive:
		return StatusActive, nil
	case StatusDraft, "candidate", "pending":
		return StatusDraft, nil
	case StatusDeprecated, "archived", "rejected", "disabled":
		return StatusDeprecated, nil
	default:
		return "", fmt.Errorf("invalid memory status %q (want %s, %s, or %s)", raw, StatusActive, StatusDraft, StatusDeprecated)
	}
}

// NormalizeStatus maps empty or unknown status values to StatusActive for
// backwards compatibility with historical JSONL records.
func NormalizeStatus(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return StatusActive
	}
	if status, err := ParseStatus(raw); err == nil {
		return status
	}
	return StatusActive
}

func (e Entry) Text() string {
	if strings.TrimSpace(e.Content) != "" {
		return e.Content
	}
	return e.Lesson
}

func (e *Entry) normalize() {
	if e == nil {
		return
	}
	e.Project = strings.TrimSpace(e.Project)
	e.Category = NormalizeCategory(e.Category)
	e.Status = NormalizeStatus(e.Status)
	if e.Version <= 0 {
		e.Version = 1
	}
	e.Title = strings.TrimSpace(e.Title)
	e.Content = strings.TrimSpace(e.Content)
	e.Lesson = strings.TrimSpace(e.Lesson)
	if e.Content == "" {
		e.Content = e.Lesson
	}
	if e.Lesson == "" {
		e.Lesson = e.Content
	}
	e.Tags = normalizeTags(e.Tags)
	e.Source = strings.TrimSpace(e.Source)
	if e.Trust <= 0 {
		e.Trust = 0.5
	}
	if e.Trust > 1 {
		e.Trust = 1
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if strings.TrimSpace(e.ID) == "" {
		e.ID = newID(*e)
	}
	if e.Source == "" {
		e.Source = "agent"
	}
}

type Store struct {
	Dir string
	mu  sync.Mutex
}

func New(dir string) *Store { return &Store{Dir: strings.TrimSpace(dir)} }

func (s *Store) Enabled() bool { return s != nil && strings.TrimSpace(s.Dir) != "" }

// NormalizeCategory maps a category to a safe lower-case path component. The
// six built-ins are stable, while custom names are reduced to [a-z0-9_-].
func NormalizeCategory(category string) string {
	raw := strings.ToLower(strings.TrimSpace(category))
	if raw == "" {
		return "misc"
	}
	var b strings.Builder
	lastSep := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastSep = false
		case r == '_' || r == '-':
			if b.Len() > 0 && !lastSep {
				b.WriteRune(r)
				lastSep = true
			}
		default:
			// Every other rune, including whitespace and unicode, becomes a
			// separator. This keeps names portable across filesystems while
			// preserving word boundaries in custom categories.
			if b.Len() > 0 && !lastSep {
				b.WriteByte('-')
				lastSep = true
			}
		}
	}
	clean := strings.Trim(b.String(), "-_")
	if clean == "" || clean == "." || clean == ".." {
		return "misc"
	}
	if len(clean) > MaxCategoryLength {
		clean = strings.Trim(clean[:MaxCategoryLength], "-_")
	}
	if clean == "" {
		return "misc"
	}
	return clean
}

type QueryOptions struct {
	Project            string
	Category           string
	Keyword            string
	Tags               []string
	Statuses           []string
	IncludeAllStatuses bool
	Limit              int
	IncludeGlobal      bool
	StrictProject      bool
}

// Query returns matching entries, newest/highest-confidence first. Read
// errors are intentionally skipped for resilience; QueryWithError is available
// to callers that need diagnostics.
func (s *Store) Query(opts QueryOptions) []Entry {
	rows, _ := s.QueryWithError(opts)
	return rows
}

func (s *Store) QueryWithError(opts QueryOptions) ([]Entry, error) {
	if !s.Enabled() {
		return nil, nil
	}
	allowedStatuses, err := resolveStatusFilter(opts.Statuses, opts.IncludeAllStatuses)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.readAllLocked()
	if err != nil {
		return nil, err
	}
	project := strings.TrimSpace(opts.Project)
	category := ""
	if strings.TrimSpace(opts.Category) != "" {
		category = NormalizeCategory(opts.Category)
	}
	keyword := strings.ToLower(strings.TrimSpace(opts.Keyword))
	queryTerms := tokenizeQuery(keyword)
	wantedTags := normalizeTags(opts.Tags)
	type scoredEntry struct {
		entry     Entry
		relevance float64
		rankScore float64
	}
	scored := make([]scoredEntry, 0, len(all))
	for _, entry := range all {
		entry.normalize()
		if len(allowedStatuses) > 0 {
			if _, ok := allowedStatuses[entry.Status]; !ok {
				continue
			}
		}
		if category != "" && entry.Category != category {
			continue
		}
		if !projectMatches(entry.Project, project, opts.StrictProject, opts.IncludeGlobal) {
			continue
		}
		if len(wantedTags) > 0 && !anyTagMatch(entry.Tags, wantedTags) {
			continue
		}
		rel := 1.0
		if keyword != "" {
			rel = keywordRelevance(entry, keyword, queryTerms)
			if rel <= 0 {
				continue
			}
		}
		entry.Quality = quality(entry)
		entry.SuccessRate = successRate(entry)
		rank := entry.Quality
		if keyword != "" {
			qBoost := entry.Quality
			if qBoost < 0.05 {
				qBoost = 0.05
			}
			rank = rel * (0.5 + qBoost)
		}
		scored = append(scored, scoredEntry{entry: entry, relevance: rel, rankScore: rank})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].rankScore != scored[j].rankScore {
			return scored[i].rankScore > scored[j].rankScore
		}
		if scored[i].entry.Quality != scored[j].entry.Quality {
			return scored[i].entry.Quality > scored[j].entry.Quality
		}
		return scored[i].entry.Time.After(scored[j].entry.Time)
	})
	rows := make([]Entry, len(scored))
	for i := range scored {
		rows[i] = scored[i].entry
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultQueryLimit
	}
	if limit > 200 {
		limit = 200
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

// Get retrieves one entry by exact ID regardless of lifecycle status.
// When project is non-empty, lookup is strictly scoped to that project.
func (s *Store) Get(id, project string) (Entry, bool, error) {
	id = strings.TrimSpace(id)
	if !s.Enabled() || id == "" {
		return Entry{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(project, "")
	if err != nil {
		return Entry{}, false, err
	}
	for _, path := range files {
		rows, readErr := readEntries(path)
		if readErr != nil {
			return Entry{}, false, readErr
		}
		for _, row := range rows {
			row.normalize()
			if row.ID != id {
				continue
			}
			if !projectMatches(row.Project, project, true, false) {
				continue
			}
			row.Quality = quality(row)
			row.SuccessRate = successRate(row)
			return row, true, nil
		}
	}
	return Entry{}, false, nil
}

func resolveStatusFilter(statuses []string, includeAll bool) (map[string]struct{}, error) {
	if includeAll {
		return nil, nil
	}
	out := map[string]struct{}{}
	for _, raw := range statuses {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		parsed, err := ParseStatus(raw)
		if err != nil {
			return nil, err
		}
		out[parsed] = struct{}{}
	}
	if len(out) == 0 {
		out[StatusActive] = struct{}{}
	}
	return out, nil
}

func (s *Store) Append(entry Entry) error {
	if !s.Enabled() {
		return nil
	}
	entry.normalize()
	if strings.TrimSpace(entry.Text()) == "" && strings.TrimSpace(entry.Title) == "" {
		return errors.New("memory entry needs title or content")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(entry)
}

// AppendUnique persists a lesson unless an equivalent project/category/title/
// content record already exists. It prevents an automatic self-review loop
// from filling memory with the same observation on every run.
func (s *Store) AppendUnique(entry Entry) (bool, error) {
	if !s.Enabled() {
		return false, nil
	}
	entry.normalize()
	if strings.TrimSpace(entry.Text()) == "" && strings.TrimSpace(entry.Title) == "" {
		return false, errors.New("memory entry needs title or content")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(entry.Project, entry.Category)
	if err != nil {
		return false, err
	}
	want := memoryDedupKey(entry)
	for _, path := range files {
		rows, readErr := readEntries(path)
		if readErr != nil {
			return false, readErr
		}
		for _, row := range rows {
			row.normalize()
			if memoryDedupKey(row) == want {
				return false, nil
			}
		}
	}
	if err := s.appendLocked(entry); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) appendLocked(entry Entry) error {
	b, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode memory entry: %w", err)
	}
	if len(b) > MaxEntryBytes {
		return fmt.Errorf("memory entry exceeds %d bytes", MaxEntryBytes)
	}
	path, err := s.entryPathLocked(entry.Project, entry.Category)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create memory directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open memory file: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("append memory entry: %w", err)
	}
	return nil
}

func memoryDedupKey(entry Entry) string {
	return strings.ToLower(strings.Join([]string{strings.TrimSpace(entry.Project), NormalizeCategory(entry.Category), strings.TrimSpace(entry.Title), strings.TrimSpace(entry.Text())}, "\x00"))
}

func (s *Store) Count(project string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.readAllLocked()
	if err != nil {
		return 0
	}
	proj := strings.TrimSpace(project)
	count := 0
	for _, row := range rows {
		if row.Status == StatusDeprecated {
			continue
		}
		if proj != "" && !strings.EqualFold(strings.TrimSpace(row.Project), proj) {
			continue
		}
		count++
	}
	return count
}

type FeedbackStats struct {
	Updated int      `json:"updated"`
	Missing []string `json:"missing,omitempty"`
	Outcome string   `json:"outcome"`
}

type FeedbackOptions struct {
	IDs        []string
	Project    string
	Outcome    string
	TrustDelta float64
	Tags       []string
}

// Feedback updates hit/trust counters for matching IDs. The variadic form is
// retained for easy migration from the former memory package.
func (s *Store) Feedback(ids []string, outcome string, trustDelta float64, tags []string) (FeedbackStats, error) {
	return s.FeedbackWithOptions(FeedbackOptions{IDs: ids, Outcome: outcome, TrustDelta: trustDelta, Tags: tags})
}

func (s *Store) FeedbackWithOptions(opts FeedbackOptions) (FeedbackStats, error) {
	stats := FeedbackStats{Outcome: normalizeOutcome(opts.Outcome)}
	if !s.Enabled() {
		return stats, nil
	}
	wanted := make(map[string]struct{}, len(opts.IDs))
	for _, id := range opts.IDs {
		if id = strings.TrimSpace(id); id != "" {
			wanted[id] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return stats, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(opts.Project, "")
	if err != nil {
		return stats, err
	}
	found := map[string]struct{}{}
	for _, path := range files {
		rows, readErr := readEntries(path)
		if readErr != nil {
			return stats, readErr
		}
		changed := false
		for i := range rows {
			if _, ok := wanted[rows[i].ID]; !ok || !projectMatches(rows[i].Project, opts.Project, true, false) {
				continue
			}
			found[rows[i].ID] = struct{}{}
			rows[i].normalize()
			now := time.Now().UTC()
			rows[i].Hits++
			rows[i].LastUsed = now
			rows[i].UpdatedAt = now
			delta := opts.TrustDelta
			switch stats.Outcome {
			case "success":
				rows[i].Success++
				if delta == 0 {
					delta = 0.08
				}
				rows[i].Trust = clampTrust(rows[i].Trust + abs(delta))
			case "failure":
				rows[i].Failure++
				if delta == 0 {
					delta = 0.12
				}
				rows[i].Trust = clampTrust(rows[i].Trust - abs(delta))
			default:
				rows[i].Trust = clampTrust(rows[i].Trust + delta)
			}
			rows[i].Tags = mergeTags(rows[i].Tags, opts.Tags)
			stats.Updated++
			changed = true
		}
		if changed {
			if err := writeEntries(path, rows); err != nil {
				return stats, err
			}
		}
	}
	for id := range wanted {
		if _, ok := found[id]; !ok {
			stats.Missing = append(stats.Missing, id)
		}
	}
	sort.Strings(stats.Missing)
	return stats, nil
}

type StatusOptions struct {
	IDs        []string
	Project    string
	Status     string
	Reason     string
	ReviewedBy string
}

type StatusStats struct {
	Updated int      `json:"updated"`
	Missing []string `json:"missing,omitempty"`
	Status  string   `json:"status"`
}

// SetStatus transitions matching entries to target lifecycle status (active,
// draft, or deprecated), bumping Version and preserving review metadata for
// auditability and rollback.
func (s *Store) SetStatus(opts StatusOptions) (StatusStats, error) {
	target, err := ParseStatus(opts.Status)
	if err != nil {
		return StatusStats{}, err
	}
	stats := StatusStats{Status: target}
	if !s.Enabled() {
		return stats, nil
	}
	wanted := make(map[string]struct{}, len(opts.IDs))
	for _, id := range opts.IDs {
		if id = strings.TrimSpace(id); id != "" {
			wanted[id] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return stats, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(opts.Project, "")
	if err != nil {
		return stats, err
	}
	found := map[string]struct{}{}
	now := time.Now().UTC()
	reason := strings.TrimSpace(opts.Reason)
	reviewer := strings.TrimSpace(opts.ReviewedBy)
	for _, path := range files {
		rows, readErr := readEntries(path)
		if readErr != nil {
			return stats, readErr
		}
		changed := false
		for i := range rows {
			if _, ok := wanted[rows[i].ID]; !ok || !projectMatches(rows[i].Project, opts.Project, true, false) {
				continue
			}
			found[rows[i].ID] = struct{}{}
			rows[i].normalize()
			rows[i].Status = target
			rows[i].Version++
			rows[i].UpdatedAt = now
			if reason != "" || reviewer != "" {
				if rows[i].Metadata == nil {
					rows[i].Metadata = map[string]any{}
				}
				if reason != "" {
					rows[i].Metadata["status_reason"] = reason
				}
				if reviewer != "" {
					rows[i].Metadata["reviewed_by"] = reviewer
				}
			}
			stats.Updated++
			changed = true
		}
		if changed {
			if err := writeEntries(path, rows); err != nil {
				return stats, err
			}
		}
	}
	for id := range wanted {
		if _, ok := found[id]; !ok {
			stats.Missing = append(stats.Missing, id)
		}
	}
	sort.Strings(stats.Missing)
	return stats, nil
}

// Promote activates draft or deprecated lessons so they participate in default queries.
func (s *Store) Promote(ids []string, project, reviewedBy string) (StatusStats, error) {
	return s.SetStatus(StatusOptions{
		IDs:        ids,
		Project:    project,
		Status:     StatusActive,
		ReviewedBy: reviewedBy,
	})
}

// TransformEntries mutates matching entries in-place under the store lock (e.g.
// portable sanitization before promotion) and persists any changed JSONL files.
func (s *Store) TransformEntries(ids []string, project string, fn func(*Entry)) (int, error) {
	if !s.Enabled() || fn == nil {
		return 0, nil
	}
	wanted := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			wanted[id] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(project, "")
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, path := range files {
		rows, readErr := readEntries(path)
		if readErr != nil {
			return updated, readErr
		}
		changed := false
		for i := range rows {
			if _, ok := wanted[rows[i].ID]; !ok || !projectMatches(rows[i].Project, project, true, false) {
				continue
			}
			beforeTitle, beforeContent, beforeSource := rows[i].Title, rows[i].Content, rows[i].Source
			fn(&rows[i])
			rows[i].normalize()
			if rows[i].Title != beforeTitle || rows[i].Content != beforeContent || rows[i].Source != beforeSource {
				rows[i].UpdatedAt = time.Now().UTC()
				changed = true
				updated++
			}
		}
		if changed {
			if err := writeEntries(path, rows); err != nil {
				return updated, err
			}
		}
	}
	return updated, nil
}

// Deprecate rolls back or retires lessons without deleting their history.
func (s *Store) Deprecate(ids []string, project, reason string) (StatusStats, error) {
	return s.SetStatus(StatusOptions{
		IDs:     ids,
		Project: project,
		Status:  StatusDeprecated,
		Reason:  reason,
	})
}

type GovernanceOptions struct {
	Project            string
	MinTrust           float64
	MaxPerCategory     int
	MaxAgeDays         int
	MinFeedbackSamples int
	MaxFailureRate     float64
	SoftDeprecate      bool
	DryRun             bool
}

type GovernanceStats struct {
	Before       int            `json:"before"`
	After        int            `json:"after"`
	Removed      int            `json:"removed"`
	Deprecated   int            `json:"deprecated,omitempty"`
	Deduplicated int            `json:"deduplicated"`
	Project      string         `json:"project,omitempty"`
	DryRun       bool           `json:"dry_run,omitempty"`
	ByCategory   map[string]int `json:"by_category,omitempty"`
}

func (s *Store) Govern(minTrust float64, maxPerCategory int) (GovernanceStats, error) {
	return s.GovernWithOptions(GovernanceOptions{MinTrust: minTrust, MaxPerCategory: maxPerCategory})
}

func (s *Store) GovernWithOptions(opts GovernanceOptions) (GovernanceStats, error) {
	stats := GovernanceStats{Project: strings.TrimSpace(opts.Project), DryRun: opts.DryRun, ByCategory: map[string]int{}}
	if !s.Enabled() {
		return stats, nil
	}
	if opts.MinTrust <= 0 {
		opts.MinTrust = 0.05
	}
	if opts.MaxPerCategory <= 0 {
		opts.MaxPerCategory = 1000
	}
	minSamples := opts.MinFeedbackSamples
	if minSamples <= 0 {
		minSamples = 1
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := s.memoryFilesLocked(opts.Project, "")
	if err != nil {
		return stats, err
	}
	for _, path := range files {
		rows, err := readEntries(path)
		if err != nil {
			return stats, err
		}
		if len(rows) == 0 {
			continue
		}
		category := NormalizeCategory(rows[0].Category)
		stats.Before += len(rows)
		best := make(map[string]Entry, len(rows))
		var deprecatedRows []Entry
		for _, row := range rows {
			row.normalize()
			if !projectMatches(row.Project, opts.Project, true, false) {
				continue
			}
			if row.Status == StatusDeprecated {
				if opts.SoftDeprecate {
					deprecatedRows = append(deprecatedRows, row)
				} else if row.Trust < opts.MinTrust || (opts.MaxAgeDays > 0 && expired(row, opts.MaxAgeDays) && quality(row) < 0.35) {
					stats.Removed++
				} else {
					deprecatedRows = append(deprecatedRows, row)
				}
				continue
			}
			failedReason := ""
			if row.Trust < opts.MinTrust {
				failedReason = "govern_low_trust"
			} else if opts.MaxAgeDays > 0 && expired(row, opts.MaxAgeDays) && (quality(row) < 0.35 || row.Success == 0) {
				failedReason = "govern_expired"
			} else if opts.MaxFailureRate > 0 && row.Success+row.Failure >= minSamples && failureRate(row) >= opts.MaxFailureRate {
				failedReason = "govern_high_failure_rate"
			}
			if failedReason != "" {
				if opts.SoftDeprecate {
					markDeprecated(&row, failedReason, now)
					deprecatedRows = append(deprecatedRows, row)
					stats.Deprecated++
				} else {
					stats.Removed++
				}
				continue
			}
			key := strings.ToLower(strings.Join([]string{row.Project, row.Category, row.Title, row.Text()}, "\x00"))
			if old, ok := best[key]; ok {
				stats.Deduplicated++
				if preferEntry(row, old) {
					row.Hits += old.Hits
					best[key] = row
				} else {
					old.Hits += row.Hits
					best[key] = old
				}
				continue
			}
			best[key] = row
		}
		var activeRows, draftRows []Entry
		for _, row := range best {
			if row.Status == StatusDraft {
				draftRows = append(draftRows, row)
			} else {
				activeRows = append(activeRows, row)
			}
		}
		sort.SliceStable(activeRows, func(i, j int) bool { return quality(activeRows[i]) > quality(activeRows[j]) })
		if len(activeRows) > opts.MaxPerCategory {
			overflow := activeRows[opts.MaxPerCategory:]
			activeRows = activeRows[:opts.MaxPerCategory]
			if opts.SoftDeprecate {
				for i := range overflow {
					markDeprecated(&overflow[i], "govern_category_cap", now)
					deprecatedRows = append(deprecatedRows, overflow[i])
					stats.Deprecated++
				}
			} else {
				stats.Removed += len(overflow)
			}
		}
		kept := make([]Entry, 0, len(activeRows)+len(draftRows)+len(deprecatedRows))
		kept = append(kept, activeRows...)
		kept = append(kept, draftRows...)
		kept = append(kept, deprecatedRows...)
		stats.After += len(kept)
		stats.ByCategory[category] += len(kept)
		if !opts.DryRun {
			if err := writeEntries(path, kept); err != nil {
				return stats, err
			}
		}
	}
	return stats, nil
}

func markDeprecated(row *Entry, reason string, now time.Time) {
	row.Status = StatusDeprecated
	row.Version++
	row.UpdatedAt = now
	if row.Metadata == nil {
		row.Metadata = map[string]any{}
	}
	row.Metadata["status_reason"] = reason
}

func preferEntry(candidate, existing Entry) bool {
	if candidate.Status != existing.Status {
		return candidate.Status == StatusActive
	}
	return quality(candidate) > quality(existing)
}

func failureRate(e Entry) float64 {
	total := e.Success + e.Failure
	if total == 0 {
		return 0
	}
	return float64(e.Failure) / float64(total)
}

func (s *Store) entryPathLocked(project, category string) (string, error) {
	if !s.Enabled() {
		return "", errors.New("memory store disabled")
	}
	root, err := filepath.Abs(s.Dir)
	if err != nil {
		return "", err
	}
	projectDir := filepath.Join(root, "projects", projectKey(project))
	path := filepath.Join(projectDir, NormalizeCategory(category)+".jsonl")
	if !pathWithin(root, path) {
		return "", errors.New("memory path escapes store root")
	}
	return path, nil
}

func (s *Store) memoryFilesLocked(project, category string) ([]string, error) {
	root, err := filepath.Abs(s.Dir)
	if err != nil {
		return nil, err
	}
	base := filepath.Join(root, "projects")
	if strings.TrimSpace(project) != "" {
		base = filepath.Join(base, projectKey(project))
	}
	if _, err := os.Stat(base); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	err = filepath.WalkDir(base, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".jsonl") {
			return nil
		}
		if category != "" && strings.TrimSuffix(strings.ToLower(entry.Name()), ".jsonl") != NormalizeCategory(category) {
			return nil
		}
		if !pathWithin(root, path) {
			return errors.New("memory file escapes store root")
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func (s *Store) readAllLocked() ([]Entry, error) {
	files, err := s.memoryFilesLocked("", "")
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, path := range files {
		rows, err := readEntries(path)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

func readEntries(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), MaxEntryBytes)
	var rows []Entry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row Entry
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return rows, nil
}

func writeEntries(path string, rows []Entry) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writer := bufio.NewWriter(f)
	for _, row := range rows {
		row.normalize()
		line, err := json.Marshal(row)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if _, err := writer.Write(append(line, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func projectKey(project string) string {
	project = strings.TrimSpace(project)
	if project == "" {
		return "global"
	}
	slug := NormalizeCategory(project)
	if slug == "misc" {
		slug = "project"
	}
	digest := sha256.Sum256([]byte(project))
	return slug + "-" + hex.EncodeToString(digest[:8])
}

func newID(e Entry) string {
	seed := strings.Join([]string{e.Project, e.Category, e.Title, e.Text(), e.Time.UTC().Format(time.RFC3339Nano)}, "\x00")
	digest := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(digest[:12])
}

func projectMatches(entry, query string, strict, includeGlobal bool) bool {
	query = strings.TrimSpace(query)
	entry = strings.TrimSpace(entry)
	if query == "" {
		return true
	}
	if entry == "" {
		return !strict || includeGlobal
	}
	return entry == query
}

func anyTagMatch(have, wanted []string) bool {
	for _, want := range wanted {
		for _, tag := range have {
			if tag == want {
				return true
			}
		}
	}
	return false
}

func normalizeTags(tags []string) []string {
	seen := map[string]struct{}{}
	var out []string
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

func mergeTags(a, b []string) []string {
	return normalizeTags(append(append([]string(nil), a...), b...))
}

func quality(e Entry) float64 {
	trust := e.Trust
	if trust <= 0 {
		trust = 0.5
	}
	return trust + float64(e.Hits)*0.03 + float64(e.Success)*0.12 - float64(e.Failure)*0.16 + float64(len(e.Tags))*0.01
}

func successRate(e Entry) float64 {
	total := e.Success + e.Failure
	if total == 0 {
		return 0
	}
	return float64(e.Success) / float64(total)
}

func expired(e Entry, days int) bool {
	if days <= 0 {
		return false
	}
	when := e.LastUsed
	if when.IsZero() {
		when = e.Time
	}
	return !when.IsZero() && time.Since(when) > time.Duration(days)*24*time.Hour
}

func clampTrust(value float64) float64 {
	if value < 0.01 {
		return 0.01
	}
	if value > 1 {
		return 1
	}
	return value
}

func abs(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}

func normalizeOutcome(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "success", "ok", "worked", "helped", "positive":
		return "success"
	case "failure", "failed", "fail", "wrong", "misleading", "negative":
		return "failure"
	default:
		return "neutral"
	}
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || filepath.IsAbs(rel) || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type weightedTerm struct {
	text   string
	weight float64
}

// tokenizeQuery breaks a mixed ASCII/CJK query into weighted search terms so
// multi-word and Chinese queries retrieve relevant lessons even when wording
// differs from exact substring order.
func tokenizeQuery(raw string) []weightedTerm {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return nil
	}
	seen := map[string]int{}
	var out []weightedTerm
	add := func(term string, weight float64) {
		term = strings.TrimSpace(term)
		if term == "" {
			return
		}
		if idx, ok := seen[term]; ok {
			if weight > out[idx].weight {
				out[idx].weight = weight
			}
			return
		}
		seen[term] = len(out)
		out = append(out, weightedTerm{text: term, weight: weight})
	}

	var asciiBuf []rune
	var cjkBuf []rune
	flushASCII := func() {
		if len(asciiBuf) == 0 {
			return
		}
		word := strings.Trim(string(asciiBuf), "-_")
		if len(word) >= 2 {
			add(word, 1.0)
		} else if len(word) == 1 && len(raw) == 1 {
			add(word, 1.0)
		}
		asciiBuf = asciiBuf[:0]
	}
	flushCJK := func() {
		if len(cjkBuf) == 0 {
			return
		}
		if len(cjkBuf) == 1 {
			add(string(cjkBuf), 0.7)
		} else {
			for i := 0; i < len(cjkBuf)-1; i++ {
				add(string(cjkBuf[i:i+2]), 1.0)
			}
			for _, r := range cjkBuf {
				add(string(r), 0.25)
			}
		}
		cjkBuf = cjkBuf[:0]
	}

	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			flushCJK()
			asciiBuf = append(asciiBuf, r)
		case unicode.Is(unicode.Han, r):
			flushASCII()
			cjkBuf = append(cjkBuf, r)
		default:
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return out
}

func keywordRelevance(entry Entry, rawKeyword string, terms []weightedTerm) float64 {
	title := strings.ToLower(entry.Title)
	body := strings.ToLower(entry.Text())
	tags := strings.ToLower(strings.Join(entry.Tags, " "))

	exactBonus := 0.0
	if strings.Contains(title, rawKeyword) {
		exactBonus = 3.0
	} else if strings.Contains(tags, rawKeyword) {
		exactBonus = 2.0
	} else if strings.Contains(body, rawKeyword) {
		exactBonus = 1.5
	}
	if len(terms) == 0 {
		return exactBonus
	}

	var totalWeight, matchedWeight, fieldScore float64
	for _, term := range terms {
		totalWeight += term.weight
		bestField := 0.0
		if strings.Contains(title, term.text) {
			bestField = 2.0
		} else if strings.Contains(tags, term.text) {
			bestField = 1.5
		} else if strings.Contains(body, term.text) {
			bestField = 1.0
		}
		if bestField > 0 {
			matchedWeight += term.weight
			fieldScore += term.weight * bestField
		}
	}
	if totalWeight == 0 {
		return exactBonus
	}
	coverage := matchedWeight / totalWeight
	if exactBonus == 0 && coverage < 0.25 {
		return 0
	}
	return exactBonus + (fieldScore / totalWeight)
}
