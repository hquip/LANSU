package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrCommitIntelRepoNotFound = errors.New("commit intel repo not found")
	ErrCommitIntelItemNotFound = errors.New("commit intel item not found")
)

type CommitIntelRepo struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	RepoURL         string     `json:"repo_url"`
	Provider        string     `json:"provider"` // github | gitlab | git
	Branch          string     `json:"branch"`
	Token           string     `json:"-"`        // never serialized to JSON
	HasToken        bool       `json:"has_token"`
	Enabled         bool       `json:"enabled"`
	AutoAI          bool       `json:"auto_ai"`
	PollIntervalMin int        `json:"poll_interval_min"`
	MaxCommits      int        `json:"max_commits"`
	Tags            []string   `json:"tags"`
	LastCommitSHA   string     `json:"last_commit_sha"`
	LastSyncAt      *time.Time `json:"last_sync_at,omitempty"`
	LastStatus      string     `json:"last_status"` // idle | syncing | ok | error
	LastError       string     `json:"last_error"`
	TotalCommits    int        `json:"total_commits"`
	SecurityCommits int        `json:"security_commits"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type CommitIntelItem struct {
	ID             int64     `json:"id"`
	RepoID         int64     `json:"repo_id"`
	RepoName       string    `json:"repo_name,omitempty"`
	RepoURL        string    `json:"repo_url,omitempty"`
	SHA            string    `json:"sha"`
	ShortSHA       string    `json:"short_sha"`
	AuthorName     string    `json:"author_name"`
	AuthorEmail    string    `json:"author_email"`
	CommittedAt    time.Time `json:"committed_at"`
	Message        string    `json:"message"`
	HTMLURL        string    `json:"html_url"`
	FilesChanged   int       `json:"files_changed"`
	Additions      int       `json:"additions"`
	Deletions      int       `json:"deletions"`
	ChangedFiles   []string  `json:"changed_files"`
	DiffExcerpt    string    `json:"diff_excerpt"`
	RiskScore      int       `json:"risk_score"`
	Severity       string    `json:"severity"` // critical | high | medium | low | info
	Category       string    `json:"category"` // security_patch | silent_patch | secret_leak | risky_change | normal
	VulnType       string    `json:"vuln_type"`
	CVERefs        []string  `json:"cve_refs"`
	Signals        []string  `json:"signals"`
	IsSecurity     bool      `json:"is_security"`
	AIAnalyzed     bool      `json:"ai_analyzed"`
	AISummary      string    `json:"ai_summary"`
	AIExploitNotes string    `json:"ai_exploit_notes"`
	Status         string    `json:"status"` // new | investigating | confirmed | ignored
	Starred        bool      `json:"starred"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type CommitIntelFilter struct {
	RepoID       int64
	SecurityOnly bool
	Category     string
	Severity     string
	Status       string
	StarredOnly  bool
	Query        string
	Limit        int
	Offset       int
}

type CommitIntelStats struct {
	TotalRepos      int `json:"total_repos"`
	EnabledRepos    int `json:"enabled_repos"`
	TotalCommits    int `json:"total_commits"`
	SecurityCommits int `json:"security_commits"`
	SilentPatches   int `json:"silent_patches"`
	SecretLeaks     int `json:"secret_leaks"`
	CriticalHigh    int `json:"critical_high"`
	Unreviewed      int `json:"unreviewed"`
}

const commitIntelRepoCols = `id, name, repo_url, provider, branch, token, enabled, auto_ai, poll_interval_min, max_commits, tags, last_commit_sha, last_sync_at, last_status, last_error, total_commits, security_commits, created_at, updated_at`

func scanCommitIntelRepo(row interface{ Scan(...any) error }) (*CommitIntelRepo, error) {
	r := &CommitIntelRepo{}
	var tagsRaw []byte
	var lastSync sql.NullTime
	if err := row.Scan(
		&r.ID, &r.Name, &r.RepoURL, &r.Provider, &r.Branch, &r.Token,
		&r.Enabled, &r.AutoAI, &r.PollIntervalMin, &r.MaxCommits, &tagsRaw,
		&r.LastCommitSHA, &lastSync, &r.LastStatus, &r.LastError,
		&r.TotalCommits, &r.SecurityCommits, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	r.HasToken = strings.TrimSpace(r.Token) != ""
	if len(tagsRaw) > 0 {
		_ = json.Unmarshal(tagsRaw, &r.Tags)
	}
	if r.Tags == nil {
		r.Tags = []string{}
	}
	if lastSync.Valid {
		t := lastSync.Time
		r.LastSyncAt = &t
	}
	return r, nil
}

func (d *DB) CreateCommitIntelRepo(ctx context.Context, r *CommitIntelRepo) (*CommitIntelRepo, error) {
	if r.Tags == nil {
		r.Tags = []string{}
	}
	tagsJSON, err := json.Marshal(r.Tags)
	if err != nil {
		return nil, err
	}
	if r.PollIntervalMin <= 0 {
		r.PollIntervalMin = 60
	}
	if r.MaxCommits <= 0 || r.MaxCommits > 200 {
		r.MaxCommits = 30
	}
	if r.Provider == "" {
		r.Provider = "github"
	}
	if r.LastStatus == "" {
		r.LastStatus = "idle"
	}
	err = d.QueryRowContext(ctx, `
		INSERT INTO commit_intel_repos
			(name, repo_url, provider, branch, token, enabled, auto_ai, poll_interval_min, max_commits, tags, last_status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id, created_at, updated_at
	`, r.Name, r.RepoURL, r.Provider, r.Branch, r.Token, r.Enabled, r.AutoAI, r.PollIntervalMin, r.MaxCommits, tagsJSON, r.LastStatus).
		Scan(&r.ID, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	r.HasToken = strings.TrimSpace(r.Token) != ""
	return r, nil
}

func (d *DB) UpdateCommitIntelRepo(ctx context.Context, r *CommitIntelRepo, updateToken bool) (*CommitIntelRepo, error) {
	if r.Tags == nil {
		r.Tags = []string{}
	}
	tagsJSON, err := json.Marshal(r.Tags)
	if err != nil {
		return nil, err
	}
	if updateToken {
		_, err = d.ExecContext(ctx, `
			UPDATE commit_intel_repos
			SET name=$1, repo_url=$2, provider=$3, branch=$4, token=$5, enabled=$6, auto_ai=$7,
			    poll_interval_min=$8, max_commits=$9, tags=$10, updated_at=now()
			WHERE id=$11
		`, r.Name, r.RepoURL, r.Provider, r.Branch, r.Token, r.Enabled, r.AutoAI, r.PollIntervalMin, r.MaxCommits, tagsJSON, r.ID)
	} else {
		_, err = d.ExecContext(ctx, `
			UPDATE commit_intel_repos
			SET name=$1, repo_url=$2, provider=$3, branch=$4, enabled=$5, auto_ai=$6,
			    poll_interval_min=$7, max_commits=$8, tags=$9, updated_at=now()
			WHERE id=$10
		`, r.Name, r.RepoURL, r.Provider, r.Branch, r.Enabled, r.AutoAI, r.PollIntervalMin, r.MaxCommits, tagsJSON, r.ID)
	}
	if err != nil {
		return nil, err
	}
	return d.GetCommitIntelRepo(ctx, r.ID)
}

func (d *DB) UpdateCommitIntelRepoSyncState(ctx context.Context, repoID int64, status, lastErr, lastSHA string, synced bool) error {
	if synced {
		_, err := d.ExecContext(ctx, `
			UPDATE commit_intel_repos
			SET last_status=$1,
			    last_error=$2,
			    last_commit_sha = CASE WHEN $3 <> '' THEN $3 ELSE last_commit_sha END,
			    last_sync_at = now(),
			    total_commits = (SELECT COUNT(*) FROM commit_intel_items WHERE repo_id=$4),
			    security_commits = (SELECT COUNT(*) FROM commit_intel_items WHERE repo_id=$4 AND is_security=TRUE),
			    updated_at = now()
			WHERE id=$4
		`, status, lastErr, lastSHA, repoID)
		return err
	}
	_, err := d.ExecContext(ctx, `
		UPDATE commit_intel_repos
		SET last_status=$1, last_error=$2, updated_at=now()
		WHERE id=$3
	`, status, lastErr, repoID)
	return err
}

func (d *DB) ListCommitIntelRepos(ctx context.Context) ([]*CommitIntelRepo, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+commitIntelRepoCols+` FROM commit_intel_repos ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CommitIntelRepo{}
	for rows.Next() {
		r, err := scanCommitIntelRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetCommitIntelRepo(ctx context.Context, id int64) (*CommitIntelRepo, error) {
	row := d.QueryRowContext(ctx, `SELECT `+commitIntelRepoCols+` FROM commit_intel_repos WHERE id=$1`, id)
	r, err := scanCommitIntelRepo(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCommitIntelRepoNotFound
	}
	return r, err
}

func (d *DB) DeleteCommitIntelRepo(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM commit_intel_repos WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrCommitIntelRepoNotFound
	}
	return nil
}

func (d *DB) UpsertCommitIntelItem(ctx context.Context, it *CommitIntelItem) (*CommitIntelItem, bool, error) {
	if it.ChangedFiles == nil {
		it.ChangedFiles = []string{}
	}
	if it.CVERefs == nil {
		it.CVERefs = []string{}
	}
	if it.Signals == nil {
		it.Signals = []string{}
	}
	if it.Status == "" {
		it.Status = "new"
	}
	filesJSON, _ := json.Marshal(it.ChangedFiles)
	cveJSON, _ := json.Marshal(it.CVERefs)
	sigJSON, _ := json.Marshal(it.Signals)

	var inserted bool
	err := d.QueryRowContext(ctx, `
		INSERT INTO commit_intel_items
			(repo_id, sha, short_sha, author_name, author_email, committed_at, message, html_url,
			 files_changed, additions, deletions, changed_files, diff_excerpt,
			 risk_score, severity, category, vuln_type, cve_refs, signals, is_security,
			 ai_analyzed, ai_summary, ai_exploit_notes, status, starred)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
		ON CONFLICT (repo_id, sha) DO UPDATE SET
			diff_excerpt = CASE WHEN LENGTH(EXCLUDED.diff_excerpt) > LENGTH(commit_intel_items.diff_excerpt) THEN EXCLUDED.diff_excerpt ELSE commit_intel_items.diff_excerpt END,
			risk_score = GREATEST(commit_intel_items.risk_score, EXCLUDED.risk_score),
			signals = CASE WHEN jsonb_array_length(EXCLUDED.signals) > jsonb_array_length(commit_intel_items.signals) THEN EXCLUDED.signals ELSE commit_intel_items.signals END,
			is_security = commit_intel_items.is_security OR EXCLUDED.is_security,
			updated_at = now()
		RETURNING id, (xmax = 0) AS inserted, created_at, updated_at
	`, it.RepoID, it.SHA, it.ShortSHA, it.AuthorName, it.AuthorEmail, it.CommittedAt, it.Message, it.HTMLURL,
		it.FilesChanged, it.Additions, it.Deletions, filesJSON, it.DiffExcerpt,
		it.RiskScore, it.Severity, it.Category, it.VulnType, cveJSON, sigJSON, it.IsSecurity,
		it.AIAnalyzed, it.AISummary, it.AIExploitNotes, it.Status, it.Starred).
		Scan(&it.ID, &inserted, &it.CreatedAt, &it.UpdatedAt)
	if err != nil {
		return nil, false, err
	}
	return it, inserted, nil
}

const commitIntelItemSelect = `
SELECT
	i.id, i.repo_id, r.name, r.repo_url,
	i.sha, i.short_sha, i.author_name, i.author_email, i.committed_at, i.message, i.html_url,
	i.files_changed, i.additions, i.deletions, i.changed_files, i.diff_excerpt,
	i.risk_score, i.severity, i.category, i.vuln_type, i.cve_refs, i.signals, i.is_security,
	i.ai_analyzed, i.ai_summary, i.ai_exploit_notes, i.status, i.starred, i.created_at, i.updated_at
FROM commit_intel_items i
JOIN commit_intel_repos r ON r.id = i.repo_id
`

func scanCommitIntelItem(row interface{ Scan(...any) error }) (*CommitIntelItem, error) {
	it := &CommitIntelItem{}
	var filesRaw, cveRaw, sigRaw []byte
	if err := row.Scan(
		&it.ID, &it.RepoID, &it.RepoName, &it.RepoURL,
		&it.SHA, &it.ShortSHA, &it.AuthorName, &it.AuthorEmail, &it.CommittedAt, &it.Message, &it.HTMLURL,
		&it.FilesChanged, &it.Additions, &it.Deletions, &filesRaw, &it.DiffExcerpt,
		&it.RiskScore, &it.Severity, &it.Category, &it.VulnType, &cveRaw, &sigRaw, &it.IsSecurity,
		&it.AIAnalyzed, &it.AISummary, &it.AIExploitNotes, &it.Status, &it.Starred, &it.CreatedAt, &it.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if len(filesRaw) > 0 {
		_ = json.Unmarshal(filesRaw, &it.ChangedFiles)
	}
	if it.ChangedFiles == nil {
		it.ChangedFiles = []string{}
	}
	if len(cveRaw) > 0 {
		_ = json.Unmarshal(cveRaw, &it.CVERefs)
	}
	if it.CVERefs == nil {
		it.CVERefs = []string{}
	}
	if len(sigRaw) > 0 {
		_ = json.Unmarshal(sigRaw, &it.Signals)
	}
	if it.Signals == nil {
		it.Signals = []string{}
	}
	return it, nil
}

func (d *DB) GetCommitIntelItem(ctx context.Context, id int64) (*CommitIntelItem, error) {
	row := d.QueryRowContext(ctx, commitIntelItemSelect+` WHERE i.id = $1`, id)
	it, err := scanCommitIntelItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCommitIntelItemNotFound
	}
	return it, err
}

func (d *DB) ListCommitIntelItems(ctx context.Context, filter CommitIntelFilter) ([]*CommitIntelItem, int, error) {
	if filter.Limit <= 0 || filter.Limit > 200 {
		filter.Limit = 50
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	where := []string{"1=1"}
	args := []any{}
	add := func(cond string, val any) {
		args = append(args, val)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if filter.RepoID > 0 {
		add("i.repo_id = $%d", filter.RepoID)
	}
	if filter.SecurityOnly {
		where = append(where, "i.is_security = TRUE")
	}
	if filter.StarredOnly {
		where = append(where, "i.starred = TRUE")
	}
	if c := strings.TrimSpace(filter.Category); c != "" {
		add("i.category = $%d", strings.ToLower(c))
	}
	if s := strings.TrimSpace(filter.Severity); s != "" {
		add("i.severity = $%d", strings.ToLower(s))
	}
	if st := strings.TrimSpace(filter.Status); st != "" {
		add("i.status = $%d", strings.ToLower(st))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + q + "%"
		args = append(args, like)
		idx := len(args)
		where = append(where, fmt.Sprintf("(i.message ILIKE $%d OR i.sha ILIKE $%d OR i.author_name ILIKE $%d OR i.vuln_type ILIKE $%d OR i.ai_summary ILIKE $%d OR r.name ILIKE $%d)", idx, idx, idx, idx, idx, idx))
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM commit_intel_items i JOIN commit_intel_repos r ON r.id = i.repo_id WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, filter.Limit, filter.Offset)
	query := fmt.Sprintf(`
		`+commitIntelItemSelect+`
		WHERE %s
		ORDER BY i.committed_at DESC, i.risk_score DESC, i.id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, len(args)-1, len(args))

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*CommitIntelItem{}
	for rows.Next() {
		it, err := scanCommitIntelItem(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

func (d *DB) UpdateCommitIntelItem(ctx context.Context, id int64, status *string, starred *bool) (*CommitIntelItem, error) {
	cur, err := d.GetCommitIntelItem(ctx, id)
	if err != nil {
		return nil, err
	}
	if status != nil && strings.TrimSpace(*status) != "" {
		cur.Status = strings.ToLower(strings.TrimSpace(*status))
	}
	if starred != nil {
		cur.Starred = *starred
	}
	_, err = d.ExecContext(ctx, `UPDATE commit_intel_items SET status=$1, starred=$2, updated_at=now() WHERE id=$3`, cur.Status, cur.Starred, id)
	if err != nil {
		return nil, err
	}
	return d.GetCommitIntelItem(ctx, id)
}

func (d *DB) SaveCommitIntelAI(ctx context.Context, id int64, riskScore int, severity, category, vulnType string, isSecurity bool, summary, exploitNotes string) (*CommitIntelItem, error) {
	_, err := d.ExecContext(ctx, `
		UPDATE commit_intel_items
		SET ai_analyzed = TRUE,
		    risk_score = $1,
		    severity = $2,
		    category = $3,
		    vuln_type = $4,
		    is_security = $5,
		    ai_summary = $6,
		    ai_exploit_notes = $7,
		    updated_at = now()
		WHERE id = $8
	`, riskScore, severity, category, vulnType, isSecurity, summary, exploitNotes, id)
	if err != nil {
		return nil, err
	}
	// Refresh parent repo security count
	_, _ = d.ExecContext(ctx, `
		UPDATE commit_intel_repos r
		SET security_commits = (SELECT COUNT(*) FROM commit_intel_items WHERE repo_id = r.id AND is_security = TRUE),
		    updated_at = now()
		WHERE r.id = (SELECT repo_id FROM commit_intel_items WHERE id = $1)
	`, id)
	return d.GetCommitIntelItem(ctx, id)
}

func (d *DB) GetCommitIntelStats(ctx context.Context) (*CommitIntelStats, error) {
	st := &CommitIntelStats{}
	if err := d.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN enabled THEN 1 ELSE 0 END), 0)
		FROM commit_intel_repos
	`).Scan(&st.TotalRepos, &st.EnabledRepos); err != nil {
		return nil, err
	}
	if err := d.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN is_security THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category = 'silent_patch' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category = 'secret_leak' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_security AND status = 'new' THEN 1 ELSE 0 END), 0)
		FROM commit_intel_items
	`).Scan(&st.TotalCommits, &st.SecurityCommits, &st.SilentPatches, &st.SecretLeaks, &st.CriticalHigh, &st.Unreviewed); err != nil {
		return nil, err
	}
	return st, nil
}
