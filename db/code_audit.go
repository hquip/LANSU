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
	ErrCodeAuditProjectNotFound = errors.New("code audit project not found")
	ErrCodeAuditScanNotFound    = errors.New("code audit scan not found")
	ErrCodeAuditFindingNotFound = errors.New("code audit finding not found")
)

type CodeAuditProject struct {
	ID             int64          `json:"id"`
	Name           string         `json:"name"`
	SourceType     string         `json:"source_type"` // git | local | upload
	SourceURL      string         `json:"source_url"`
	Branch         string         `json:"branch"`
	LocalPath      string         `json:"local_path"`
	CommitSHA      string         `json:"commit_sha"`
	Languages      map[string]int `json:"languages"`
	FileCount      int            `json:"file_count"`
	TotalLines     int64          `json:"total_lines"`
	TaskID         *int64         `json:"task_id,omitempty"`
	Status         string         `json:"status"` // importing | ready | error
	LastError      string         `json:"last_error"`
	LastScanAt     *time.Time     `json:"last_scan_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	LatestScanID   int64          `json:"latest_scan_id,omitempty"`
	FindingsCount  int            `json:"findings_count,omitempty"`
	CriticalCount  int            `json:"critical_count,omitempty"`
	HighCount      int            `json:"high_count,omitempty"`
	MediumCount    int            `json:"medium_count,omitempty"`
	LowCount       int            `json:"low_count,omitempty"`
	OpenFindings   int            `json:"open_findings,omitempty"`
}

type CodeAuditScan struct {
	ID            int64      `json:"id"`
	ProjectID     int64      `json:"project_id"`
	Mode          string     `json:"mode"` // static | hybrid
	RulePacks     []string   `json:"rule_packs"`
	Status        string     `json:"status"` // queued | running | completed | failed | cancelled
	FilesTotal    int        `json:"files_total"`
	FilesScanned  int        `json:"files_scanned"`
	FindingsCount int        `json:"findings_count"`
	CriticalCount int        `json:"critical_count"`
	HighCount     int        `json:"high_count"`
	MediumCount   int        `json:"medium_count"`
	LowCount      int        `json:"low_count"`
	LLMAnalyzed   int        `json:"llm_analyzed"`
	Summary       string     `json:"summary"`
	Error         string     `json:"error"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type CodeAuditFinding struct {
	ID           int64     `json:"id"`
	ProjectID    int64     `json:"project_id"`
	ScanID       int64     `json:"scan_id"`
	RuleID       string    `json:"rule_id"`
	Title        string    `json:"title"`
	Category     string    `json:"category"`
	Severity     string    `json:"severity"` // critical | high | medium | low | info
	Confidence   string    `json:"confidence"`
	Language     string    `json:"language"`
	FilePath     string    `json:"file_path"`
	LineStart    int       `json:"line_start"`
	LineEnd      int       `json:"line_end"`
	Snippet      string    `json:"snippet"`
	RouteHint    string    `json:"route_hint"`
	TaintHint    string    `json:"taint_hint"`
	AIVerdict    string    `json:"ai_verdict"`
	AIAnalysis   string    `json:"ai_analysis"`
	Remediation  string    `json:"remediation"`
	Status       string    `json:"status"` // open | confirmed | false_positive | fixed | ignored
	Fingerprint  string    `json:"fingerprint"`
	SourceSinkID *int64    `json:"source_sink_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type CodeAuditFindingFilter struct {
	ProjectID int64
	ScanID    int64
	Severity  string
	Category  string
	Status    string
	Language  string
	Query     string
	Limit     int
	Offset    int
}

func (d *DB) CreateCodeAuditProject(ctx context.Context, p *CodeAuditProject) (*CodeAuditProject, error) {
	if p.Languages == nil {
		p.Languages = map[string]int{}
	}
	langJSON, err := json.Marshal(p.Languages)
	if err != nil {
		return nil, err
	}
	if p.SourceType == "" {
		p.SourceType = "local"
	}
	if p.Status == "" {
		p.Status = "ready"
	}
	err = d.QueryRowContext(ctx, `
		INSERT INTO code_audit_projects
			(name, source_type, source_url, branch, local_path, commit_sha, languages, file_count, total_lines, task_id, status, last_error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING id, created_at, updated_at
	`, p.Name, p.SourceType, p.SourceURL, p.Branch, p.LocalPath, p.CommitSHA, langJSON,
		p.FileCount, p.TotalLines, p.TaskID, p.Status, p.LastError).
		Scan(&p.ID, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (d *DB) UpdateCodeAuditProjectMeta(ctx context.Context, p *CodeAuditProject) error {
	if p.Languages == nil {
		p.Languages = map[string]int{}
	}
	langJSON, err := json.Marshal(p.Languages)
	if err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `
		UPDATE code_audit_projects
		SET name=$1, source_url=$2, branch=$3, local_path=$4, commit_sha=$5,
		    languages=$6, file_count=$7, total_lines=$8, task_id=$9,
		    status=$10, last_error=$11, updated_at=now()
		WHERE id=$12
	`, p.Name, p.SourceURL, p.Branch, p.LocalPath, p.CommitSHA,
		langJSON, p.FileCount, p.TotalLines, p.TaskID, p.Status, p.LastError, p.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrCodeAuditProjectNotFound
	}
	return nil
}

func (d *DB) TouchCodeAuditProjectScan(ctx context.Context, projectID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE code_audit_projects SET last_scan_at=now(), updated_at=now() WHERE id=$1`, projectID)
	return err
}

func scanCodeAuditProject(row interface{ Scan(...any) error }) (*CodeAuditProject, error) {
	p := &CodeAuditProject{}
	var langRaw []byte
	var taskID sql.NullInt64
	var lastScan sql.NullTime
	var latestScanID sql.NullInt64
	if err := row.Scan(
		&p.ID, &p.Name, &p.SourceType, &p.SourceURL, &p.Branch, &p.LocalPath, &p.CommitSHA,
		&langRaw, &p.FileCount, &p.TotalLines, &taskID, &p.Status, &p.LastError, &lastScan,
		&p.CreatedAt, &p.UpdatedAt,
		&latestScanID, &p.FindingsCount, &p.CriticalCount, &p.HighCount, &p.MediumCount, &p.LowCount, &p.OpenFindings,
	); err != nil {
		return nil, err
	}
	if len(langRaw) > 0 {
		_ = json.Unmarshal(langRaw, &p.Languages)
	}
	if p.Languages == nil {
		p.Languages = map[string]int{}
	}
	if taskID.Valid {
		v := taskID.Int64
		p.TaskID = &v
	}
	if lastScan.Valid {
		t := lastScan.Time
		p.LastScanAt = &t
	}
	if latestScanID.Valid {
		p.LatestScanID = latestScanID.Int64
	}
	return p, nil
}

const codeAuditProjectSelect = `
SELECT
	p.id, p.name, p.source_type, p.source_url, p.branch, p.local_path, p.commit_sha,
	p.languages, p.file_count, p.total_lines, p.task_id, p.status, p.last_error, p.last_scan_at,
	p.created_at, p.updated_at,
	COALESCE(ls.id, 0),
	COALESCE(ls.findings_count, 0),
	COALESCE(ls.critical_count, 0),
	COALESCE(ls.high_count, 0),
	COALESCE(ls.medium_count, 0),
	COALESCE(ls.low_count, 0),
	COALESCE((SELECT COUNT(*) FROM code_audit_findings f WHERE f.scan_id = ls.id AND f.status IN ('open','confirmed')), 0)
FROM code_audit_projects p
LEFT JOIN LATERAL (
	SELECT id, findings_count, critical_count, high_count, medium_count, low_count
	FROM code_audit_scans
	WHERE project_id = p.id
	ORDER BY id DESC
	LIMIT 1
) ls ON TRUE
`

func (d *DB) ListCodeAuditProjects(ctx context.Context) ([]*CodeAuditProject, error) {
	rows, err := d.QueryContext(ctx, codeAuditProjectSelect+` ORDER BY p.updated_at DESC, p.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CodeAuditProject{}
	for rows.Next() {
		p, err := scanCodeAuditProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) GetCodeAuditProject(ctx context.Context, id int64) (*CodeAuditProject, error) {
	row := d.QueryRowContext(ctx, codeAuditProjectSelect+` WHERE p.id = $1`, id)
	p, err := scanCodeAuditProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCodeAuditProjectNotFound
	}
	return p, err
}

func (d *DB) DeleteCodeAuditProject(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM code_audit_projects WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrCodeAuditProjectNotFound
	}
	return nil
}

func (d *DB) CreateCodeAuditScan(ctx context.Context, projectID int64, mode string, rulePacks []string) (*CodeAuditScan, error) {
	if mode == "" {
		mode = "hybrid"
	}
	if rulePacks == nil {
		rulePacks = []string{}
	}
	packsJSON, err := json.Marshal(rulePacks)
	if err != nil {
		return nil, err
	}
	s := &CodeAuditScan{
		ProjectID: projectID,
		Mode:      mode,
		RulePacks: rulePacks,
		Status:    "queued",
	}
	err = d.QueryRowContext(ctx, `
		INSERT INTO code_audit_scans (project_id, mode, rule_packs, status)
		VALUES ($1,$2,$3,'queued')
		RETURNING id, created_at
	`, projectID, mode, packsJSON).Scan(&s.ID, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (d *DB) UpdateCodeAuditScan(ctx context.Context, s *CodeAuditScan) error {
	_, err := d.ExecContext(ctx, `
		UPDATE code_audit_scans
		SET status=$1, files_total=$2, files_scanned=$3,
		    findings_count=$4, critical_count=$5, high_count=$6, medium_count=$7, low_count=$8,
		    llm_analyzed=$9, summary=$10, error=$11, started_at=$12, finished_at=$13
		WHERE id=$14
	`, s.Status, s.FilesTotal, s.FilesScanned,
		s.FindingsCount, s.CriticalCount, s.HighCount, s.MediumCount, s.LowCount,
		s.LLMAnalyzed, s.Summary, s.Error, s.StartedAt, s.FinishedAt, s.ID)
	return err
}

func scanCodeAuditScan(row interface{ Scan(...any) error }) (*CodeAuditScan, error) {
	s := &CodeAuditScan{}
	var packsRaw []byte
	var started, finished sql.NullTime
	if err := row.Scan(
		&s.ID, &s.ProjectID, &s.Mode, &packsRaw, &s.Status,
		&s.FilesTotal, &s.FilesScanned, &s.FindingsCount,
		&s.CriticalCount, &s.HighCount, &s.MediumCount, &s.LowCount,
		&s.LLMAnalyzed, &s.Summary, &s.Error, &started, &finished, &s.CreatedAt,
	); err != nil {
		return nil, err
	}
	if len(packsRaw) > 0 {
		_ = json.Unmarshal(packsRaw, &s.RulePacks)
	}
	if s.RulePacks == nil {
		s.RulePacks = []string{}
	}
	if started.Valid {
		t := started.Time
		s.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		s.FinishedAt = &t
	}
	return s, nil
}

const codeAuditScanCols = `id, project_id, mode, rule_packs, status, files_total, files_scanned, findings_count, critical_count, high_count, medium_count, low_count, llm_analyzed, summary, error, started_at, finished_at, created_at`

func (d *DB) GetCodeAuditScan(ctx context.Context, scanID int64) (*CodeAuditScan, error) {
	row := d.QueryRowContext(ctx, `SELECT `+codeAuditScanCols+` FROM code_audit_scans WHERE id=$1`, scanID)
	s, err := scanCodeAuditScan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCodeAuditScanNotFound
	}
	return s, err
}

func (d *DB) ListCodeAuditScans(ctx context.Context, projectID int64, limit int) ([]*CodeAuditScan, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+codeAuditScanCols+` FROM code_audit_scans WHERE project_id=$1 ORDER BY id DESC LIMIT $2`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CodeAuditScan{}
	for rows.Next() {
		s, err := scanCodeAuditScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) UpsertCodeAuditFinding(ctx context.Context, f *CodeAuditFinding) (*CodeAuditFinding, error) {
	if f.Status == "" {
		f.Status = "open"
	}
	if f.Confidence == "" {
		f.Confidence = "medium"
	}
	err := d.QueryRowContext(ctx, `
		INSERT INTO code_audit_findings
			(project_id, scan_id, rule_id, title, category, severity, confidence, language,
			 file_path, line_start, line_end, snippet, route_hint, taint_hint,
			 ai_verdict, ai_analysis, remediation, status, fingerprint, source_sink_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		ON CONFLICT (scan_id, fingerprint) DO UPDATE SET
			ai_verdict = CASE WHEN EXCLUDED.ai_verdict <> '' THEN EXCLUDED.ai_verdict ELSE code_audit_findings.ai_verdict END,
			ai_analysis = CASE WHEN EXCLUDED.ai_analysis <> '' THEN EXCLUDED.ai_analysis ELSE code_audit_findings.ai_analysis END,
			remediation = CASE WHEN EXCLUDED.remediation <> '' THEN EXCLUDED.remediation ELSE code_audit_findings.remediation END,
			updated_at = now()
		RETURNING id, created_at, updated_at
	`, f.ProjectID, f.ScanID, f.RuleID, f.Title, f.Category, f.Severity, f.Confidence, f.Language,
		f.FilePath, f.LineStart, f.LineEnd, f.Snippet, f.RouteHint, f.TaintHint,
		f.AIVerdict, f.AIAnalysis, f.Remediation, f.Status, f.Fingerprint, f.SourceSinkID).
		Scan(&f.ID, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return f, nil
}

const codeAuditFindingCols = `id, project_id, scan_id, rule_id, title, category, severity, confidence, language, file_path, line_start, line_end, snippet, route_hint, taint_hint, ai_verdict, ai_analysis, remediation, status, fingerprint, source_sink_id, created_at, updated_at`

func scanCodeAuditFinding(row interface{ Scan(...any) error }) (*CodeAuditFinding, error) {
	f := &CodeAuditFinding{}
	var sinkID sql.NullInt64
	if err := row.Scan(
		&f.ID, &f.ProjectID, &f.ScanID, &f.RuleID, &f.Title, &f.Category, &f.Severity, &f.Confidence, &f.Language,
		&f.FilePath, &f.LineStart, &f.LineEnd, &f.Snippet, &f.RouteHint, &f.TaintHint,
		&f.AIVerdict, &f.AIAnalysis, &f.Remediation, &f.Status, &f.Fingerprint, &sinkID, &f.CreatedAt, &f.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if sinkID.Valid {
		v := sinkID.Int64
		f.SourceSinkID = &v
	}
	return f, nil
}

func (d *DB) GetCodeAuditFinding(ctx context.Context, id int64) (*CodeAuditFinding, error) {
	row := d.QueryRowContext(ctx, `SELECT `+codeAuditFindingCols+` FROM code_audit_findings WHERE id=$1`, id)
	f, err := scanCodeAuditFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCodeAuditFindingNotFound
	}
	return f, err
}

func (d *DB) ListCodeAuditFindings(ctx context.Context, filter CodeAuditFindingFilter) ([]*CodeAuditFinding, int, error) {
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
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
	if filter.ProjectID > 0 {
		add("project_id = $%d", filter.ProjectID)
	}
	if filter.ScanID > 0 {
		add("scan_id = $%d", filter.ScanID)
	}
	if s := strings.TrimSpace(filter.Severity); s != "" {
		add("severity = $%d", strings.ToLower(s))
	}
	if c := strings.TrimSpace(filter.Category); c != "" {
		add("category = $%d", strings.ToLower(c))
	}
	if st := strings.TrimSpace(filter.Status); st != "" {
		add("status = $%d", strings.ToLower(st))
	}
	if lang := strings.TrimSpace(filter.Language); lang != "" {
		add("LOWER(language) = LOWER($%d)", lang)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + q + "%"
		args = append(args, like)
		idx := len(args)
		where = append(where, fmt.Sprintf("(title ILIKE $%d OR file_path ILIKE $%d OR rule_id ILIKE $%d OR snippet ILIKE $%d OR route_hint ILIKE $%d)", idx, idx, idx, idx, idx))
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM code_audit_findings WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, filter.Limit, filter.Offset)
	query := fmt.Sprintf(`
		SELECT `+codeAuditFindingCols+`
		FROM code_audit_findings
		WHERE %s
		ORDER BY
			CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC,
			id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, len(args)-1, len(args))

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*CodeAuditFinding{}
	for rows.Next() {
		f, err := scanCodeAuditFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

func (d *DB) UpdateCodeAuditFindingReview(ctx context.Context, id int64, status string, aiVerdict, aiAnalysis, remediation *string, sourceSinkID *int64) (*CodeAuditFinding, error) {
	cur, err := d.GetCodeAuditFinding(ctx, id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(status) != "" {
		cur.Status = strings.ToLower(strings.TrimSpace(status))
	}
	if aiVerdict != nil {
		cur.AIVerdict = strings.TrimSpace(*aiVerdict)
	}
	if aiAnalysis != nil {
		cur.AIAnalysis = strings.TrimSpace(*aiAnalysis)
	}
	if remediation != nil {
		cur.Remediation = strings.TrimSpace(*remediation)
	}
	if sourceSinkID != nil {
		cur.SourceSinkID = sourceSinkID
	}
	_, err = d.ExecContext(ctx, `
		UPDATE code_audit_findings
		SET status=$1, ai_verdict=$2, ai_analysis=$3, remediation=$4, source_sink_id=$5, updated_at=now()
		WHERE id=$6
	`, cur.Status, cur.AIVerdict, cur.AIAnalysis, cur.Remediation, cur.SourceSinkID, id)
	if err != nil {
		return nil, err
	}
	return d.GetCodeAuditFinding(ctx, id)
}
