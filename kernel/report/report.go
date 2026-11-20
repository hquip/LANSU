// Package securityreport defines evidence-backed findings and safe report
// persistence for penetration tests and source-code security reviews.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	MaxFieldBytes        = 64 << 10
	MaxEvidenceBytes     = 256 << 10
	MaxReportBytes       = 8 << 20
	MaxFindingsPerReport = 1000
	MaxTraceSteps        = 256
	MaxReproductionSteps = 256
)

type Status string
type AssessmentType string

const (
	StatusConfirmed     Status = "confirmed"
	StatusSuspected     Status = "suspected"
	StatusManualReview  Status = "manual_review"
	StatusFalsePositive Status = "false_positive"
)

const (
	AssessmentBlackBox AssessmentType = "black_box"
	AssessmentWhiteBox AssessmentType = "white_box"
)

type Location struct {
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Column    int    `json:"column,omitempty"`
	Function  string `json:"function,omitempty"`
	URL       string `json:"url,omitempty"`
	Method    string `json:"method,omitempty"`
	Parameter string `json:"parameter,omitempty"`
}

type TraceStep struct {
	Location Location `json:"location"`
	Value    string   `json:"value,omitempty"`
	Note     string   `json:"note,omitempty"`
}

type Evidence struct {
	Request      string   `json:"request,omitempty"`
	Response     string   `json:"response,omitempty"`
	Reproduction []string `json:"reproduction,omitempty"`
	IDs          []string `json:"ids,omitempty"`
}

func (e Evidence) Present() bool {
	if strings.TrimSpace(e.Request) != "" || strings.TrimSpace(e.Response) != "" {
		return true
	}
	for _, step := range e.Reproduction {
		if strings.TrimSpace(step) != "" {
			return true
		}
	}
	return false
}

type Finding struct {
	ID             string         `json:"id"`
	Fingerprint    string         `json:"fingerprint"`
	AssessmentType AssessmentType `json:"assessment_type"`
	Title          string         `json:"title"`
	Category       string         `json:"category"`
	CWE            string         `json:"cwe,omitempty"`
	Severity       string         `json:"severity"`
	Confidence     float64        `json:"confidence"`
	Status         Status         `json:"status"`
	Target         string         `json:"target"`
	Location       Location       `json:"location"`
	Source         Location       `json:"source,omitempty"`
	Trace          []TraceStep    `json:"trace,omitempty"`
	Sink           Location       `json:"sink,omitempty"`
	Preconditions  string         `json:"preconditions,omitempty"`
	Impact         string         `json:"impact"`
	Evidence       Evidence       `json:"evidence"`
	Remediation    string         `json:"remediation"`
	Verification   string         `json:"verification"`
	CreatedAt      time.Time      `json:"created_at"`
}

type Report struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Target    string    `json:"target,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Findings  []Finding `json:"findings"`
	CreatedAt time.Time `json:"created_at"`
}

type SavedPaths struct {
	JSON     string `json:"json"`
	Markdown string `json:"markdown"`
}

func (r Report) Save(dir string) (SavedPaths, error) {
	return Save(dir, r)
}

func (f *Finding) Normalize() error {
	if f == nil {
		return errors.New("finding is nil")
	}
	f.Title = cleanText(f.Title)
	f.AssessmentType = AssessmentType(strings.ToLower(cleanText(string(f.AssessmentType))))
	f.Category = strings.ToLower(cleanText(f.Category))
	f.CWE = normalizeCWE(f.CWE)
	f.Severity = strings.ToLower(cleanText(f.Severity))
	f.Status = Status(strings.ToLower(cleanText(string(f.Status))))
	f.Target = cleanText(f.Target)
	f.Preconditions = cleanText(f.Preconditions)
	f.Impact = cleanText(f.Impact)
	f.Remediation = cleanText(f.Remediation)
	f.Verification = cleanText(f.Verification)
	normalizeLocation(&f.Location)
	normalizeLocation(&f.Source)
	normalizeLocation(&f.Sink)
	if len(f.Trace) > MaxTraceSteps {
		return fmt.Errorf("trace exceeds %d steps", MaxTraceSteps)
	}
	for i := range f.Trace {
		normalizeLocation(&f.Trace[i].Location)
		f.Trace[i].Value = cleanText(f.Trace[i].Value)
		f.Trace[i].Note = cleanText(f.Trace[i].Note)
	}
	f.Evidence.Request = redact(f.Evidence.Request)
	f.Evidence.Response = redact(f.Evidence.Response)
	for i := range f.Evidence.Reproduction {
		f.Evidence.Reproduction[i] = cleanText(f.Evidence.Reproduction[i])
	}
	f.Evidence.IDs = uniqueSorted(f.Evidence.IDs)
	if len(f.Evidence.Reproduction) > MaxReproductionSteps {
		return fmt.Errorf("reproduction exceeds %d steps", MaxReproductionSteps)
	}
	f.Fingerprint = Fingerprint(*f)
	if strings.TrimSpace(f.ID) == "" {
		f.ID = "FND-" + strings.ToUpper(f.Fingerprint[:12])
	} else {
		f.ID = cleanIdentifier(f.ID)
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	} else {
		f.CreatedAt = f.CreatedAt.UTC()
	}
	return f.Validate()
}

func (f Finding) Validate() error {
	if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Fingerprint) == "" {
		return errors.New("id and fingerprint are required; call Normalize first")
	}
	if len(f.Fingerprint) != sha256.Size*2 {
		return errors.New("fingerprint must be a SHA-256 hex digest")
	}
	if _, err := hex.DecodeString(f.Fingerprint); err != nil {
		return errors.New("fingerprint must be a SHA-256 hex digest")
	}
	if f.Fingerprint != Fingerprint(f) {
		return errors.New("fingerprint does not match canonical finding identity")
	}
	for name, value := range map[string]string{
		"title": f.Title, "category": f.Category, "severity": f.Severity,
		"target": f.Target, "impact": f.Impact, "remediation": f.Remediation,
		"verification": f.Verification,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if !oneOf(f.Severity, "info", "low", "medium", "high", "critical") {
		return fmt.Errorf("invalid severity %q", f.Severity)
	}
	if !oneOf(string(f.AssessmentType), string(AssessmentBlackBox), string(AssessmentWhiteBox)) {
		return fmt.Errorf("invalid assessment_type %q", f.AssessmentType)
	}
	if math.IsNaN(f.Confidence) || math.IsInf(f.Confidence, 0) || f.Confidence < 0 || f.Confidence > 1 {
		return errors.New("confidence must be between 0 and 1")
	}
	if f.CWE != "" && !cwePattern.MatchString(f.CWE) {
		return fmt.Errorf("invalid CWE %q", f.CWE)
	}
	if !oneOf(string(f.Status), string(StatusConfirmed), string(StatusSuspected), string(StatusManualReview), string(StatusFalsePositive)) {
		return fmt.Errorf("invalid status %q", f.Status)
	}
	if f.CreatedAt.IsZero() {
		return errors.New("created_at is required")
	}
	if err := validateLocation("location", f.Location, false); err != nil {
		return err
	}
	if len(f.Trace) > MaxTraceSteps {
		return fmt.Errorf("trace exceeds %d steps", MaxTraceSteps)
	}
	if len(f.Evidence.Reproduction) > MaxReproductionSteps {
		return fmt.Errorf("reproduction exceeds %d steps", MaxReproductionSteps)
	}
	if f.Status == StatusConfirmed {
		if !f.Evidence.Present() {
			return errors.New("confirmed finding requires request, response, or reproduction evidence")
		}
		if isWhiteBox(f) {
			if err := validateLocation("source", f.Source, true); err != nil {
				return fmt.Errorf("confirmed white-box finding: %w", err)
			}
			if err := validateLocation("sink", f.Sink, true); err != nil {
				return fmt.Errorf("confirmed white-box finding: %w", err)
			}
			if len(f.Trace) == 0 {
				return errors.New("confirmed white-box finding requires a trace")
			}
			for i, step := range f.Trace {
				if err := validateLocation("trace", step.Location, true); err != nil {
					return fmt.Errorf("confirmed white-box finding trace step %d: %w", i+1, err)
				}
			}
		}
	}
	if err := validateFindingSizes(f); err != nil {
		return err
	}
	return nil
}

func Fingerprint(f Finding) string {
	parts := []string{
		canonical(string(f.AssessmentType)), canonical(f.Category), canonical(f.CWE), canonical(f.Target),
		canonicalLocation(f.Location), canonicalLocation(f.Source), canonicalLocation(f.Sink),
	}
	if parts[4] == "||||||" && parts[5] == "||||||" && parts[6] == "||||||" {
		parts = append(parts, canonical(f.Title))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func MergeFindings(input []Finding) ([]Finding, error) {
	merged := make(map[string]Finding, len(input))
	for i := range input {
		f := cloneFinding(input[i])
		if err := f.Normalize(); err != nil {
			return nil, fmt.Errorf("finding %d: %w", i, err)
		}
		if old, ok := merged[f.Fingerprint]; ok {
			merged[f.Fingerprint] = mergeFinding(old, f)
		} else {
			merged[f.Fingerprint] = f
		}
	}
	out := make([]Finding, 0, len(merged))
	for _, f := range merged {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out, nil
}

func (r *Report) Normalize() error {
	if r == nil {
		return errors.New("report is nil")
	}
	r.ID = cleanIdentifier(r.ID)
	r.Title = cleanText(r.Title)
	r.Target = cleanText(r.Target)
	r.Summary = cleanText(r.Summary)
	if r.ID == "" {
		seed := sha256.Sum256([]byte(canonical(r.Title) + "\x00" + canonical(r.Target)))
		r.ID = "SEC-" + strings.ToUpper(hex.EncodeToString(seed[:6]))
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	} else {
		r.CreatedAt = r.CreatedAt.UTC()
	}
	findings, err := MergeFindings(r.Findings)
	if err != nil {
		return err
	}
	r.Findings = findings
	return r.Validate()
}

func (r Report) Validate() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Title) == "" {
		return errors.New("report id and title are required")
	}
	if r.CreatedAt.IsZero() {
		return errors.New("report created_at is required")
	}
	if len(r.Findings) > MaxFindingsPerReport {
		return fmt.Errorf("report exceeds %d findings", MaxFindingsPerReport)
	}
	for i, f := range r.Findings {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("finding %d: %w", i, err)
		}
	}
	if err := fieldSize("report title", r.Title, MaxFieldBytes); err != nil {
		return err
	}
	if err := fieldSize("report summary", r.Summary, MaxEvidenceBytes); err != nil {
		return err
	}
	return nil
}

// Save writes <report-id>.json and <report-id>.md as private atomic files.
func Save(dir string, report Report) (SavedPaths, error) {
	copy := cloneReport(report)
	if err := copy.Normalize(); err != nil {
		return SavedPaths{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SavedPaths{}, err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return SavedPaths{}, errors.New("report directory must be a real directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return SavedPaths{}, fmt.Errorf("secure report directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return SavedPaths{}, errors.New("report directory permissions are not private")
		}
	}
	jsonBody, err := json.MarshalIndent(copy, "", "  ")
	if err != nil {
		return SavedPaths{}, err
	}
	jsonBody = append(jsonBody, '\n')
	markdown := []byte(renderMarkdown(copy))
	if len(jsonBody) > MaxReportBytes || len(markdown) > MaxReportBytes {
		return SavedPaths{}, fmt.Errorf("rendered report exceeds %d bytes", MaxReportBytes)
	}
	base := safeBaseName(copy.ID)
	paths := SavedPaths{JSON: filepath.Join(dir, base+".json"), Markdown: filepath.Join(dir, base+".md")}
	unlock, err := acquireSaveLock(filepath.Join(dir, "."+base+".lock"))
	if err != nil {
		return SavedPaths{}, err
	}
	defer unlock()
	if err := writePrivateAtomic(paths.JSON, jsonBody); err != nil {
		return SavedPaths{}, err
	}
	if err := writePrivateAtomic(paths.Markdown, markdown); err != nil {
		_ = os.Remove(paths.JSON)
		return SavedPaths{}, err
	}
	return paths, nil
}

func renderMarkdown(r Report) string {
	var b strings.Builder
	b.WriteString("# ")
	b.WriteString(md(r.Title))
	b.WriteString("\n\n")
	b.WriteString("- Report ID: `" + md(r.ID) + "`\n")
	b.WriteString("- Created: `" + r.CreatedAt.Format(time.RFC3339) + "`\n")
	if r.Target != "" {
		b.WriteString("- Target: " + md(r.Target) + "\n")
	}
	if r.Summary != "" {
		b.WriteString("\n## Summary\n\n")
		writeQuoted(&b, r.Summary)
	}
	for _, f := range r.Findings {
		b.WriteString("\n## " + md(f.ID+" "+f.Title) + "\n\n")
		b.WriteString("- Severity: `" + md(f.Severity) + "`\n")
		b.WriteString("- Assessment: `" + md(string(f.AssessmentType)) + "`\n")
		b.WriteString("- Confidence: `" + strconv.FormatFloat(f.Confidence, 'f', 2, 64) + "`\n")
		b.WriteString("- Status: `" + md(string(f.Status)) + "`\n")
		b.WriteString("- Category: " + md(f.Category) + "\n")
		if f.CWE != "" {
			b.WriteString("- CWE: `" + md(f.CWE) + "`\n")
		}
		b.WriteString("- Target: " + md(f.Target) + "\n")
		b.WriteString("- Fingerprint: `" + md(f.Fingerprint) + "`\n")
		if locationPresent(f.Location) {
			b.WriteString("- Location: " + md(formatLocation(f.Location)) + "\n")
		}
		if locationPresent(f.Source) || len(f.Trace) > 0 || locationPresent(f.Sink) {
			b.WriteString("\n### Data Flow\n\n")
			position := 1
			if locationPresent(f.Source) {
				b.WriteString(strconv.Itoa(position) + ". Source: " + md(formatLocation(f.Source)) + "\n")
				position++
			}
			for i, step := range f.Trace {
				text := "Trace " + strconv.Itoa(i+1) + ": " + formatLocation(step.Location)
				if step.Note != "" {
					text += " - " + step.Note
				}
				if step.Value != "" {
					text += " (value: " + step.Value + ")"
				}
				b.WriteString(strconv.Itoa(position) + ". " + md(text) + "\n")
				position++
			}
			if locationPresent(f.Sink) {
				b.WriteString(strconv.Itoa(position) + ". Sink: " + md(formatLocation(f.Sink)) + "\n")
			}
		}
		writeSection(&b, "Impact", f.Impact)
		writeSection(&b, "Preconditions", f.Preconditions)
		writeSection(&b, "Request Evidence", f.Evidence.Request)
		writeSection(&b, "Response Evidence", f.Evidence.Response)
		if len(f.Evidence.Reproduction) > 0 {
			b.WriteString("\n### Reproduction\n\n")
			for i, step := range f.Evidence.Reproduction {
				b.WriteString(strconv.Itoa(i+1) + ". " + md(step) + "\n")
			}
		}
		if len(f.Evidence.IDs) > 0 {
			b.WriteString("\n### Evidence IDs\n\n")
			for _, id := range f.Evidence.IDs {
				b.WriteString("- `" + md(id) + "`\n")
			}
		}
		writeSection(&b, "Remediation", f.Remediation)
		writeSection(&b, "Verification", f.Verification)
	}
	return b.String()
}

func writeSection(b *strings.Builder, title, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	b.WriteString("\n### " + title + "\n\n")
	writeQuoted(b, value)
}

func writeQuoted(b *strings.Builder, value string) {
	for _, line := range strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n") {
		b.WriteString("> " + md(line) + "\n")
	}
}

func md(value string) string {
	value = html.EscapeString(value)
	var b strings.Builder
	for _, r := range value {
		if strings.ContainsRune("\\`*_{}[]()#+-.!|>", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func writePrivateAtomic(path string, body []byte) error {
	if len(body) > MaxReportBytes {
		return fmt.Errorf("report exceeds %d bytes", MaxReportBytes)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("report target must be a regular file")
		}
		return errors.New("report target already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".security-report-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func acquireSaveLock(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, errors.New("report save is already in progress")
		}
		return nil, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return func() { _ = os.Remove(path) }, nil
}

func mergeFinding(a, b Finding) Finding {
	out := a
	if severityRank(b.Severity) > severityRank(out.Severity) {
		out.Severity = b.Severity
	}
	if statusRank(b.Status) > statusRank(out.Status) {
		out.Status = b.Status
	}
	if b.Confidence > out.Confidence {
		out.Confidence = b.Confidence
	}
	out.Title = prefer(out.Title, b.Title)
	out.Impact = prefer(out.Impact, b.Impact)
	out.Preconditions = prefer(out.Preconditions, b.Preconditions)
	out.Remediation = prefer(out.Remediation, b.Remediation)
	out.Verification = prefer(out.Verification, b.Verification)
	out.Evidence.Request = prefer(out.Evidence.Request, b.Evidence.Request)
	out.Evidence.Response = prefer(out.Evidence.Response, b.Evidence.Response)
	out.Evidence.Reproduction = uniqueSorted(append(out.Evidence.Reproduction, b.Evidence.Reproduction...))
	out.Evidence.IDs = uniqueSorted(append(out.Evidence.IDs, b.Evidence.IDs...))
	if b.CreatedAt.Before(out.CreatedAt) {
		out.CreatedAt = b.CreatedAt
	}
	if b.ID < out.ID {
		out.ID = b.ID
	}
	return out
}

func prefer(a, b string) string {
	if len(b) > len(a) || len(b) == len(a) && b < a {
		return b
	}
	return a
}

func uniqueSorted(values []string) []string {
	seen := map[string]struct{}{}
	for _, value := range values {
		value = cleanText(value)
		if value != "" {
			seen[value] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func severityRank(v string) int {
	for i, s := range []string{"info", "low", "medium", "high", "critical"} {
		if v == s {
			return i
		}
	}
	return -1
}
func statusRank(v Status) int {
	for i, s := range []Status{StatusFalsePositive, StatusManualReview, StatusSuspected, StatusConfirmed} {
		if v == s {
			return i
		}
	}
	return -1
}

func isWhiteBox(f Finding) bool {
	return f.AssessmentType == AssessmentWhiteBox
}

func validateLocation(name string, loc Location, fileLineRequired bool) error {
	if loc.Line < 0 || loc.EndLine < 0 || loc.Column < 0 {
		return fmt.Errorf("%s has a negative position", name)
	}
	if loc.EndLine > 0 && loc.Line > 0 && loc.EndLine < loc.Line {
		return fmt.Errorf("%s end_line precedes line", name)
	}
	if fileLineRequired && (strings.TrimSpace(loc.File) == "" || loc.Line <= 0) {
		return fmt.Errorf("%s requires file and positive line", name)
	}
	return nil
}

func validateFindingSizes(f Finding) error {
	values := map[string]string{"id": f.ID, "assessment_type": string(f.AssessmentType), "title": f.Title, "category": f.Category, "cwe": f.CWE, "severity": f.Severity, "target": f.Target, "preconditions": f.Preconditions, "impact": f.Impact, "remediation": f.Remediation, "verification": f.Verification}
	for name, value := range values {
		if err := fieldSize(name, value, MaxFieldBytes); err != nil {
			return err
		}
	}
	if err := fieldSize("request evidence", f.Evidence.Request, MaxEvidenceBytes); err != nil {
		return err
	}
	if err := fieldSize("response evidence", f.Evidence.Response, MaxEvidenceBytes); err != nil {
		return err
	}
	for i, step := range f.Evidence.Reproduction {
		if err := fieldSize(fmt.Sprintf("reproduction step %d", i+1), step, MaxFieldBytes); err != nil {
			return err
		}
	}
	for i, id := range f.Evidence.IDs {
		if err := fieldSize(fmt.Sprintf("evidence id %d", i+1), id, MaxFieldBytes); err != nil {
			return err
		}
	}
	for name, loc := range map[string]Location{"location": f.Location, "source": f.Source, "sink": f.Sink} {
		if err := validateLocationSizes(name, loc); err != nil {
			return err
		}
	}
	for i, step := range f.Trace {
		if err := validateLocationSizes(fmt.Sprintf("trace step %d", i+1), step.Location); err != nil {
			return err
		}
		if err := fieldSize(fmt.Sprintf("trace step %d value", i+1), step.Value, MaxFieldBytes); err != nil {
			return err
		}
		if err := fieldSize(fmt.Sprintf("trace step %d note", i+1), step.Note, MaxFieldBytes); err != nil {
			return err
		}
	}
	return nil
}

func validateLocationSizes(name string, loc Location) error {
	for field, value := range map[string]string{
		"file": loc.File, "function": loc.Function, "url": loc.URL,
		"method": loc.Method, "parameter": loc.Parameter,
	} {
		if err := fieldSize(name+" "+field, value, MaxFieldBytes); err != nil {
			return err
		}
	}
	return nil
}

func fieldSize(name, value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	return nil
}

func normalizeLocation(loc *Location) {
	loc.File = filepath.ToSlash(cleanText(loc.File))
	loc.Function = cleanText(loc.Function)
	loc.URL = cleanText(loc.URL)
	loc.Method = strings.ToUpper(cleanText(loc.Method))
	loc.Parameter = cleanText(loc.Parameter)
}

func canonicalLocation(loc Location) string {
	return strings.Join([]string{canonical(loc.File), strconv.Itoa(loc.Line), canonical(loc.Function), canonical(loc.URL), canonical(loc.Method), canonical(loc.Parameter), strconv.Itoa(loc.Column)}, "|")
}

func locationPresent(loc Location) bool {
	return loc.File != "" || loc.Line != 0 || loc.URL != "" || loc.Function != "" || loc.Parameter != ""
}

func formatLocation(loc Location) string {
	var parts []string
	if loc.File != "" {
		file := loc.File
		if loc.Line > 0 {
			file += ":" + strconv.Itoa(loc.Line)
		}
		if loc.Column > 0 {
			file += ":" + strconv.Itoa(loc.Column)
		}
		parts = append(parts, file)
	}
	if loc.URL != "" {
		parts = append(parts, loc.URL)
	}
	if loc.Method != "" {
		parts = append(parts, loc.Method)
	}
	if loc.Function != "" {
		parts = append(parts, "function="+loc.Function)
	}
	if loc.Parameter != "" {
		parts = append(parts, "parameter="+loc.Parameter)
	}
	return strings.Join(parts, " ")
}

func canonical(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}
func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func normalizeCWE(value string) string {
	value = strings.ToUpper(cleanText(value))
	if value == "" {
		return ""
	}
	value = strings.TrimPrefix(value, "CWE-")
	if _, err := strconv.Atoi(value); err == nil {
		return "CWE-" + value
	}
	return "CWE-" + value
}

func cleanIdentifier(value string) string {
	value = cleanText(value)
	var b strings.Builder
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func safeBaseName(value string) string {
	value = cleanIdentifier(value)
	if value == "" {
		return "security-report"
	}
	if len(value) > 128 {
		value = value[:128]
	}
	return value
}

var (
	cwePattern        = regexp.MustCompile(`^CWE-[0-9]+$`)
	bearerPattern     = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*`)
	cookiePattern     = regexp.MustCompile(`(?im)^(\s*(?:cookie|set-cookie)\s*:\s*).*$`)
	assignmentPattern = regexp.MustCompile(`(?i)(api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|jwt|session[_-]?id|client[_-]?secret|password|passwd|passphrase|secret|authorization|csrf|xsrf|signature)(\s*[=:]\s*)([^\s,;"']+)`)
	jsonSecretPattern = regexp.MustCompile(`(?i)("(?:api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|jwt|session[_-]?id|client[_-]?secret|password|passwd|passphrase|secret|authorization|csrf|xsrf|signature)"\s*:\s*")([^"]*)(")`)
	privateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----`)
)

func redact(value string) string {
	value = strings.ToValidUTF8(value, "?")
	var structured any
	if json.Unmarshal([]byte(strings.TrimSpace(value)), &structured) == nil {
		structured = redactSecurityJSON(structured)
		if body, err := json.Marshal(structured); err == nil {
			value = string(body)
		}
	}
	value = privateKeyPattern.ReplaceAllString(value, "[REDACTED PRIVATE KEY]")
	value = cookiePattern.ReplaceAllString(value, `${1}[REDACTED]`)
	value = bearerPattern.ReplaceAllString(value, "Bearer [REDACTED]")
	value = jsonSecretPattern.ReplaceAllString(value, `${1}[REDACTED]${3}`)
	value = assignmentPattern.ReplaceAllString(value, `${1}${2}[REDACTED]`)
	return stripControls(value)
}

func redactSecurityJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if sensitiveReportKey(key) {
				typed[key] = "[REDACTED]"
			} else {
				typed[key] = redactSecurityJSON(child)
			}
		}
		return typed
	case []any:
		for index := range typed {
			typed[index] = redactSecurityJSON(typed[index])
		}
		return typed
	default:
		return value
	}
}

func sensitiveReportKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(key)
	for _, marker := range []string{"password", "passwd", "passphrase", "secret", "token", "jwt", "bearer", "auth", "authorization", "credential", "session", "cookie", "csrf", "xsrf", "otp", "signature", "privatekey", "apikey", "accesskey"} {
		if compact == marker || strings.HasSuffix(compact, marker) {
			return true
		}
	}
	return compact == "key" || compact == "sid" || compact == "sig" || compact == "jsessionid" || compact == "phpsessid"
}

func cleanText(value string) string { return strings.TrimSpace(redact(value)) }

func stripControls(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' || r >= 0x20 && r != 0x7f && !unicode.In(r, unicode.Cf) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cloneFinding(f Finding) Finding {
	out := f
	out.Trace = append([]TraceStep(nil), f.Trace...)
	out.Evidence.Reproduction = append([]string(nil), f.Evidence.Reproduction...)
	out.Evidence.IDs = append([]string(nil), f.Evidence.IDs...)
	return out
}

func cloneReport(r Report) Report {
	out := r
	out.Findings = make([]Finding, len(r.Findings))
	for i := range r.Findings {
		out.Findings[i] = cloneFinding(r.Findings[i])
	}
	return out
}
