// Package mobile adapts the embedded APK/DEX engine to LANSU workspaces.
package mobile

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"errors"
	"fmt"
	"io"
	"lansu/mobileengine/embedded"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

var EngineVersion = embedded.Version

type Request struct {
	Action string `json:"action"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`
	Class  string `json:"class,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Offset int    `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	All    bool   `json:"all,omitempty"`
}
type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type Report struct {
	Request       Request         `json:"request"`
	EngineVersion string          `json:"engine_version"`
	Artifacts     []Artifact      `json:"artifacts,omitempty"`
	ID            string          `json:"id"`
	Status        string          `json:"status"`
	CreatedAt     time.Time       `json:"created_at"`
	Input         string          `json:"input"`
	InputSHA256   string          `json:"input_sha256"`
	InputBytes    int64           `json:"input_bytes"`
	ReportFile    string          `json:"report_file"`
	SourceFile    string          `json:"source_file,omitempty"`
	Error         string          `json:"error,omitempty"`
	Result        embedded.Result `json:"result"`
}

var analysisSlots = make(chan struct{}, 2)

type Analyzer struct {
	Execute func(context.Context, embedded.Request) (embedded.Result, error)
}

func (a *Analyzer) Analyze(ctx context.Context, workspace string, req Request) (Report, error) {
	var report Report
	timeout := 2 * time.Minute
	if req.Action == "dump" {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	emitProgress(ctx, "queued", 0, 0)
	select {
	case analysisSlots <- struct{}{}:
		defer func() { <-analysisSlots }()
	case <-ctx.Done():
		return report, ctx.Err()
	}
	switch req.Action {
	case "inspect", "list", "class", "refs", "dump":
	default:
		return report, errors.New("action must be inspect, list, class, refs or dump")
	}
	if req.Offset < 0 || req.Limit < 0 || req.Limit > 1000 {
		return report, errors.New("invalid pagination: limit must be 1..1000")
	}
	if req.Limit == 0 {
		req.Limit = 200
	}
	if strings.TrimSpace(req.Path) == "" {
		return report, errors.New("input path is required")
	}
	if len(req.Query) > 16384 || len(req.Class) > 4096 {
		return report, errors.New("query or class name is oversized")
	}
	absolute, err := filepath.Abs(workspace)
	if err != nil {
		return report, err
	}
	relative := req.Path
	if filepath.IsAbs(relative) {
		relative, err = filepath.Rel(absolute, relative)
		if err != nil {
			return report, errors.New("input is outside current workspace")
		}
	}
	relative = filepath.Clean(relative)
	if !filepath.IsLocal(relative) {
		return report, errors.New("input is outside current workspace")
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return report, err
	}
	defer root.Close()
	source, err := root.Open(relative)
	if err != nil {
		return report, fmt.Errorf("open workspace APK/DEX: %w", err)
	}
	defer source.Close()
	stat, err := source.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return report, errors.New("input must be a regular APK/DEX file")
	}
	const inputLimit = 1 << 30
	if stat.Size() > inputLimit {
		return report, errors.New("input exceeds 1 GiB")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	id := strings.ToLower(rand.Text())
	runRel := filepath.Join("analysis", "android", id)
	if err = root.MkdirAll(runRel, 0700); err != nil {
		return report, err
	}
	runRoot, err := root.OpenRoot(runRel)
	if err != nil {
		return report, err
	}
	defer runRoot.Close()
	// A private input snapshot prevents path replacement from changing the file
	// parsed by the worker or invalidating the recorded input hash.
	snapshot, err := runRoot.OpenFile("input.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return report, err
	}
	defer runRoot.Remove("input.bin")
	emitProgress(ctx, "snapshot", 0, 0)
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(snapshot, hash), io.LimitReader(&contextReader{ctx: ctx, reader: source}, inputLimit+1))
	closeErr := snapshot.Close()
	if copyErr != nil {
		return report, copyErr
	}
	if closeErr != nil {
		return report, closeErr
	}
	if size > inputLimit {
		return report, errors.New("input exceeds 1 GiB")
	}
	req.Path = filepath.ToSlash(relative)
	report = Report{Request: req, EngineVersion: EngineVersion, ID: id, Status: "complete", CreatedAt: time.Now().UTC(), Input: filepath.ToSlash(relative), InputSHA256: hex.EncodeToString(hash.Sum(nil)), InputBytes: size, ReportFile: filepath.ToSlash(filepath.Join(runRel, "report.json"))}
	native := embedded.Request{Action: req.Action, Path: filepath.Join(absolute, runRel, "input.bin"), Query: req.Query, Class: req.Class, Kind: req.Kind, Offset: req.Offset, Limit: req.Limit, All: req.All}
	outputName := ""
	if req.Action == "dump" {
		outputName = "sources.zip"
	}
	if req.Action == "class" {
		outputName = "class.java"
	}
	if outputName != "" {
		native.Output = filepath.Join(absolute, runRel, outputName)
	}
	runCtx := ctx
	emitProgress(ctx, "analyzing", 0, 0)
	execute := a.Execute
	if execute == nil {
		execute = ExecuteNative
	}
	if err = validateInput(native.Path); err == nil {
		report.Result, err = execute(runCtx, native)
	}
	if err == nil {
		err = runCtx.Err()
	}
	if err != nil {
		report.Status, report.Error = "failed", err.Error()
		if outputName != "" {
			runRoot.Remove(outputName)
		}
		report.Result.Output = ""
	} else if outputName != "" {
		info, e := runRoot.Stat(outputName)
		if e != nil || !info.Mode().IsRegular() {
			err = errors.New("embedded engine produced no output file")
			report.Status, report.Error = "failed", err.Error()
		} else {
			report.Result.Output = filepath.ToSlash(filepath.Join(runRel, outputName))
			if req.Action == "class" {
				report.SourceFile = report.Result.Output
			}
		}
	}

	if err == nil && (report.Result.Partial || len(report.Result.Warnings) > 0) {
		report.Status = "partial"
	}
	if err == nil && outputName != "" {
		file, e := runRoot.Open(outputName)
		if e != nil {
			return report, e
		}
		digest := sha256.New()
		size, e := io.Copy(digest, file)
		file.Close()
		if e != nil {
			return report, e
		}
		report.Artifacts = append(report.Artifacts, Artifact{Path: report.Result.Output, SHA256: hex.EncodeToString(digest.Sum(nil)), Bytes: size})
	}
	body, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		return report, e
	}
	if e = runRoot.WriteFile("report.tmp", body, 0600); e != nil {
		return report, e
	}
	if e = runRoot.Rename("report.tmp", "report.json"); e != nil {
		return report, e
	}
	emitProgress(ctx, report.Status, report.Result.Written, report.Result.Written)
	// Full source remains in class.java and the report. Inline responses are bounded.
	if len(report.Result.Source) > 16384 {
		end := 16384
		for end > 0 && !utf8.RuneStart(report.Result.Source[end]) {
			end--
		}
		report.Result.Source = report.Result.Source[:end]
		report.Result.SourceTruncated = true
	}
	return report, err
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
