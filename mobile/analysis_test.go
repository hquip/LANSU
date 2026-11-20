package mobile

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"lansu/mobileengine/embedded"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func sampleWorkspace(t *testing.T) (string, []byte) {
	t.Helper()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "uploads"), 0700); err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile(filepath.Join("engine", "testdata", "a2dp.Vol_137.apk"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(workspace, "uploads", "sample.apk"), input, 0600); err != nil {
		t.Fatal(err)
	}
	return workspace, input
}
func TestNativeAnalysisArtifactsAndInputIdentity(t *testing.T) {
	workspace, input := sampleWorkspace(t)
	analyzer := Analyzer{}
	hash := sha256.Sum256(input)
	operations := []Request{
		{Action: "inspect", Path: "uploads/sample.apk", Limit: 2},
		{Action: "list", Path: "uploads/sample.apk", Query: "BuildConfig", Limit: 2},
		{Action: "class", Path: "uploads/sample.apk", Class: "a2dp.Vol.BuildConfig"},
		{Action: "refs", Path: "uploads/sample.apk", Kind: "method", Query: "<init>", Limit: 2},
		{Action: "dump", Path: "uploads/sample.apk", Query: "a2dp.Vol.BuildConfig"},
	}
	ids := map[string]bool{}
	for _, req := range operations {
		t.Run(req.Action, func(t *testing.T) {
			report, err := analyzer.Analyze(context.Background(), workspace, req)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != "complete" || report.InputSHA256 != hex.EncodeToString(hash[:]) || report.InputBytes != int64(len(input)) || ids[report.ID] {
				t.Fatal("bad input provenance or reused artifact id", report)
			}
			ids[report.ID] = true
			body, err := os.ReadFile(filepath.Join(workspace, report.ReportFile))
			if err != nil || !json.Valid(body) {
				t.Fatal("report not persisted", err)
			}
			if _, err = os.Stat(filepath.Join(workspace, filepath.Dir(report.ReportFile), "input.bin")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("private input snapshot retained", err)
			}
			switch req.Action {
			case "inspect":
				if report.Result.Package != "a2dp.Vol" || len(report.Result.Classes) != 2 || len(report.Result.Permissions) == 0 {
					t.Fatal("bad metadata")
				}
			case "class":
				source, e := os.ReadFile(filepath.Join(workspace, report.SourceFile))
				if e != nil || !strings.Contains(string(source), "class BuildConfig") {
					t.Fatal("full Java output missing", e)
				}
			case "refs":
				if report.Result.Total == 0 || len(report.Result.References) > 2 {
					t.Fatal("bad reference paging")
				}
			case "dump":
				archive, e := zip.OpenReader(filepath.Join(workspace, report.Result.Output))
				if e != nil {
					t.Fatal(e)
				}
				defer archive.Close()
				if len(archive.File) != report.Result.Written || report.Result.Written < 1 {
					t.Fatal("invalid source archive")
				}
			}
		})
	}
	after, err := os.ReadFile(filepath.Join(workspace, "uploads", "sample.apk"))
	if err != nil || string(after) != string(input) {
		t.Fatal("analysis changed input")
	}
}
func TestAnalysisRejectsWorkspaceEscapesAndMalformedInputs(t *testing.T) {
	workspace, _ := sampleWorkspace(t)
	analyzer := Analyzer{}
	for _, path := range []string{"../other.apk", filepath.Join(filepath.Dir(workspace), "outside.apk")} {
		if _, err := analyzer.Analyze(context.Background(), workspace, Request{Action: "inspect", Path: path}); err == nil {
			t.Fatal("workspace escape accepted")
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.dex")
	os.WriteFile(outside, []byte("bad"), 0600)
	if err := os.Symlink(outside, filepath.Join(workspace, "uploads", "link.dex")); err == nil {
		if _, err = analyzer.Analyze(context.Background(), workspace, Request{Action: "inspect", Path: "uploads/link.dex"}); err == nil {
			t.Fatal("symlink escaped workspace")
		}
	}
	os.WriteFile(filepath.Join(workspace, "uploads", "bad.dex"), []byte("bad"), 0600)
	report, err := analyzer.Analyze(context.Background(), workspace, Request{Action: "dump", Path: "uploads/bad.dex", All: true})
	if err == nil || report.Status != "failed" || report.Error == "" {
		t.Fatal("bad DEX reported success")
	}
	if _, err = os.Stat(filepath.Join(workspace, report.ReportFile)); err != nil {
		t.Fatal("error report missing", err)
	}
}
func TestCanceledAnalysisRemovesPartialExportAndKeepsFailureReport(t *testing.T) {
	workspace, _ := sampleWorkspace(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	analyzer := Analyzer{Execute: func(_ context.Context, req embedded.Request) (embedded.Result, error) {
		os.WriteFile(req.Output, []byte("partial"), 0600)
		cancel()
		return embedded.Result{}, nil
	}}
	report, err := analyzer.Analyze(ctx, workspace, Request{Action: "dump", Path: "uploads/sample.apk", All: true})
	if !errors.Is(err, context.Canceled) || report.Status != "failed" {
		t.Fatal("cancellation lost", err)
	}
	output := filepath.Join(workspace, filepath.Dir(report.ReportFile), "sources.zip")
	if _, err = os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial export survived cancellation", err)
	}
}

func TestInlineJavaPreviewKeepsUTF8AndCompleteArtifact(t *testing.T) {
	workspace, _ := sampleWorkspace(t)
	source := strings.Repeat("中文反编译", 3000)
	analyzer := Analyzer{Execute: func(_ context.Context, req embedded.Request) (embedded.Result, error) {
		if err := os.WriteFile(req.Output, []byte(source), 0600); err != nil {
			return embedded.Result{}, err
		}
		return embedded.Result{Action: req.Action, Source: source, Output: req.Output}, nil
	}}
	report, err := analyzer.Analyze(context.Background(), workspace, Request{Action: "class", Path: "uploads/sample.apk", Class: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Result.SourceTruncated || len(report.Result.Source) > 16384 || !utf8.ValidString(report.Result.Source) {
		t.Fatal("inline preview lost its UTF-8 boundary or truncation flag")
	}
	body, err := os.ReadFile(filepath.Join(workspace, report.SourceFile))
	if err != nil || string(body) != source {
		t.Fatal("full source artifact was truncated", err)
	}
	body, err = os.ReadFile(filepath.Join(workspace, report.ReportFile))
	var persisted Report
	if err != nil || json.Unmarshal(body, &persisted) != nil || persisted.Result.Source != source {
		t.Fatal("persisted report lost full source", err)
	}
}
