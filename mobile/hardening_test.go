package mobile

import (
	"archive/zip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuotaRejectsOversizedDecodedEntry(t *testing.T) {
	file := filepath.Join(t.TempDir(), "large.apk")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(f)
	entry, err := writer.CreateRaw(&zip.FileHeader{Name: "classes.dex", Method: zip.Deflate, CompressedSize64: 1, UncompressedSize64: (256 << 20) + 1})
	if err != nil {
		t.Fatal(err)
	}
	entry.Write([]byte{0})
	writer.Close()
	f.Close()
	if err = validateInput(file); err == nil {
		t.Fatal("decoded entry quota not enforced")
	}
}
func TestQueueTimeoutDoesNotCopyInput(t *testing.T) {
	analysisSlots <- struct{}{}
	analysisSlots <- struct{}{}
	defer func() { <-analysisSlots; <-analysisSlots }()
	root, _ := sampleWorkspace(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, err := (&Analyzer{}).Analyze(ctx, root, Request{Action: "inspect", Path: "uploads/sample.apk"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "analysis")); !os.IsNotExist(err) {
		t.Fatal("queued analysis copied input")
	}
}
func TestReportRetainsParametersAndArtifactHashes(t *testing.T) {
	root, _ := sampleWorkspace(t)
	request := Request{Action: "class", Path: "uploads/sample.apk", Class: "a2dp.Vol.BuildConfig"}
	report, err := (&Analyzer{}).Analyze(context.Background(), root, request)
	if err != nil {
		t.Fatal(err)
	}
	if report.Request.Class != request.Class || report.EngineVersion == "" || len(report.Artifacts) != 1 || len(report.Artifacts[0].SHA256) != 64 {
		t.Fatal("reproduction fields missing")
	}
	history, err := History(root)
	if err != nil || len(history) != 1 || history[0].InputSHA256 != report.InputSHA256 {
		t.Fatal("history not persisted", err)
	}
}
