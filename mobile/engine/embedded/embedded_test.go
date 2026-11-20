package embedded

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKMetadataSourceAndDump(t *testing.T) {
	file := filepath.Join("..", "testdata", "a2dp.Vol_137.apk")
	result, err := Execute(context.Background(), Request{Action: "inspect", Path: file, Limit: 5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Package != "a2dp.Vol" || result.Total < 100 || len(result.Classes) != 5 || len(result.Permissions) == 0 {
		t.Fatalf("bad metadata: %+v", result)
	}
	source, err := Execute(context.Background(), Request{Action: "class", Path: file, Class: "a2dp.Vol.BuildConfig"}, nil)
	if err != nil || !strings.Contains(source.Source, "class BuildConfig") {
		t.Fatal(source.Source, err)
	}
	out := filepath.Join(t.TempDir(), "sources.zip")
	dump, err := Execute(context.Background(), Request{Action: "dump", Path: file, Query: "a2dp.Vol.BuildConfig", Output: out}, nil)
	if err != nil || dump.Written < 1 {
		t.Fatal(dump, err)
	}
	ar, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()
	if len(ar.File) != dump.Written {
		t.Fatal("wrong archive count")
	}
}

func TestDEXPagingReferencesAndInvalidInput(t *testing.T) {
	file := filepath.Join("..", "testdata", "AnalysisTest.dex")
	result, err := Execute(context.Background(), Request{Action: "inspect", Path: file}, nil)
	if err != nil || result.IsAPK || result.Total == 0 {
		t.Fatal(result, err)
	}
	page, err := Execute(context.Background(), Request{Action: "list", Path: file, Offset: result.Total + 1}, nil)
	if err != nil || len(page.Classes) != 0 {
		t.Fatal(page, err)
	}
	if _, err = Execute(context.Background(), Request{Action: "refs", Path: file, Kind: "method", Query: "<init>"}, nil); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.dex")
	os.WriteFile(bad, []byte("bad"), 0600)
	if _, err = Execute(context.Background(), Request{Action: "inspect", Path: bad}, nil); err == nil {
		t.Fatal("invalid DEX accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Execute(ctx, Request{Action: "inspect", Path: file}, nil); err == nil {
		t.Fatal("cancellation ignored")
	}
}
