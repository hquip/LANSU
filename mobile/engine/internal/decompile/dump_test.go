package decompile

import (
	"os"
	"sort"
	"testing"
)

// TestDumpSample 把单个类的反编译结果打出来，用于肉眼核对输出质量。
//
//	DUMP_FILE=a2dp.Vol_137.apk/classes.dex \
//	DUMP_CLASS=La2dp/Vol/BuildConfig; \
//	go test ./internal/decompile -run TestDumpSample -v
func TestDumpSample(t *testing.T) {
	name, target := os.Getenv("DUMP_FILE"), os.Getenv("DUMP_CLASS")
	if name == "" || target == "" {
		t.Skip("设置 DUMP_FILE / DUMP_CLASS 才会输出")
	}
	files := loadDexFiles(t)
	f := files[name]
	if f == nil {
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Fatalf("没有 %s，可选: %v", name, names)
	}
	src, err := New(f, DefaultOptions()).DecompileClassDesc(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("\n%s", src)
}
