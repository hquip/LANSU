package axml

import (
	"os"
	"testing"
)

// TestDumpManifest 是调试用的：打印某个 APK 还原出来的 AndroidManifest.xml。
//
//	MANIFEST_APK=/abs/path/app.apk go test ./internal/axml -run TestDumpManifest -v
//
// 路径要给绝对路径 —— go test 的工作目录是包目录，不是仓库根。
func TestDumpManifest(t *testing.T) {
	path := os.Getenv("MANIFEST_APK")
	if path == "" {
		t.Skip("设置 MANIFEST_APK=<apk 绝对路径> 来查看还原结果")
	}
	data, err := readZipEntry(path, "AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + d.XML())
}
