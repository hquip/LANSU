package axml

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 用 testdata 下的真实 APK 验证解析。
//
// 不写死期望文本：manifest 的内容跟着样本走，硬编码一份出来只是把
// 当前实现的输出抄一遍，实现错了测试跟着一起错。这里检查的是几条
// 不依赖具体样本的性质。

func manifests(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	base := filepath.Join("..", "..", "testdata")
	apks, _ := filepath.Glob(filepath.Join(base, "*.apk"))
	for _, p := range apks {
		data, err := readZipEntry(p, "AndroidManifest.xml")
		if err != nil {
			continue
		}
		out[filepath.Base(p)] = data
	}
	if len(out) == 0 {
		t.Skip("没有可用样本")
	}
	return out
}

// readZipEntry 用标准库 zip 读一个条目。
//
// 这里故意不复用 internal/apk：那样一来 axml 的测试就会被 apk 包的 bug 干扰，
// 而这两个包本该各自独立可测。
func readZipEntry(path, name string) ([]byte, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(rc)
	}
	return nil, os.ErrNotExist
}

func TestParseRealManifests(t *testing.T) {
	for name, data := range manifests(t) {
		if !IsBinaryXML(data) {
			t.Errorf("%s: 不认为 AndroidManifest.xml 是二进制 XML", name)
			continue
		}
		d, err := Parse(data)
		if err != nil {
			t.Errorf("%s: 解析失败: %v", name, err)
			continue
		}
		if d.Truncated {
			t.Errorf("%s: 正常样本不该报截断", name)
		}
		if d.Root == nil || d.Root.Name != "manifest" {
			t.Errorf("%s: 根元素应为 manifest，实际 %q", name, rootName(d))
			continue
		}
		// package 是 manifest 的必填属性，没有它整份文件就没意义
		if pkg := d.Root.Attr("package"); pkg == "" {
			t.Errorf("%s: 根元素上没有 package 属性", name)
		}
		// android 命名空间必然出现在 manifest 上
		const androidNS = "http://schemas.android.com/apk/res/android"
		if p := d.NSPrefix[androidNS]; p != "android" {
			t.Errorf("%s: android 命名空间前缀是 %q，期望 android", name, p)
		}
		xml := d.XML()
		if !strings.HasPrefix(xml, `<?xml version="1.0" encoding="utf-8"?>`) {
			t.Errorf("%s: 输出缺少 XML 声明", name)
		}
		if !strings.Contains(xml, "xmlns:android=") {
			t.Errorf("%s: 输出里没有 xmlns:android 声明", name)
		}
		t.Logf("%-24s package=%s  元素 %d 个  输出 %d 行",
			name, d.Root.Attr("package"), countElems(d.Root), strings.Count(xml, "\n"))
	}
}

// TestNoUnresolvedAttrNames 检查属性名都还原出来了。
//
// 名字还原不了时会退化成 attr_0x01010003 这种占位符。正常编译出来的 APK
// 不该出现这种东西 —— 出现了说明字符串池或 resource map 读错了。
func TestNoUnresolvedAttrNames(t *testing.T) {
	for name, data := range manifests(t) {
		d, err := Parse(data)
		if err != nil {
			continue
		}
		bad := 0
		var walk func(*Element)
		walk = func(e *Element) {
			for _, a := range e.Attrs {
				if strings.HasPrefix(a.Name, "attr_") {
					if bad < 5 {
						t.Errorf("%s: <%s> 上有未还原的属性名 %s", name, e.Name, a.Name)
					}
					bad++
				}
			}
			for _, c := range e.Children {
				walk(c)
			}
		}
		walk(d.Root)
	}
}

// TestFuzzTruncated 把真实 manifest 逐段截断后喂进去，要求不 panic。
//
// 输入是不可信的：加固壳会故意构造畸形 AXML。这里不检查输出对不对
// （截断的数据本来就没有正确输出），只要求解析器在任何前缀上都能活着返回。
func TestFuzzTruncated(t *testing.T) {
	for name, data := range manifests(t) {
		for n := 0; n < len(data); n += 7 {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s: 截断到 %d 字节时 panic: %v", name, n, r)
					}
				}()
				if d, err := Parse(data[:n]); err == nil && d.Root != nil {
					_ = d.XML()
				}
			}()
		}
	}
}

// TestFuzzBitflip 翻转单个字节，要求不 panic、不死循环。
func TestFuzzBitflip(t *testing.T) {
	for name, data := range manifests(t) {
		buf := make([]byte, len(data))
		// 只扰动前 4KB：chunk 头、字符串池头、偏移数组都在这一段，
		// 后面大多是字符串内容，翻转了也只是文本变乱码，触发不了结构性问题。
		limit := min(len(data), 4096)
		for i := 0; i < limit; i += 3 {
			copy(buf, data)
			buf[i] ^= 0xFF
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s: 翻转第 %d 字节后 panic: %v", name, i, r)
					}
				}()
				if d, err := Parse(buf); err == nil && d.Root != nil {
					_ = d.XML()
				}
			}()
		}
	}
}

func rootName(d *Doc) string {
	if d.Root == nil {
		return "<nil>"
	}
	return d.Root.Name
}

func countElems(e *Element) int {
	n := 1
	for _, c := range e.Children {
		n += countElems(c)
	}
	return n
}
