package apk

import (
	"path/filepath"
	"testing"

	"lansu/mobileengine/internal/dex"
)

func openTest(t *testing.T, name string) *Archive {
	t.Helper()
	a, err := Open(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Skipf("样本缺失: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

func TestDexEntriesRealAPK(t *testing.T) {
	for _, name := range []string{"TestActivity.apk", "a2dp.Vol_137.apk"} {
		a := openTest(t, name)
		entries, err := a.DexEntries()
		if err != nil {
			t.Fatalf("%s: DexEntries: %v", name, err)
		}
		if len(entries) == 0 {
			t.Fatalf("%s: 没找到 dex 条目", name)
		}
		for _, e := range entries {
			data, err := a.Read(e)
			if err != nil {
				t.Fatalf("%s: 解压 %s 失败: %v", name, e.Name, err)
			}
			if e.UncompSize != 0 && uint64(len(data)) != e.UncompSize {
				t.Errorf("%s: %s 解压长度 %d != 声明 %d", name, e.Name, len(data), e.UncompSize)
			}
			for _, ld := range SplitContainer(e.Name, data) {
				f, err := ld.Parse()
				if err != nil {
					t.Fatalf("%s: 解析 %s 失败: %v", name, ld.Name, err)
				}
				t.Logf("%-20s %-14s classes=%4d methods=%5d strings=%5d",
					name, ld.Name, f.NumClassDefs(), f.NumMethods(), f.NumStrings())
			}
		}
	}
}

// 真实 APK 里一定有 try/catch，用来补齐 dex 层没覆盖到的路径。
func TestRealAPKHasTries(t *testing.T) {
	a := openTest(t, "a2dp.Vol_137.apk")
	entries, err := a.DexEntries()
	if err != nil {
		t.Fatal(err)
	}
	tries, handlers, catchAll := 0, 0, 0
	for _, e := range entries {
		data, err := a.Read(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, ld := range SplitContainer(e.Name, data) {
			f, err := ld.Parse()
			if err != nil {
				t.Fatal(err)
			}
			for i := uint32(0); i < f.NumClassDefs(); i++ {
				cd := f.ClassData(f.ClassDef(i).ClassDataOff)
				for _, m := range cd.AllMethods() {
					if m.CodeOff == 0 {
						continue
					}
					ci := f.CodeItem(m.CodeOff)
					if ci == nil {
						continue
					}
					tries += len(ci.Tries)
					handlers += len(ci.Handlers)
					for _, tr := range ci.Tries {
						h := ci.HandlerAt(tr.HandlerOff)
						if h == nil {
							t.Fatalf("try handler_off=%d 无对应 handler (方法 %s)",
								tr.HandlerOff, f.MethodFullName(m.MethodIdx))
						}
						if h.HasCatchAll {
							catchAll++
						}
						if uint64(tr.StartAddr)+uint64(tr.InsnCount) > uint64(ci.InsnsSize) {
							t.Fatalf("try 范围越界")
						}
						// 所有 catch 目标必须落在指令流内
						for _, p := range h.Pairs {
							if p.Addr >= ci.InsnsSize {
								t.Fatalf("catch 目标 %d 越界 (insns=%d)", p.Addr, ci.InsnsSize)
							}
						}
					}
				}
			}
		}
	}
	if tries == 0 {
		t.Fatal("真实 APK 里应该有 try 块")
	}
	t.Logf("try=%d handler组=%d 含catch-all=%d", tries, handlers, catchAll)
}

func TestDefinesClassAcrossAPK(t *testing.T) {
	a := openTest(t, "a2dp.Vol_137.apk")
	entries, err := a.DexEntries()
	if err != nil {
		t.Fatal(err)
	}
	var f *dex.File
	for _, e := range entries {
		data, _ := a.Read(e)
		for _, ld := range SplitContainer(e.Name, data) {
			f, _ = ld.Parse()
			break
		}
		break
	}
	if f == nil {
		t.Fatal("没有可用 dex")
	}
	// 该 DEX 定义的每个类都必须被 DefinesClass 命中
	n := f.NumClassDefs()
	if n > 200 {
		n = 200
	}
	for i := uint32(0); i < n; i++ {
		desc := f.TypeName(f.ClassDef(i).ClassIdx)
		if !f.DefinesClass(desc) {
			t.Errorf("DefinesClass(%s) 应为 true", desc)
		}
	}
	if f.DefinesClass("Lzz/never/Exists;") {
		t.Error("不存在的类不应命中")
	}
}
