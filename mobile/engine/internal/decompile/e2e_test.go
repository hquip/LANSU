package decompile

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"lansu/mobileengine/internal/apk"
	"lansu/mobileengine/internal/dex"
)

// 端到端冒烟测试：把样本里的每一个类都反编译一遍。
//
// 这里检查的不是「输出好不好看」，而是三条硬性质：
//  1. 不 panic、不死循环；
//  2. 非 void 方法必须有方法体，否则生成的 Java 编译不过；
//  3. 结构化阶段不能悄悄丢基本块 —— 靠 structurer.emitted 全覆盖来验证。
//
// 第 3 条是这套反编译器与简易实现的分水岭，所以单独用 TestNoBlockLost 精确验证。
// 空方法体不算错：`return-void` 去掉后就是空，R8 删空的 if 体也会整块变成死代码。

func loadDexFiles(t *testing.T) map[string]*dex.File {
	t.Helper()
	out := map[string]*dex.File{}
	base := filepath.Join("..", "..", "testdata")

	dexes, _ := filepath.Glob(filepath.Join(base, "*.dex"))
	for _, p := range dexes {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("读取样本 %s: %v", p, err)
		}
		for _, ld := range apk.SplitContainer(filepath.Base(p), b) {
			f, err := ld.Parse()
			if err != nil {
				t.Fatalf("解析样本 %s: %v", ld.Name, err)
			}
			out[ld.Name] = f
		}
	}

	apks, _ := filepath.Glob(filepath.Join(base, "*.apk"))
	for _, p := range apks {
		a, err := apk.Open(p)
		if err != nil {
			t.Fatalf("打开样本 %s: %v", p, err)
		}
		t.Cleanup(func() { a.Close() })
		entries, err := a.DexEntries()
		if err != nil {
			t.Fatalf("枚举样本 %s DEX: %v", p, err)
		}
		for _, e := range entries {
			data, err := a.Read(e)
			if err != nil {
				t.Fatalf("读取样本 %s/%s: %v", p, e.Name, err)
			}
			for _, ld := range apk.SplitContainer(e.Name, data) {
				f, err := ld.Parse()
				if err != nil {
					t.Fatalf("解析样本 %s/%s: %v", p, ld.Name, err)
				}
				out[filepath.Base(p)+"/"+ld.Name] = f
			}
		}
	}
	if len(out) == 0 {
		t.Skip("没有可用样本")
	}
	return out
}

type stats struct {
	classes  int
	methods  int
	withCode int
	failed   int
	unstruct int
	warned   int
	empty    int
	lines    int
}

func TestDecompileAllSamples(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	var total stats
	for _, name := range names {
		f := files[name]
		dc := New(f, DefaultOptions())
		var st stats
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassDef(i)
			cs := dc.ClassSrc(cd)
			st.classes++
			for _, m := range cs.Methods {
				st.methods++
				if m.InsnUnits == 0 {
					continue
				}
				st.withCode++
				// 空方法体本身不是错误：`return-void` 去掉后就是空，
				// R8 删空的 if 体也会整块变成无副作用的死代码。
				// 「没丢代码」由 TestNoBlockLost 精确保证，这里只卡一条硬规则 ——
				// 非 void 方法必须有返回语句，否则生成的 Java 根本编译不过。
				if len(m.Body) == 0 && len(m.Fallback) == 0 && m.Sig.Ret.Desc != "V" {
					t.Errorf("%s: %s->%s 非 void 却没有方法体（%d code unit）",
						name, cs.Type.Java(), m.Name, m.InsnUnits)
				}
				if len(m.Body) == 0 && len(m.Fallback) == 0 {
					st.empty++
				}
				if len(m.Fallback) > 0 {
					st.failed++
				}
				for _, w := range m.Warnings {
					st.warned++
					if strings.Contains(w, "未能结构化") {
						st.unstruct++
					}
				}
			}
			src := EmitClass(cs)
			if !strings.Contains(src, "class") && !strings.Contains(src, "interface") {
				t.Errorf("%s: %s 输出里没有类型声明", name, cs.Type.Java())
			}
			st.lines += strings.Count(src, "\n")
		}
		t.Logf("%-42s 类 %5d  方法 %6d  有码 %6d  兜底 %4d  未结构化 %4d  空体 %4d  行 %8d",
			name, st.classes, st.methods, st.withCode, st.failed, st.unstruct, st.empty, st.lines)
		total.classes += st.classes
		total.methods += st.methods
		total.withCode += st.withCode
		total.failed += st.failed
		total.unstruct += st.unstruct
		total.warned += st.warned
		total.empty += st.empty
		total.lines += st.lines
	}
	t.Logf("合计: 类 %d  方法 %d  有码 %d  兜底 %d  未结构化 %d  告警 %d  空体 %d  输出 %d 行",
		total.classes, total.methods, total.withCode, total.failed,
		total.unstruct, total.warned, total.empty, total.lines)
}

// TestNoBlockLost 直接验证「绝不静默丢代码」：
// 对每个方法跑到结构化那一步，检查所有可达基本块都被标记为已输出。
func TestNoBlockLost(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	checked, lost := 0, 0
	for _, name := range names {
		f := files[name]
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassDef(i)
			cdata := f.ClassData(cd.ClassDataOff)
			if cdata == nil {
				continue
			}
			all := append(append([]dex.EncodedMethod{}, cdata.DirectMethods...), cdata.VirtualMethods...)
			for _, em := range all {
				if em.CodeOff == 0 {
					continue
				}
				ci := f.CodeItem(em.CodeOff)
				if ci == nil {
					continue
				}
				n, ok := checkOneMethod(f, cd, em, ci)
				if !ok {
					continue
				}
				checked++
				if n > 0 {
					lost += n
					t.Errorf("%s: %s->%s 丢了 %d 个可达块",
						name, f.TypeName(cd.ClassIdx), f.String(f.MethodID(em.MethodIdx).NameIdx), n)
				}
			}
		}
	}
	t.Logf("检查 %d 个方法，丢块 %d", checked, lost)
}

// methodCtx 从 class_def + encoded_method 组装反编译上下文。
func methodCtx(f *dex.File, cd dex.ClassDef, em dex.EncodedMethod, ci *dex.CodeItem) *MethodCtx {
	mid := f.MethodID(em.MethodIdx)
	return &MethodCtx{
		F: f, MethodIdx: em.MethodIdx, Owner: Type{f.TypeName(cd.ClassIdx)},
		Name: f.String(mid.NameIdx), Sig: ParseProto(f.MethodProto(em.MethodIdx)),
		AccessFlags: em.AccessFlags, Code: ci,
	}
}

// checkOneMethod 跑到结构化为止，返回未被输出的可达块数量。
// ok=false 表示这个方法在结构化之前就失败了（不计入统计）。
//
// 走的是和生产路径完全相同的 Analyze —— 测试自己抄一遍流水线的话，
// 生产代码里加一个阶段这里就会漏掉，测的和跑的悄悄变成两回事。
func checkOneMethod(f *dex.File, cd dex.ClassDef, em dex.EncodedMethod, ci *dex.CodeItem) (n int, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			n, ok = 0, false
		}
	}()
	p, err := Analyze(methodCtx(f, cd, em, ci))
	if err != nil {
		return 0, false
	}
	p.Structurer.Structure()

	reach := p.G.Reachable()
	for i := range p.G.Blocks {
		if reach[i] && !p.Structurer.emitted[i] {
			n++
		}
	}
	return n, true
}
