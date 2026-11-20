package findrefs

import (
	"os"
	"path/filepath"
	"testing"

	"lansu/mobileengine/internal/apk"
	"lansu/mobileengine/internal/dex"
)

func loadDex(t *testing.T, name string) *dex.File {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("样本缺失: %v", err)
	}
	f, err := dex.Parse(b, name)
	if err != nil {
		t.Fatalf("解析 %s: %v", name, err)
	}
	return f
}

func samples(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "*.dex"))
	out := make([]string, 0, len(m))
	for _, p := range m {
		out = append(out, filepath.Base(p))
	}
	if len(out) == 0 {
		t.Skip("没有 dex 样本")
	}
	return out
}

// ---------- 真值：用已验证过的解码器逐方法遍历 ----------
//
// 指令解码器已经与 androguard 做过 156445 行零差异的对拍，
// 所以「顺序解码每个方法的指令流」就是可信真值。
// findrefs 走的是完全不同的路径（全局字节扫描 + 桶归属 + 边界验证），
// 两者结果必须逐字节一致。

type refSet map[uint32]map[uint32]bool // methodIdx -> refIdx 集合

func groundTruth(f *dex.File, want dex.IndexType) refSet {
	out := make(refSet)
	for i := uint32(0); i < f.NumClassDefs(); i++ {
		cd := f.ClassData(f.ClassDef(i).ClassDataOff)
		for _, m := range cd.AllMethods() {
			if m.CodeOff == 0 {
				continue
			}
			ci := f.CodeItem(m.CodeOff)
			if ci == nil || ci.InsnsSize == 0 {
				continue
			}
			dex.WalkInsns(ci.Insns, func(in dex.Insn) bool {
				idx, kind := in.RefIdx()
				if kind != want {
					return true
				}
				s := out[m.MethodIdx]
				if s == nil {
					s = make(map[uint32]bool)
					out[m.MethodIdx] = s
				}
				s[idx] = true
				return true
			})
		}
	}
	return out
}

func allRefs(gt refSet) map[uint32]bool {
	out := make(map[uint32]bool)
	for _, s := range gt {
		for r := range s {
			out[r] = true
		}
	}
	return out
}

var kindOf = map[Kind]dex.IndexType{
	KindString: dex.IndexStringRef,
	KindType:   dex.IndexTypeRef,
	KindField:  dex.IndexFieldRef,
	KindMethod: dex.IndexMethodRef,
}

// TestScanMatchesLinearDecode 是核心对拍：全局字节扫描的结果必须
// 与逐方法顺序解码完全一致（不多不少）。
func TestScanMatchesLinearDecode(t *testing.T) {
	for _, name := range samples(t) {
		f := loadDex(t, name)
		s := New(f)
		im := s.insnMap()
		if im.buckets == nil {
			t.Logf("%-24s 无代码，跳过", name)
			continue
		}
		for _, kind := range []Kind{KindString, KindType, KindField, KindMethod} {
			gt := groundTruth(f, kindOf[kind])
			// invoke-polymorphic 也归到 method 引用，真值需要补上
			if kind == KindMethod {
				for m, set := range groundTruth(f, dex.IndexMethodAndProtoRef) {
					if gt[m] == nil {
						gt[m] = make(map[uint32]bool)
					}
					for r := range set {
						gt[m][r] = true
					}
				}
			}
			idxs := allRefs(gt)
			if len(idxs) == 0 {
				continue
			}
			gotSets := s.scanGrouped(kind, idxs)

			if len(gotSets) != len(gt) {
				t.Errorf("%s/%s 方法数不符: got=%d want=%d", name, kind, len(gotSets), len(gt))
			}
			miss, extra, diff := 0, 0, 0
			for m, wantSet := range gt {
				gotSet, ok := gotSets[m]
				if !ok {
					if miss < 5 {
						t.Errorf("%s/%s 漏掉方法 %d (%s) 的 %d 个引用",
							name, kind, m, f.MethodFullName(m), len(wantSet))
					}
					miss++
					continue
				}
				if len(gotSet) != len(wantSet) {
					if diff < 5 {
						t.Errorf("%s/%s 方法 %s 引用集合大小不符 got=%d want=%d",
							name, kind, f.MethodFullName(m), len(gotSet), len(wantSet))
					}
					diff++
					continue
				}
				for r := range wantSet {
					if !gotSet[r] {
						if diff < 5 {
							t.Errorf("%s/%s 方法 %s 缺引用 idx=%d",
								name, kind, f.MethodFullName(m), r)
						}
						diff++
						break
					}
				}
			}
			for m := range gotSets {
				if _, ok := gt[m]; !ok {
					if extra < 5 {
						t.Errorf("%s/%s 多出方法 %d (%s)", name, kind, m, f.MethodFullName(m))
					}
					extra++
				}
			}
			t.Logf("%-24s %-6s 方法=%-5d 引用=%-5d 漏=%d 多=%d 差=%d",
				name, kind, len(gt), len(idxs), miss, extra, diff)
		}
	}
}

// TestVerifyBoundaryRejectsMidInsn 确认边界验证真的会拒绝落在操作数中间的偏移。
func TestVerifyBoundaryRejectsMidInsn(t *testing.T) {
	f := loadDex(t, pickBiggest(t))
	im := BuildInsnMap(f)
	if im.buckets == nil {
		t.Skip("无代码")
	}
	checked, rejected := 0, 0
	for i := uint32(0); i < f.NumClassDefs() && checked < 20000; i++ {
		cd := f.ClassData(f.ClassDef(i).ClassDataOff)
		for _, m := range cd.AllMethods() {
			if m.CodeOff == 0 {
				continue
			}
			ci := f.CodeItem(m.CodeOff)
			if ci == nil || ci.InsnsSize == 0 {
				continue
			}
			// 记录所有真实边界
			bounds := make(map[uint32]bool)
			for a := uint32(0); a < ci.InsnsSize; {
				st := dex.InsnSizeAt(ci.Insns, a)
				if st <= 0 {
					break
				}
				if !dex.IsPayloadAt(ci.Insns, a) {
					bounds[a] = true
				}
				a += uint32(st)
			}
			im.ResetCursors()
			for a := uint32(0); a < ci.InsnsSize; a++ {
				off := ci.InsnsOff + a*2
				want := bounds[a]
				got := im.VerifyBoundary(m.MethodIdx, off)
				if got != want {
					t.Fatalf("方法 %s addr=%d: VerifyBoundary=%v want=%v",
						f.MethodFullName(m.MethodIdx), a, got, want)
				}
				if !want {
					rejected++
				}
				checked++
			}
		}
	}
	t.Logf("验证偏移=%d 其中非边界被正确拒绝=%d", checked, rejected)
}

// TestLookupCoversEveryMethod 确认每个方法的起始偏移都能被 Lookup 命中。
func TestLookupCoversEveryMethod(t *testing.T) {
	for _, name := range samples(t) {
		f := loadDex(t, name)
		im := BuildInsnMap(f)
		if im.buckets == nil {
			continue
		}
		total, shared := 0, 0
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassData(f.ClassDef(i).ClassDataOff)
			for _, m := range cd.AllMethods() {
				if m.CodeOff == 0 {
					continue
				}
				ci := f.CodeItem(m.CodeOff)
				if ci == nil || ci.InsnsSize == 0 {
					continue
				}
				total++
				got := im.Lookup(ci.InsnsOff)
				found := false
				for _, g := range got {
					if g == m.MethodIdx {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s: 方法 %s 起点 %#x 未命中 (返回 %v)",
						name, f.MethodFullName(m.MethodIdx), ci.InsnsOff, got)
				}
				if len(got) > 1 {
					shared++
				}
			}
		}
		t.Logf("%-24s 方法=%-5d 共享指令体=%-4d 桶=%-7d 主表=%dKB",
			name, total, shared, len(im.buckets), im.MemBytes()/1024)
	}
}

// TestStringLocatorPrecise 检查字符串定位不依赖「下一条 idx 减一」的假设。
func TestStringLocatorPrecise(t *testing.T) {
	for _, name := range samples(t) {
		f := loadDex(t, name)
		s := New(f)
		n := f.NumStrings()
		if n == 0 {
			continue
		}
		tested := 0
		for i := uint32(0); i < n && tested < 300; i += n/300 + 1 {
			str := f.String(i)
			if len(str) < 6 || len(str) > 80 {
				continue
			}
			got := s.locateStrings(str)
			if !got[i] {
				t.Fatalf("%s: locateStrings(%q) 未包含自身 idx=%d (返回 %d 个)",
					name, str, i, len(got))
			}
			// 返回的每个 idx 都必须真的包含该子串
			for j := range got {
				if !contains(f.String(j), str) {
					t.Fatalf("%s: idx=%d 内容 %q 不含 %q", name, j, f.String(j), str)
				}
			}
			tested++
		}
		t.Logf("%-24s 抽查字符串 %d 条全部精确", name, tested)
	}
}

// TestScanMatchesLinearDecodeAPK 在真实 APK 上重跑同一组对拍。
// 真机 APK 经过 R8/ProGuard，指令密度、payload、共享指令体都比测试用 DEX 复杂。
func TestScanMatchesLinearDecodeAPK(t *testing.T) {
	for _, apkName := range []string{"TestActivity.apk", "a2dp.Vol_137.apk"} {
		a, err := apk.Open(filepath.Join("..", "..", "testdata", apkName))
		if err != nil {
			t.Skipf("样本缺失: %v", err)
		}
		entries, err := a.DexEntries()
		if err != nil {
			a.Close()
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := a.Read(e)
			if err != nil {
				t.Fatal(err)
			}
			for _, ld := range apk.SplitContainer(e.Name, data) {
				f, err := ld.Parse()
				if err != nil {
					t.Fatal(err)
				}
				s := New(f)
				if s.insnMap().buckets == nil {
					continue
				}
				for _, kind := range []Kind{KindString, KindType, KindField, KindMethod} {
					gt := groundTruth(f, kindOf[kind])
					if kind == KindMethod {
						for m, set := range groundTruth(f, dex.IndexMethodAndProtoRef) {
							if gt[m] == nil {
								gt[m] = make(map[uint32]bool)
							}
							for r := range set {
								gt[m][r] = true
							}
						}
					}
					idxs := allRefs(gt)
					if len(idxs) == 0 {
						continue
					}
					got := s.scanGrouped(kind, idxs)
					bad := 0
					for m, wantSet := range gt {
						gotSet := got[m]
						if len(gotSet) != len(wantSet) {
							bad++
							if bad <= 3 {
								t.Errorf("%s/%s/%s 方法 %s: got=%d want=%d",
									apkName, ld.Name, kind, f.MethodFullName(m), len(gotSet), len(wantSet))
							}
							continue
						}
						for r := range wantSet {
							if !gotSet[r] {
								bad++
								if bad <= 3 {
									t.Errorf("%s/%s/%s 方法 %s 缺 idx=%d",
										apkName, ld.Name, kind, f.MethodFullName(m), r)
								}
								break
							}
						}
					}
					for m := range got {
						if gt[m] == nil {
							bad++
							if bad <= 3 {
								t.Errorf("%s/%s/%s 多出方法 %s", apkName, ld.Name, kind, f.MethodFullName(m))
							}
						}
					}
					t.Logf("%-18s %-12s %-6s 方法=%-6d 引用=%-6d 不符=%d",
						apkName, ld.Name, kind, len(gt), len(idxs), bad)
				}
			}
		}
		a.Close()
	}
}

func contains(hay, needle string) bool {
	return len(needle) == 0 || len(hay) >= len(needle) && indexOf(hay, needle) >= 0
}

func indexOf(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func pickBiggest(t *testing.T) string {
	t.Helper()
	names := samples(t)
	best, bestSz := names[0], int64(0)
	for _, n := range names {
		fi, err := os.Stat(filepath.Join("..", "..", "testdata", n))
		if err == nil && fi.Size() > bestSz {
			best, bestSz = n, fi.Size()
		}
	}
	return best
}

func BenchmarkScanStrings(b *testing.B) {
	p := filepath.Join("..", "..", "testdata")
	m, _ := filepath.Glob(filepath.Join(p, "*.dex"))
	if len(m) == 0 {
		b.Skip("没有样本")
	}
	var biggest string
	var sz int64
	for _, f := range m {
		fi, _ := os.Stat(f)
		if fi != nil && fi.Size() > sz {
			biggest, sz = f, fi.Size()
		}
	}
	buf, _ := os.ReadFile(biggest)
	f, err := dex.Parse(buf, filepath.Base(biggest))
	if err != nil {
		b.Fatal(err)
	}
	s := New(f)
	s.insnMap()
	idxs := allRefs(groundTruth(f, dex.IndexStringRef))
	b.SetBytes(sz)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.scanAndResolve(KindString, idxs)
	}
}

func BenchmarkBuildInsnMap(b *testing.B) {
	m, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "*.dex"))
	if len(m) == 0 {
		b.Skip("没有样本")
	}
	var biggest string
	var sz int64
	for _, f := range m {
		fi, _ := os.Stat(f)
		if fi != nil && fi.Size() > sz {
			biggest, sz = f, fi.Size()
		}
	}
	buf, _ := os.ReadFile(biggest)
	f, _ := dex.Parse(buf, filepath.Base(biggest))
	b.SetBytes(sz)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		BuildInsnMap(f)
	}
}
