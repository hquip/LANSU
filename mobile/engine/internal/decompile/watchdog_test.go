package decompile

import (
	"sort"
	"testing"
	"time"

	"lansu/mobileengine/internal/dex"
)

// TestWatchdog 逐方法反编译并给每个方法套一个超时看门狗，
// 用来定位死循环 / 不收敛：超时的方法会被精确报出「文件+类+方法」。
// 卡死的 goroutine 会被泄漏（Go 无法强杀），但足够定位问题。
func TestWatchdog(t *testing.T) {
	if testing.Short() {
		t.Skip("watchdog 较慢")
	}
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	const perMethod = 3 * time.Second
	slow := 0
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
				done := make(chan struct{})
				go func(em dex.EncodedMethod, ci *dex.CodeItem) {
					defer func() { recover(); close(done) }()
					runPipelineOnly(f, cd, em, ci)
				}(em, ci)
				select {
				case <-done:
				case <-time.After(perMethod):
					slow++
					mid := f.MethodID(em.MethodIdx)
					t.Errorf("超时: %s  %s->%s  (%d code unit)",
						name, f.TypeName(cd.ClassIdx),
						f.String(mid.NameIdx), ci.InsnsSize)
					if slow >= 8 {
						t.Fatalf("超时方法过多，先停下定位")
					}
				}
			}
		}
	}
	t.Logf("超时方法数: %d", slow)
}

// runPipelineOnly 跑到结构化+清理，不做输出，用于计时。
func runPipelineOnly(f *dex.File, cd dex.ClassDef, em dex.EncodedMethod, ci *dex.CodeItem) {
	m := methodCtx(f, cd, em, ci)
	p, err := Analyze(m)
	if err != nil {
		return
	}
	body := p.Structurer.Structure()
	Cleanup(&body)
	PropagateTypes(&body, m.Sig.Ret)
}
