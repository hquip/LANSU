package decompile

import (
	"os"
	"sort"
	"testing"
	"time"

	"lansu/mobileengine/internal/dex"
)

// TestPinpoint 给单个方法的每一步分析阶段单独套超时，定位死循环卡在哪一步。
//
// TestWatchdog 能告诉你「哪个方法卡住了」，这个测试接着回答「卡在哪个阶段」。
// 拿到 watchdog 报出的方法名之后这样跑：
//
//	PINPOINT_FILE=Annotation_classes.dex \
//	PINPOINT_CLASS=Landroid/arch/lifecycle/ClassesInfoCache; \
//	PINPOINT_METHOD=getDeclaredMethods \
//	go test ./internal/decompile -run TestPinpoint -v
//
// 阶段列表来自 analyze 本身，不在这里重抄 —— 抄一份的话，生产流水线加了新阶段
// 而这里没加，它就会一本正经地报「卡在 X」，而真正卡住的是它根本不知道的那步。
func TestPinpoint(t *testing.T) {
	file := os.Getenv("PINPOINT_FILE")
	class := os.Getenv("PINPOINT_CLASS")
	method := os.Getenv("PINPOINT_METHOD")
	if file == "" || class == "" || method == "" {
		t.Skip("设置 PINPOINT_FILE / PINPOINT_CLASS / PINPOINT_METHOD 才会运行")
	}

	files := loadDexFiles(t)
	f := files[file]
	if f == nil {
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Fatalf("没有 %s，可选: %v", file, names)
	}
	cd, ok := f.FindClassDef(class)
	if !ok {
		t.Fatalf("%s 里找不到类 %s", file, class)
	}
	cdata := f.ClassData(cd.ClassDataOff)
	if cdata == nil {
		t.Fatalf("%s 没有 class_data", class)
	}
	var em dex.EncodedMethod
	var ci *dex.CodeItem
	all := append(append([]dex.EncodedMethod{}, cdata.DirectMethods...), cdata.VirtualMethods...)
	for _, e := range all {
		if f.String(f.MethodID(e.MethodIdx).NameIdx) == method && e.CodeOff != 0 {
			em, ci = e, f.CodeItem(e.CodeOff)
		}
	}
	if ci == nil {
		t.Fatalf("%s 里找不到带代码的方法 %s", class, method)
	}
	m := methodCtx(f, cd, em, ci)
	t.Logf("目标: %s->%s  %d code unit", class, method, ci.InsnsSize)

	const perStage = 2 * time.Second
	timed := func(name string, run func()) {
		done := make(chan struct{})
		t0 := time.Now()
		// 卡死的 goroutine 杀不掉，只能泄漏它 —— 反正马上就 Fatal 了。
		go func() { defer func() { recover(); close(done) }(); run() }()
		select {
		case <-done:
			t.Logf("阶段 %-18s %v", name, time.Since(t0).Round(time.Microsecond))
		case <-time.After(perStage):
			t.Fatalf("阶段 %s 超过 %v 没跑完", name, perStage)
		}
	}

	p, err := analyze(m, timed)
	if err != nil {
		t.Fatal(err)
	}
	var body Block
	timed("Structure", func() { body = p.Structurer.Structure() })
	timed("Cleanup", func() { Cleanup(&body) })
	timed("PropagateTypes", func() { PropagateTypes(&body, m.Sig.Ret) })
}
