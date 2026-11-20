package scan

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func testAPK(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "a2dp.Vol_137.apk")
	if _, err := Open(p); err != nil {
		t.Skipf("缺少样本: %v", err)
	}
	return p
}

// multiDexAPK 现造一个多 DEX 的 APK。
//
// 手头的样本 APK 都只有一个 classes.dex，拿它测「有序并行」等于什么都没测：
// 一个条目怎么排都是对的。这里把同一个小 DEX 复制成 classes.dex ..
// classes12.dex，才真正跑到多 worker 乱序完成、按序回收的那条路径上。
//
// 一半 STORED 一半 DEFLATE：两种条目的解压路径不同（STORED 是对 mmap 的零拷贝
// 切片），顺带一起覆盖掉。
func multiDexAPK(t *testing.T, n int) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "testdata", "Test.dex"))
	if err != nil {
		t.Skipf("缺少样本: %v", err)
	}
	p := filepath.Join(t.TempDir(), "multi.apk")
	fp, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(fp)
	for i := 0; i < n; i++ {
		name := "classes.dex"
		if i > 0 {
			name = fmt.Sprintf("classes%d.dex", i+1)
		}
		method := zip.Deflate
		if i%2 == 0 {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(src); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fp.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func open(t *testing.T, p string) *Workspace {
	t.Helper()
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

// TestForEachOrdered 守住有序并行这条性质。
//
// worker 是乱序完成的，但结果必须按输入顺序交给 emit —— 否则 findrefs 每跑一次
// 输出行序都不一样，没法 diff、没法进快照测试。这是相对原版（ProcessPoolExecutor
// 按完成顺序回收）明确加强的一点，所以要有测试盯着。
func TestForEachOrdered(t *testing.T) {
	w := open(t, multiDexAPK(t, 12))
	if w.NumEntries() != 12 {
		t.Fatalf("应当有 12 个 DEX 条目，实际 %d —— 有序性没测到", w.NumEntries())
	}
	for _, workers := range []int{1, 2, 8, 64} {
		var order []string
		err := w.ForEach(context.Background(), workers,
			func(u Unit) ([]string, error) { return []string{u.Name}, nil },
			func(r Result) bool {
				order = append(order, r.Name)
				return true
			})
		if err != nil {
			t.Fatalf("workers=%d: %v", workers, err)
		}
		if len(order) == 0 {
			t.Fatalf("workers=%d: 没有任何结果", workers)
		}
		if workers == 1 {
			continue
		}
		var base []string
		w.ForEach(context.Background(), 1,
			func(u Unit) ([]string, error) { return []string{u.Name}, nil },
			func(r Result) bool { base = append(base, r.Name); return true })
		if len(order) != len(base) {
			t.Fatalf("workers=%d: 结果数 %d != 串行的 %d", workers, len(order), len(base))
		}
		for i := range order {
			if order[i] != base[i] {
				t.Fatalf("workers=%d: 第 %d 个结果是 %s，串行时是 %s",
					workers, i, order[i], base[i])
			}
		}
	}
}

// TestForEachEarlyStop 验证 emit 返回 false 能立刻收工，且不会卡住或泄漏。
//
// 用多 DEX 样本才有意义：取消时后面还有 11 个槽位没人读，worker 正卡在
// 发送上。drain 没接对的话这里会直接超时。
func TestForEachEarlyStop(t *testing.T) {
	w := open(t, multiDexAPK(t, 12))
	var seen int32
	err := w.ForEach(context.Background(), 8,
		func(u Unit) ([]string, error) { return []string{u.Name}, nil },
		func(r Result) bool {
			atomic.AddInt32(&seen, 1)
			return false // 第一条就停
		})
	if err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&seen); n != 1 {
		t.Fatalf("提前收工后仍然收到 %d 条结果", n)
	}
}

// TestFindClassAndMiss 覆盖命中与未命中两条路径。
func TestFindClassAndMiss(t *testing.T) {
	w := open(t, testAPK(t))
	const want = "La2dp/Vol/BuildConfig;"
	f, name, err := w.FindClass(context.Background(), want, 0)
	if err != nil {
		t.Fatalf("应当找到 %s: %v", want, err)
	}
	if !f.DefinesClass(want) {
		t.Fatalf("%s 里并没有定义 %s", name, want)
	}
	if _, _, err := w.FindClass(context.Background(), "Lno/such/Class;", 0); err != ErrNotFound {
		t.Fatalf("未命中应当返回 ErrNotFound，得到 %v", err)
	}
}

// TestFindClassDeterministic 反复查同一个类，结果必须稳定。
// 并发查找靠「取下标最小的命中」保证确定性，不是靠谁先跑完。
func TestFindClassDeterministic(t *testing.T) {
	w := open(t, testAPK(t))
	const want = "La2dp/Vol/BuildConfig;"
	var first string
	for i := 0; i < 20; i++ {
		_, name, err := w.FindClass(context.Background(), want, 16)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = name
		} else if name != first {
			t.Fatalf("第 %d 次命中 %s，第一次是 %s", i, name, first)
		}
	}
}

// TestOpenBareDex 验证裸 DEX 也能作为输入（原版只吃 APK）。
func TestOpenBareDex(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "Test.dex")
	w, err := Open(p)
	if err != nil {
		t.Skipf("缺少样本: %v", err)
	}
	defer w.Close()
	if w.NumEntries() != 1 {
		t.Fatalf("裸 DEX 应当只有 1 个条目，得到 %d", w.NumEntries())
	}
	n := 0
	w.ForEach(context.Background(), 4,
		func(u Unit) ([]string, error) {
			if u.File.NumClassDefs() == 0 {
				t.Error("裸 DEX 解析出 0 个类")
			}
			return nil, nil
		},
		func(Result) bool { n++; return true })
	if n != 1 {
		t.Fatalf("应当回调 1 次，实际 %d 次", n)
	}
}

// TestCancel 验证外部 context 取消能让 ForEach 干净退出。
func TestCancel(t *testing.T) {
	w := open(t, testAPK(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.ForEach(ctx, 8,
			func(u Unit) ([]string, error) { return nil, nil },
			func(Result) bool { return true })
	}()
	<-done // 卡住的话测试超时会报出来
}

// AppPackage 决定了 dump 默认输出什么，错了就是静默少反编译一大半类
// （抖音上是 48 万个）。三条路径各测一遍：正常 APK、裸 DEX、坏 manifest。
func TestAppPackage(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"a2dp.Vol_137.apk", "a2dp.Vol"},
		{"TestActivity.apk", "tests.androguard"},
	} {
		p := filepath.Join("..", "..", "testdata", c.file)
		w, err := Open(p)
		if err != nil {
			t.Skipf("缺少样本 %s: %v", c.file, err)
		}
		got := w.AppPackage()
		w.Close()
		if got != c.want {
			t.Errorf("%s: AppPackage() = %q，期望 %q", c.file, got, c.want)
		}
		// 不管是哪个 APK，读出来的包名都得是个像样的 Java 包名，
		// 否则拼成 "L<pkg>/" 之后一个类都匹配不上，dump 会静默输出 0 个类。
		if got == "" {
			t.Errorf("%s: AppPackage() 返回空，dump 会退回全量", c.file)
		} else if strings.ContainsAny(got, "/;$ ") {
			t.Errorf("%s: AppPackage() = %q，不像包名", c.file, got)
		}
		t.Logf("%s -> %q", c.file, got)
	}

	// 裸 DEX 没有 manifest，必须返回空串让 dump 退回全量，而不是崩掉。
	p := filepath.Join("..", "..", "testdata", "Test.dex")
	w, err := Open(p)
	if err != nil {
		t.Skipf("缺少样本: %v", err)
	}
	defer w.Close()
	if got := w.AppPackage(); got != "" {
		t.Errorf("裸 DEX 的 AppPackage() = %q，期望空串", got)
	}
}
