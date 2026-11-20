// Package scan 负责「打开输入 → 并行处理每个 DEX」这一层调度。
//
// 对应 Python 版的 ApkHandler + ProcessPoolExecutor，但底层模型完全不同：
//
//   - Python 受 GIL 限制，只能开**进程**池。每个 worker 都要重新解压、重新解析、
//     再把结果 pickle 回主进程，一个 DEX 的字节要在进程间拷贝好几遍。
//   - 这里是 goroutine + 单份 mmap。存储型（未压缩）条目直接切片引用 mmap 页，
//     零拷贝；压缩条目也只解压一次，结果在同一地址空间里传指针。
//
// 输出顺序与输入顺序严格一致：worker 乱序完成，但结果按 DEX 下标依次取出，
// 所以 `findrefs` 的输出是可复现的 —— 原版并行跑出来的行序每次都不一样。
package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"lansu/mobileengine/internal/apk"
	"lansu/mobileengine/internal/axml"
	"lansu/mobileengine/internal/dex"
)

// Workspace 是一次分析的输入集合：一个 APK 里的全部 DEX，或一个裸 .dex。
type Workspace struct {
	Path string

	ar      *apk.Archive
	entries []apk.Entry // 与 ar 对应；裸 dex 时为空
	raw     []byte      // 裸 dex 的内容

	// 逻辑 DEX 的解压缓存：下标与 entries 对齐
	once []sync.Once
	blob [][]byte
	errs []error
}

// Open 打开 APK 或裸 DEX。按文件头判断，不看扩展名 ——
// 改过名的 apk / 从内存 dump 出来的 dex 都能直接吃。
func Open(path string) (*Workspace, error) {
	head, err := readHead(path, 8)
	if err != nil {
		return nil, err
	}
	if len(head) >= 4 && string(head[:4]) == "dex\n" {
		buf, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return &Workspace{Path: path, raw: buf}, nil
	}
	ar, err := apk.Open(path)
	if err != nil {
		return nil, err
	}
	ents, err := ar.DexEntries()
	if err != nil {
		ar.Close()
		return nil, err
	}
	if len(ents) == 0 {
		ar.Close()
		return nil, fmt.Errorf("%s 里没有 DEX 条目", path)
	}
	w := &Workspace{Path: path, ar: ar, entries: ents}
	w.once = make([]sync.Once, len(ents))
	w.blob = make([][]byte, len(ents))
	w.errs = make([]error, len(ents))
	return w, nil
}

func readHead(path string, n int) ([]byte, error) {
	fp, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fp.Close()
	buf := make([]byte, n)
	m, err := fp.Read(buf)
	if err != nil && m == 0 {
		return nil, err
	}
	return buf[:m], nil
}

func (w *Workspace) Close() error {
	if w.ar != nil {
		return w.ar.Close()
	}
	return nil
}

// NumEntries 返回物理 DEX 条目数（容器格式切分前）。
func (w *Workspace) NumEntries() int {
	if w.ar == nil {
		return 1
	}
	return len(w.entries)
}

// IsAPK 表示输入是 APK 而不是裸 DEX。
func (w *Workspace) IsAPK() bool { return w.ar != nil }

// Manifest 读出 AndroidManifest.xml 并还原成文本 XML。
//
// 二进制和明文两种都认：正常打包出来的是 AXML，但从内存里 dump 出来的、
// 或者某些魔改工具链产出的 APK 里会直接躺着明文 XML，按后缀猜必然出错。
func (w *Workspace) Manifest() (string, error) {
	if w.ar == nil {
		return "", errors.New("输入是裸 DEX，没有 AndroidManifest.xml")
	}
	data, err := w.ar.ReadByName("AndroidManifest.xml")
	if err != nil {
		return "", fmt.Errorf("读取 AndroidManifest.xml: %w", err)
	}
	if !axml.IsBinaryXML(data) {
		return string(data), nil
	}
	d, err := axml.Parse(data)
	if err != nil {
		return "", err
	}
	return d.XML(), nil
}

// AppPackage 返回 AndroidManifest.xml 里的 package，也就是**应用自己的**包名。
// 裸 DEX、读不到、或者 manifest 坏掉时返回空串。
//
// 这个值是 dump 默认只输出应用代码的依据。一个 APK 里的类绝大多数不是它自己
// 写的：a2dp.Vol 1353 个类里 1235 个是 android support 库，抖音 581842 个类里
// 只有 99582 个在 com.ss.android.ugc.aweme 下。反编译已知的开源库没有意义，
// 而它们占掉的是九成的体积。
func (w *Workspace) AppPackage() string {
	text, err := w.Manifest()
	if err != nil {
		return ""
	}
	dec := xml.NewDecoder(strings.NewReader(text))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		// package 只在根元素上有意义，往下找就错了。
		if se.Name.Local != "manifest" {
			return ""
		}
		for _, a := range se.Attr {
			if a.Name.Local == "package" {
				return a.Value
			}
		}
		return ""
	}
}

// Entries 列出压缩包里的全部条目名。裸 DEX 返回 nil。
func (w *Workspace) Entries() []string {
	if w.ar == nil {
		return nil
	}
	ents, err := w.ar.AllEntries()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name)
	}
	return out
}

// entryData 解压第 i 个条目，同一条目只做一次。
func (w *Workspace) entryData(i int) ([]byte, error) {
	if w.ar == nil {
		return w.raw, nil
	}
	w.once[i].Do(func() {
		w.blob[i], w.errs[i] = w.ar.Read(w.entries[i])
	})
	return w.blob[i], w.errs[i]
}

func (w *Workspace) entryName(i int) string {
	if w.ar == nil {
		return baseName(w.Path)
	}
	return w.entries[i].Name
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Unit 是一个待处理的逻辑 DEX。
type Unit struct {
	Name string
	File *dex.File
}

// Result 是一个 Unit 的处理结果。
type Result struct {
	Name  string
	Lines []string
	Err   error
}

func normWorkers(n, cap int) int {
	if n <= 0 {
		n = runtime.NumCPU()
	}
	if n > cap {
		n = cap
	}
	if n < 1 {
		n = 1
	}
	return n
}

// ForEach 并行处理每个逻辑 DEX，并**按输入顺序**把结果交给 emit。
//
// 一个物理条目可能切出多个逻辑 DEX（dex041 容器），它们共享同一个解压缓冲，
// 所以以物理条目为并行粒度：既避免重复解压，也让顺序天然确定。
//
// emit 在调用者的 goroutine 里串行执行，不需要自己加锁；返回 false 表示
// 提前收工（例如已经写够了输出），会取消尚未开始的任务。
func (w *Workspace) ForEach(ctx context.Context, workers int,
	fn func(Unit) ([]string, error), emit func(Result) bool) error {

	n := w.NumEntries()
	workers = normWorkers(workers, n)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 每个条目一个容量为 1 的通道：worker 乱序写入，主循环按序读出。
	// 用通道而不是「全部算完再排序」，是为了让第一个条目一算完就能立刻输出。
	slots := make([]chan []Result, n)
	for i := range slots {
		slots[i] = make(chan []Result, 1)
	}

	var next int64
	var wg sync.WaitGroup
	for k := 0; k < workers; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(atomic.AddInt64(&next, 1)) - 1
				if i >= n {
					return
				}
				slots[i] <- w.runEntry(ctx, i, fn)
			}
		}()
	}

	var firstErr error
	for i := 0; i < n; i++ {
		var rs []Result
		select {
		case rs = <-slots[i]:
		case <-ctx.Done():
			// 已取消：worker 仍会把剩下的槽位填上（可能是空结果），
			// 但我们不再等待，直接跳出去做清理
			cancel()
			wg.Wait()
			if firstErr != nil {
				return firstErr
			}
			return ctx.Err()
		}
		for _, r := range rs {
			if r.Err != nil && firstErr == nil {
				firstErr = r.Err
			}
			if !emit(r) {
				cancel()
				wg.Wait()
				return firstErr
			}
		}
	}
	wg.Wait()
	if firstErr == nil {
		return ctx.Err()
	}
	return firstErr
}

func (w *Workspace) runEntry(ctx context.Context, i int,
	fn func(Unit) ([]string, error)) (out []Result) {
	name := w.entryName(i)
	defer func() {
		if p := recover(); p != nil {
			out = append(out, Result{Name: name, Err: unitError(name, p)})
		}
	}()

	if ctx.Err() != nil {
		return nil
	}
	data, err := w.entryData(i)
	if err != nil {
		return []Result{{Name: name, Err: err}}
	}
	units, err := apk.SplitContainerChecked(name, data)
	if err != nil {
		return []Result{{Name: name, Err: err}}
	}
	for _, ld := range units {
		if ctx.Err() != nil {
			return out
		}
		out = append(out, runUnit(ld, fn))
	}
	return out
}

func unitError(name string, p any) error {
	if err, ok := p.(error); ok {
		return fmt.Errorf("DEX %s: %w", name, err)
	}
	return fmt.Errorf("DEX %s: analysis failed: %v", name, p)
}

// Recovery belongs inside the worker goroutine, at each logical DEX boundary.
func runUnit(ld apk.LogicalDex, fn func(Unit) ([]string, error)) (r Result) {
	r.Name = ld.Name
	defer func() {
		if p := recover(); p != nil {
			r.Lines = nil
			r.Err = unitError(ld.Name, p)
		}
	}()
	f, err := ld.Parse()
	if err != nil {
		r.Err = err
		return r
	}
	r.Lines, r.Err = fn(Unit{Name: ld.Name, File: f})
	return r
}

// ErrNotFound 表示目标类不在任何 DEX 里。
var ErrNotFound = errors.New("类不在输入里")

// FindClass 并行定位定义了 desc 的 DEX，命中即取消其余任务。
//
// 判定只比对 class_defs 里的 type idx（dex.File.DefinesClass），不构造任何
// 对象，所以单个 DEX 的命中判定是常数级的，整体耗时由解压主导。
//
// 多 DEX 应用里一个类只会被一个 DEX 定义，所以「第一个命中」就是唯一答案；
// 万一遇到重复定义（加壳产物里出现过），取下标最小的那个，结果稳定。
func (w *Workspace) FindClass(ctx context.Context, desc string, workers int) (*dex.File, string, error) {
	var mu sync.Mutex
	hits := make(map[string]*dex.File)
	var found *dex.File
	var foundName string
	err := w.ForEach(ctx, workers, func(u Unit) ([]string, error) {
		if u.File.DefinesClass(desc) {
			mu.Lock()
			hits[u.Name] = u.File
			mu.Unlock()
		}
		return nil, nil
	}, func(r Result) bool {
		if r.Err != nil {
			return false
		}
		mu.Lock()
		found = hits[r.Name]
		mu.Unlock()
		if found != nil {
			foundName = r.Name
			return false
		}
		return true
	})
	if err != nil {
		return nil, "", err
	}
	if found == nil {
		return nil, "", ErrNotFound
	}
	return found, foundName, nil
}

// AllClassNames 收集全部 DEX 里的类名，用于「没找到」时给出建议。
func (w *Workspace) AllClassNames(ctx context.Context, workers int) []string {
	all, _ := w.AllClassNamesChecked(ctx, workers)
	return all
}

// AllClassNamesChecked reports malformed DEX data and context cancellation.
func (w *Workspace) AllClassNamesChecked(ctx context.Context, workers int) ([]string, error) {
	var all []string
	err := w.ForEach(ctx, workers, func(u Unit) ([]string, error) {
		names := make([]string, 0, u.File.NumClassDefs())
		for i := uint32(0); i < u.File.NumClassDefs(); i++ {
			names = append(names, u.File.TypeName(u.File.ClassDef(i).ClassIdx))
		}
		return names, nil
	}, func(r Result) bool {
		if r.Err != nil {
			return false
		}
		all = append(all, r.Lines...)
		return true
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}
