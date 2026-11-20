package decompile

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// TestEmitDeterministic 钉住一条很容易破、破了又不容易发现的不变式：
// **同一个类反编译两次，输出必须逐字节相同。**
//
// 破法示例（这条测试就是为它写的）：PlaceDeclarations 直接 range 了一个
// map[*Var][][]declStep，而 Go 的 map 遍历顺序是随机的。同一个位置要插入多个
// 变量声明时，谁先谁后就跟着随机 —— a2dp 样本 1353 个类里有 17 个会漂。
//
// 症状不在单个类上：绝大多数类照样稳定，随手跑一次 getclass 什么都看不出来。
// 坏掉的是产物的可比对性 —— 两次 dump 出来的源码树没法 diff，压缩包也不再
// 逐字节可复现，而这正是拿它对比两个版本 APK 时唯一依赖的东西。
//
// 跑 3 遍而不是 2 遍：只有两个变量抢同一个位置时，两次正好撞对的概率是 1/2，
// 多跑一遍把漏检概率压到 1/4，配上样本里上千个类足够稳。
func TestEmitDeterministic(t *testing.T) {
	const runs = 3

	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	total, bad := 0, 0
	for _, name := range names {
		f := files[name]
		dc := New(f, DefaultOptions())
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassDef(i)
			total++
			first := EmitClass(dc.ClassSrc(cd))
			for r := 1; r < runs; r++ {
				got := EmitClass(dc.ClassSrc(cd))
				if got == first {
					continue
				}
				bad++
				// 只报前几个：不稳定往往是一个共因，几百条一模一样的
				// 失败信息没有额外信息量。
				if bad <= 3 {
					t.Errorf("%s 里的 %s 第 %d 次反编译与第 1 次不同\n%s",
						name, f.TypeName(cd.ClassIdx), r+1, firstDiff(first, got))
				}
				break
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d / %d 个类的输出不稳定", bad, total)
	}
	t.Logf("%d 个类各反编译 %d 次，输出全部一致", total, runs)
}

// firstDiff 给出两份输出第一处不同的行。整份 diff 太长，而不稳定通常只影响一两行。
func firstDiff(a, b string) string {
	la, lb := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(la) && i < len(lb); i++ {
		if la[i] != lb[i] {
			return fmt.Sprintf("  第 %d 行:\n    A: %q\n    B: %q", i+1, la[i], lb[i])
		}
	}
	return fmt.Sprintf("  前 %d 行相同，行数不同：%d vs %d", min(len(la), len(lb)), len(la), len(lb))
}
