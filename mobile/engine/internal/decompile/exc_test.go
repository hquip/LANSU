package decompile

import (
	"regexp"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// 异常边上的 SSA 汇合。
//
// try 体里原地改一个寄存器、catch 之后再读它，是最常见的 try/catch 写法：
//
//	int r = 15;
//	try { r = r / d; } catch (Throwable t) { }
//	return r;
//
// 抛出时 r 还没被写，catch 看到的是除法之前的值 —— 也就是说 return 那一点上
// r 有两个来源。支配边界算不出这个汇合点（try 体只有一个块时它既支配 handler
// 也支配汇合点，DF 是空的），得靠 addHandlerPhis 在 handler 入口显式建版本。
//
// 少了它，r 的新旧两个版本进不了同一个 phi web，输出成两个变量：
//
//	int i2;
//	int i = 15;
//	try { i2 = i / d; } catch ...
//	return i2;          // catch 路径上从没赋过值
//
// 这不只是 javac 的 might not have been initialized —— 返回值本身就是错的。

// returnedVar 抓 `return x;` 里的变量名。
var returnedVar = regexp.MustCompile(`return (\w+);`)

// TestExceptionPhi 检查 try 体里改过的寄存器在 catch 之后仍是同一个变量。
func TestExceptionPhi(t *testing.T) {
	// static int m() {
	//     int r = 15;
	//     try { r = r / 3; } catch (Throwable t) { }
	//     return r;
	// }
	//   0000 const/16 v0,#15     0002 const/4 v1,#3
	//   0003 div-int/2addr v0,v1   <- try 区间，抛出时 v0 还是 15
	//   0004 return v0
	//   0005 move-exception v2    0006 goto -2 -> 0004
	ci := &dex.CodeItem{
		RegistersSize: 3, InsnsSize: 7,
		Insns:    u16le(0x0013, 0x000F, 0x3112, 0x10B3, 0x000F, 0x020D, 0xFE28),
		Tries:    []dex.TryItem{{StartAddr: 3, InsnCount: 1, HandlerOff: 0}},
		Handlers: []dex.CatchHandler{{Off: 0, HasCatchAll: true, CatchAllPC: 5}},
	}
	src := methodSrc(t, ci, TInt)

	m := returnedVar.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("产物里没有 return 语句：\n%s", src)
	}
	ret := m[1]
	// 返回的必须就是初始化成 15 的那个变量。拆成两个的话这里会是 i2，
	// 而 `int i2 = 15` 并不存在。
	if !strings.Contains(src, "int "+ret+" = 15") {
		t.Errorf("返回的 %s 不是初始化成 15 的那个变量：\n%s", ret, src)
	}
	// 没有右值的裸声明是变量被拆开的另一个信号
	if regexp.MustCompile(`(?m)^\s*int \w+;\s*$`).MatchString(src) {
		t.Errorf("产物里有没有初值的局部声明：\n%s", src)
	}
}

// TestMergeVarType 钉住「使用点上界」在 phi 消解时让位的边界。
//
// 这条规则是异常边修复顺出来的：null 初始化和 try 里的真赋值并进同一个 web
// 之后，从 makeText(CharSequence) 推来的上界撞上定义点的 String，
// MergeType 只能退到 Object，把本来推得出来的类型丢掉。
func TestMergeVarType(t *testing.T) {
	str := Type{"Ljava/lang/String;"}
	cs := Type{"Ljava/lang/CharSequence;"}
	cases := []struct {
		name     string
		at       Type
		aw       bool
		bt       Type
		bw       bool
		want     Type
		wantWeak bool
	}{
		{"引用：上界让位给定义点", cs, true, str, false, str, false},
		{"引用：反向同理", str, false, cs, true, str, false},
		{"引用：两边都是上界，照旧退到 Object", cs, true, str, true, TObject, true},
		{"引用：两边都来自定义点，照旧退到 Object", cs, false, str, false, TObject, false},
		// const/4 v,0 的「定义点类型」是 int，可它既是 0 也是 false，
		// 让定义点赢会把 boolean 打成 int
		{"int 家族：上界不让位，仍取窄的", TInt, false, TBool, true, TBool, false},
		{"未知：直接取另一边，weak 也跟着走", TUnknown, false, str, true, str, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, weak := mergeVarType(c.at, c.aw, c.bt, c.bw)
			if got.Desc != c.want.Desc || weak != c.wantWeak {
				t.Errorf("得到 (%s, weak=%v)，期望 (%s, weak=%v)",
					got.Desc, weak, c.want.Desc, c.wantWeak)
			}
		})
	}
}

// TestExceptionPhiNoOverMerge 守住反向：try 体外的寄存器不该被异常边牵连。
//
// addHandlerPhis 给 handler 入口建版本，建多了会把复用同一个 Dalvik 寄存器的
// 两条无关值链焊进一个 web，消解后变成一个变量，输出就会凭空多出一条赋值
// 或者把两个不相干的值混成一个。所以只给「在 handler 入口确实活跃」的
// 寄存器建 —— 这个用例里 v1 在 catch 之后再没人读，不该被牵连。
func TestExceptionPhiNoOverMerge(t *testing.T) {
	// static int m() {
	//     int a = 7;          // v1，try 里改，但 catch 之后就死了
	//     try { a = a / 3; } catch (Throwable t) { }
	//     return 9;
	// }
	//   0000 const/16 v1,#7    0002 const/4 v0,#3
	//   0003 div-int/2addr v1,v0
	//   0004 const/16 v0,#9    0006 return v0
	//   0007 move-exception v2   0008 goto -4 -> 0004
	ci := &dex.CodeItem{
		RegistersSize: 3, InsnsSize: 9,
		Insns: u16le(0x0113, 0x0007, 0x3012, 0x01B3, 0x0013, 0x0009,
			0x000F, 0x020D, 0xFC28),
		Tries:    []dex.TryItem{{StartAddr: 3, InsnCount: 1, HandlerOff: 0}},
		Handlers: []dex.CatchHandler{{Off: 0, HasCatchAll: true, CatchAllPC: 7}},
	}
	src := methodSrc(t, ci, TInt)
	if !strings.Contains(src, "return 9;") {
		t.Errorf("返回值不该被异常边牵连：\n%s", src)
	}
}
