package decompile

import (
	"sort"
	"strings"
	"testing"
)

// TestUniqueSourcePathsNoCollision 是这组测试里唯一真正重要的那条不变式：
// 落地路径在**不区分大小写**的意义下必须两两不同。
//
// 它守的是一个静默失败 —— 撞车时每次 WriteFile 都返回成功，
// 计数器数出「失败 0」，而磁盘上少了将近一半的类。
func TestUniqueSourcePathsNoCollision(t *testing.T) {
	cases := map[string][]string{
		"只有大小写不同（混淆器故意生成的）": {
			"LX/0ZZZ;", "LX/0ZZz;", "LX/0ZzZ;", "LX/0Zzz;",
			"LX/0zZZ;", "LX/0zZz;", "LX/0zzZ;", "LX/0zzz;",
		},
		"内部类与同路径的真实包并存": {
			"Lcom/a$b;", "Lcom/a/b;",
			"Lcom/x$y$z;", "Lcom/x/y/z;", "Lcom/x$y/z;",
		},
		"包名本身只有大小写不同": {
			"LX/a;", "Lx/A;", "Lx/a;",
		},
		"混在一起": {
			"Lcom/A$b;", "Lcom/a$B;", "Lcom/a/b;", "Lcom/A/B;",
		},
		"无冲突的普通输入": {
			"Lcom/foo/Bar;", "Lcom/foo/Baz;", "Lorg/x/Qux;",
		},
	}

	for name, descs := range cases {
		t.Run(name, func(t *testing.T) {
			got := UniqueSourcePaths(descs)
			if len(got) != len(descs) {
				t.Fatalf("输入 %d 个类，只分到 %d 条路径", len(descs), len(got))
			}
			seen := map[string]string{}
			for _, d := range descs {
				p, ok := got[d]
				if !ok {
					t.Errorf("%s 没有分到路径", d)
					continue
				}
				if !strings.HasSuffix(p, ".java") {
					t.Errorf("%s -> %q，应以 .java 结尾", d, p)
				}
				k := strings.ToLower(p)
				if prev, dup := seen[k]; dup {
					t.Errorf("路径撞车：%s 和 %s 都落到 %q（不区分大小写）", prev, d, p)
				}
				seen[k] = d
			}
		})
	}
}

// TestUniqueSourcePathsDeterministic 盯住并发下的可复现性。
//
// dump 是并行的，路径却必须只由描述符集合决定。输入顺序换一下就换一套
// 文件名的话，两次 dump 出来的目录没法 diff。
func TestUniqueSourcePathsDeterministic(t *testing.T) {
	descs := []string{
		"LX/0ZZZ;", "LX/0ZZz;", "LX/0zzz;", "Lcom/a$b;", "Lcom/a/b;", "Lcom/foo/Bar;",
	}
	want := UniqueSourcePaths(descs)

	// 逆序、以及把冲突组拆散重排，结果都必须逐项相同
	rev := make([]string, len(descs))
	for i, d := range descs {
		rev[len(descs)-1-i] = d
	}
	sorted := append([]string(nil), descs...)
	sort.Sort(sort.Reverse(sort.StringSlice(sorted)))

	for _, in := range [][]string{rev, sorted} {
		got := UniqueSourcePaths(in)
		for d, p := range want {
			if got[d] != p {
				t.Errorf("换个输入顺序，%s 从 %q 变成了 %q", d, p, got[d])
			}
		}
	}
}

// TestUniqueSourcePathsStable 检查没撞车的类完全不受影响 ——
// 绝大多数 APK 一个冲突都没有，不该因为加了这层消解就换一套文件名。
func TestUniqueSourcePathsStable(t *testing.T) {
	descs := []string{"Lcom/foo/Bar;", "Lcom/foo/Baz;", "Lorg/x/Qux;", "LTop;"}
	got := UniqueSourcePaths(descs)
	for _, d := range descs {
		if got[d] != SourcePath(d) {
			t.Errorf("%s 没撞车却被改名：%q（应为 %q）", d, got[d], SourcePath(d))
		}
	}
}

// TestUniqueSourcePathsKeepsFirst 钉住「组内字典序最小的保留原名」。
//
// 不这么定的话，一个包里多出一个大小写变体，就会让原本正常的那个类改名，
// 换个版本的 APK 再 dump 一次，diff 里全是重命名。
func TestUniqueSourcePathsKeepsFirst(t *testing.T) {
	descs := []string{"LX/aB;", "LX/Ab;", "LX/AB;", "LX/ab;"}
	got := UniqueSourcePaths(descs)

	// 字典序：LX/AB; < LX/Ab; < LX/aB; < LX/ab;
	if got["LX/AB;"] != "X/AB.java" {
		t.Errorf("字典序最小的应保留原名，实际 %q", got["LX/AB;"])
	}
	for _, d := range []string{"LX/Ab;", "LX/aB;", "LX/ab;"} {
		if !strings.Contains(got[d], "~") {
			t.Errorf("%s 应带 ~N 后缀，实际 %q", d, got[d])
		}
	}
}

// TestUniqueSourcePathsTilde 是畸形输入的边界：类名里本来就带 '~'。
//
// '~' 不在 DEX 规范允许的 SimpleName 字符集里，正常样本碰不到，
// 但畸形 DEX 是很便宜的反分析手段。分配后缀时如果不查一遍已占用的路径，
// 构造出来的 stem+"~1" 就能精确撞掉另一个类。
func TestUniqueSourcePathsTilde(t *testing.T) {
	descs := []string{"LX/a;", "LX/A;", "LX/a~1;", "LX/A~1;"}
	got := UniqueSourcePaths(descs)
	seen := map[string]string{}
	for _, d := range descs {
		k := strings.ToLower(got[d])
		if prev, dup := seen[k]; dup {
			t.Fatalf("畸形输入下仍然撞车：%s 和 %s 都落到 %q", prev, d, got[d])
		}
		seen[k] = d
	}
	if len(seen) != len(descs) {
		t.Fatalf("%d 个类只落地 %d 条路径", len(descs), len(seen))
	}
}

// TestUniqueSourcePathsInnerClassNoRename 是个更强的断言：内部类和与它同路径的
// 真实包不但不该撞车，还不该有任何一方被改名。
//
// 以前 '$' 展开成目录，Lcom/a$b; 和 Lcom/a/b; 都落到 com/a/b.java，消解逻辑会
// 给其中一个挂上 ~1。'$' 保留之后两条路径从源头上就不同了，谁都不用改名 ——
// 带 ~1 的文件名是编译不了的（类名和文件名对不上），能不消解就不该消解。
func TestUniqueSourcePathsInnerClassNoRename(t *testing.T) {
	descs := []string{"Lcom/a$b;", "Lcom/a/b;", "Lcom/x$y$z;", "Lcom/x/y/z;", "Lcom/x$y/z;"}
	got := UniqueSourcePaths(descs)
	for _, d := range descs {
		if got[d] != SourcePath(d) {
			t.Errorf("%s 本不该撞车却被改名：%q（应为 %q）", d, got[d], SourcePath(d))
		}
	}
}

func TestUniqueSourcePathsEmpty(t *testing.T) {
	if got := UniqueSourcePaths(nil); len(got) != 0 {
		t.Errorf("空输入应返回空映射，实际 %v", got)
	}
}

// TestNestedToDots 钉住二进制名到源码名的还原规则。
//
// 只有每一段都是合法标识符才还原：Foo.1 里的 "1" 不是标识符，
// com.sun.proxy..Proxy0 里有个空段，两者 javac 都是语法错误。
func TestNestedToDots(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"java.util.Map$Entry", "java.util.Map.Entry", true},
		{"a.b.C$D$E", "a.b.C.D.E", true},
		{"Top$Inner", "Top.Inner", true},
		{"java.util.Map", "java.util.Map", false},                 // 没有 '$'
		{"com.foo.Bar$1", "com.foo.Bar$1", false},                 // 匿名类，"1" 不是标识符
		{"com.foo.A$B$2", "com.foo.A$B$2", false},                 // 末段是数字
		{"com.sun.proxy.$Proxy0", "com.sun.proxy.$Proxy0", false}, // 首段空
		{"Foo$", "Foo$", false},                                   // 末段空
		{"A$$B", "A$$B", false},                                   // 中间空
	}
	for _, c := range cases {
		got, ok := NestedToDots(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NestedToDots(%q) = (%q, %v)，应为 (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

// TestExternalNestedClassRef 盯住引用外部嵌套类时的写法。
//
// 这是 '$' 保留方案的必然配套：本 DEX 里的内部类被当顶层类各写一个文件，
// 类名就叫 Foo$1，引用时必须原样；而 java.util.Map$Entry 的源码不归我们写，
// javac 只认 Map.Entry —— 一条 Set<Map$Entry<K, V>> 就能让整个文件编译不过。
func TestExternalNestedClassRef(t *testing.T) {
	mk := func(local func(string) bool) string {
		return EmitClass(&ClassSrc{
			Type:  Type{"Lp/C;"},
			Super: Type{"Ljava/lang/Object;"},
			Local: local,
			Fields: []FieldSrc{
				{Name: "e", T: Type{"Ljava/util/Map$Entry;"}},
				{Name: "h", T: Type{"Lp/C$1;"}},
			},
		})
	}

	// 只有 p.C$1 是本 DEX 的
	src := mk(func(d string) bool { return d == "Lp/C$1;" })
	for _, w := range []string{"import java.util.Map.Entry;", "Entry e;", "C$1 h;"} {
		if !strings.Contains(src, w) {
			t.Errorf("产物里没有 %q\n---\n%s", w, src)
		}
	}
	if strings.Contains(src, "Map$Entry") {
		t.Errorf("外部嵌套类仍写成二进制名\n---\n%s", src)
	}

	// local 为 nil 表示不知道，此时一律保守留 '$'：还原错了能废掉整个文件
	if got := mk(nil); !strings.Contains(got, "Map$Entry e;") {
		t.Errorf("local 为 nil 时应保持 '$'\n---\n%s", got)
	}
}

// TestSourcePathShape 钉住 SourcePath 的形状，重点是内部类的 '$' 不展开成目录。
//
// 展开过一版，代价是包名凭空多一层：Lcom/foo/Bar$Baz; 落到 com/foo/Bar/Baz.java，
// 于是它的包成了 com.foo.Bar，和外部类 com.foo.Bar 同名，javac 两头都报
// clashes with same name，内部类和外部类一起编译不过。样本里 62% 的类中招。
func TestSourcePathShape(t *testing.T) {
	cases := map[string]string{
		"Lcom/foo/Bar;":     "com/foo/Bar.java",
		"Lcom/foo/Bar$Baz;": "com/foo/Bar$Baz.java",
		"Lcom/foo/Bar$1;":   "com/foo/Bar$1.java",
		"Lcom/foo/A$B$C;":   "com/foo/A$B$C.java",
		"LTop;":             "Top.java",
		"LTop$1;":           "Top$1.java",
	}
	for desc, want := range cases {
		if got := SourcePath(desc); got != want {
			t.Errorf("SourcePath(%q) = %q，应为 %q", desc, got, want)
		}
	}
}
