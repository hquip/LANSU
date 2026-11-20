package decompile

import (
	"strings"
	"testing"
)

// TestAnnotationOutput 盯住注解输出里那几处语法特殊、通用渲染必然写错的地方。
//
// javac 闸已经能拦住这些（这几个类都在白名单里），但闸报的是「第 8 行 error」，
// 定位要翻一遍产物。这里直接把该出现的字串钉死，坏了一眼看出坏在哪。
func TestAnnotationOutput(t *testing.T) {
	f := loadDexFiles(t)["Annotation_classes.dex"]
	if f == nil {
		t.Skip("样本缺失: Annotation_classes.dex")
	}
	dc := New(f, DefaultOptions())

	cases := []struct {
		desc string
		want []string
		bad  []string
	}{
		{
			desc: "Landroid/support/annotation/RestrictTo;",
			want: []string{
				// 注解里的数组是 ElementValueArrayInitializer，没有 new T[] 前缀
				"@Target({ElementType.ANNOTATION_TYPE, ElementType.TYPE,",
				"@Retention(RetentionPolicy.CLASS)",
				"public abstract @interface RestrictTo {",
			},
			// 注解类型的 interfaces 里必然有 Annotation，那是隐式的，写出来就废
			bad: []string{"extends", "new "},
		},
		{
			desc: "Landroid/support/annotation/RequiresPermission;",
			want: []string{
				"public abstract String[] allOf() default {};",
				"public abstract boolean conditional() default false;",
				`public abstract String value() default "";`,
			},
		},
		{
			desc: "Landroid/support/annotation/IntRange;",
			// long 的默认值要带 L，不然 int 装不下就编译不过
			want: []string{"public abstract long from() default -9223372036854775808L;"},
		},
		{
			// 嵌套注解：值本身是一个注解，不是能 new 出来的对象
			desc: "Landroid/support/annotation/RequiresPermission$Read;",
			want: []string{"default @RequiresPermission;"},
			bad:  []string{"null"},
		},
		{
			// 用法侧：单元素 value 省掉键名，值是数组仍然用 {}
			desc: "Landroid/support/v4/app/ActivityCompat;",
			want: []string{
				"@RestrictTo({RestrictTo$Scope.LIBRARY_GROUP})",
				"@Nullable",
			},
			bad: []string{"@dalvik.annotation", "@Ldalvik"},
		},
	}

	for _, c := range cases {
		t.Run(DescToJava(c.desc), func(t *testing.T) {
			src, err := dc.DecompileClassDesc(c.desc)
			if err != nil {
				t.Fatalf("反编译失败: %v", err)
			}
			for _, w := range c.want {
				if !strings.Contains(src, w) {
					t.Errorf("产物里没有 %q\n---\n%s", w, src)
				}
			}
			for _, b := range c.bad {
				if strings.Contains(src, b) {
					t.Errorf("产物里不该有 %q\n---\n%s", b, src)
				}
			}
		})
	}
}

// TestSystemAnnotationsNotEmitted 是全语料级的：dalvik.annotation.* 一条都不能
// 落进源码。它们是 DEX 借注解表存的元数据，throws 早已还原成 throws 子句，
// 原样打出来既不合法也没意义。
func TestSystemAnnotationsNotEmitted(t *testing.T) {
	for name, f := range loadDexFiles(t) {
		dc := New(f, DefaultOptions())
		for _, desc := range dc.ClassNames() {
			src, err := dc.DecompileClassDesc(desc)
			if err != nil {
				continue
			}
			if i := strings.Index(src, "@dalvik.annotation"); i >= 0 {
				t.Fatalf("%s / %s 输出了系统注解:\n%s", name, desc, head(src[i:], 200))
			}
		}
	}
}
