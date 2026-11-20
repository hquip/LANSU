package dex

import (
	"strings"
	"testing"
)

// TestThrowsFromRealDex 用真实样本验 throws 列表的解析。
//
// ExceptionHandling.dex 的三个方法各声明了不同的受检异常，是现成的定盘星：
// 少读一条，产物就会因为 unreported exception 编译不过。
func TestThrowsFromRealDex(t *testing.T) {
	f := loadDex(t, "ExceptionHandling.dex")
	cd, ok := f.FindClassDef("LExceptionHandling;")
	if !ok {
		t.Fatal("样本里没有 LExceptionHandling;")
	}
	manns := f.MethodAnnotations(cd.AnnotationsOff)
	if len(manns) == 0 {
		t.Fatal("没解析出任何方法注解，throws 列表就存在这里")
	}
	cdata := f.ClassData(cd.ClassDataOff)
	if cdata == nil {
		t.Fatal("class_data 解析失败")
	}

	got := map[string]string{}
	for _, em := range append(append([]EncodedMethod{}, cdata.DirectMethods...), cdata.VirtualMethods...) {
		name := f.String(f.MethodID(em.MethodIdx).NameIdx)
		got[name] = strings.Join(f.ThrowsTypes(manns[em.MethodIdx]), ",")
	}

	// 顺序按 encoded_array 里的原始顺序，不排序 —— 产物的 throws 子句也照这个顺序写
	want := map[string]string{
		"<init>":              "",
		"differentExceptions": "LSomeException;,LAnotherException;",
		"mightThrowSomething": "LAnotherException;",
		"someMethod":          "LSomeException;",
	}
	for name, w := range want {
		if g, ok := got[name]; !ok {
			t.Errorf("样本里没有方法 %s", name)
		} else if g != w {
			t.Errorf("%s 的 throws: 得到 %q，想要 %q", name, g, w)
		}
	}
}

// TestMethodAnnotationsNone 确认没有注解目录的类不会误报。
func TestMethodAnnotationsNone(t *testing.T) {
	f := loadDex(t, "ExceptionHandling.dex")
	cd, ok := f.FindClassDef("LSomeException;")
	if !ok {
		t.Skip("样本里没有 LSomeException;")
	}
	if cd.AnnotationsOff == 0 {
		if m := f.MethodAnnotations(0); m != nil {
			t.Errorf("annotations_off 为 0 时应返回 nil，得到 %v", m)
		}
	}
	if s := f.AnnotationSet(0); s != nil {
		t.Errorf("AnnotationSet(0) 应返回 nil，得到 %v", s)
	}
}

// TestDefaultValues 验注解元素默认值。
//
// 编码是「注解套注解」：@AnnotationDefault 的 value 又是一个 encoded_annotation，
// 里面的键值对才是默认值。少剥一层就只能拿到 null，产物里会是
// `default /* annotation */ null` —— 一编译就报 annotation value must be an annotation。
func TestDefaultValues(t *testing.T) {
	f := loadDex(t, "Annotation_classes.dex")
	cd, ok := f.FindClassDef("Landroid/support/annotation/RequiresPermission;")
	if !ok {
		t.Skip("样本里没有 RequiresPermission")
	}
	dir := f.ReadAnnotationsDir(cd.AnnotationsOff)
	if dir == nil {
		t.Fatal("注解目录解析失败")
	}
	defs := f.DefaultValues(dir.Class)

	// value/allOf/anyOf/conditional 四个元素都有默认值，类型各不相同
	want := map[string]byte{
		"value":       ValString,
		"allOf":       ValArray,
		"anyOf":       ValArray,
		"conditional": ValBoolean,
	}
	if len(defs) != len(want) {
		t.Errorf("默认值有 %d 项，想要 %d 项：%v", len(defs), len(want), defs)
	}
	for k, vt := range want {
		v, ok := defs[k]
		if !ok {
			t.Errorf("缺元素 %s 的默认值", k)
			continue
		}
		if v.Type != vt {
			t.Errorf("%s 的默认值类型是 0x%02x，想要 0x%02x", k, v.Type, vt)
		}
	}
	if v := defs["allOf"]; len(v.Arr) != 0 {
		t.Errorf("allOf 的默认值应是空数组，得到 %d 项", len(v.Arr))
	}

	// 没有 AnnotationDefault 的类不能凭空造出默认值
	if cd, ok := f.FindClassDef("Landroid/support/annotation/RestrictTo;"); ok {
		d := f.ReadAnnotationsDir(cd.AnnotationsOff)
		if d != nil && len(f.DefaultValues(d.Class)) != 0 {
			t.Errorf("RestrictTo 没有默认值，却解析出 %v", f.DefaultValues(d.Class))
		}
	}
	if len(f.DefaultValues(nil)) != 0 {
		t.Error("空注解列表应返回空")
	}
}

// TestAnnotationsMalformed 喂畸形的目录，要求不 panic、不越界、不凭空造出注解。
//
// 畸形 DEX 是很便宜的反分析手段：把 fields_size 写成 0xffffffff，用 uint32
// 算偏移会绕回去落在 buf 里，然后把任意字节当注解读出来。
func TestAnnotationsMalformed(t *testing.T) {
	dir := func(classOff, nf, nm, np uint32, tail ...byte) *File {
		b := make([]byte, 16, 16+len(tail))
		le.PutUint32(b[0:], classOff)
		le.PutUint32(b[4:], nf)
		le.PutUint32(b[8:], nm)
		le.PutUint32(b[12:], np)
		return &File{Buf: append(b, tail...)}
	}

	cases := []struct {
		name string
		f    *File
		off  uint32
	}{
		{"目录头被截断", &File{Buf: make([]byte, 8)}, 0},
		{"off 指到 buf 外", dir(0, 0, 1, 0), 9999},
		{"fields_size 溢出", dir(0, 0xffffffff, 1, 0), 0},
		{"methods_size 溢出", dir(0, 0, 0xffffffff, 0), 0},
		{"方法段被截断", dir(0, 0, 2, 0, 1, 0, 0, 0), 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if m := c.f.MethodAnnotations(c.off); len(m) != 0 {
				t.Errorf("畸形输入却解析出 %d 条方法注解", len(m))
			}
			// 整张目录也不能吐出东西来：字段段和类级注解走的是另外两条路径，
			// 只测 MethodAnnotations 的话它们没人管。
			if d := c.f.ReadAnnotationsDir(c.off); d != nil {
				t.Errorf("畸形输入却解析出目录：类级 %d 条、字段 %d 项、方法 %d 项",
					len(d.Class), len(d.Fields), len(d.Methods))
			}
		})
	}

	// 字段段自己越界（方法段为空，原来那几组用 nm>0 掩护，走不到这条边）
	t.Run("字段段被截断", func(t *testing.T) {
		f := dir(0, 2, 0, 0, 1, 0, 0, 0)
		if d := f.ReadAnnotationsDir(0); d != nil {
			t.Errorf("字段段越界却解析出 %d 项", len(d.Fields))
		}
	})

	// annotation_set_item 自己的 size 也可能是攻击面
	sets := []struct {
		name string
		buf  []byte
		off  uint32
	}{
		{"set 头被截断", make([]byte, 2), 0},
		{"set size 溢出", []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, 0},
		{"off 指到 buf 外", make([]byte, 16), 9999},
	}
	for _, c := range sets {
		t.Run(c.name, func(t *testing.T) {
			f := &File{Buf: c.buf}
			if s := f.AnnotationSet(c.off); len(s) != 0 {
				t.Errorf("畸形输入却解析出 %d 条注解", len(s))
			}
		})
	}
}
