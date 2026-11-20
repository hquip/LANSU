package dex

import "strings"

// annotations_directory_item 解析。
//
// DEX 把 Java 注解、以及几样根本不是注解的东西一起塞进了这张表：
// throws 列表存成 dalvik.annotation.Throws，泛型签名存成 dalvik.annotation.Signature，
// 内部类关系存成 EnclosingClass / InnerClass。所以「不解析注解」丢掉的不止是
// @Override —— 连 `throws IOException` 这种方法签名的组成部分都还原不出来，
// 产物会因为 unreported exception 编译不过。
//
// 结构（全部 4 字节对齐，定长项）：
//
//	annotations_directory_item {
//	    uint class_annotations_off;        -> annotation_set_item
//	    uint fields_size;
//	    uint annotated_methods_size;
//	    uint annotated_parameters_size;
//	    field_annotation[fields_size]         { uint field_idx;  uint annotations_off; }
//	    method_annotation[methods_size]       { uint method_idx; uint annotations_off; }
//	    parameter_annotation[parameters_size] { uint method_idx; uint annotations_off; }
//	}
//	annotation_set_item { uint size; uint[size] entries; }   // entries -> annotation_item
//	annotation_item     { ubyte visibility; encoded_annotation annotation; }
//
// 形参注解（parameter_annotation）不解析：它指向的是 annotation_set_ref_list
// 而不是 annotation_set_item，编码不同 —— 需要时另写一个函数，别把它塞进
// AnnotationsDir 里。

// annotation_item.visibility
const (
	VisibilityBuild   = 0x00
	VisibilityRuntime = 0x01
	VisibilitySystem  = 0x02
)

// AnnThrows 是 throws 列表在 DEX 里的存放形式。
// 它的 visibility 是 SYSTEM —— 这不是一个能在 Java 源码里写出来的注解。
const AnnThrows = "Ldalvik/annotation/Throws;"

// AnnDefault 存注解类型里各元素的默认值。它挂在**注解类自己**的类级注解上，
// 不是挂在元素方法上。
const AnnDefault = "Ldalvik/annotation/AnnotationDefault;"

// AnnSignature 存泛型签名（JVMS 4.7.9.1）。类、字段、方法各自一份。
// 类型擦除后字节码里只剩 List，泛型实参只在这里。
const AnnSignature = "Ldalvik/annotation/Signature;"

// Annotation 是一个 annotation_item。
type Annotation struct {
	Visibility byte
	EncodedAnnotation
}

// AnnotationSet 解析 annotation_set_item，返回其中每一条注解。
// off 为 0（无注解）或数据越界时返回 nil。
func (f *File) AnnotationSet(off uint32) []Annotation {
	if off == 0 || uint64(off)+4 > uint64(len(f.Buf)) {
		return nil
	}
	n := le.Uint32(f.Buf[off:])
	if uint64(off)+4+uint64(n)*4 > uint64(len(f.Buf)) {
		return nil
	}
	out := make([]Annotation, 0, n)
	for i := uint32(0); i < n; i++ {
		ao := le.Uint32(f.Buf[off+4+i*4:])
		// annotation_item 至少要有 visibility 那一个字节
		if ao == 0 || uint64(ao)+1 > uint64(len(f.Buf)) {
			continue
		}
		ea, _ := f.readEncodedAnnotation(int(ao) + 1)
		if ea == nil {
			continue
		}
		out = append(out, Annotation{Visibility: f.Buf[ao], EncodedAnnotation: *ea})
	}
	return out
}

// AnnotationsDir 是一个类在注解目录里的全部注解，按归属分好。
//
// Fields / Methods 的键是**全局** field_idx / method_idx，和 EncodedField.FieldIdx、
// EncodedMethod.MethodIdx 同一套编号，不是类内序号 —— 直接拿来查即可。
type AnnotationsDir struct {
	Class   []Annotation
	Fields  map[uint32][]Annotation
	Methods map[uint32][]Annotation
}

// ReadAnnotationsDir 解析 class_def.annotations_off 指向的整张目录。
// off 为 0 或数据越界时返回 nil。
func (f *File) ReadAnnotationsDir(off uint32) *AnnotationsDir {
	// 目录头固定 16 字节
	if off == 0 || uint64(off)+16 > uint64(len(f.Buf)) {
		return nil
	}
	co := le.Uint32(f.Buf[off:])
	nf := le.Uint32(f.Buf[off+4:])
	nm := le.Uint32(f.Buf[off+8:])

	// field_annotation 和 method_annotation 都是 8 字节定长，依次排在目录头后面。
	// 一律用 uint64 算：畸形 DEX 里 nf 可以是 0xffffffff，uint32 会绕回去算出一个
	// 落在 buf 内的偏移，然后把任意字节当成注解读。
	fbeg := uint64(off) + 16
	mbeg := fbeg + uint64(nf)*8
	if mbeg+uint64(nm)*8 > uint64(len(f.Buf)) {
		return nil
	}
	return &AnnotationsDir{
		Class:   f.AnnotationSet(co),
		Fields:  f.annSection(fbeg, uint64(nf)),
		Methods: f.annSection(mbeg, uint64(nm)),
	}
}

// annSection 读一段 (idx, annotations_off) 定长对。调用方保证 [p, p+n*8) 在界内。
func (f *File) annSection(p, n uint64) map[uint32][]Annotation {
	var out map[uint32][]Annotation
	for i := uint64(0); i < n; i++ {
		q := p + i*8
		s := f.AnnotationSet(le.Uint32(f.Buf[q+4:]))
		if len(s) == 0 {
			continue
		}
		if out == nil {
			out = make(map[uint32][]Annotation, n)
		}
		out[le.Uint32(f.Buf[q:])] = s
	}
	return out
}

// MethodAnnotations 只取方法那一段，throws 列表就存在这里。
func (f *File) MethodAnnotations(off uint32) map[uint32][]Annotation {
	if d := f.ReadAnnotationsDir(off); d != nil {
		return d.Methods
	}
	return nil
}

// SignatureOf 从一组注解里取出泛型签名，没有则返回空串。
//
// 签名在 DEX 里被切成了若干段字符串（@Signature({"<T:", "Ljava/lang/Object;>", ...})）
// —— dx 这么切是为了让字符串池里的片段能复用，切点没有语义，直接首尾相接还原。
func (f *File) SignatureOf(anns []Annotation) string {
	for _, a := range anns {
		if f.TypeName(a.TypeIdx) != AnnSignature {
			continue
		}
		for _, v := range a.Values {
			if v.Type != ValArray {
				continue
			}
			var b strings.Builder
			for _, e := range v.Arr {
				if e.Type == ValString {
					b.WriteString(f.String(uint32(e.I)))
				}
			}
			return b.String()
		}
	}
	return ""
}

// DefaultValues 从一组类级注解里取出各元素的默认值，键是元素名。
//
// 编码上是「一个注解套一个注解」：外层是 @AnnotationDefault，它唯一的元素
// value 的值是一个 encoded_annotation，类型指向注解类自己，里面的每个
// name -> value 才是「元素 name 的默认值」。没有默认值的元素不出现。
func (f *File) DefaultValues(anns []Annotation) map[string]EncodedValue {
	for _, a := range anns {
		if f.TypeName(a.TypeIdx) != AnnDefault {
			continue
		}
		for _, v := range a.Values {
			if v.Type != ValAnnotation || v.Ann == nil {
				continue
			}
			out := make(map[string]EncodedValue, len(v.Ann.Names))
			for i, ni := range v.Ann.Names {
				if i >= len(v.Ann.Values) {
					break
				}
				out[f.String(ni)] = v.Ann.Values[i]
			}
			return out
		}
	}
	return nil
}

// ThrowsTypes 从一组方法注解里取出 throws 列表，返回类型描述符。
//
// 编码相当于 @Throws({A.class, B.class})：注解只有一个元素，值是 encoded_array，
// 每项是 VALUE_TYPE，内容为 type_idx。不检查元素名（固定是 "value"）。
func (f *File) ThrowsTypes(anns []Annotation) []string {
	for _, a := range anns {
		if f.TypeName(a.TypeIdx) != AnnThrows {
			continue
		}
		for _, v := range a.Values {
			if v.Type != ValArray {
				continue
			}
			out := make([]string, 0, len(v.Arr))
			for _, e := range v.Arr {
				if e.Type == ValType {
					out = append(out, f.TypeName(uint32(e.I)))
				}
			}
			return out
		}
	}
	return nil
}
