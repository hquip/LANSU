package decompile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"lansu/mobileengine/internal/dex"
)

// 反编译流水线的顶层驱动。
//
//	字节码 -> CFG -> 支配树 -> SSA + IR 提升 -> 表达式内联 -> phi 消解
//	      -> 类型传播 -> 控制流结构化 -> 模式还原 -> 命名 -> Java 输出
//
// 每一步都是纯函数式的图变换，任何一步失败都会退化成「保留反汇编」，
// 不会产出一个悄悄少了几行的方法体。

// Options 控制反编译行为。
type Options struct {
	// UseDebugInfo 决定是否读取 debug_info_item 里的真实变量名
	UseDebugInfo bool
	// MaxInsnUnits 超过这个规模的方法直接输出反汇编（0 表示不限制）
	MaxInsnUnits uint32
	// ShowAddrs 在语句上标注字节码地址（调试用）
	ShowAddrs bool
}

// DefaultOptions 是常用配置。
func DefaultOptions() Options {
	return Options{UseDebugInfo: true, MaxInsnUnits: 1 << 18}
}

// Decompiler 绑定一个 DEX 文件。
type Decompiler struct {
	F         *dex.File
	Opt       Options
	callOnce  sync.Once
	callIndex *callTypeIndex
}

func New(f *dex.File, opt Options) *Decompiler { return &Decompiler{F: f, Opt: opt} }

// DecompileClassDesc 按类描述符反编译。
func (dc *Decompiler) DecompileClassDesc(desc string) (string, error) {
	cd, ok := dc.F.FindClassDef(desc)
	if !ok {
		return "", fmt.Errorf("类 %s 不在这个 DEX 里", desc)
	}
	cs := dc.ClassSrc(cd)
	return EmitClass(cs), nil
}

// ClassSrc 把一个 class_def 变成可输出的类模型。
func (dc *Decompiler) ClassSrc(cd dex.ClassDef) *ClassSrc {
	f := dc.F
	cs := &ClassSrc{
		Type:   Type{f.TypeName(cd.ClassIdx)},
		Access: cd.AccessFlags,
		Local:  f.DefinesClass,
	}
	if cd.SuperclassIdx != dex.NoIndex {
		cs.Super = Type{f.TypeName(cd.SuperclassIdx)}
	}
	for _, ti := range f.TypeList(cd.InterfacesOff) {
		cs.Interfaces = append(cs.Interfaces, Type{f.TypeName(ti)})
	}
	if cd.SourceFileIdx != dex.NoIndex {
		cs.SourceFile = f.String(cd.SourceFileIdx)
	}

	// 注解目录一个类只解析一次：类级、字段、方法三段都在里面。
	dir := f.ReadAnnotationsDir(cd.AnnotationsOff)
	var defs map[string]dex.EncodedValue
	if dir != nil {
		cs.Annotations = dc.annSrcs(dir.Class)
		// 注解元素的默认值存在类级注解里，按元素名分给下面的方法。
		defs = f.DefaultValues(dir.Class)
		if s := f.SignatureOf(dir.Class); s != "" {
			cs.Generic, _ = ParseClassSignature(s)
		}
	}

	cdata := f.ClassData(cd.ClassDataOff)
	if cdata == nil {
		return cs
	}

	// 字段和方法的注解也按**全局** idx 存在同一张目录里，dir 为 nil 时取到的是
	// 零值 map，查询照样安全。
	var fanns, manns map[uint32][]dex.Annotation
	if dir != nil {
		fanns, manns = dir.Fields, dir.Methods
	}

	// 静态字段初值来自 class_def.static_values_off，按声明顺序一一对应
	statics := f.StaticValues(cd.StaticValuesOff)
	for i, sf := range cdata.StaticFields {
		fid := f.FieldID(sf.FieldIdx)
		fs := FieldSrc{
			Name:        f.String(fid.NameIdx),
			T:           Type{f.TypeName(uint32(fid.TypeIdx))},
			Access:      sf.AccessFlags,
			Annotations: dc.annSrcs(fanns[sf.FieldIdx]),
			Generic:     dc.fieldSig(fanns[sf.FieldIdx]),
		}
		if i < len(statics) {
			fs.Init = dc.encValueExpr(statics[i], fs.T)
		}
		cs.Fields = append(cs.Fields, fs)
	}
	for _, inf := range cdata.InstanceFields {
		fid := f.FieldID(inf.FieldIdx)
		cs.Fields = append(cs.Fields, FieldSrc{
			Name:        f.String(fid.NameIdx),
			T:           Type{f.TypeName(uint32(fid.TypeIdx))},
			Access:      inf.AccessFlags,
			Annotations: dc.annSrcs(fanns[inf.FieldIdx]),
			Generic:     dc.fieldSig(fanns[inf.FieldIdx]),
		})
	}

	for _, em := range cdata.DirectMethods {
		cs.Methods = append(cs.Methods, dc.methodSrc(cs, em, manns[em.MethodIdx]))
	}
	for _, em := range cdata.VirtualMethods {
		ms := dc.methodSrc(cs, em, manns[em.MethodIdx])
		// 注解元素就是注解类里的虚方法，名字对得上就是它的默认值。
		// 这里能拿到声明类型（Sig.Ret），枚举常量和类字面量因此渲染得比
		// 注解**用法**那边准 —— 那边只有值自己的标签。
		if v, ok := defs[ms.Name]; ok {
			ms.Default = dc.encValueExpr(v, ms.Sig.Ret)
		}
		cs.Methods = append(cs.Methods, ms)
	}
	return cs
}

// methodSrc 反编译单个方法，失败时退化成反汇编，绝不返回空方法体。
// anns 是该方法在注解目录里的注解，throws 列表和真注解都从这里来。
func (dc *Decompiler) methodSrc(cs *ClassSrc, em dex.EncodedMethod, anns []dex.Annotation) MethodSrc {
	f := dc.F
	mid := f.MethodID(em.MethodIdx)
	m := MethodSrc{
		Name:        f.String(mid.NameIdx),
		Sig:         ParseProto(f.MethodProto(em.MethodIdx)),
		Access:      em.AccessFlags,
		Annotations: dc.annSrcs(anns),
	}
	if s := f.SignatureOf(anns); s != "" {
		m.Generic, _ = ParseMethodSignature(s)
	}
	// 在 CodeOff 判断之前填：abstract 和 native 方法一样能声明 throws、带注解，
	// 而且接口方法全都走这条早返回路径。
	for _, d := range f.ThrowsTypes(anns) {
		m.Throws = append(m.Throws, Type{d})
	}
	if em.CodeOff == 0 {
		return m // abstract / native
	}
	ci := f.CodeItem(em.CodeOff)
	if ci == nil {
		m.Warnings = append(m.Warnings, "code_item 解析失败")
		return m
	}
	m.Regs, m.InsnUnits = ci.RegistersSize, ci.InsnsSize

	if dc.Opt.MaxInsnUnits > 0 && ci.InsnsSize > dc.Opt.MaxInsnUnits {
		m.Warnings = append(m.Warnings,
			fmt.Sprintf("方法过大（%d code unit），仅输出反汇编", ci.InsnsSize))
		m.Fallback = disasm(f, ci)
		return m
	}

	ctx := &MethodCtx{
		F: f, MethodIdx: em.MethodIdx, Owner: cs.Type,
		Name: m.Name, Sig: m.Sig, AccessFlags: em.AccessFlags, Code: ci,
	}

	body, params, this, warns, err := dc.run(ctx)
	if err != nil {
		m.Warnings = append(m.Warnings, "反编译失败: "+err.Error())
		m.Fallback = disasm(f, ci)
		return m
	}
	m.Body = body
	m.ParamVars = params
	m.ThisVar = this
	m.Warnings = append(m.Warnings, warns...)
	return m
}

// run 执行完整流水线。panic 会被兜住并转成 error，
// 一个畸形方法不应该让整个类的输出消失。
func (dc *Decompiler) run(m *MethodCtx) (body Block, params []*Var, this *Var, warns []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("内部错误: %v", r)
		}
	}()
	m.callInfo = dc.callInfo

	p, err := Analyze(m)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	params, this = p.Params, p.This
	warns = append(warns, p.Warnings...)

	body = p.Structurer.Structure()
	warns = append(warns, p.Structurer.warnings...)

	Cleanup(&body)
	PropagateTypes(&body, m.Sig.Ret)

	var dbg *dex.DebugInfo
	if dc.Opt.UseDebugInfo {
		dbg = m.F.DebugInfoAt(m.Code.DebugInfoOff, m.Code.InsnsSize)
	}
	namer := NewNamer(m, dbg)
	// 先拆掉被多个 catch 共用的异常变量，再补齐缺的，最后一起命名 ——
	// 顺序反了的话，拆出来的新变量就赶不上命名这一趟了。
	SplitSharedCatchVars(&body)
	// catch 形参也要参与命名与去重
	nameCatchVars(&body)
	namer.NameAll(&body)
	PlaceDeclarations(&body)
	if m.Name == "<init>" {
		// 放在 PlaceDeclarations 之后：要先知道哪条语句是声明，才能判断
		// 跨过它安不安全。
		HoistCtorCall(&body)
	}

	if m.Sig.Ret.Desc == "V" {
		DropTrailingVoidReturn(&body)
	}
	return body, params, this, warns, nil
}

// nameCatchVars 给没有 move-exception 的 catch 补一个形参变量。
func nameCatchVars(body *Block) {
	eachBlockPost(body, func(b *Block) {
		for _, st := range *b {
			ts, ok := st.(*TryStmt)
			if !ok {
				continue
			}
			for i := range ts.Catches {
				c := &ts.Catches[i]
				if c.V != nil {
					continue
				}
				t := TThrow
				if len(c.Types) == 1 {
					t = c.Types[0]
				}
				c.V = &Var{Reg: -1, T: t}
			}
		}
	})
}

// fieldSig 取字段的泛型类型，没有或解析不了都返回 nil（调用方退回擦除类型）。
func (dc *Decompiler) fieldSig(anns []dex.Annotation) *GenType {
	s := dc.F.SignatureOf(anns)
	if s == "" {
		return nil
	}
	g, ok := ParseTypeSignature(s)
	if !ok {
		return nil
	}
	return g
}

// annSrcs 把一组 DEX 注解转成可输出的形式，滤掉不是源码的那些。
//
// dalvik.annotation.* 整族都不输出：它们是 DEX 借注解表存的元数据，写进源码
// 既不合法也没意义 —— throws 列表已经还原成 throws 子句，泛型签名、内部类关系
// 各有各的去处。原样打成 @dalvik.annotation.Signature("...") 是纯噪声。
//
// visibility 三档全留。BUILD（@Nullable 之类）在 class 文件里本来就不保留，
// 但 DEX 存了，而且正是这些注解在说明参数契约，恰恰是读代码时最想看到的。
func (dc *Decompiler) annSrcs(anns []dex.Annotation) []AnnotationSrc {
	var out []AnnotationSrc
	for _, a := range anns {
		d := dc.F.TypeName(a.TypeIdx)
		if strings.HasPrefix(d, "Ldalvik/annotation/") {
			continue
		}
		out = append(out, AnnotationSrc{T: Type{d}, Elems: dc.annElems(a.EncodedAnnotation)})
	}
	return out
}

func (dc *Decompiler) annElems(ea dex.EncodedAnnotation) []AnnotationElem {
	var out []AnnotationElem
	for i, ni := range ea.Names {
		if i >= len(ea.Values) {
			break
		}
		out = append(out, AnnotationElem{
			Name: dc.F.String(ni),
			// 元素的声明类型不在注解里（那在注解**定义**的类里），所以按值自身的
			// 标签渲染。唯一的影响是数组元素类型未知，而 encValueExpr 对每一项
			// 都是照标签走的，不依赖外层类型。
			Val: dc.encValueExpr(ea.Values[i], TUnknown),
		})
	}
	return out
}

// encValueExpr 把 encoded_value 转成初始化表达式。
func (dc *Decompiler) encValueExpr(v dex.EncodedValue, t Type) Expr {
	f := dc.F
	switch v.Type {
	case dex.ValBoolean:
		return &IntLit{Val: v.I, T: TBool}
	case dex.ValByte:
		return &IntLit{Val: v.I, T: Type{"B"}}
	case dex.ValShort:
		return &IntLit{Val: v.I, T: Type{"S"}}
	case dex.ValChar:
		return &IntLit{Val: v.I, T: Type{"C"}}
	case dex.ValInt:
		return &IntLit{Val: v.I, T: TInt}
	case dex.ValLong:
		return &IntLit{Val: v.I, T: Type{"J"}, Wide: true}
	case dex.ValFloat:
		return &IntLit{Val: v.I, T: Type{"F"}}
	case dex.ValDouble:
		return &IntLit{Val: v.I, T: Type{"D"}, Wide: true}
	case dex.ValString:
		return &StrLit{Val: f.String(uint32(v.I))}
	case dex.ValType:
		return &ClassLit{Of: Type{f.TypeName(uint32(v.I))}}
	case dex.ValNull:
		return &NullLit{T: t}
	case dex.ValEnum:
		fid := f.FieldID(uint32(v.I))
		return &FieldExpr{
			Owner: Type{f.TypeName(uint32(fid.ClassIdx))},
			Name:  f.String(fid.NameIdx),
			FT:    Type{f.TypeName(uint32(fid.TypeIdx))},
		}
	case dex.ValField:
		fid := f.FieldID(uint32(v.I))
		return &FieldExpr{
			Owner: Type{f.TypeName(uint32(fid.ClassIdx))},
			Name:  f.String(fid.NameIdx),
			FT:    Type{f.TypeName(uint32(fid.TypeIdx))},
		}
	case dex.ValMethod:
		return &RawExpr{Text: "/* method " + f.MethodFullName(uint32(v.I)) + " */ null", T: t}
	case dex.ValArray:
		ai := &ArrayInitExpr{AT: t}
		et := TUnknown
		if len(t.Desc) > 1 && t.Desc[0] == '[' {
			et = Type{t.Desc[1:]}
		}
		for _, el := range v.Arr {
			ai.Elems = append(ai.Elems, dc.encValueExpr(el, et))
		}
		return ai
	case dex.ValAnnotation:
		if v.Ann == nil {
			break
		}
		return &AnnExpr{Ann: AnnotationSrc{
			T:     Type{f.TypeName(v.Ann.TypeIdx)},
			Elems: dc.annElems(*v.Ann),
		}}
	}
	return &RawExpr{Text: fmt.Sprintf("/* encoded_value type 0x%02x */ null", v.Type), T: t}
}

// disasm 产出反汇编文本，用作反编译失败时的兜底输出。
func disasm(f *dex.File, ci *dex.CodeItem) []string {
	var out []string
	out = append(out, fmt.Sprintf(".registers %d  .ins %d  .outs %d",
		ci.RegistersSize, ci.InsSize, ci.OutsSize))
	dex.WalkInsns(ci.Insns, func(in dex.Insn) bool {
		out = append(out, fmt.Sprintf("%04x: %s", in.Addr, in.Disasm(f)))
		return true
	})
	for _, tr := range ci.Tries {
		h := ci.HandlerAt(tr.HandlerOff)
		if h == nil {
			continue
		}
		line := fmt.Sprintf(".try %04x..%04x ->", tr.StartAddr, tr.StartAddr+uint32(tr.InsnCount))
		for _, p := range h.Pairs {
			line += fmt.Sprintf(" %s@%04x", f.TypeName(p.TypeIdx), p.Addr)
		}
		if h.HasCatchAll {
			line += fmt.Sprintf(" all@%04x", h.CatchAllPC)
		}
		out = append(out, line)
	}
	return out
}

// ---------- 批量入口 ----------

// ClassNames 返回本 DEX 里全部类描述符（已排序）。
func (dc *Decompiler) ClassNames() []string {
	out := make([]string, 0, dc.F.NumClassDefs())
	for i := uint32(0); i < dc.F.NumClassDefs(); i++ {
		cd := dc.F.ClassDef(i)
		out = append(out, dc.F.TypeName(cd.ClassIdx))
	}
	sort.Strings(out)
	return out
}

// SourcePath 把类描述符换算成 Java 源码相对路径。
//
// 只有包分隔符变成目录，内部类的 '$' 留在文件名里：Lcom/A$B; -> com/A$B.java。
// 这一条是硬要求，不是风格选择：'$' 一旦展开成目录，包名就凭空多出一层
// com.A，和外部类 com.A 同名，javac 两头都报 clashes with，内外一起编译不过。
func SourcePath(desc string) string {
	j := DescToJava(desc)
	return strings.ReplaceAll(j, ".", "/") + ".java"
}

// UniqueSourcePaths 给一组类描述符分配互不冲突的相对路径。
//
// SourcePath 单独用还是会撞车：Windows 和 macOS 的文件系统不区分大小写，而
// 混淆器会**故意**生成只有大小写不同的类名：LX/0ZZZ; LX/0ZZz; LX/0ZzZ; …
// 八个类共用一个文件名。这是冲着反编译工具来的。
//
// （早先还有一种撞法：'$' 展开成目录后 Lcom/a$b; 和 Lcom/a/b; 都落到
// com/a/b.java，那一种和文件系统无关，Linux 上照样丢。SourcePath 不再展开
// '$' 之后这种撞车从源头上没有了。）
//
// 一个 58 个 DEX 的真实样本，581842 个类在 Windows 上只落地 318072 个文件 ——
// 静默丢掉 45%，而每次 WriteFile 都返回成功，计数器数出来一个漂亮的「失败 0」。
//
// 消解办法是给撞车的加 '~N' 后缀。要点有三个：
//
//   - 组内按描述符字典序分配 N，组间按小写路径字典序处理，所以结果和
//     goroutine 调度无关 —— dump 是并行的，不这样就没法复现。
//   - 每组字典序最小的那个保留原名，没撞车的类完全不受影响。
//   - 分配时查一遍已占用的路径。'~' 不在 DEX 规范允许的 SimpleName 字符集里，
//     正常样本里 stem+"~N" 不可能撞上别人，但畸形 DEX 是很便宜的反分析手段，
//     不值得为省一个 map 去赌这件事。
func UniqueSourcePaths(descs []string) map[string]string {
	groups := make(map[string][]string, len(descs))
	for _, d := range descs {
		k := strings.ToLower(SourcePath(d))
		groups[k] = append(groups[k], d)
	}

	out := make(map[string]string, len(descs))
	used := make(map[string]bool, len(descs))
	multi := make([]string, 0, 16)
	for k, g := range groups {
		if len(g) > 1 {
			multi = append(multi, k)
			continue
		}
		out[g[0]] = SourcePath(g[0])
		used[k] = true
	}
	if len(multi) == 0 {
		return out
	}

	sort.Strings(multi)
	for _, k := range multi {
		g := groups[k]
		sort.Strings(g)
		for _, d := range g {
			p := SourcePath(d)
			// 条件是「原名已被占用」而不是「不是组内第一个」。
			// 后者看着等价，其实漏了一种：上一组分配出去的 stem~N 恰好
			// 就是这一组第一个成员的原名。构造得出来 —— LX/a; LX/A;
			// LX/a~1; LX/A~1; 四个类，前一组会把 X/a~1.java 占掉。
			if used[strings.ToLower(p)] {
				stem := strings.TrimSuffix(p, ".java")
				for n := 1; ; n++ {
					cand := stem + "~" + strconv.Itoa(n) + ".java"
					if !used[strings.ToLower(cand)] {
						p = cand
						break
					}
				}
			}
			out[d] = p
			used[strings.ToLower(p)] = true
		}
	}
	return out
}
