package dex

// OpDefsA 标记「写入寄存器 A」的指令。
//
// AOSP 的 verifier_flags 只说某个槽位是不是寄存器，不区分读写，所以这一张表
// 必须显式给出。为了不让它成为手抄错误的温床，defs_test.go 里有两条约束：
//  1. OpDefsA[op] 为真时 OpAIsReg[op] 必须为真（写的一定是寄存器）；
//  2. OpDefsA 与 OpReadsAOnly 的并集必须正好等于 OpAIsReg 的全集，
//     也就是每条「A 是寄存器」的指令都必须被明确归类，不允许漏。
//
// 说明：check-cast 在 Dalvik 里并不真的写寄存器，只做类型校验。
// 但反编译时把它建模成 vA = (T) vA 更自然，SSA 会因此给 vA 开一个新版本，
// 正好对应 Java 源码里的强制转换，所以这里算作 def。
var OpDefsA = [256]bool{}

// OpReadsAOnly 标记「A 是寄存器但只读」的指令，用于完整性校验。
var OpReadsAOnly = [256]bool{}

func init() {
	def := func(ops ...int) {
		for _, o := range ops {
			OpDefsA[o] = true
		}
	}
	rd := func(ops ...int) {
		for _, o := range ops {
			OpReadsAOnly[o] = true
		}
	}
	defRange := func(lo, hi int) {
		for o := lo; o <= hi; o++ {
			if IsValidOp[o] {
				OpDefsA[o] = true
			}
		}
	}
	rdRange := func(lo, hi int) {
		for o := lo; o <= hi; o++ {
			if IsValidOp[o] {
				OpReadsAOnly[o] = true
			}
		}
	}

	defRange(0x01, 0x0D) // move / move-wide / move-object / move-result* / move-exception
	rdRange(0x0F, 0x11)  // return / return-wide / return-object
	defRange(0x12, 0x1C) // const 家族
	rd(0x1D, 0x1E)       // monitor-enter / monitor-exit
	def(0x1F)            // check-cast（见上文说明）
	def(0x20)            // instance-of
	def(0x21)            // array-length
	def(0x22)            // new-instance
	def(0x23)            // new-array
	rd(0x26)             // fill-array-data
	rd(0x27)             // throw
	rd(0x2B, 0x2C)       // packed-switch / sparse-switch
	defRange(0x2D, 0x31) // cmpl/cmpg/cmp-long
	rdRange(0x32, 0x37)  // if-eq … if-le
	rdRange(0x38, 0x3D)  // if-eqz … if-lez
	defRange(0x44, 0x4A) // aget 家族
	rdRange(0x4B, 0x51)  // aput 家族
	defRange(0x52, 0x58) // iget 家族
	rdRange(0x59, 0x5F)  // iput 家族
	defRange(0x60, 0x66) // sget 家族
	rdRange(0x67, 0x6D)  // sput 家族
	defRange(0x7B, 0x8F) // 一元运算 + 类型转换
	defRange(0x90, 0xAF) // 二元运算
	defRange(0xB0, 0xCF) // 二元运算 /2addr
	defRange(0xD0, 0xD7) // 二元运算 /lit16
	defRange(0xD8, 0xE2) // 二元运算 /lit8
	def(0xFE, 0xFF)      // const-method-handle / const-method-type
}

// DefRegs 返回指令写入的寄存器列表（wide 时含配对寄存器）。
func DefRegs(in Insn) []int {
	if !OpDefsA[in.Op] {
		return nil
	}
	a := int(in.A)
	if OpAWide[in.Op] {
		return []int{a, a + 1}
	}
	return []int{a}
}

// DefReg 返回指令写入的主寄存器，-1 表示不写寄存器。
func DefReg(in Insn) int {
	if !OpDefsA[in.Op] {
		return -1
	}
	return int(in.A)
}

// ResultKind 描述 invoke / filled-new-array 之后 move-result 能取到的值类型。
type ResultKind uint8

const (
	ResultNone ResultKind = iota
	ResultValue
	ResultWide
	ResultObject
)

// MoveResultKind 返回 move-result 系列指令取的结果类型。
func MoveResultKind(op byte) ResultKind {
	switch op {
	case 0x0A:
		return ResultValue
	case 0x0B:
		return ResultWide
	case 0x0C:
		return ResultObject
	}
	return ResultNone
}

// OpReadsA 标记「读取寄存器 A」的指令。
//
// 由 OpAIsReg / OpDefsA 推导：A 是寄存器又不是纯写入，那就是读取。
// 同时读写 A 的只有两类，单独列出：
//   - check-cast：源码里是 vA = (T) vA，读了才能转；
//   - binop/2addr（0xB0..0xCF）：vA = vA op vB。
var OpReadsA = [256]bool{}

func init() {
	for op := 0; op < 256; op++ {
		if !IsValidOp[op] || !OpAIsReg[op] {
			continue
		}
		OpReadsA[op] = OpReadsAOnly[op] || op == 0x1F || (op >= 0xB0 && op <= 0xCF)
	}
}

// UseRegs 返回指令读取的寄存器列表（wide 时含配对寄存器）。
func UseRegs(in Insn) []int {
	if OpVarArg[in.Op] {
		// invoke / filled-new-array：参数列表整体是读取，
		// wide 参数的两个寄存器在 Args 里本来就都列了出来。
		out := make([]int, 0, len(in.Args))
		for _, r := range in.Args {
			out = append(out, int(r))
		}
		return out
	}
	var out []int
	add := func(r int, wide bool) {
		out = append(out, r)
		if wide {
			out = append(out, r+1)
		}
	}
	if OpReadsA[in.Op] {
		add(int(in.A), OpAWide[in.Op])
	}
	if OpBIsReg[in.Op] {
		add(int(in.B), OpBWide[in.Op])
	}
	if OpCIsReg[in.Op] {
		add(int(in.C), OpCWide[in.Op])
	}
	return out
}
