package decompile

import (
	"lansu/mobileengine/internal/dex"
)

// 寄存器活跃性分析，用来做 pruned SSA。
//
// 为什么必须有这一步：Cytron 的经典算法会在支配边界上为**每一个**被写过的寄存器
// 插 phi，不管那个寄存器在汇合点是不是还活着。Dalvik 的寄存器复用率极高
// （R8 会把同一个 v3 在方法前半段当 int、后半段当 Map），于是死寄存器上的 phi
// 会把两条毫不相干的值链焊成一个 phi web。phi 消解阶段按 web 合并变量，
// 结果就是输出里出现 `Class c = i2;`、`boolean z = params.length;` 这种
// 类型上根本讲不通的代码 —— 语义没错，但没法看，也编译不过。
//
// 只在「寄存器在该块入口活跃」时才插 phi，这类伪合并就整体消失了。
//
// 异常边的处理比常规数据流更保守：异常可能在块内任意一条指令处抛出，
// 此时块内后面的定义还没发生，所以 handler 的 live-in 不能被本块的 def 杀掉，
// 直接并进本块的 live-in。宁可多插几个 phi，也不能漏。

type bitset []uint64

func newBitset(n int) bitset {
	if n < 0 {
		n = 0
	}
	return make(bitset, (n+63)/64)
}

func (b bitset) set(i int) {
	if i >= 0 && i>>6 < len(b) {
		b[i>>6] |= 1 << uint(i&63)
	}
}

func (b bitset) has(i int) bool {
	return i >= 0 && i>>6 < len(b) && b[i>>6]&(1<<uint(i&63)) != 0
}

// unionWith 把 o 并入 b，返回是否发生变化。
func (b bitset) unionWith(o bitset) bool {
	changed := false
	for i := range b {
		n := b[i] | o[i]
		if n != b[i] {
			b[i] = n
			changed = true
		}
	}
	return changed
}

// unionAndNot 把 (o &^ kill) 并入 b，返回是否发生变化。
func (b bitset) unionAndNot(o, kill bitset) bool {
	changed := false
	for i := range b {
		n := b[i] | (o[i] &^ kill[i])
		if n != b[i] {
			b[i] = n
			changed = true
		}
	}
	return changed
}

// liveInfo 保存每个块入口的活跃寄存器集合。
type liveInfo struct {
	in []bitset
}

// computeLiveness 做标准的后向活跃性数据流分析。
func computeLiveness(g *CFG, nregs int) *liveInfo {
	n := len(g.Blocks)
	li := &liveInfo{in: make([]bitset, n)}

	use := make([]bitset, n)
	def := make([]bitset, n)
	for i, b := range g.Blocks {
		li.in[i] = newBitset(nregs)
		use[i] = newBitset(nregs)
		def[i] = newBitset(nregs)
		for _, insn := range b.Insns {
			// 「读在写之前」才算本块的 use
			for _, r := range dex.UseRegs(insn) {
				if r >= 0 && r < nregs && !def[i].has(r) {
					use[i].set(r)
				}
			}
			for _, r := range dex.DefRegs(insn) {
				if r >= 0 && r < nregs {
					def[i].set(r)
				}
			}
		}
		li.in[i].unionWith(use[i])
	}

	// 逆 RPO 迭代收敛更快：后继一般排在前面
	order := g.RPO()
	for changed := true; changed; {
		changed = false
		for k := len(order) - 1; k >= 0; k-- {
			i := order[k]
			b := g.Blocks[i]
			for _, s := range b.Succs {
				if s >= 0 && s < n {
					// 常规边：本块的定义会杀掉后继的需求
					if li.in[i].unionAndNot(li.in[s], def[i]) {
						changed = true
					}
				}
			}
			for _, h := range b.ExcSuccs {
				if h >= 0 && h < n {
					// 异常边：异常可能在本块任何一条指令前抛出，
					// 本块的定义未必已经发生，不能拿它去杀
					if li.in[i].unionWith(li.in[h]) {
						changed = true
					}
				}
			}
		}
	}
	return li
}
