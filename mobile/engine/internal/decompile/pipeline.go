package decompile

import "fmt"

// 从字节码到「可结构化的控制流图」这一段流水线。
//
// 单独抽出来是因为各个阶段之间有硬性的先后依赖，而这些依赖光看调用顺序看不出来。
// 之前这段代码在生产路径和三个测试里各抄了一份，加一步 propagateConsts 就漏了两处，
// 测的和跑的悄悄变成了两条流水线 —— 那种偏差最难发现，因为测试照样全绿。
//
// 阶段表写成数据而不是一串语句，是为了让「顺序」这件事可被别人复用：
// 调试工具要给每一步单独套超时、单独计时，只能拿到阶段列表才做得了；
// 让它自己再抄一遍阶段顺序的话，抄的那份迟早和这份对不上，
// 到时候它会信誓旦旦地报「卡在 X 阶段」，而生产路径根本没跑那个顺序。
type stage struct {
	name string
	run  func()
}

// Pipeline 是结构化之前的全部分析结果。
type Pipeline struct {
	G       *CFG
	Dom     *DomInfo
	PostDom *PostDomInfo
	// NormalPostDom 只走正常边，供 if/else 求汇合点
	NormalPostDom *PostDomInfo
	Loops         *LoopInfo
	Structurer    *structurer

	Params   []*Var
	This     *Var
	Warnings []string
}

// Analyze 跑完结构化之前的全部阶段，返回一个装配好的 structurer。
//
// 不负责兜 panic —— 调用方决定畸形方法是整个失败还是退化到反汇编。
func Analyze(m *MethodCtx) (*Pipeline, error) {
	return analyze(m, nil)
}

// analyze 是 Analyze 的带钩子版本，供调试工具逐阶段观测。
//
// hook 拿到阶段名和这一步的执行体，自己决定怎么跑（加超时、计时、打日志）；
// hook 为 nil 时直接顺序执行。钩子必须真的调用 run，否则后面的阶段会拿到半成品。
func analyze(m *MethodCtx, hook func(name string, run func())) (*Pipeline, error) {
	g := BuildCFG(m.F, m.Code)
	if len(g.Blocks) == 0 {
		return nil, fmt.Errorf("没有可解析的指令")
	}

	var (
		d   *DomInfo
		pd  *PostDomInfo
		pdn *PostDomInfo
		li  *LoopInfo
		l   *lifter
		uf  *unionFind
	)

	stages := []stage{
		// Lift 要靠支配树做 SSA 重命名
		{"ComputeDom", func() { d = ComputeDom(g) }},
		// 字节码 -> IR，同时插 phi（用活跃性剪枝）
		{"Lift", func() { l = Lift(m, g, d) }},
		// 内联前必须先知道每个值被用了几次、有没有跨块使用
		{"markEscapes", func() { markEscapes(g) }},
		{"countUses", func() { countUses(g) }},
		// 字面量无视使用次数地铺开，为数组字面量还原让路
		{"propagateConsts", func() { propagateConsts(g) }},
		// 块内单次使用的临时值内联
		{"inline", func() {
			for _, b := range g.Blocks {
				inlineBlock(b)
			}
		}},
		// 清掉已经折进 new 表达式的构造器调用
		{"dropFoldedCtors", func() { dropFoldedCtors(g) }},
		// 删无人使用且无副作用的定义
		{"deadCodeElim", func() { deadCodeElim(g) }},
		// phi 消解：合并 web 而不是插 move，避免凭空多出几十行 a = b;
		{"destructPhis", func() { uf = destructPhis(g) }},
		// 把所有 Var 引用换成并查集代表
		{"canonicalize", func() { canonicalize(g, uf) }},
		// 摘掉空转发块。必须在 phi 消解之后：改前驱表就得同步改 phi 参数。
		// 图被改过就得重算支配树。
		{"threadEmptyBlocks", func() {
			if threadEmptyBlocks(g) {
				d = ComputeDom(g)
			}
		}},
		// 把 `a || b` 拆成的两个条件块合回一个复合条件。必须在结构化之前：
		// 结构化器一次只看一个条件块，第二个条件到达时汇合块已经输出过了，
		// 只能退化成一句 goto 注释，那条分支就此丢掉了返回值。
		{"mergeConditions", func() {
			if mergeConditions(g) {
				d = ComputeDom(g)
			}
		}},
		// 结构化找汇合点要用。两棵：带异常边的用于一般判断，
		// 只走正常边的专供 if/else 求汇合点（理由见 ComputeNormalPostDom）。
		{"ComputePostDom", func() { pd = ComputePostDom(g) }},
		{"ComputeNormalPostDom", func() { pdn = ComputeNormalPostDom(g) }},
		{"FindLoops", func() { li = FindLoops(g, d) }},
	}

	for _, s := range stages {
		if hook == nil {
			s.run()
			continue
		}
		hook(s.name, s.run)
	}

	// 只有钩子没老实执行 run 时才会走到这里（比如调试工具超时放弃了某一步）。
	// 生产路径 hook 为 nil，不可能命中。
	if l == nil || d == nil || pd == nil || pdn == nil || li == nil {
		return nil, fmt.Errorf("流水线未跑完，钩子跳过了某个阶段")
	}

	return &Pipeline{
		G: g, Dom: d, PostDom: pd, NormalPostDom: pdn, Loops: li,
		Structurer: newStructurer(m, g, d, pd, pdn, li),
		Params:     l.params, This: l.this, Warnings: l.warnings,
	}, nil
}
