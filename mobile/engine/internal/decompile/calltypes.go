package decompile

import (
	"strings"
	"sync"

	"lansu/mobileengine/internal/dex"
)

// DEX descriptors identify a method exactly, while Java reselects overloads
// from argument types. Keep reference arguments exact when the target's local
// declaration or an overloaded method family is available. Generic parameters
// must retain their inferred type instead of being cast to their erasure.
type callTypeInfo struct {
	exactRefs   bool
	overloaded  bool
	genericArgs []bool
}

type methodFamily struct {
	class uint16
	name  uint32
	arity int
}

type callTypeIndex struct {
	local      map[uint16]dex.ClassDef
	overloaded map[methodFamily]bool
	generics   sync.Map // class_idx -> map[method_idx][]bool
}

func (dc *Decompiler) callInfo(idx uint32) *callTypeInfo {
	dc.callOnce.Do(func() {
		ci := &callTypeIndex{
			local: make(map[uint16]dex.ClassDef), overloaded: make(map[methodFamily]bool),
		}
		for i := uint32(0); i < dc.F.H.ClassDefsSize; i++ {
			cd := dc.F.ClassDef(i)
			if cd.ClassIdx <= 0xffff {
				ci.local[uint16(cd.ClassIdx)] = cd
			}
		}
		first := make(map[methodFamily]string)
		for i := uint32(0); i < dc.F.H.MethodIDsSize; i++ {
			m := dc.F.MethodID(i)
			proto := dc.F.MethodProto(i)
			family := methodFamily{m.ClassIdx, m.NameIdx, len(ParseProto(proto).Params)}
			if ci.overloaded[family] {
				continue
			}
			if end := strings.IndexByte(proto, ')'); end >= 0 {
				proto = proto[:end+1] // return-only bridge methods aren't overloads
			}
			if prev, ok := first[family]; ok && prev != proto {
				ci.overloaded[family] = true
			} else {
				first[family] = proto
			}
		}
		dc.callIndex = ci
	})
	ci := dc.callIndex
	m := dc.F.MethodID(idx)
	cd, local := ci.local[m.ClassIdx]
	overloaded := ci.overloaded[methodFamily{m.ClassIdx, m.NameIdx, len(ParseProto(dc.F.MethodProto(idx)).Params)}]
	info := &callTypeInfo{exactRefs: local || overloaded, overloaded: overloaded}
	if !local || cd.AnnotationsOff == 0 {
		return info
	}
	cached, ok := ci.generics.Load(m.ClassIdx)
	if !ok {
		args := make(map[uint32][]bool)
		if dir := dc.F.ReadAnnotationsDir(cd.AnnotationsOff); dir != nil {
			for method, anns := range dir.Methods {
				if sig, valid := ParseMethodSignature(dc.F.SignatureOf(anns)); valid {
					proto := ParseProto(dc.F.MethodProto(method))
					if len(sig.Args) != len(proto.Params) {
						continue
					}
					params := make([]bool, len(sig.Args))
					for i, arg := range sig.Args {
						if erasure := eraseGen(arg); erasure != "" && erasure != proto.Params[i].Desc {
							valid = false
							break
						}
						vars := make(map[string]bool)
						arg.TypeVars(vars)
						params[i] = len(vars) != 0
					}
					if valid {
						args[method] = params
					}
				}
			}
		}
		cached, _ = ci.generics.LoadOrStore(m.ClassIdx, args)
	}
	info.genericArgs = cached.(map[uint32][]bool)[idx]
	return info
}

func (e *emitter) callArgs(args []Expr, sig Proto, info *callTypeInfo) string {
	parts := make([]string, len(args))
	unknownTarget := false
	for i, arg := range args {
		if i < len(sig.Params) {
			pt := sig.Params[i]
			generic := info != nil && !info.overloaded && i < len(info.genericArgs) && info.genericArgs[i]
			at := javaExprType(arg)
			if pt.IsRef() && !generic {
				if isNullArgument(arg) || info != nil && info.exactRefs && at.Desc != pt.Desc {
					arg = &CastExpr{To: pt, X: arg}
				} else if at.Desc != pt.Desc {
					// An external declaration can be overloaded or generic; its
					// descriptor alone cannot distinguish them. Expose the exact
					// DEX target without breaking Java's generic inference.
					unknownTarget = true
				}
			} else if !pt.IsUnknown() && !pt.IsRef() && at.Desc != pt.Desc {
				switch {
				case pt.Desc == "Z" && at.IsIntLike():
					arg = &BinExpr{Op: "!=", X: arg, Y: &IntLit{T: TInt}, T: TBool}
				case at.Desc == "Z" && pt.IsIntLike():
					arg = &TernaryExpr{C: arg, A: &IntLit{Val: 1, T: TInt}, B: &IntLit{T: TInt}, T: TInt}
					if pt.Desc != "I" {
						arg = &CastExpr{To: pt, X: arg}
					}
				default:
					arg = &CastExpr{To: pt, X: arg}
				}
			}
		}
		parts[i] = e.expr(arg, precAssign, false)
	}
	text := strings.Join(parts, ", ")
	if unknownTarget {
		var proto strings.Builder
		proto.WriteByte('(')
		for _, pt := range sig.Params {
			proto.WriteString(pt.Desc)
		}
		proto.WriteByte(')')
		proto.WriteString(sig.Ret.Desc)
		text = "/* DEX proto: " + strings.ReplaceAll(proto.String(), "*/", "* /") + " */ " + text
	}
	return text
}

// byte / short have no Java literal syntax. Numeric operators also promote
// narrow integers, regardless of the contextual type attached to the IR.
func javaExprType(arg Expr) Type {
	t := exprType(arg)
	switch n := arg.(type) {
	case *IntLit:
		if t.Desc == "B" || t.Desc == "S" {
			return TInt
		}
	case *BinExpr:
		if t.IsIntLike() && t.Desc != "Z" {
			return TInt
		}
	case *UnExpr:
		if (n.Op == "-" || n.Op == "~") && t.IsIntLike() && t.Desc != "Z" {
			return TInt
		}
	}
	return t
}

func isNullArgument(arg Expr) bool {
	switch n := arg.(type) {
	case *NullLit:
		return true
	case *IntLit:
		return n.Val == 0 && n.T.IsRef()
	}
	return false
}
