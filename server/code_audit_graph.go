package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CallGraphFunc represents one function/method/closure node in the static
// program graph extracted from a project's source tree.
type CallGraphFunc struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	ShortName      string   `json:"short_name"`
	FilePath       string   `json:"file_path"`
	Language       string   `json:"language"`
	LineStart      int      `json:"line_start"`
	LineEnd        int      `json:"line_end"`
	Calls          []string `json:"calls,omitempty"`
	HasInlineAuth  bool     `json:"has_inline_auth,omitempty"`
	AuthGuardNames []string `json:"auth_guard_names,omitempty"`
}

// CallGraphRoute describes a discovered HTTP endpoint entry point mapped to
// its handler function and detected authentication middleware/annotations.
type CallGraphRoute struct {
	Method         string `json:"method"`
	Path           string `json:"path"`
	FilePath       string `json:"file_path"`
	Line           int    `json:"line"`
	HandlerFuncID  string `json:"handler_func_id"`
	HandlerName    string `json:"handler_name"`
	AuthCoverage   string `json:"auth_coverage"` // protected | missing | unknown
	AuthMiddleware string `json:"auth_middleware,omitempty"`
}

// CallGraphTrace holds the deterministic reverse-BFS reachability result for a
// static code audit hit.
type CallGraphTrace struct {
	Reachable         bool     `json:"reachable"`
	EntryMethod       string   `json:"entry_method,omitempty"`
	EntryRoute        string   `json:"entry_route,omitempty"`
	AuthCoverage      string   `json:"auth_coverage"` // protected | missing | unknown
	AuthMiddleware    string   `json:"auth_middleware,omitempty"`
	CallChain         []string `json:"call_chain,omitempty"`
	MultiFileChain    bool     `json:"multi_file_chain,omitempty"`
	HopCount          int      `json:"hop_count"`
	EnclosingFunc     string   `json:"enclosing_func,omitempty"`
	CrossFileSnippets string   `json:"-"`
}

// CallGraphSummary exposes aggregate static call-graph metrics for the UI/API.
type CallGraphSummary struct {
	FunctionsCount      int              `json:"functions_count"`
	RoutesCount         int              `json:"routes_count"`
	ProtectedRoutes     int              `json:"protected_routes"`
	UnprotectedRoutes   int              `json:"unprotected_routes"`
	CallEdgesCount      int              `json:"call_edges_count"`
	CrossFileEdgesCount int              `json:"cross_file_edges_count"`
	Routes              []CallGraphRoute `json:"routes"`
}

// CodeAuditCallGraph is a deterministic pure-Go program symbol & call graph
// linking HTTP entry points through cross-file callers to candidate sinks.
type CodeAuditCallGraph struct {
	root        string
	funcs       map[string]*CallGraphFunc   // funcID -> func
	byFile      map[string][]*CallGraphFunc // relPath -> funcs sorted by span
	byName      map[string][]*CallGraphFunc // short/qualified name -> funcs
	callers     map[string][]string         // calleeID -> callerIDs
	routes      []CallGraphRoute
	routesByFn  map[string][]CallGraphRoute // handlerFuncID -> routes
	fileLines   map[string][]string         // relPath -> cached lines for snippet slicing
	edgeCount   int
	crossEdges  int
}

var (
	reAuthGuardName = regexp.MustCompile(`(?i)(?:auth|jwt|token|session|login|rbac|perm|permission|acl|role|guard|require_?admin|require_?user|verify_?user|check_?auth|current_?user|preauthorize|secured|rolesallowed|login_required|authenticated)`)

	// Multi-language route & auth patterns (Java/Kotlin/JS/TS/Python/PHP)
	reJavaClassPrefix = regexp.MustCompile(`@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']`)
	reJavaRouteAnn    = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["']`)
	reJavaMethodDecl  = regexp.MustCompile(`^\s*(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?[A-Za-z0-9_<>,\[\]\s?]+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{?`)
	reJavaAuthAnn     = regexp.MustCompile(`@(?:PreAuthorize|Secured|RolesAllowed|RequiresAuthentication|RequiresPermissions|RequiresRoles)\b`)

	reJSFuncDecl    = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|^\s*(?:async\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^)]*\)\s*\{`)
	reJSRouteCall   = regexp.MustCompile(`(?i)\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*["']([^"']+)["']([^)]*)`)
	reJSUseAuth     = regexp.MustCompile(`(?i)\b(?:app|router|server)\.use\s*\([^)]*(auth|jwt|passport|verify|session|guard|protect|rbac)`)
	reNestRouteAnn  = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch|All)\s*\(\s*["']?([^"')]*?)["']?\s*\)`)
	reNestCtrlAnn   = regexp.MustCompile(`@Controller\s*\(\s*["']([^"']+)["']`)
	reNestAuthGuard = regexp.MustCompile(`@UseGuards\s*\(([^)]+)\)`)

	rePyRouteDec  = regexp.MustCompile(`@(?:app|router|bp|blueprint)\.(route|get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']`)
	rePyAuthDec   = regexp.MustCompile(`@(?:login_required|auth_required|jwt_required|permission_required|requires_auth)\b|Depends\s*\(\s*([^)]*(?:auth|user|token|perm|role|admin)[^)]*)\)`)
	rePyFuncDecl  = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	rePHPRouteAttr = regexp.MustCompile(`#\[Route\(\s*["']([^"']+)["']`)
	rePHPRouteCall = regexp.MustCompile(`Route::(get|post|put|delete|patch|any)\s*\(\s*["']([^"']+)["']\s*,\s*\[?[^;]+`)
	rePHPFuncDecl  = regexp.MustCompile(`^\s*(?:public|private|protected)?\s*(?:static\s+)?function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	reGenericCall = regexp.MustCompile(`\b(?:([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\.\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	reControlKw   = map[string]bool{
		"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
		"sizeof": true, "typeof": true, "new": true, "make": true, "len": true, "cap": true,
		"append": true, "delete": true, "close": true, "panic": true, "recover": true, "print": true,
		"println": true, "printf": true, "sprintf": true, "errorf": true, "log": true, "require": true,
		"import": true, "super": true, "this": true, "self": true, "assert": true, "range": true,
	}
)

// buildCodeAuditCallGraph indexes functions, HTTP entry routes, auth middleware
// coverage, and cross-file call edges for deterministic reachability tracing.
func buildCodeAuditCallGraph(root string, relFiles []string) *CodeAuditCallGraph {
	cg := &CodeAuditCallGraph{
		root:       root,
		funcs:      map[string]*CallGraphFunc{},
		byFile:     map[string][]*CallGraphFunc{},
		byName:     map[string][]*CallGraphFunc{},
		callers:    map[string][]string{},
		routesByFn: map[string][]CallGraphRoute{},
		fileLines:  map[string][]string{},
	}
	if root == "" || len(relFiles) == 0 {
		return cg
	}

	// Pass 1: parse files, collect function definitions, inline calls, and route entries.
	for _, rel := range relFiles {
		lang := detectCodeLanguage(rel)
		switch lang {
		case "Go", "Java", "Kotlin", "JavaScript", "TypeScript", "Python", "PHP":
		default:
			continue
		}
		if isLikelyTestFile(rel) {
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
			continue
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		lines := strings.Split(text, "\n")
		cg.fileLines[rel] = lines

		if lang == "Go" {
			cg.indexGoFile(rel, text, lines)
		} else {
			cg.indexHeuristicFile(rel, lang, lines)
		}
	}

	// Sort per-file function spans narrowest-first so nested closures resolve before outer functions.
	for rel := range cg.byFile {
		sort.Slice(cg.byFile[rel], func(i, j int) bool {
			spanI := cg.byFile[rel][i].LineEnd - cg.byFile[rel][i].LineStart
			spanJ := cg.byFile[rel][j].LineEnd - cg.byFile[rel][j].LineStart
			if spanI != spanJ {
				return spanI < spanJ
			}
			return cg.byFile[rel][i].LineStart < cg.byFile[rel][j].LineStart
		})
	}

	// Pass 2: resolve route handler references & build reverse caller adjacency list.
	for i := range cg.routes {
		rt := &cg.routes[i]
		if rt.HandlerFuncID == "" && rt.HandlerName != "" {
			if target := cg.resolveTargetFunc(rt.FilePath, rt.HandlerName); target != nil {
				rt.HandlerFuncID = target.ID
				if rt.AuthCoverage == "missing" && target.HasInlineAuth {
					rt.AuthCoverage = "protected"
					if len(target.AuthGuardNames) > 0 {
						rt.AuthMiddleware = strings.Join(target.AuthGuardNames, ",")
					}
				}
			}
		} else if fn := cg.funcs[rt.HandlerFuncID]; fn != nil && rt.AuthCoverage == "missing" && fn.HasInlineAuth {
			rt.AuthCoverage = "protected"
			if len(fn.AuthGuardNames) > 0 {
				rt.AuthMiddleware = strings.Join(fn.AuthGuardNames, ",")
			}
		}
		if rt.HandlerFuncID != "" {
			cg.routesByFn[rt.HandlerFuncID] = append(cg.routesByFn[rt.HandlerFuncID], *rt)
		}
	}

	seenEdge := map[string]bool{}
	for _, fn := range cg.funcs {
		for _, callSym := range fn.Calls {
			targets := cg.resolveCalleeFuncs(fn.FilePath, callSym)
			for _, callee := range targets {
				if callee.ID == fn.ID {
					continue
				}
				ek := fn.ID + "->" + callee.ID
				if seenEdge[ek] {
					continue
				}
				seenEdge[ek] = true
				cg.callers[callee.ID] = append(cg.callers[callee.ID], fn.ID)
				cg.edgeCount++
				if callee.FilePath != fn.FilePath {
					cg.crossEdges++
				}
			}
		}
	}
	return cg
}

func isLikelyTestFile(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(rel))
	base := filepath.Base(low)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "test.java") ||
		strings.Contains(low, "/__tests__/") ||
		strings.Contains(low, "/testdata/")
}

func (cg *CodeAuditCallGraph) addFunc(fn *CallGraphFunc) {
	if fn == nil || fn.ID == "" {
		return
	}
	cg.funcs[fn.ID] = fn
	cg.byFile[fn.FilePath] = append(cg.byFile[fn.FilePath], fn)
	if fn.ShortName != "" {
		key := strings.ToLower(fn.ShortName)
		cg.byName[key] = append(cg.byName[key], fn)
	}
	if fn.Name != "" && !strings.EqualFold(fn.Name, fn.ShortName) {
		key := strings.ToLower(fn.Name)
		cg.byName[key] = append(cg.byName[key], fn)
	}
}

// ── Go Real AST Indexing ────────────────────────────────────────────────────

func (cg *CodeAuditCallGraph) indexGoFile(rel, text string, lines []string) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, text, 0)
	if err != nil {
		// Fall back gracefully if file has build-tag syntax errors.
		cg.indexHeuristicFile(rel, "Go", lines)
		return
	}

	// Track file/group middleware registrations like r.Use(AuthMiddleware).
	groupAuth := map[string]string{} // router var -> auth middleware name
	groupPrefix := map[string]string{}

	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		startLine := fset.Position(fd.Pos()).Line
		endLine := fset.Position(fd.End()).Line
		shortName := fd.Name.Name
		qualName := shortName
		if fd.Recv != nil && len(fd.Recv.List) > 0 {
			if rType := exprTypeName(fd.Recv.List[0].Type); rType != "" {
				qualName = rType + "." + shortName
			}
		}
		fnID := fmt.Sprintf("%s:%s@%d", rel, qualName, startLine)
		fn := &CallGraphFunc{
			ID:        fnID,
			Name:      qualName,
			ShortName: shortName,
			FilePath:  rel,
			Language:  "Go",
			LineStart: startLine,
			LineEnd:   endLine,
		}
		cg.collectGoBodyCallsAndRoutes(fset, rel, fn, fd.Body, groupPrefix, groupAuth)
		cg.addFunc(fn)
	}
}

func (cg *CodeAuditCallGraph) collectGoBodyCallsAndRoutes(
	fset *token.FileSet,
	rel string,
	owner *CallGraphFunc,
	body *ast.BlockStmt,
	groupPrefix map[string]string,
	groupAuth map[string]string,
) {
	seenCall := map[string]bool{}
	seenAuth := map[string]bool{}
	closureIdx := 0

	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		// Track router group assignments: admin := r.Group("/admin", AuthRequired())
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
			if lhsID, ok := assign.Lhs[0].(*ast.Ident); ok {
				if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && strings.EqualFold(sel.Sel.Name, "Group") {
						parentVar := exprIdentName(sel.X)
						prefix := groupPrefix[parentVar]
						if len(call.Args) >= 1 {
							if lit := stringLitVal(call.Args[0]); lit != "" {
								prefix = joinRoutePaths(prefix, lit)
							}
						}
						groupPrefix[lhsID.Name] = prefix
						if mw := groupAuth[parentVar]; mw != "" {
							groupAuth[lhsID.Name] = mw
						}
						for _, arg := range call.Args[1:] {
							if name := callExprSymbol(arg); reAuthGuardName.MatchString(name) {
								groupAuth[lhsID.Name] = name
							}
						}
					}
				}
			}
		}

		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		sym := callExprSymbol(call.Fun)
		if sym != "" && !seenCall[sym] {
			seenCall[sym] = true
			owner.Calls = append(owner.Calls, sym)
		}
		if sym != "" && reAuthGuardName.MatchString(sym) && !seenAuth[sym] {
			seenAuth[sym] = true
			owner.HasInlineAuth = true
			owner.AuthGuardNames = append(owner.AuthGuardNames, sym)
		}

		// Detect router.Use(authMiddleware)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Use" {
			routerVar := exprIdentName(sel.X)
			for _, arg := range call.Args {
				if name := callExprSymbol(arg); reAuthGuardName.MatchString(name) {
					groupAuth[routerVar] = name
				}
			}
		}

		// Detect HTTP route registration: mux.HandleFunc("/api/x", handler), r.POST("/api/x", authMW, handler)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			httpMethod := goRouteRegistrationMethod(sel.Sel.Name)
			if httpMethod != "" && len(call.Args) >= 2 {
				rawPattern := stringLitVal(call.Args[0])
				if rawPattern != "" {
					method, routePath := parseGoRoutePattern(httpMethod, rawPattern)
					routerVar := exprIdentName(sel.X)
					if pfx := groupPrefix[routerVar]; pfx != "" {
						routePath = joinRoutePaths(pfx, routePath)
					}

					// Inspect middleware args and handler arg (last arg is usually handler).
					authMW := groupAuth[routerVar]
					var handlerExpr ast.Expr
					for idx, arg := range call.Args[1:] {
						argSym := callExprSymbol(arg)
						if reAuthGuardName.MatchString(argSym) {
							authMW = argSym
						}
						// Handle wrapper pattern: mux.HandleFunc("/x", RequireAuth(ctrl.Export))
						if wrapCall, isWrap := arg.(*ast.CallExpr); isWrap {
							wrapName := callExprSymbol(wrapCall.Fun)
							if reAuthGuardName.MatchString(wrapName) {
								authMW = wrapName
								if len(wrapCall.Args) > 0 {
									handlerExpr = wrapCall.Args[len(wrapCall.Args)-1]
									continue
								}
							}
						}
						if idx == len(call.Args)-2 {
							handlerExpr = arg
						}
					}

					authCov := "missing"
					if authMW != "" {
						authCov = "protected"
					}
					routeLine := fset.Position(call.Pos()).Line
					rt := CallGraphRoute{
						Method:         method,
						Path:           routePath,
						FilePath:       rel,
						Line:           routeLine,
						AuthCoverage:   authCov,
						AuthMiddleware: authMW,
					}

					switch h := handlerExpr.(type) {
					case *ast.FuncLit:
						closureIdx++
						cStart := fset.Position(h.Pos()).Line
						cEnd := fset.Position(h.End()).Line
						cName := fmt.Sprintf("%s.handler#%d", owner.Name, closureIdx)
						cID := fmt.Sprintf("%s:%s@%d", rel, cName, cStart)
						cFn := &CallGraphFunc{
							ID:        cID,
							Name:      cName,
							ShortName: cName,
							FilePath:  rel,
							Language:  "Go",
							LineStart: cStart,
							LineEnd:   cEnd,
						}
						cg.collectGoBodyCallsAndRoutes(fset, rel, cFn, h.Body, groupPrefix, groupAuth)
						cg.addFunc(cFn)
						rt.HandlerFuncID = cID
						rt.HandlerName = cName
						if cFn.HasInlineAuth && rt.AuthCoverage == "missing" {
							rt.AuthCoverage = "protected"
							rt.AuthMiddleware = strings.Join(cFn.AuthGuardNames, ",")
						}
					default:
						if hName := callExprSymbol(handlerExpr); hName != "" {
							rt.HandlerName = hName
						}
					}
					cg.routes = append(cg.routes, rt)
				}
			}
		}
		return true
	})
}

func goRouteRegistrationMethod(selName string) string {
	switch selName {
	case "HandleFunc", "Handle", "Any":
		return "ANY"
	case "GET", "Get":
		return "GET"
	case "POST", "Post":
		return "POST"
	case "PUT", "Put":
		return "PUT"
	case "DELETE", "Delete":
		return "DELETE"
	case "PATCH", "Patch":
		return "PATCH"
	default:
		return ""
	}
}

func parseGoRoutePattern(defaultMethod, raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	// Go 1.22 ServeMux pattern: "POST /api/v1/orders"
	if sp := strings.IndexByte(raw, ' '); sp > 0 {
		m := strings.ToUpper(strings.TrimSpace(raw[:sp]))
		switch m {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			return m, strings.TrimSpace(raw[sp+1:])
		}
	}
	return defaultMethod, raw
}

func exprTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return exprTypeName(t.X)
	case *ast.IndexExpr:
		return exprTypeName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return ""
	}
}

func exprIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	default:
		return ""
	}
}

func callExprSymbol(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		lhs := exprIdentName(x.X)
		if lhs != "" {
			return lhs + "." + x.Sel.Name
		}
		return x.Sel.Name
	case *ast.CallExpr:
		return callExprSymbol(x.Fun)
	default:
		return ""
	}
}

func stringLitVal(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s := lit.Value
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '`' && s[len(s)-1] == '`')) {
		return s[1 : len(s)-1]
	}
	return ""
}

// ── Multi-Language Structured Symbol & Route Extractor ──────────────────────

func (cg *CodeAuditCallGraph) indexHeuristicFile(rel, lang string, lines []string) {
	classPrefix := ""
	fileHasAuthMiddleware := false
	fileAuthName := ""

	for _, line := range lines {
		if m := reJavaClassPrefix.FindStringSubmatch(line); len(m) > 1 && classPrefix == "" {
			classPrefix = m[1]
		}
		if m := reNestCtrlAnn.FindStringSubmatch(line); len(m) > 1 && classPrefix == "" {
			classPrefix = m[1]
		}
		if m := reJSUseAuth.FindStringSubmatch(line); len(m) > 1 {
			fileHasAuthMiddleware = true
			fileAuthName = m[1]
		}
	}

	type pendingRoute struct {
		method   string
		path     string
		line     int
		authCov  string
		authName string
	}
	var pending *pendingRoute

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		lineNum := i + 1

		// Check route decorators / annotations directly preceding a method.
		if lang == "Java" || lang == "Kotlin" {
			if m := reJavaRouteAnn.FindStringSubmatch(line); len(m) > 2 {
				meth := strings.ToUpper(m[1])
				if meth == "REQUEST" {
					meth = "ANY"
				}
				pending = &pendingRoute{
					method:  meth,
					path:    joinRoutePaths(classPrefix, m[2]),
					line:    lineNum,
					authCov: "missing",
				}
				if hasAuthNearby(lines, i, 4, reJavaAuthAnn) {
					pending.authCov = "protected"
					pending.authName = "annotation_guard"
				}
				continue
			}
			if m := reJavaMethodDecl.FindStringSubmatch(line); len(m) > 1 {
				name := m[1]
				if !reControlKw[strings.ToLower(name)] {
					endIdx := scanBraceBlockEnd(lines, i)
					fn := cg.buildHeuristicFunc(rel, lang, name, i, endIdx, lines)
					cg.addFunc(fn)
					if pending != nil && lineNum-pending.line <= 6 {
						cov := pending.authCov
						mw := pending.authName
						if cov == "missing" && fn.HasInlineAuth {
							cov = "protected"
							mw = strings.Join(fn.AuthGuardNames, ",")
						}
						cg.routes = append(cg.routes, CallGraphRoute{
							Method:         pending.method,
							Path:           pending.path,
							FilePath:       rel,
							Line:           pending.line,
							HandlerFuncID:  fn.ID,
							HandlerName:    fn.Name,
							AuthCoverage:   cov,
							AuthMiddleware: mw,
						})
						pending = nil
					}
					continue
				}
			}
		}

		if lang == "JavaScript" || lang == "TypeScript" {
			if m := reNestRouteAnn.FindStringSubmatch(line); len(m) > 2 {
				pending = &pendingRoute{
					method:  strings.ToUpper(m[1]),
					path:    joinRoutePaths(classPrefix, m[2]),
					line:    lineNum,
					authCov: "missing",
				}
				if hasAuthNearby(lines, i, 4, reNestAuthGuard) {
					pending.authCov = "protected"
					pending.authName = "UseGuards"
				}
				continue
			}
			if m := reJSRouteCall.FindStringSubmatch(line); len(m) > 3 {
				meth := strings.ToUpper(m[1])
				if meth == "ALL" || meth == "USE" {
					meth = "ANY"
				}
				if meth != "ANY" || strings.HasPrefix(m[2], "/") {
					rest := m[3]
					authCov := "missing"
					authName := ""
					if fileHasAuthMiddleware {
						authCov = "protected"
						authName = fileAuthName
					}
					if reAuthGuardName.MatchString(rest) {
						authCov = "protected"
						authName = "route_middleware"
					}
					endIdx := scanBraceBlockEnd(lines, i)
					handlerName := fmt.Sprintf("route_%s_%d", strings.ToLower(meth), lineNum)
					fn := cg.buildHeuristicFunc(rel, lang, handlerName, i, endIdx, lines)
					cg.addFunc(fn)
					cg.routes = append(cg.routes, CallGraphRoute{
						Method:         meth,
						Path:           joinRoutePaths(classPrefix, m[2]),
						FilePath:       rel,
						Line:           lineNum,
						HandlerFuncID:  fn.ID,
						HandlerName:    fn.Name,
						AuthCoverage:   authCov,
						AuthMiddleware: authName,
					})
					continue
				}
			}
			if m := reJSFuncDecl.FindStringSubmatch(line); len(m) > 3 {
				name := firstNonEmpty(m[1], m[2], m[3])
				if name != "" && !reControlKw[strings.ToLower(name)] {
					endIdx := scanBraceBlockEnd(lines, i)
					fn := cg.buildHeuristicFunc(rel, lang, name, i, endIdx, lines)
					cg.addFunc(fn)
					if pending != nil && lineNum-pending.line <= 6 {
						cg.routes = append(cg.routes, CallGraphRoute{
							Method:         pending.method,
							Path:           pending.path,
							FilePath:       rel,
							Line:           pending.line,
							HandlerFuncID:  fn.ID,
							HandlerName:    fn.Name,
							AuthCoverage:   pending.authCov,
							AuthMiddleware: pending.authName,
						})
						pending = nil
					}
				}
			}
		}

		if lang == "Python" {
			if m := rePyRouteDec.FindStringSubmatch(line); len(m) > 2 {
				meth := strings.ToUpper(m[1])
				if meth == "ROUTE" {
					meth = "ANY"
				}
				pending = &pendingRoute{
					method:  meth,
					path:    m[2],
					line:    lineNum,
					authCov: "missing",
				}
				if hasAuthNearby(lines, i, 4, rePyAuthDec) {
					pending.authCov = "protected"
					pending.authName = "decorator_or_depends"
				}
				continue
			}
			if m := rePyFuncDecl.FindStringSubmatch(line); len(m) > 2 {
				indent := len(m[1])
				name := m[2]
				endIdx := scanPythonBlockEnd(lines, i, indent)
				fn := cg.buildHeuristicFunc(rel, lang, name, i, endIdx, lines)
				if rePyAuthDec.MatchString(line) {
					fn.HasInlineAuth = true
					fn.AuthGuardNames = append(fn.AuthGuardNames, "Depends")
				}
				cg.addFunc(fn)
				if pending != nil && lineNum-pending.line <= 5 {
					cov := pending.authCov
					mw := pending.authName
					if cov == "missing" && fn.HasInlineAuth {
						cov = "protected"
						mw = strings.Join(fn.AuthGuardNames, ",")
					}
					cg.routes = append(cg.routes, CallGraphRoute{
						Method:         pending.method,
						Path:           pending.path,
						FilePath:       rel,
						Line:           pending.line,
						HandlerFuncID:  fn.ID,
						HandlerName:    fn.Name,
						AuthCoverage:   cov,
						AuthMiddleware: mw,
					})
					pending = nil
				}
			}
		}

		if lang == "PHP" {
			if m := rePHPRouteAttr.FindStringSubmatch(line); len(m) > 1 {
				pending = &pendingRoute{method: "ANY", path: m[1], line: lineNum, authCov: "missing"}
				continue
			}
			if m := rePHPRouteCall.FindStringSubmatch(line); len(m) > 2 {
				authCov := "missing"
				authName := ""
				if strings.Contains(strings.ToLower(line), "middleware") && reAuthGuardName.MatchString(line) {
					authCov = "protected"
					authName = "laravel_middleware"
				}
				cg.routes = append(cg.routes, CallGraphRoute{
					Method:         strings.ToUpper(m[1]),
					Path:           m[2],
					FilePath:       rel,
					Line:           lineNum,
					AuthCoverage:   authCov,
					AuthMiddleware: authName,
				})
			}
			if m := rePHPFuncDecl.FindStringSubmatch(line); len(m) > 1 {
				name := m[1]
				endIdx := scanBraceBlockEnd(lines, i)
				fn := cg.buildHeuristicFunc(rel, lang, name, i, endIdx, lines)
				cg.addFunc(fn)
				if pending != nil && lineNum-pending.line <= 5 {
					cg.routes = append(cg.routes, CallGraphRoute{
						Method:         pending.method,
						Path:           pending.path,
						FilePath:       rel,
						Line:           pending.line,
						HandlerFuncID:  fn.ID,
						HandlerName:    fn.Name,
						AuthCoverage:   pending.authCov,
						AuthMiddleware: pending.authName,
					})
					pending = nil
				}
			}
		}
	}
}

func (cg *CodeAuditCallGraph) buildHeuristicFunc(rel, lang, name string, startIdx, endIdx int, lines []string) *CallGraphFunc {
	fn := &CallGraphFunc{
		ID:        fmt.Sprintf("%s:%s@%d", rel, name, startIdx+1),
		Name:      name,
		ShortName: name,
		FilePath:  rel,
		Language:  lang,
		LineStart: startIdx + 1,
		LineEnd:   endIdx + 1,
	}
	seenCall := map[string]bool{}
	seenAuth := map[string]bool{}
	for idx := startIdx; idx <= endIdx && idx < len(lines); idx++ {
		ln := lines[idx]
		for _, m := range reGenericCall.FindAllStringSubmatch(ln, -1) {
			if len(m) < 3 {
				continue
			}
			callee := m[2]
			low := strings.ToLower(callee)
			if reControlKw[low] || strings.EqualFold(callee, name) {
				continue
			}
			sym := callee
			if m[1] != "" {
				sym = m[1] + "." + callee
			}
			if !seenCall[sym] {
				seenCall[sym] = true
				fn.Calls = append(fn.Calls, sym)
			}
			if reAuthGuardName.MatchString(sym) && !seenAuth[sym] {
				seenAuth[sym] = true
				fn.HasInlineAuth = true
				fn.AuthGuardNames = append(fn.AuthGuardNames, sym)
			}
		}
	}
	return fn
}

func hasAuthNearby(lines []string, center, radius int, re *regexp.Regexp) bool {
	start := center - radius
	if start < 0 {
		start = 0
	}
	end := center + radius
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for i := start; i <= end; i++ {
		if re.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func scanBraceBlockEnd(lines []string, startIdx int) int {
	depth := 0
	opened := false
	limit := startIdx + 220
	if limit >= len(lines) {
		limit = len(lines) - 1
	}
	for i := startIdx; i <= limit; i++ {
		for _, ch := range lines[i] {
			if ch == '{' {
				depth++
				opened = true
			} else if ch == '}' {
				depth--
				if opened && depth <= 0 {
					return i
				}
			}
		}
	}
	return limit
}

func scanPythonBlockEnd(lines []string, startIdx, baseIndent int) int {
	limit := startIdx + 180
	if limit >= len(lines) {
		limit = len(lines) - 1
	}
	lastBody := startIdx
	for i := startIdx + 1; i <= limit; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		curIndent := len(lines[i]) - len(strings.TrimLeft(lines[i], " \t"))
		if curIndent <= baseIndent {
			return lastBody
		}
		lastBody = i
	}
	return lastBody
}

func joinRoutePaths(prefix, suffix string) string {
	prefix = strings.TrimSpace(prefix)
	suffix = strings.TrimSpace(suffix)
	if prefix == "" {
		if suffix != "" && !strings.HasPrefix(suffix, "/") {
			return "/" + suffix
		}
		return suffix
	}
	if suffix == "" {
		if !strings.HasPrefix(prefix, "/") {
			return "/" + prefix
		}
		return prefix
	}
	p := "/" + strings.Trim(prefix, "/")
	s := strings.TrimLeft(suffix, "/")
	if s == "" {
		return p
	}
	return p + "/" + s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ── Symbol Resolution & Reverse-BFS Reachability ────────────────────────────

func (cg *CodeAuditCallGraph) resolveTargetFunc(fromFile, sym string) *CallGraphFunc {
	cands := cg.resolveCalleeFuncs(fromFile, sym)
	if len(cands) == 0 {
		return nil
	}
	return cands[0]
}

func (cg *CodeAuditCallGraph) resolveCalleeFuncs(fromFile, sym string) []*CallGraphFunc {
	sym = strings.TrimSpace(sym)
	if sym == "" {
		return nil
	}
	lowFull := strings.ToLower(sym)
	short := sym
	if dot := strings.LastIndexByte(sym, '.'); dot >= 0 && dot+1 < len(sym) {
		short = sym[dot+1:]
	}
	lowShort := strings.ToLower(short)

	// Prefer exact qualified match, then short name match; cap fan-out to avoid noisy common names.
	cands := cg.byName[lowFull]
	if len(cands) == 0 {
		cands = cg.byName[lowShort]
	}
	if len(cands) == 0 || len(cands) > 8 {
		return nil
	}
	// Prefer same-file or receiver-matching candidates first.
	ordered := make([]*CallGraphFunc, len(cands))
	copy(ordered, cands)
	sort.SliceStable(ordered, func(i, j int) bool {
		si := 0
		sj := 0
		if ordered[i].FilePath == fromFile {
			si += 2
		}
		if ordered[j].FilePath == fromFile {
			sj += 2
		}
		if strings.EqualFold(ordered[i].Name, sym) {
			si += 3
		}
		if strings.EqualFold(ordered[j].Name, sym) {
			sj += 3
		}
		return si > sj
	})
	return ordered
}

// TraceHit computes the shortest static call path from any HTTP entry route to
// the function enclosing (filePath, line).
func (cg *CodeAuditCallGraph) TraceHit(filePath string, line int) *CallGraphTrace {
	trace := &CallGraphTrace{
		AuthCoverage: "unknown",
	}
	if cg == nil {
		return trace
	}
	filePath = filepath.ToSlash(filePath)
	enclosing := cg.findEnclosingFunc(filePath, line)
	if enclosing == nil {
		return trace
	}
	trace.EnclosingFunc = fmt.Sprintf("%s @ %s:%d", enclosing.Name, enclosing.FilePath, enclosing.LineStart)

	type bfsItem struct {
		fnID string
		path []string // sink -> ... -> entry
	}
	queue := []bfsItem{{fnID: enclosing.ID, path: []string{enclosing.ID}}}
	visited := map[string]bool{enclosing.ID: true}

	var matchedRoute *CallGraphRoute
	var matchedPath []string // ordered entry -> ... -> sink

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if rts := cg.routesByFn[cur.fnID]; len(rts) > 0 {
			// Prefer an unprotected route if multiple routes enter the same handler.
			chosen := rts[0]
			for _, candidate := range rts[1:] {
				if candidate.AuthCoverage == "missing" && chosen.AuthCoverage != "missing" {
					chosen = candidate
					break
				}
			}
			matchedRoute = &chosen
			matchedPath = make([]string, len(cur.path))
			for i := range cur.path {
				matchedPath[i] = cur.path[len(cur.path)-1-i]
			}
			break
		}
		if len(cur.path) >= 6 {
			continue
		}
		for _, callerID := range cg.callers[cur.fnID] {
			if visited[callerID] {
				continue
			}
			visited[callerID] = true
			nextPath := make([]string, len(cur.path)+1)
			copy(nextPath, cur.path)
			nextPath[len(cur.path)] = callerID
			queue = append(queue, bfsItem{fnID: callerID, path: nextPath})
		}
	}

	if matchedRoute == nil {
		return trace
	}

	trace.Reachable = true
	trace.EntryMethod = matchedRoute.Method
	trace.EntryRoute = matchedRoute.Path
	trace.AuthCoverage = matchedRoute.AuthCoverage
	trace.AuthMiddleware = matchedRoute.AuthMiddleware
	trace.HopCount = len(matchedPath)

	// Check if any intermediate caller along the chain has an inline auth guard.
	if trace.AuthCoverage == "missing" {
		for _, fnID := range matchedPath {
			if fn := cg.funcs[fnID]; fn != nil && fn.HasInlineAuth {
				trace.AuthCoverage = "protected"
				trace.AuthMiddleware = strings.Join(fn.AuthGuardNames, ",")
				break
			}
		}
	}

	filesSeen := map[string]bool{}
	var chainLabels []string
	var snipBuilder strings.Builder
	for idx, fnID := range matchedPath {
		fn := cg.funcs[fnID]
		if fn == nil {
			continue
		}
		filesSeen[fn.FilePath] = true
		label := fmt.Sprintf("%s (%s:%d)", fn.Name, fn.FilePath, fn.LineStart)
		if idx == 0 {
			label = fmt.Sprintf("%s %s -> %s", matchedRoute.Method, matchedRoute.Path, label)
		}
		chainLabels = append(chainLabels, label)

		// Include concise caller code slices for cross-file LLM review (skip the final sink file itself).
		if fn.FilePath != filePath {
			if lines := cg.fileLines[fn.FilePath]; len(lines) > 0 {
				sIdx := fn.LineStart - 1
				eIdx := fn.LineEnd
				if sIdx < 0 {
					sIdx = 0
				}
				if eIdx > len(lines) {
					eIdx = len(lines)
				}
				if eIdx-sIdx > 30 {
					eIdx = sIdx + 30
				}
				fmt.Fprintf(&snipBuilder, "\n--- 调用链上游 [%d] %s (%s:L%d-%d) ---\n", idx+1, fn.Name, fn.FilePath, sIdx+1, eIdx)
				for ln := sIdx; ln < eIdx; ln++ {
					fmt.Fprintf(&snipBuilder, "%4d | %s\n", ln+1, lines[ln])
				}
			}
		}
	}
	trace.CallChain = chainLabels
	trace.MultiFileChain = len(filesSeen) > 1
	trace.CrossFileSnippets = snipBuilder.String()
	return trace
}

func (cg *CodeAuditCallGraph) findEnclosingFunc(filePath string, line int) *CallGraphFunc {
	fns := cg.byFile[filePath]
	for _, fn := range fns {
		if line >= fn.LineStart && line <= fn.LineEnd {
			return fn
		}
	}
	return nil
}

// Summary returns aggregate call-graph statistics and discovered routes.
func (cg *CodeAuditCallGraph) Summary() CallGraphSummary {
	out := CallGraphSummary{
		FunctionsCount:      len(cg.funcs),
		RoutesCount:         len(cg.routes),
		CallEdgesCount:      cg.edgeCount,
		CrossFileEdgesCount: cg.crossEdges,
		Routes:              make([]CallGraphRoute, 0, len(cg.routes)),
	}
	for _, rt := range cg.routes {
		switch rt.AuthCoverage {
		case "protected":
			out.ProtectedRoutes++
		case "missing":
			out.UnprotectedRoutes++
		}
		out.Routes = append(out.Routes, rt)
	}
	sort.Slice(out.Routes, func(i, j int) bool {
		if out.Routes[i].Path != out.Routes[j].Path {
			return out.Routes[i].Path < out.Routes[j].Path
		}
		return out.Routes[i].Method < out.Routes[j].Method
	})
	if len(out.Routes) > 200 {
		out.Routes = out.Routes[:200]
	}
	return out
}

// formatTraceForTaintHint formats a concise deterministic call-graph annotation
// stored into CodeAuditFinding.TaintHint and parsed when promoting to SourceSink.
func formatTraceForTaintHint(baseTaint string, tr *CallGraphTrace) string {
	if tr == nil {
		return baseTaint
	}
	var prefix string
	if tr.Reachable {
		authTag := "鉴权未知"
		switch tr.AuthCoverage {
		case "missing":
			authTag = "鉴权缺失"
		case "protected":
			authTag = "有鉴权中间件"
			if tr.AuthMiddleware != "" {
				authTag += ":" + tr.AuthMiddleware
			}
		}
		scopeTag := "单文件"
		if tr.MultiFileChain {
			scopeTag = fmt.Sprintf("跨文件%d跳", tr.HopCount)
		}
		prefix = fmt.Sprintf("【调用图可达·%s·%s】%s", scopeTag, authTag, strings.Join(tr.CallChain, " → "))
	} else if tr.EnclosingFunc != "" {
		prefix = fmt.Sprintf("【静态未检出HTTP入口可达】所在函数: %s", tr.EnclosingFunc)
	}
	if prefix == "" {
		return baseTaint
	}
	if strings.TrimSpace(baseTaint) == "" {
		return prefix
	}
	return prefix + " | " + baseTaint
}

func parseRouteMethodAndPath(routeHint string) (method, path string) {
	routeHint = strings.TrimSpace(routeHint)
	if routeHint == "" {
		return "", ""
	}
	if sp := strings.IndexByte(routeHint, ' '); sp > 0 {
		m := strings.ToUpper(strings.TrimSpace(routeHint[:sp]))
		switch m {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "ANY":
			if m == "ANY" {
				return "", strings.TrimSpace(routeHint[sp+1:])
			}
			return m, strings.TrimSpace(routeHint[sp+1:])
		}
	}
	return "", routeHint
}

func parseAuthGapFromTaintHint(taintHint string) (authGap, authGapNote string) {
	switch {
	case strings.Contains(taintHint, "·鉴权缺失】"):
		return "missing", "静态调用图追踪 HTTP 入口至 Sink 全链路未检测到鉴权中间件或鉴权注解"
	case strings.Contains(taintHint, "·有鉴权中间件"):
		return "protected", "静态调用图检测到鉴权中间件/注解，需进一步验证细粒度对象越权或绕过"
	default:
		return "unknown", ""
	}
}
