package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed python_ast.py
var pythonASTScript string

type astStatement struct {
	Target  string
	Expr    string
	Line    int
	Returns bool
}
type astFunction struct {
	Name   string
	Params []string
	Body   []astStatement
}
type astImport struct {
	Module string
	Name   string
}
type astResult struct {
	Functions []astFunction
	Imports   map[string]astImport
}
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, fmt.Errorf("parser output exceeds limit")
	}
	return b.Buffer.Write(p)
}

func PythonExecutable() (string, error) {
	if p := os.Getenv("XBAI_AUDIT_PYTHON"); p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("XBAI_AUDIT_PYTHON must be absolute")
		}
		return p, nil
	}
	for _, name := range []string{"python.exe", "python", "python3"} {
		if p, e := exec.LookPath(name); e == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("Python AST parser unavailable; configure XBAI_AUDIT_PYTHON")
}
func ProbePython(ctx context.Context) error {
	_, e := parsePythonAST(ctx, "parser-probe.py", "pass\n")
	return e
}
func parsePythonAST(ctx context.Context, path, source string) ([]function, error) {
	exe, e := PythonExecutable()
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd, e := pythonCommand(ctx, exe, pythonASTScript)
	if e != nil {
		return nil, e
	}
	// The interpreter is never launched from the target directory. -I -S
	// prevents target imports, PYTHONPATH and user/site initialization.
	cmd.Dir = os.TempDir()
	payload, _ := json.Marshal(map[string]string{"path": path, "source": source})
	cmd.Stdin = bytes.NewReader(payload)
	out := &limitedBuffer{max: 8 << 20}
	errors := &limitedBuffer{max: 16 << 10}
	cmd.Stdout = out
	cmd.Stderr = errors
	if e = cmd.Run(); e != nil {
		return nil, fmt.Errorf("Python AST parse %s failed: %w: %s", path, e, strings.TrimSpace(errors.String()))
	}
	var parsed astResult
	if e = json.Unmarshal(out.Bytes(), &parsed); e != nil {
		return nil, e
	}
	return qualifyFunctions(path, "python", parsed), nil
}
func symbol(path, name string) string {
	normalized := filepath.ToSlash(filepath.Clean(path))
	normalized = strings.TrimSuffix(normalized, filepath.Ext(normalized))
	h := sha256.Sum256([]byte(normalized))
	return "__file_" + hex.EncodeToString(h[:6]) + "_" + name
}
func qualifyFunctions(path, lang string, r astResult) []function {
	resolver := map[string]string{}
	for _, f := range r.Functions {
		resolver[f.Name] = symbol(path, f.Name)
	}
	for _, f := range r.Functions {
		if strings.HasPrefix(f.Name, "<module>") {
			for _, st := range f.Body {
				if st.Target != "" {
					if _, ok := resolver[st.Target]; !ok {
						resolver[st.Target] = symbol(path, "binding:"+st.Target)
					}
				}
			}
		}
	}
	for local, imp := range r.Imports {
		target := imp.Module
		if lang == "python" {
			if strings.HasPrefix(target, ".") {
				target = filepath.Join(filepath.Dir(path), strings.TrimPrefix(target, "."))
			}
			target = strings.ReplaceAll(target, ".", "/") + ".py"
		} else {
			if !strings.HasPrefix(target, ".") {
				continue
			}
			target = filepath.Join(filepath.Dir(path), target)
			if filepath.Ext(target) == "" {
				target += ".js"
			}
		}
		if imp.Name == "*" {
			resolver[local] = symbol(target, "")
		} else {
			resolver[local] = symbol(target, imp.Name)
		}
	}
	var out []function
	for _, raw := range r.Functions {
		f := function{name: symbol(path, raw.Name), path: path, language: lang, group: lang, params: raw.Params, resolve: resolver}
		for _, st := range raw.Body {
			f.body = append(f.body, statement{target: st.Target, expr: st.Expr, line: st.Line, returns: st.Returns})
		}
		out = append(out, f)
	}
	return out
}
