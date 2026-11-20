// Package acceptance validates declared artifacts independently of model claims.
// It never runs repository code; named checks require a trusted host runner.
package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var ErrFailed = errors.New("task acceptance failed")

type Artifact struct {
	Path       string          `json:"path"`
	NonEmpty   bool            `json:"non_empty,omitempty"`
	Contains   string          `json:"contains,omitempty"`
	JSONEquals json.RawMessage `json:"json_equals,omitempty"`
}
type Spec struct {
	Files          []Artifact      `json:"files,omitempty"`
	Checks         []string        `json:"checks,omitempty"`
	OutputContains string          `json:"output_contains,omitempty"`
	OutputJSON     json.RawMessage `json:"output_json_equals,omitempty"`
}
type Evidence struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}
type Result struct {
	Declared bool       `json:"declared"`
	Passed   bool       `json:"passed"`
	Evidence []Evidence `json:"evidence,omitempty"`
}
type CheckRunner func(context.Context, string, string) (Evidence, error)

func (s Spec) Declared() bool {
	return len(s.Files) > 0 || len(s.Checks) > 0 || s.OutputContains != "" || len(s.OutputJSON) > 0
}
func (s Spec) Validate() error {
	if len(s.Files) > 32 || len(s.Checks) > 8 || len(s.OutputContains) > 8192 || len(s.OutputJSON) > 1<<20 {
		return fmt.Errorf("acceptance limits exceeded")
	}
	for _, a := range s.Files {
		path := filepath.Clean(filepath.FromSlash(a.Path))
		if a.Path == "" || filepath.IsAbs(path) || path == ".." || strings.HasPrefix(path, ".."+string(os.PathSeparator)) || strings.ContainsAny(path, ":\x00\r\n") || len(a.Contains) > 8192 || len(a.JSONEquals) > 1<<20 {
			return fmt.Errorf("invalid acceptance artifact")
		}
		if len(a.JSONEquals) > 0 && !json.Valid(a.JSONEquals) {
			return fmt.Errorf("invalid expected JSON")
		}
	}
	for _, name := range s.Checks {
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
			return fmt.Errorf("invalid check name")
		}
	}
	if len(s.OutputJSON) > 0 && !json.Valid(s.OutputJSON) {
		return fmt.Errorf("invalid expected output JSON")
	}
	return nil
}
func JSONEqual(a, b []byte) bool {
	decode := func(raw []byte) ([]byte, error) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if e := d.Decode(&v); e != nil {
			return nil, e
		}
		var extra any
		if e := d.Decode(&extra); e != io.EOF {
			return nil, fmt.Errorf("extra JSON data")
		}
		return json.Marshal(v)
	}
	x, e := decode(a)
	if e != nil {
		return false
	}
	y, e := decode(b)
	return e == nil && bytes.Equal(x, y)
}
func Check(ctx context.Context, root, output string, s Spec, run CheckRunner) (Result, error) {
	r := Result{Declared: s.Declared(), Passed: s.Declared()}
	if e := s.Validate(); e != nil {
		return r, e
	}
	if !r.Declared {
		return r, nil
	}
	var dir *os.Root
	if len(s.Files) > 0 {
		var e error
		dir, e = os.OpenRoot(root)
		if e != nil {
			return r, e
		}
		defer dir.Close()
	}
	add := func(name string, passed bool, detail string) {
		r.Evidence = append(r.Evidence, Evidence{Name: name, Passed: passed, Detail: detail})
		r.Passed = r.Passed && passed
	}
	for _, a := range s.Files {
		if e := ctx.Err(); e != nil {
			return r, e
		}
		f, e := dir.Open(filepath.FromSlash(a.Path))
		if e != nil {
			add(a.Path, false, "artifact missing or inaccessible")
			continue
		}
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
			f.Close()
			add(a.Path, false, "artifact must be a regular file at most 2 MiB")
			continue
		}
		b, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
		f.Close()
		if e != nil || len(b) > 2<<20 {
			add(a.Path, false, "artifact could not be read")
			continue
		}
		ok := (!a.NonEmpty || len(bytes.TrimSpace(b)) > 0) && (a.Contains == "" || bytes.Contains(b, []byte(a.Contains))) && (len(a.JSONEquals) == 0 || JSONEqual(b, a.JSONEquals))
		add(a.Path, ok, "artifact content checked")
	}
	if s.OutputContains != "" {
		add("output_contains", strings.Contains(output, s.OutputContains), "assistant output checked")
	}
	if len(s.OutputJSON) > 0 {
		add("output_json", JSONEqual([]byte(output), s.OutputJSON), "structured output checked")
	}
	for _, name := range s.Checks {
		if e := ctx.Err(); e != nil {
			return r, e
		}
		if run == nil {
			add(name, false, "trusted check runner is unavailable")
			continue
		}
		ev, e := run(ctx, root, name)
		if e != nil {
			return r, e
		}
		ev.Name = name
		r.Evidence = append(r.Evidence, ev)
		r.Passed = r.Passed && ev.Passed
	}
	if !r.Passed {
		return r, ErrFailed
	}
	return r, nil
}
