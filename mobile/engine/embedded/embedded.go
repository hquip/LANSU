// Package embedded exposes the native ASC pipeline to desktop hosts without
// importing internal packages or starting the bundled HTTP GUI.
package embedded

import (
	"archive/zip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"lansu/mobileengine/internal/decompile"
	"lansu/mobileengine/internal/findrefs"
	protected "lansu/mobileengine/internal/output"
	"lansu/mobileengine/internal/scan"
)

type Request struct {
	Action string `json:"action"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Class  string `json:"class"`
	Kind   string `json:"kind"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"`
	All    bool   `json:"all"`
	Output string `json:"output"`
}
type Class struct {
	Name string `json:"name"`
	Dex  string `json:"dex"`
}
type Reference struct {
	Class   string   `json:"class"`
	Method  string   `json:"method"`
	Dex     string   `json:"dex"`
	Matched []string `json:"matched"`
}
type Component struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Exported string `json:"exported"`
}
type Result struct {
	Partial         bool        `json:"partial"`
	Methods         int         `json:"methods"`
	FallbackMethods int         `json:"fallback_methods"`
	WarningCount    int         `json:"warning_count"`
	Action          string      `json:"action"`
	IsAPK           bool        `json:"isAPK"`
	Package         string      `json:"package"`
	Version         string      `json:"version"`
	DexCount        int         `json:"dexCount"`
	Total           int         `json:"total"`
	Classes         []Class     `json:"classes"`
	References      []Reference `json:"references"`
	Manifest        string      `json:"manifest"`
	Permissions     []string    `json:"permissions"`
	Components      []Component `json:"components"`
	Source          string      `json:"source"`
	Class           string      `json:"class"`
	SourceTruncated bool        `json:"sourceTruncated"`
	Written         int         `json:"written"`
	Output          string      `json:"output"`
	Warnings        []string    `json:"warnings"`
}
type Progress struct {
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Message string `json:"message"`
}

// Execute opens and closes a workspace per operation. Hosts may run this in an
// isolated child process to impose hard cancellation even on malformed DEX data.
func Execute(ctx context.Context, req Request, progress func(Progress)) (out Result, err error) {
	defer func() {
		if value := recover(); value != nil {
			err = fmt.Errorf("ASC 解析失败: %v", value)
		}
	}()
	if err = ctx.Err(); err != nil {
		return
	}
	switch req.Action {
	case "inspect", "list", "class", "refs", "dump":
	default:
		return out, fmt.Errorf("未知 ASC 操作 %q", req.Action)
	}
	ws, err := scan.Open(req.Path)
	if err != nil {
		return out, err
	}
	defer ws.Close()
	out.Action, out.IsAPK, out.DexCount = req.Action, ws.IsAPK(), ws.NumEntries()
	out.Classes, out.References, out.Permissions, out.Components, out.Warnings = []Class{}, []Reference{}, []string{}, []Component{}, []string{}
	if req.Limit < 1 || req.Limit > 1000 {
		req.Limit = 200
	}
	if req.Offset < 0 {
		return out, fmt.Errorf("分页起点不能为负数")
	}
	if req.Action == "inspect" {
		if ws.IsAPK() {
			out.Manifest, err = ws.Manifest()
			if err != nil {
				out.Warnings = append(out.Warnings, err.Error())
				out.Partial = true
				out.WarningCount++
				err = nil
			} else {
				readManifest(&out)
			}
		}
	}
	if req.Action == "class" {
		if strings.TrimSpace(req.Class) == "" {
			return out, fmt.Errorf("请选择一个类")
		}
		out.Class = findrefs.FormatClassName(req.Class)
		file, _, e := ws.FindClass(ctx, out.Class, 1)
		if e != nil {
			return out, e
		}
		definition, ok := file.FindClassDef(out.Class)
		if !ok {
			return out, fmt.Errorf("class not found: %s", out.Class)
		}
		out.Source = renderClass(decompile.New(file, decompile.DefaultOptions()).ClassSrc(definition), &out)
		if len(out.Source) > 32<<20 {
			return out, errors.New("class source exceeds 32 MiB")
		}
		if err == nil && req.Output != "" {
			err = protected.WriteFile(req.Path, req.Output, []byte(out.Source), 0600)
			out.Output = req.Output
		}
		if len(out.Source) > 2<<20 {
			out.Source = out.Source[:2<<20]
			out.SourceTruncated = true
		}
		return out, err
	}
	if req.Action == "refs" {
		return search(ctx, ws, req, out)
	}
	// One worker keeps metadata memory bounded and makes archive output order
	// deterministic. Return DEX failures instead of silently skipping bad units.
	var classes []Class
	needle := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(req.Query), ".", "/"))
	err = ws.ForEach(ctx, 1, func(unit scan.Unit) ([]string, error) {
		for i := uint32(0); i < unit.File.NumClassDefs(); i++ {
			if e := ctx.Err(); e != nil {
				return nil, e
			}
			name := unit.File.TypeName(unit.File.ClassDef(i).ClassIdx)
			if needle == "" || strings.Contains(strings.ToLower(name), needle) {
				classes = append(classes, Class{name, unit.Name})
			}
		}
		return nil, nil
	}, func(scan.Result) bool { return true })
	if err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	sort.SliceStable(classes, func(i, j int) bool {
		if classes[i].Name == classes[j].Name {
			return classes[i].Dex < classes[j].Dex
		}
		return classes[i].Name < classes[j].Name
	})
	out.Total = len(classes)
	if req.Action == "dump" {
		return dump(ctx, ws, req, out, classes, progress)
	}
	start := min(req.Offset, len(classes))
	end := min(start+req.Limit, len(classes))
	out.Classes = append(out.Classes, classes[start:end]...)
	return out, nil
}

func readManifest(out *Result) {
	decoder := xml.NewDecoder(strings.NewReader(out.Manifest))
	for {
		token, err := decoder.Token()
		if err != nil {
			return
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, attr := range element.Attr {
			attrs[attr.Name.Local] = attr.Value
		}
		switch element.Name.Local {
		case "manifest":
			out.Package, out.Version = attrs["package"], attrs["versionName"]
		case "uses-permission", "uses-permission-sdk-23":
			out.Permissions = append(out.Permissions, attrs["name"])
		case "activity", "activity-alias", "service", "receiver", "provider":
			exported := attrs["exported"]
			if exported == "" {
				exported = "未显式声明"
			}
			out.Components = append(out.Components, Component{element.Name.Local, attrs["name"], exported})
		}
	}
}

func search(ctx context.Context, ws *scan.Workspace, req Request, out Result) (Result, error) {
	query := findrefs.Query{Kind: findrefs.Kind(req.Kind), Class: req.Class}
	switch query.Kind {
	case findrefs.KindString, findrefs.KindType:
		if req.Query == "" {
			return out, fmt.Errorf("请输入检索内容")
		}
		query.Value = req.Query
	case findrefs.KindMethod, findrefs.KindField:
		query.Name = req.Query
		if query.Name == "" && query.Class == "" {
			return out, fmt.Errorf("请输入成员名称或所属类")
		}
	default:
		return out, fmt.Errorf("不支持的引用类型")
	}
	err := ws.ForEach(ctx, 1, func(unit scan.Unit) ([]string, error) {
		for _, hit := range findrefs.New(unit.File).Search(query) {
			if e := ctx.Err(); e != nil {
				return nil, e
			}
			index := out.Total
			out.Total++
			if index < req.Offset || len(out.References) >= req.Limit {
				continue
			}
			class, _, _ := strings.Cut(hit.MethodDesc, "->")
			out.References = append(out.References, Reference{class, hit.MethodDesc, unit.Name, hit.Matched})
		}
		return nil, nil
	}, func(scan.Result) bool { return true })
	if err == nil {
		err = ctx.Err()
	}
	return out, err
}

func dump(ctx context.Context, ws *scan.Workspace, req Request, out Result, classes []Class, progress func(Progress)) (Result, error) {
	if req.Output == "" {
		return out, fmt.Errorf("源码导出需要输出路径")
	}
	appPackage := ws.AppPackage()
	out.Package = appPackage
	if !req.All && req.Query == "" && appPackage == "" {
		return out, fmt.Errorf("无法推断应用包名，请填写类过滤条件或选择包含第三方库")
	}
	var names []string
	seen := map[string]bool{}
	for _, item := range classes {
		if !req.All && req.Query == "" && !strings.HasPrefix(item.Name, "L"+strings.ReplaceAll(appPackage, ".", "/")+"/") {
			continue
		}
		if !seen[item.Name] {
			names = append(names, item.Name)
			seen[item.Name] = true
		}
	}
	if len(names) == 0 {
		return out, fmt.Errorf("没有符合导出条件的类")
	}
	paths := decompile.UniqueSourcePaths(names)
	file, err := os.OpenFile(req.Output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return out, err
	}
	archive := zip.NewWriter(&quotaWriter{writer: file, remaining: 128 << 20})
	var sourceBytes int64
	written := map[string]bool{}
	err = ws.ForEach(ctx, 1, func(unit scan.Unit) ([]string, error) {
		dc := decompile.New(unit.File, decompile.DefaultOptions())
		for i := uint32(0); i < unit.File.NumClassDefs(); i++ {
			if e := ctx.Err(); e != nil {
				return nil, e
			}
			definition := unit.File.ClassDef(i)
			name := unit.File.TypeName(definition.ClassIdx)
			rel, ok := paths[name]
			if !ok || written[name] {
				continue
			}
			if path.IsAbs(rel) || strings.Contains(rel, "\\") || strings.Contains(rel, ":") || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") {
				return nil, fmt.Errorf("非法源码路径 %q", rel)
			}
			source := renderClass(dc.ClassSrc(definition), &out)
			sourceBytes += int64(len(source))
			if len(source) > 32<<20 || sourceBytes > 512<<20 {
				return nil, errors.New("source export exceeds resource quota")
			}
			entry, e := archive.Create(rel)
			if e != nil {
				return nil, e
			}
			if _, e = entry.Write([]byte(source)); e != nil {
				return nil, e
			}
			written[name] = true
			out.Written++
			if progress != nil {
				progress(Progress{out.Written, len(names), name})
			}
		}
		return nil, nil
	}, func(scan.Result) bool { return true })
	closeErr := archive.Close()
	fileErr := file.Close()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = fileErr
	}
	if err != nil {
		_ = os.Remove(req.Output)
		return out, err
	}
	out.Output, out.Total = req.Output, len(names)
	return out, nil
}

func renderClass(source *decompile.ClassSrc, out *Result) string {
	addWarning := func(message string) {
		out.WarningCount++
		out.Partial = true
		if len(out.Warnings) < 100 {
			out.Warnings = append(out.Warnings, message)
		}
	}
	for _, warning := range source.Warnings {
		addWarning(source.Type.Desc + ": " + warning)
	}
	for _, method := range source.Methods {
		out.Methods++
		if len(method.Fallback) > 0 {
			out.FallbackMethods++
			out.Partial = true
		}
		for _, warning := range method.Warnings {
			addWarning(source.Type.Desc + "->" + method.Name + ": " + warning)
		}
	}
	return decompile.EmitClass(source)
}

type quotaWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *quotaWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errors.New("ZIP export exceeds 128 MiB")
	}
	n, err := w.writer.Write(p)
	w.remaining -= int64(n)
	return n, err
}
