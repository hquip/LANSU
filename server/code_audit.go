package server

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"lansu/db"
	"xbai/llm"
)

func (s *Server) codeAuditBaseDir() string {
	dir := strings.TrimSpace(s.dataDir)
	if dir == "" && s.m != nil {
		dir = strings.TrimSpace(s.m.dir)
	}
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "code_audit")
}

func (s *Server) resolveAuditLLMProvider() (llm.RequestProvider, error) {
	s.cfgMu.Lock()
	prov := s.llmProv
	s.cfgMu.Unlock()
	if prov == nil {
		return nil, errors.New("未配置可用大模型，请先前往「模型连接」配置后再启用 AI 深度审计")
	}
	return prov, nil
}

// ── Rules Catalog ───────────────────────────────────────────────────────────

func (s *Server) codeAuditListRules(w http.ResponseWriter, r *http.Request) {
	rules := buildBuiltinCodeAuditRules()
	cats := map[string]int{}
	for _, rule := range rules {
		cats[rule.Category]++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":      rules,
		"total":      len(rules),
		"categories": cats,
	})
}

// ── Projects CRUD & Import ──────────────────────────────────────────────────

func (s *Server) codeAuditListProjects(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	projects, err := s.m.pg.ListCodeAuditProjects(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"projects": projects,
		"total":    len(projects),
	})
}

func (s *Server) codeAuditGetProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditProjectNotFound) {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	scans, _ := s.m.pg.ListCodeAuditScans(r.Context(), id, 20)
	writeJSON(w, http.StatusOK, map[string]any{
		"project": proj,
		"scans":   scans,
	})
}

func (s *Server) codeAuditCreateProject(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req struct {
		Name       string `json:"name"`
		SourceType string `json:"source_type"` // git | local
		SourceURL  string `json:"source_url"`  // git url or local path
		Branch     string `json:"branch"`
		Token      string `json:"token"`
		TaskID     *int64 `json:"task_id,omitempty"`
		AutoScan   bool   `json:"auto_scan"`
		ScanMode   string `json:"scan_mode"` // static | hybrid
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求参数")
		return
	}
	req.SourceType = strings.ToLower(strings.TrimSpace(req.SourceType))
	if req.SourceType == "" {
		if strings.HasPrefix(strings.TrimSpace(req.SourceURL), "http://") ||
			strings.HasPrefix(strings.TrimSpace(req.SourceURL), "https://") ||
			strings.HasPrefix(strings.TrimSpace(req.SourceURL), "git@") {
			req.SourceType = "git"
		} else {
			req.SourceType = "local"
		}
	}
	req.SourceURL = strings.TrimSpace(req.SourceURL)
	if req.SourceURL == "" {
		writeErr(w, http.StatusBadRequest, "请填写 Git 仓库地址或本地源码目录路径")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		base := strings.TrimSuffix(filepath.Base(strings.TrimRight(req.SourceURL, "/\\")), ".git")
		if base == "" || base == "." || base == "/" {
			base = fmt.Sprintf("audit-%d", time.Now().Unix())
		}
		req.Name = base
	}

	proj := &db.CodeAuditProject{
		Name:       req.Name,
		SourceType: req.SourceType,
		SourceURL:  req.SourceURL,
		Branch:     strings.TrimSpace(req.Branch),
		TaskID:     req.TaskID,
		Status:     "importing",
	}

	switch req.SourceType {
	case "local":
		absPath, err := filepath.Abs(req.SourceURL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "无效的本地路径: "+err.Error())
			return
		}
		st, err := os.Stat(absPath)
		if err != nil || !st.IsDir() {
			writeErr(w, http.StatusBadRequest, "本地目录不存在或不可访问: "+absPath)
			return
		}
		proj.LocalPath = absPath
		proj.Status = "ready"
		if sha, br := readLocalGitHead(r.Context(), absPath); sha != "" {
			proj.CommitSHA = sha
			if proj.Branch == "" {
				proj.Branch = br
			}
		}
		if stats, err := walkCodeAuditProject(absPath, 4000); err == nil {
			proj.FileCount = stats.FileCount
			proj.TotalLines = stats.TotalLines
			proj.Languages = stats.Languages
		}
		created, err := s.m.pg.CreateCodeAuditProject(r.Context(), proj)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		var scan *db.CodeAuditScan
		if req.AutoScan {
			scan, _ = s.startCodeAuditScanAsync(created.ID, defaultAuditScanMode(req.ScanMode), nil)
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"project": created,
			"scan":    scan,
		})

	case "git":
		if err := validateGitRemoteURL(req.SourceURL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := validateGitBranchName(req.Branch); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := exec.LookPath("git"); err != nil {
			writeErr(w, http.StatusBadRequest, "本机未找到 git 命令，请先安装 Git 或使用本地目录/压缩包导入")
			return
		}
		created, err := s.m.pg.CreateCodeAuditProject(r.Context(), proj)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		targetDir := filepath.Join(s.codeAuditBaseDir(), "projects", strconv.FormatInt(created.ID, 10), "src")
		if err := os.MkdirAll(filepath.Dir(targetDir), 0755); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Clone asynchronously so large repositories never time out HTTP requests
		go s.cloneAndIndexProject(created.ID, req.SourceURL, req.Branch, req.Token, targetDir, req.AutoScan, defaultAuditScanMode(req.ScanMode))
		writeJSON(w, http.StatusCreated, map[string]any{
			"project": created,
		})

	default:
		writeErr(w, http.StatusBadRequest, "source_type 仅支持 git 或 local（压缩包请调用 /upload）")
	}
}

func (s *Server) cloneAndIndexProject(projectID int64, repoURL, branch, token, targetDir string, autoScan bool, scanMode string) {
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	defer cancel()

	proj, err := s.m.pg.GetCodeAuditProject(ctx, projectID)
	if err != nil {
		return
	}
	_ = os.RemoveAll(targetDir)

	if err := validateGitRemoteURL(repoURL); err != nil {
		proj.Status = "error"
		proj.LastError = err.Error()
		_ = s.m.pg.UpdateCodeAuditProjectMeta(ctx, proj)
		return
	}
	if err := validateGitBranchName(branch); err != nil {
		proj.Status = "error"
		proj.LastError = err.Error()
		_ = s.m.pg.UpdateCodeAuditProjectMeta(ctx, proj)
		return
	}
	args := []string{"clone", "--depth=50"}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	cloneURL := injectGitTokenIfNeeded(repoURL, token)
	args = append(args, "--", cloneURL, targetDir)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		proj.Status = "error"
		proj.LastError = redactGitToken(strings.TrimSpace(string(out)), token)
		if proj.LastError == "" {
			proj.LastError = err.Error()
		}
		_ = s.m.pg.UpdateCodeAuditProjectMeta(ctx, proj)
		return
	}

	proj.LocalPath = targetDir
	proj.Status = "ready"
	proj.LastError = ""
	if sha, br := readLocalGitHead(ctx, targetDir); sha != "" {
		proj.CommitSHA = sha
		if proj.Branch == "" {
			proj.Branch = br
		}
	}
	if stats, err := walkCodeAuditProject(targetDir, 4000); err == nil {
		proj.FileCount = stats.FileCount
		proj.TotalLines = stats.TotalLines
		proj.Languages = stats.Languages
	}
	_ = s.m.pg.UpdateCodeAuditProjectMeta(ctx, proj)

	if autoScan {
		_, _ = s.startCodeAuditScanAsync(projectID, scanMode, nil)
	}
}

func (s *Server) codeAuditUploadProject(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<20) // 128 MiB limit
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传文件失败（上限 128MB）: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "请选择源码压缩包（.zip / .tar.gz / .tgz）")
		return
	}
	defer file.Close()

	filename := filepath.Base(header.Filename)
	lower := strings.ToLower(filename)
	if !strings.HasSuffix(lower, ".zip") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		writeErr(w, http.StatusBadRequest, "仅支持 .zip、.tar.gz 或 .tgz 格式的源码归档")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".tgz"), ".zip")
	}
	var taskID *int64
	if rawTID := strings.TrimSpace(r.FormValue("task_id")); rawTID != "" {
		if tid, err := strconv.ParseInt(rawTID, 10, 64); err == nil && tid > 0 {
			taskID = &tid
		}
	}
	autoScan := r.FormValue("auto_scan") == "true" || r.FormValue("auto_scan") == "1"
	scanMode := defaultAuditScanMode(r.FormValue("scan_mode"))

	proj, err := s.m.pg.CreateCodeAuditProject(r.Context(), &db.CodeAuditProject{
		Name:       name,
		SourceType: "upload",
		SourceURL:  filename,
		TaskID:     taskID,
		Status:     "importing",
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	projDir := filepath.Join(s.codeAuditBaseDir(), "projects", strconv.FormatInt(proj.ID, 10))
	srcDir := filepath.Join(projDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		_ = s.m.pg.DeleteCodeAuditProject(r.Context(), proj.ID)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	archivePath := filepath.Join(projDir, filename)
	dst, err := os.Create(archivePath)
	if err != nil {
		_ = s.m.pg.DeleteCodeAuditProject(r.Context(), proj.ID)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, copyErr := io.Copy(dst, file)
	_ = dst.Close()
	if copyErr != nil {
		_ = s.m.pg.DeleteCodeAuditProject(r.Context(), proj.ID)
		writeErr(w, http.StatusInternalServerError, copyErr.Error())
		return
	}

	var extractErr error
	if strings.HasSuffix(lower, ".zip") {
		extractErr = safeExtractZip(archivePath, srcDir)
	} else {
		extractErr = safeExtractTarGz(archivePath, srcDir)
	}
	_ = os.Remove(archivePath)
	if extractErr != nil {
		proj.Status = "error"
		proj.LastError = "解压失败: " + extractErr.Error()
		_ = s.m.pg.UpdateCodeAuditProjectMeta(r.Context(), proj)
		writeErr(w, http.StatusBadRequest, proj.LastError)
		return
	}

	proj.LocalPath = srcDir
	proj.Status = "ready"
	proj.LastError = ""
	if stats, err := walkCodeAuditProject(srcDir, 4000); err == nil {
		proj.FileCount = stats.FileCount
		proj.TotalLines = stats.TotalLines
		proj.Languages = stats.Languages
	}
	_ = s.m.pg.UpdateCodeAuditProjectMeta(r.Context(), proj)

	var scan *db.CodeAuditScan
	if autoScan {
		scan, _ = s.startCodeAuditScanAsync(proj.ID, scanMode, nil)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"project": proj,
		"scan":    scan,
	})
}

func (s *Server) codeAuditSyncProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditProjectNotFound) {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if proj.SourceType == "git" && proj.LocalPath != "" {
		cmd := exec.CommandContext(r.Context(), "git", "-C", proj.LocalPath, "pull", "--ff-only")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			proj.LastError = "git pull 失败: " + strings.TrimSpace(string(out))
			_ = s.m.pg.UpdateCodeAuditProjectMeta(r.Context(), proj)
			writeErr(w, http.StatusBadGateway, proj.LastError)
			return
		}
		if sha, br := readLocalGitHead(r.Context(), proj.LocalPath); sha != "" {
			proj.CommitSHA = sha
			if br != "" {
				proj.Branch = br
			}
		}
	}
	if proj.LocalPath != "" {
		if stats, err := walkCodeAuditProject(proj.LocalPath, 4000); err == nil {
			proj.FileCount = stats.FileCount
			proj.TotalLines = stats.TotalLines
			proj.Languages = stats.Languages
		}
	}
	proj.Status = "ready"
	proj.LastError = ""
	_ = s.m.pg.UpdateCodeAuditProjectMeta(r.Context(), proj)
	updated, _ := s.m.pg.GetCodeAuditProject(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{"project": updated})
}

func (s *Server) codeAuditDeleteProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditProjectNotFound) {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.m.pg.DeleteCodeAuditProject(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Only remove managed workspace directories (never delete user's local directory!)
	if proj.SourceType == "git" || proj.SourceType == "upload" {
		managed := filepath.Join(s.codeAuditBaseDir(), "projects", strconv.FormatInt(id, 10))
		_ = os.RemoveAll(managed)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

// ── File Tree & Source Viewer ───────────────────────────────────────────────

func (s *Server) codeAuditProjectTree(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if proj.LocalPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{"files": []string{}})
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	stats, err := walkCodeAuditProject(proj.LocalPath, 4000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	files := stats.Files
	if query != "" {
		filtered := make([]string, 0, len(files))
		for _, f := range files {
			if strings.Contains(strings.ToLower(f), query) {
				filtered = append(filtered, f)
			}
		}
		files = filtered
	}
	if len(files) > 1000 {
		files = files[:1000]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files":     files,
		"total":     len(stats.Files),
		"languages": stats.Languages,
	})
}

func (s *Server) codeAuditReadFile(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		writeErr(w, http.StatusBadRequest, "缺少 path 参数")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if err != nil || proj.LocalPath == "" {
		writeErr(w, http.StatusNotFound, "项目或源码目录不存在")
		return
	}
	absRoot, err := filepath.Abs(proj.LocalPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	absTarget, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(relPath)))
	if err != nil || !isSubPath(absRoot, absTarget) {
		writeErr(w, http.StatusForbidden, "非法文件路径")
		return
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		writeErr(w, http.StatusNotFound, "源码目录不可访问")
		return
	}
	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		writeErr(w, http.StatusNotFound, "文件不存在")
		return
	}
	if !isSubPath(realRoot, realTarget) {
		writeErr(w, http.StatusForbidden, "禁止读取项目目录外的符号链接文件")
		return
	}
	st, err := os.Stat(realTarget)
	if err != nil || st.IsDir() {
		writeErr(w, http.StatusNotFound, "文件不存在")
		return
	}
	absTarget = realTarget
	if st.Size() > 512*1024 {
		writeErr(w, http.StatusBadRequest, "文件超过 512KB 预览上限")
		return
	}
	raw, err := os.ReadFile(absTarget)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	writeJSON(w, http.StatusOK, map[string]any{
		"path":     filepath.ToSlash(relPath),
		"language": detectCodeLanguage(relPath),
		"lines":    strings.Count(content, "\n") + 1,
		"content":  content,
	})
}

// ── Scans & Findings ────────────────────────────────────────────────────────

func defaultAuditScanMode(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "static" || m == "hybrid" {
		return m
	}
	return "hybrid"
}

func (s *Server) codeAuditStartScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	var req struct {
		Mode      string   `json:"mode"`
		RulePacks []string `json:"rule_packs"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	scan, err := s.startCodeAuditScanAsync(id, defaultAuditScanMode(req.Mode), req.RulePacks)
	if errors.Is(err, db.ErrCodeAuditProjectNotFound) {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"scan": scan})
}

func (s *Server) startCodeAuditScanAsync(projectID int64, mode string, rulePacks []string) (*db.CodeAuditScan, error) {
	proj, err := s.m.pg.GetCodeAuditProject(s.ctx, projectID)
	if err != nil {
		return nil, err
	}
	if proj.Status != "ready" || proj.LocalPath == "" {
		return nil, errors.New("项目源码尚未就绪，请等待导入完成")
	}
	scan, err := s.m.pg.CreateCodeAuditScan(s.ctx, projectID, mode, rulePacks)
	if err != nil {
		return nil, err
	}
	scanCtx, cancel := context.WithCancel(s.ctx)
	s.codeAuditMu.Lock()
	if s.codeAuditCancels == nil {
		s.codeAuditCancels = map[int64]context.CancelFunc{}
	}
	s.codeAuditCancels[scan.ID] = cancel
	s.codeAuditMu.Unlock()

	go s.executeCodeAuditScan(scanCtx, proj, scan, cancel)
	return scan, nil
}

func (s *Server) executeCodeAuditScan(ctx context.Context, proj *db.CodeAuditProject, scan *db.CodeAuditScan, cancel context.CancelFunc) {
	defer func() {
		cancel()
		s.codeAuditMu.Lock()
		delete(s.codeAuditCancels, scan.ID)
		s.codeAuditMu.Unlock()
	}()

	now := time.Now()
	scan.Status = "running"
	scan.StartedAt = &now
	_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)

	stats, err := walkCodeAuditProject(proj.LocalPath, 4000)
	if err != nil {
		fin := time.Now()
		scan.Status = "failed"
		scan.Error = err.Error()
		scan.FinishedAt = &fin
		_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)
		return
	}
	scan.FilesTotal = len(stats.Files)
	_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)

	// Build deterministic cross-file symbol/call graph & HTTP route auth map once per scan.
	callGraph := buildCodeAuditCallGraph(proj.LocalPath, stats.Files)
	cgSummary := callGraph.Summary()

	allRules := buildBuiltinCodeAuditRules()
	var rules []CodeAuditRule
	if len(scan.RulePacks) > 0 {
		packSet := map[string]bool{}
		for _, p := range scan.RulePacks {
			packSet[strings.ToLower(strings.TrimSpace(p))] = true
		}
		for _, r := range allRules {
			if packSet[strings.ToLower(r.Category)] || packSet[strings.ToLower(r.ID)] {
				rules = append(rules, r)
			}
		}
	}
	if len(rules) == 0 {
		rules = allRules
	}

	var storedFindings []*db.CodeAuditFinding
	findingTrace := map[int64]*CallGraphTrace{}
	reachableCount := 0
	missingAuthCount := 0
	for i, relPath := range stats.Files {
		if ctx.Err() != nil {
			fin := time.Now()
			scan.Status = "cancelled"
			scan.FinishedAt = &fin
			_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)
			return
		}
		hits, _, _ := scanSingleFileWithRules(proj.LocalPath, relPath, rules)
		for _, hit := range hits {
			if len(storedFindings) >= 500 {
				break
			}
			trace := callGraph.TraceHit(hit.FilePath, hit.LineStart)
			routeHint := hit.RouteHint
			if trace != nil && trace.Reachable && trace.EntryRoute != "" {
				if trace.EntryMethod != "" && trace.EntryMethod != "ANY" {
					routeHint = trace.EntryMethod + " " + trace.EntryRoute
				} else {
					routeHint = trace.EntryRoute
				}
				reachableCount++
				if trace.AuthCoverage == "missing" {
					missingAuthCount++
				}
			}
			taintHint := formatTraceForTaintHint(hit.TaintHint, trace)
			f := &db.CodeAuditFinding{
				ProjectID:   proj.ID,
				ScanID:      scan.ID,
				RuleID:      hit.Rule.ID,
				Title:       hit.Rule.Title,
				Category:    hit.Rule.Category,
				Severity:    hit.Rule.Severity,
				Confidence:  hit.Rule.Confidence,
				Language:    hit.Language,
				FilePath:    hit.FilePath,
				LineStart:   hit.LineStart,
				LineEnd:     hit.LineEnd,
				Snippet:     hit.Snippet,
				RouteHint:   routeHint,
				TaintHint:   taintHint,
				Remediation: hit.Rule.Remediation,
				Status:      "open",
				Fingerprint: hit.Fingerprint,
			}
			saved, saveErr := s.m.pg.UpsertCodeAuditFinding(context.Background(), f)
			if saveErr == nil {
				storedFindings = append(storedFindings, saved)
				if trace != nil {
					findingTrace[saved.ID] = trace
				}
				scan.FindingsCount++
				switch saved.Severity {
				case "critical":
					scan.CriticalCount++
				case "high":
					scan.HighCount++
				case "medium":
					scan.MediumCount++
				default:
					scan.LowCount++
				}
			}
		}
		scan.FilesScanned = i + 1
		if scan.FilesScanned%25 == 0 || scan.FilesScanned == scan.FilesTotal {
			_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)
		}
	}

	// Optional Hybrid AI deep analysis on top critical/high findings (capped at 8 per scan).
	// Neuro-Symbolic prioritization: HTTP-reachable + missing-auth findings go FIRST.
	if scan.Mode == "hybrid" && len(storedFindings) > 0 {
		if prov, err := s.resolveAuditLLMProvider(); err == nil {
			traceScore := func(id int64) int {
				tr := findingTrace[id]
				if tr == nil || !tr.Reachable {
					return 0
				}
				score := 2
				if tr.AuthCoverage == "missing" {
					score += 2
				}
				if tr.MultiFileChain {
					score++
				}
				return score
			}
			sort.SliceStable(storedFindings, func(i, j int) bool {
				si, sj := traceScore(storedFindings[i].ID), traceScore(storedFindings[j].ID)
				if si != sj {
					return si > sj
				}
				return severityRank(storedFindings[i].Severity) < severityRank(storedFindings[j].Severity)
			})
			limit := 8
			if len(storedFindings) < limit {
				limit = len(storedFindings)
			}
			for i := 0; i < limit; i++ {
				if ctx.Err() != nil {
					break
				}
				f := storedFindings[i]
				if f.Severity != "critical" && f.Severity != "high" {
					continue
				}
				if _, aiErr := s.runCodeAuditFindingAIWithTrace(ctx, prov, proj, f, findingTrace[f.ID]); aiErr == nil {
					scan.LLMAnalyzed++
					_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)
				}
			}
		}
	}

	fin := time.Now()
	scan.Status = "completed"
	scan.FinishedAt = &fin
	scan.Summary = fmt.Sprintf("扫描 %d 个文件（共 %d 行，调用图索引 %d 函数 / %d 路由 / %d 跨文件调用边），命中 %d 条候选风险（严重 %d / 高危 %d / 中危 %d / 低危 %d；调用图确认 HTTP 可达 %d 条、鉴权缺失 %d 条），AI 深度研判 %d 条。",
		scan.FilesScanned, stats.TotalLines, cgSummary.FunctionsCount, cgSummary.RoutesCount, cgSummary.CrossFileEdgesCount,
		scan.FindingsCount, scan.CriticalCount, scan.HighCount, scan.MediumCount, scan.LowCount, reachableCount, missingAuthCount, scan.LLMAnalyzed)
	_ = s.m.pg.UpdateCodeAuditScan(context.Background(), scan)
	_ = s.m.pg.TouchCodeAuditProjectScan(context.Background(), proj.ID)
}

func (s *Server) codeAuditListScans(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	scans, err := s.m.pg.ListCodeAuditScans(r.Context(), id, 30)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

func (s *Server) codeAuditCancelScan(w http.ResponseWriter, r *http.Request) {
	scanID, err := strconv.ParseInt(r.PathValue("scanId"), 10, 64)
	if err != nil || scanID <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的扫描 ID")
		return
	}
	s.codeAuditMu.Lock()
	cancel := s.codeAuditCancels[scanID]
	s.codeAuditMu.Unlock()
	if cancel != nil {
		cancel()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) codeAuditListFindings(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	q := r.URL.Query()
	filter := db.CodeAuditFindingFilter{
		Severity: q.Get("severity"),
		Category: q.Get("category"),
		Status:   q.Get("status"),
		Language: q.Get("language"),
		Query:    q.Get("q"),
		Limit:    atoiDefault(q.Get("limit"), 100),
		Offset:   atoiDefault(q.Get("offset"), 0),
	}
	if v, err := strconv.ParseInt(q.Get("project_id"), 10, 64); err == nil && v > 0 {
		filter.ProjectID = v
	}
	if v, err := strconv.ParseInt(q.Get("scan_id"), 10, 64); err == nil && v > 0 {
		filter.ScanID = v
	}
	items, total, err := s.m.pg.ListCodeAuditFindings(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) codeAuditUpdateFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的发现 ID")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效参数")
		return
	}
	valid := map[string]bool{"open": true, "confirmed": true, "false_positive": true, "fixed": true, "ignored": true}
	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	if !valid[req.Status] {
		writeErr(w, http.StatusBadRequest, "无效状态（open/confirmed/false_positive/fixed/ignored）")
		return
	}
	updated, err := s.m.pg.UpdateCodeAuditFindingReview(r.Context(), id, req.Status, nil, nil, nil, nil)
	if errors.Is(err, db.ErrCodeAuditFindingNotFound) {
		writeErr(w, http.StatusNotFound, "发现不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": updated})
}

func (s *Server) codeAuditAIAnalyzeFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的发现 ID")
		return
	}
	prov, err := s.resolveAuditLLMProvider()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	finding, err := s.m.pg.GetCodeAuditFinding(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditFindingNotFound) {
		writeErr(w, http.StatusNotFound, "发现不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), finding.ProjectID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "关联项目不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	updated, err := s.runCodeAuditFindingAI(ctx, prov, proj, finding)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "AI 深度审计失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": updated})
}

func (s *Server) codeAuditProjectCallGraph(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的项目 ID")
		return
	}
	proj, err := s.m.pg.GetCodeAuditProject(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditProjectNotFound) {
		writeErr(w, http.StatusNotFound, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if proj.LocalPath == "" {
		writeErr(w, http.StatusBadRequest, "项目源码目录不可用")
		return
	}
	stats, err := walkCodeAuditProject(proj.LocalPath, 4000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cg := buildCodeAuditCallGraph(proj.LocalPath, stats.Files)
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id": proj.ID,
		"call_graph": cg.Summary(),
	})
}

func (s *Server) runCodeAuditFindingAI(ctx context.Context, prov llm.RequestProvider, proj *db.CodeAuditProject, f *db.CodeAuditFinding) (*db.CodeAuditFinding, error) {
	var trace *CallGraphTrace
	if proj.LocalPath != "" {
		if stats, err := walkCodeAuditProject(proj.LocalPath, 4000); err == nil {
			trace = buildCodeAuditCallGraph(proj.LocalPath, stats.Files).TraceHit(f.FilePath, f.LineStart)
		}
	}
	return s.runCodeAuditFindingAIWithTrace(ctx, prov, proj, f, trace)
}

func (s *Server) runCodeAuditFindingAIWithTrace(ctx context.Context, prov llm.RequestProvider, proj *db.CodeAuditProject, f *db.CodeAuditFinding, trace *CallGraphTrace) (*db.CodeAuditFinding, error) {
	codeContext := f.Snippet
	if proj.LocalPath != "" {
		absRoot, _ := filepath.Abs(proj.LocalPath)
		absFile, _ := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(f.FilePath)))
		if isSubPath(absRoot, absFile) {
			if raw, err := os.ReadFile(absFile); err == nil {
				lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
				start := f.LineStart - 35
				if start < 0 {
					start = 0
				}
				end := f.LineEnd + 35
				if end > len(lines) {
					end = len(lines)
				}
				var sb strings.Builder
				for i := start; i < end; i++ {
					fmt.Fprintf(&sb, "%4d | %s\n", i+1, lines[i])
				}
				codeContext = sb.String()
			}
		}
	}

	callChainBlock := ""
	if trace != nil && trace.Reachable {
		callChainBlock = fmt.Sprintf("\n调用图追踪：可达（%s %s，鉴权=%s %s）\n完整调用链：%s",
			trace.EntryMethod, trace.EntryRoute, trace.AuthCoverage, trace.AuthMiddleware, strings.Join(trace.CallChain, " -> "))
		if trace.CrossFileSnippets != "" {
			callChainBlock += "\n跨文件上游调用切片：\n```" + trace.CrossFileSnippets + "```"
		}
	}

	sysPrompt := `你是资深白盒代码安全审计专家。请结合给定源码上下文与跨文件调用图切片，从 Source -> Propagation -> Sink 数据流、鉴权拦截与边界过滤角度判断该静态命中是否为真实可利用漏洞。
严格返回 JSON（不要附加 Markdown 代码块以外的多余文字）：
{"verdict":"confirmed|likely|false_positive|needs_review","analysis":"详细数据流分析与利用条件（中文，2-5句）","remediation":"针对该段代码的精确修复代码或方案（中文）"}`
	userPrompt := fmt.Sprintf(
		"项目：%s\n文件：%s（第 %d 行，语言：%s）\n规则：%s · %s（%s / %s）\n关联路由：%s\n静态依据：%s%s\n\nSink 所在代码上下文：\n```\n%s\n```",
		proj.Name, f.FilePath, f.LineStart, f.Language, f.RuleID, f.Title, f.Category, f.Severity,
		f.RouteHint, f.TaintHint, callChainBlock, codeContext,
	)

	temp := 0.1
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:      []string{sysPrompt},
		Messages:    []llm.ChatMessage{llm.UserText(userPrompt)},
		Temperature: &temp,
		MaxTokens:   1024,
	})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Verdict     string `json:"verdict"`
		Analysis    string `json:"analysis"`
		Remediation string `json:"remediation"`
	}
	replyText := msg.Text()
	raw := extractJSONObject(replyText)
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		parsed.Verdict = "needs_review"
		parsed.Analysis = strings.TrimSpace(replyText)
	}
	verdict := strings.ToLower(strings.TrimSpace(parsed.Verdict))
	switch verdict {
	case "confirmed", "likely", "false_positive", "needs_review":
	default:
		verdict = "needs_review"
	}
	nextStatus := f.Status
	if f.Status == "open" && verdict == "false_positive" {
		nextStatus = "false_positive"
	}
	rem := parsed.Remediation
	if strings.TrimSpace(rem) == "" {
		rem = f.Remediation
	}
	return s.m.pg.UpdateCodeAuditFindingReview(context.Background(), f.ID, nextStatus, &verdict, &parsed.Analysis, &rem, nil)
}

func (s *Server) codeAuditPromoteToSourceSink(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的发现 ID")
		return
	}
	var req struct {
		TaskID    int64  `json:"task_id"`
		RoutePath string `json:"route_path"`
		Method    string `json:"http_method"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效请求参数")
		return
	}
	finding, err := s.m.pg.GetCodeAuditFinding(r.Context(), id)
	if errors.Is(err, db.ErrCodeAuditFindingNotFound) {
		writeErr(w, http.StatusNotFound, "发现不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	taskID := req.TaskID
	if taskID <= 0 {
		if proj, err := s.m.pg.GetCodeAuditProject(r.Context(), finding.ProjectID); err == nil && proj.TaskID != nil {
			taskID = *proj.TaskID
		}
	}
	if taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "请指定要转入动态验证的任务 ID")
		return
	}

	sinkType := mapAuditCategoryToSinkType(finding.Category)
	inferredMethod, inferredRoute := parseRouteMethodAndPath(finding.RouteHint)
	route := strings.TrimSpace(req.RoutePath)
	if route == "" {
		route = inferredRoute
	}
	if route == "" {
		route = "/" + strings.TrimLeft(finding.FilePath, "/")
	}
	httpMethod := strings.ToUpper(strings.TrimSpace(req.Method))
	if httpMethod == "" {
		httpMethod = inferredMethod
	}
	authGap, authGapNote := parseAuthGapFromTaintHint(finding.TaintHint)
	basis := finding.TaintHint
	if finding.AIAnalysis != "" {
		basis += "\nAI 研判：" + finding.AIAnalysis
	}
	sinkItem, err := s.m.pg.RecordSourceSink(r.Context(), taskID, 0, "code-audit", db.SourceSinkInput{
		SinkType:    sinkType,
		RoutePath:   route,
		HTTPMethod:  httpMethod,
		AuthGap:     authGap,
		AuthGapNote: authGapNote,
		SourceRef:   fmt.Sprintf("%s:L%d", finding.FilePath, finding.LineStart),
		Basis:       basis,
		Confidence:  "inferred",
		Status:      "unverified",
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "写入任务源码 Sink 台账失败: "+err.Error())
		return
	}
	updated, _ := s.m.pg.UpdateCodeAuditFindingReview(r.Context(), finding.ID, "confirmed", nil, nil, nil, &sinkItem.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"source_sink_id": sinkItem.ID,
		"task_id":        taskID,
		"finding":        updated,
	})
}

func mapAuditCategoryToSinkType(cat string) string {
	switch cat {
	case "sql_injection", "command_exec", "ssrf", "path_traversal", "file_upload",
		"deserialization", "ssti", "xxe", "open_redirect", "auth_bypass", "idor":
		return cat
	default:
		return "other"
	}
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	default:
		return 5
	}
}

func isSubPath(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

func readLocalGitHead(ctx context.Context, dir string) (sha, branch string) {
	c1 := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--short", "HEAD")
	if b, err := c1.Output(); err == nil {
		sha = strings.TrimSpace(string(b))
	}
	c2 := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD")
	if b, err := c2.Output(); err == nil {
		branch = strings.TrimSpace(string(b))
	}
	return sha, branch
}

// validateGitRemoteURL restricts remote repository URLs to safe network schemes
// and blocks option injection (leading "-") or dangerous Git transport helpers (ext::, file://).
func validateGitRemoteURL(rawURL string) error {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return errors.New("Git 仓库地址不能为空")
	}
	if strings.HasPrefix(u, "-") || strings.ContainsAny(u, "\r\n\x00 \t") {
		return errors.New("Git 仓库地址包含非法字符")
	}
	low := strings.ToLower(u)
	if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "ssh://") {
		return nil
	}
	// Allow SCP-style SSH URL: git@host:owner/repo.git
	if strings.HasPrefix(u, "git@") && strings.Contains(u, ":") && !strings.Contains(u, "://") {
		return nil
	}
	return errors.New("仅支持 http(s)://、ssh:// 或 git@host:path 格式的 Git 仓库地址")
}

// validateGitBranchName rejects flag injection (leading "-") and invalid ref characters.
func validateGitBranchName(branch string) error {
	b := strings.TrimSpace(branch)
	if b == "" {
		return nil
	}
	if strings.HasPrefix(b, "-") || strings.Contains(b, "..") || strings.Contains(b, "@{") ||
		strings.ContainsAny(b, " \t\r\n\x00~^:?*[\\") {
		return errors.New("分支名称包含非法字符")
	}
	return nil
}

func injectGitTokenIfNeeded(rawURL, token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "https://") && !strings.Contains(rawURL, "@") {
		return "https://oauth2:" + token + "@" + strings.TrimPrefix(rawURL, "https://")
	}
	return rawURL
}

func redactGitToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "***")
}

func safeExtractZip(archivePath, destDir string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	var totalBytes int64
	const maxExtract = 256 << 20
	for _, f := range r.File {
		target := filepath.Join(absDest, filepath.FromSlash(f.Name))
		if !isSubPath(absDest, target) {
			return fmt.Errorf("检测到压缩包路径穿越条目: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxExtract-totalBytes+1))
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		totalBytes += n
		if totalBytes > maxExtract {
			return errors.New("解压后体积超过 256MB 限制")
		}
	}
	return nil
}

func safeExtractTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	var totalBytes int64
	const maxExtract = 256 << 20
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(absDest, filepath.FromSlash(hdr.Name))
		if !isSubPath(absDest, target) {
			return fmt.Errorf("检测到归档路径穿越条目: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0755)
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			out, err := os.Create(target)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, maxExtract-totalBytes+1))
			_ = out.Close()
			if copyErr != nil {
				return copyErr
			}
			totalBytes += n
			if totalBytes > maxExtract {
				return errors.New("解压后体积超过 256MB 限制")
			}
		}
	}
	return nil
}

func extractJSONObject(text string) string {
	text = strings.TrimSpace(text)
	if start := strings.IndexByte(text, '{'); start >= 0 {
		if end := strings.LastIndexByte(text, '}'); end > start {
			return text[start : end+1]
		}
	}
	return text
}
