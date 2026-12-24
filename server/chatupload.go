package server

import (
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"lansu/db"
)

// maxChatUpload caps a single chat-attachment upload request (memory + spill).
const maxChatUpload = 128 << 20 // 128 MiB

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs 是落盘的绝对路径(m.dir 已是绝对)。建任务前暂存(scope=staging)时前端要用它把
	// 提示词写进描述;task/session 走 composeAgentMessage 在后端拼路径,不依赖此字段。
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout:
//
//	scope=task    → <workDir>/tasks/<id>/uploads/
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (建任务前暂存:任务尚无 ID,
//	                文件先落这里,前端按返回的 abs 绝对路径写进任务描述)
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		writeErr(w, 400, "scope 必须是 task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "非法 id")
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "任务正在删除，无法上传附件")
			return
		}
		defer s.engine.decInflight(id)
	}
	dir := filepath.Join(s.m.dir, sub, id, "uploads")
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	taskID, taskIDErr := strconv.ParseInt(id, 10, 64)
	if taskScoped {
		for _, hdr := range files {
			name := filepath.Base(hdr.Filename)
			if !strings.EqualFold(filepath.Ext(name), ".wxapkg") {
				continue
			}
			if clean, pathErr := wxMemberPath(name); taskIDErr != nil || taskID <= 0 || strconv.FormatInt(taskID, 10) != id || clean != name || pathErr != nil || hdr.Size > wxPackageLimit {
				writeErr(w, http.StatusBadRequest, "wxapkg 附件名称无效或超过 16 MiB")
				return
			}
		}
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		if taskScoped && strings.EqualFold(filepath.Ext(name), ".wxapkg") {
			base, err := s.saveWXPackageAttachment(r.Context(), taskID, hdr, name)
			if err != nil {
				writeErr(w, 500, "wxapkg 附件保存失败: "+err.Error())
				return
			}
			out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: filepath.Join(dir, base)})
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			writeErr(w, 500, "建目录失败: "+err.Error())
			return
		}
		dest, err := saveChatUpload(hdr, dir, name)
		if err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
		base := filepath.Base(dest)
		out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: dest})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// Reserve the filename while creating it so concurrent attachments cannot
// overwrite one another. Workspace uploads retain their explicit overwrite behavior.
func saveChatUpload(hdr *multipart.FileHeader, dir, name string) (string, error) {
	src, err := hdr.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 0; ; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		dest := filepath.Join(dir, candidate)
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(out, src)
		closeErr := out.Close()
		if copyErr != nil {
			_ = os.Remove(dest)
			return "", copyErr
		}
		if closeErr != nil {
			_ = os.Remove(dest)
			return "", closeErr
		}
		return dest, nil
	}
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n【用户上传的附件】(绝对路径，需要时用 Read/Bash 查看)：")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s（%s）", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

type stagedUploadRef struct {
	Name   string
	Source string
	Size   int64
}

var uploadDirRefPattern = regexp.MustCompile(`(?i)(?:^|[\s"'(\[\\/])(sessions|drafts)[\\/]([A-Za-z0-9_-]+)[\\/]uploads(?:[\\/]|$)`)

// collectStageableTaskUploads gathers regular uploaded files from the originating
// chat session (if any) and from any sessions/<id>/uploads or drafts/<id>/uploads
// directories referenced in the task description/goal/scope. Symlinks and files
// exceeding maxChatUpload are skipped.
func collectStageableTaskUploads(workDir, sourceSessionID string, texts ...string) []stagedUploadRef {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	type dirKey struct{ sub, id string }
	orderedDirs := make([]dirKey, 0, 4)
	seenDirs := map[dirKey]bool{}
	addDir := func(sub, id string) {
		sub = strings.ToLower(strings.TrimSpace(sub))
		id = strings.TrimSpace(id)
		if (sub != "sessions" && sub != "drafts") || !safeChatID.MatchString(id) {
			return
		}
		k := dirKey{sub: sub, id: id}
		if seenDirs[k] {
			return
		}
		seenDirs[k] = true
		orderedDirs = append(orderedDirs, k)
	}
	if sourceSessionID != "" {
		addDir("sessions", sourceSessionID)
	}
	for _, txt := range texts {
		for _, m := range uploadDirRefPattern.FindAllStringSubmatch(txt, -1) {
			if len(m) >= 3 {
				addDir(m[1], m[2])
			}
		}
	}
	if len(orderedDirs) == 0 {
		return nil
	}
	seenNames := map[string]bool{}
	var out []stagedUploadRef
	const maxStagedFiles = 64
	for _, d := range orderedDirs {
		dir := filepath.Join(workDir, d.sub, d.id, "uploads")
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if len(out) >= maxStagedFiles {
				break
			}
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := filepath.Base(entry.Name())
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || seenNames[name] {
				continue
			}
			full := filepath.Join(dir, name)
			info, err := os.Lstat(full)
			if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxChatUpload {
				continue
			}
			seenNames[name] = true
			out = append(out, stagedUploadRef{Name: name, Source: full, Size: info.Size()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func stagedUploadNames(refs []stagedUploadRef) []string {
	if len(refs) == 0 {
		return nil
	}
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.Name
	}
	return names
}

func stagedUploadsDirective(names []string) string {
	if len(names) == 0 {
		return ""
	}
	rels := make([]string, len(names))
	for i, n := range names {
		rels[i] = "uploads/" + n
	}
	return fmt.Sprintf(
		"【任务已同步上传附件】以下文件已复制到本任务 uploads/ 目录（容器沙箱内路径 /workspace/uploads/<文件名>，亦可调 get_task_delivery 获取）：%s。读取附件请直接使用相对路径 uploads/<文件名> 或 /workspace/uploads/<文件名>，不要去查宿主机 /opt/lansu/data/sessions/... 或 drafts/... 路径。",
		strings.Join(rels, "、"),
	)
}

// stageTaskUploads copies collected session/draft uploads into
// <workDir>/tasks/<taskID>/uploads/ so both Planner and isolated Worker sandboxes
// can read them locally without mounting host session directories.
func stageTaskUploads(workDir, taskID string, refs []stagedUploadRef) []string {
	if strings.TrimSpace(workDir) == "" || !safeChatID.MatchString(taskID) || len(refs) == 0 {
		return nil
	}
	destDir := filepath.Join(workDir, "tasks", taskID, "uploads")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil
	}
	copied := make([]string, 0, len(refs))
	for _, ref := range refs {
		dst := filepath.Join(destDir, ref.Name)
		if info, err := os.Lstat(dst); err == nil && info.Mode().IsRegular() && info.Size() == ref.Size {
			copied = append(copied, ref.Name)
			continue
		}
		if err := copyRegularFileAtomic(ref.Source, dst, ref.Size); err == nil {
			copied = append(copied, ref.Name)
		}
	}
	return copied
}

func copyRegularFileAtomic(srcPath, dstPath string, maxSize int64) error {
	srcInfo, err := os.Lstat(srcPath)
	if err != nil || !srcInfo.Mode().IsRegular() {
		return fmt.Errorf("source not regular file")
	}
	if maxSize > 0 && srcInfo.Size() > maxSize {
		return fmt.Errorf("source exceeds max size")
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".upload-stage-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, io.LimitReader(in, maxChatUpload+1)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
