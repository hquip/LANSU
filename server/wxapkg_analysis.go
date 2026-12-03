package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"lansu/agent"
	"xbai/tool"
)

var wxRunID = regexp.MustCompile(`^[a-z2-7]{26}$`)
var wxWorkerSlots = make(chan struct{}, 2)
var wxPackageOffsetParam = map[string]any{"type": "integer", "minimum": 0, "description": "成员列表下标或文本字节偏移，默认为 0；使用返回的 next_offset 继续读取"}

func (s *Server) wxPackageTools() []tool.Tool {
	return []tool.Tool{
		wrTool("wxapkg_unpack", "离线解包当前任务通过聊天附件上传的 wxapkg；可静态还原 JS/WXSS/JSON，不执行脚本，不扫描缓存。产物为当前任务工作区中的 ZIP。", objSchema(map[string]any{
			"path":    strParam("当前任务的上传路径，如 uploads/app.wxapkg"),
			"appid":   strParam("仅 PC 加密包需要对应的小程序 AppID"),
			"restore": map[string]any{"type": "boolean", "description": "尝试静态还原，不包含编译后的 WXML"},
		}, "path"), s.wxPackageUnpack),
		roTool("wxapkg_read", "分页读取当前任务 wxapkg 解包产物的成员列表或 UTF-8 文本成员（最多 64 KiB）；如果返回 next_offset，使用该值继续读取。", objSchema(map[string]any{
			"run_id": strParam("wxapkg_unpack 返回的 run_id"), "member": strParam("可选，包括 unpacked/ 或 restored/ 前缀"),
			"offset": wxPackageOffsetParam,
		}, "run_id"), s.wxPackageRead),
	}
}

func (s *Server) wxPackageTask(ctx context.Context, create bool) (*os.Root, int64, func(), error) {
	id := agent.RunInfoFrom(ctx).TaskID
	if id <= 0 || s.m == nil || s.engine == nil {
		return nil, 0, nil, errors.New("requires current task context")
	}
	if err := s.captureTaskWritable(id); err != nil {
		return nil, 0, nil, err
	}
	key := strconv.FormatInt(id, 10)
	if !s.engine.beginTaskOperation(key) {
		return nil, 0, nil, errors.New("task workspace unavailable")
	}
	done := func() { s.engine.decInflight(key) }
	base, err := os.OpenRoot(s.m.dir)
	if err != nil {
		done()
		return nil, 0, nil, err
	}
	defer base.Close()
	if create {
		if err := base.Mkdir("tasks", 0700); err != nil && !os.IsExist(err) {
			done()
			return nil, 0, nil, err
		}
	}
	tasks, err := wxOpenDir(base, "tasks")
	if err != nil {
		done()
		return nil, 0, nil, err
	}
	defer tasks.Close()
	if create {
		if err := tasks.Mkdir(key, 0700); err != nil && !os.IsExist(err) {
			done()
			return nil, 0, nil, err
		}
	}
	root, err := wxOpenDir(tasks, key)
	if err != nil {
		done()
		return nil, 0, nil, err
	}
	return root, id, func() { root.Close(); done() }, nil
}

func wxOpenDir(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, errors.New("not a workspace directory")
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		dir.Close()
		return nil, errors.New("workspace directory changed")
	}
	return dir, nil
}

func wxReadFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("workspace file missing, linked or oversized")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|wxNonblock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() {
		return nil, errors.New("workspace file changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("workspace file exceeds limit")
	}
	return data, nil
}

func (s *Server) wxSign(id int64, purpose, name string, data []byte) []byte {
	mac := hmac.New(sha256.New, s.jwtKey)
	fmt.Fprintf(mac, "wxapkg/v1\n%d\n%s\n%q\n%x", id, purpose, name, sha256.Sum256(data))
	return []byte(hex.EncodeToString(mac.Sum(nil)))
}

func wxWriteNew(dir *os.Root, name string, data []byte) error {
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func (s *Server) saveWXPackageAttachment(ctx context.Context, id int64, header *multipart.FileHeader, name string) (string, error) {
	root, _, done, err := s.wxPackageTask(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: id}), true)
	if err != nil {
		return "", err
	}
	defer done()
	if err := root.Mkdir("uploads", 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	uploads, err := wxOpenDir(root, "uploads")
	if err != nil {
		return "", err
	}
	defer uploads.Close()
	source, err := header.Open()
	if err != nil {
		return "", err
	}
	defer source.Close()
	data, err := io.ReadAll(io.LimitReader(source, wxPackageLimit+1))
	if err != nil || len(data) > wxPackageLimit {
		return "", errors.New("wxapkg exceeds input limit")
	}
	ext := filepath.Ext(name)
	for i := 0; i < 10000; i++ {
		candidate := name
		if i != 0 {
			candidate = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, ext), i, ext)
		}
		if err := wxWriteNew(uploads, candidate, data); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		if err := wxWriteNew(uploads, wxReceiptName(candidate), s.wxSign(id, "upload", candidate, data)); err != nil {
			if removeErr := uploads.Remove(candidate); removeErr != nil {
				return "", errors.Join(err, removeErr)
			}
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		return candidate, nil
	}
	return "", errors.New("too many identical upload names")
}

func wxReceiptName(name string) string {
	return fmt.Sprintf(".wxapkg-upload-%x", sha256.Sum256([]byte(name)))
}

func (s *Server) wxPackageUnpack(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var input struct {
		Path, AppID string
		Restore     bool
	}
	if json.Unmarshal(raw, &input) != nil || !strings.HasPrefix(input.Path, "uploads/") ||
		(input.AppID != "" && !wxAppID.MatchString(input.AppID)) {
		return tool.Errorf("invalid wxapkg upload path or AppID"), nil
	}
	name := strings.TrimPrefix(input.Path, "uploads/")
	if clean, err := wxMemberPath(name); err != nil || clean != name || strings.Contains(name, "/") || !strings.EqualFold(filepath.Ext(name), ".wxapkg") {
		return tool.Errorf("requires an uploaded wxapkg"), nil
	}
	root, id, done, err := s.wxPackageTask(ctx, false)
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	uploads, err := wxOpenDir(root, "uploads")
	if err != nil {
		return tool.Errorf("task uploads unavailable"), nil
	}
	defer uploads.Close()
	receipt, err := wxReadFile(uploads, wxReceiptName(name), 64)
	if err != nil {
		return tool.Errorf("requires an operator-uploaded wxapkg"), nil
	}
	data, err := wxReadFile(uploads, name, wxPackageLimit)
	if err != nil || !hmac.Equal(receipt, s.wxSign(id, "upload", name, data)) {
		return tool.Errorf("upload invalid, oversized or changed"), nil
	}
	archive, err := runWXPackage(ctx, input.AppID, input.Restore, data)
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	if err := ctx.Err(); err != nil {
		return tool.Errorf(err.Error()), nil
	}
	if err := root.Mkdir("wxapkg-analysis", 0700); err != nil && !os.IsExist(err) {
		return tool.Errorf("cannot create task analysis directory"), nil
	}
	out, err := wxOpenDir(root, "wxapkg-analysis")
	if err != nil {
		return tool.Errorf("invalid task analysis directory"), nil
	}
	defer out.Close()
	run := strings.ToLower(rand.Text())
	if err := out.Mkdir(run, 0700); err != nil {
		return tool.Errorf("cannot create analysis run"), nil
	}
	saved := false
	defer func() {
		if !saved {
			_ = out.RemoveAll(run)
		}
	}()
	dir, err := wxOpenDir(out, run)
	if err != nil {
		return tool.Errorf("analysis directory unavailable"), nil
	}
	defer dir.Close()
	if err := wxWriteNew(dir, "result.zip", archive); err != nil {
		return tool.Errorf("cannot save analysis archive"), nil
	}
	if err := wxWriteNew(dir, ".receipt", s.wxSign(id, "result", run, archive)); err != nil {
		return tool.Errorf("cannot finalize analysis archive"), nil
	}
	saved = true
	return jsonResult(map[string]any{"run_id": run, "path": "wxapkg-analysis/" + run + "/result.zip", "restored": input.Restore})
}

func (s *Server) wxPackageRead(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var input struct {
		RunID  string `json:"run_id"`
		Member string
		Offset int
	}
	if json.Unmarshal(raw, &input) != nil || !wxRunID.MatchString(input.RunID) || input.Offset < 0 {
		return tool.Errorf("invalid analysis run ID or offset"), nil
	}
	root, id, done, err := s.wxPackageTask(ctx, false)
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	defer done()
	out, err := wxOpenDir(root, "wxapkg-analysis")
	if err != nil {
		return tool.Errorf("analysis run not found in current task"), nil
	}
	defer out.Close()
	dir, err := wxOpenDir(out, input.RunID)
	if err != nil {
		return tool.Errorf("analysis run not found in current task"), nil
	}
	defer dir.Close()
	receipt, err := wxReadFile(dir, ".receipt", 64)
	if err != nil {
		return tool.Errorf("invalid analysis result"), nil
	}
	data, err := wxReadFile(dir, "result.zip", wxOutputLimit+1<<20)
	if err != nil || !hmac.Equal(receipt, s.wxSign(id, "result", input.RunID, data)) {
		return tool.Errorf("analysis result is not owned by this task or has changed"), nil
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return tool.Errorf("invalid analysis archive"), nil
	}
	names := make([]string, 0, len(archive.File))
	for _, member := range archive.File {
		if member.Name != input.Member {
			names = append(names, member.Name)
			continue
		}
		f, err := member.Open()
		if err != nil {
			return tool.Errorf("invalid archive member"), nil
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
		if err != nil || len(data) > 64<<10 || !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
			return tool.Errorf("member is not UTF-8 text within 64 KiB"), nil
		}
		if input.Offset > len(data) || (input.Offset < len(data) && !utf8.RuneStart(data[input.Offset])) {
			return tool.Errorf("invalid text byte offset"), nil
		}
		end := min(len(data), input.Offset+4096)
		for end < len(data) && !utf8.RuneStart(data[end]) {
			end--
		}
		page := map[string]any{"member": member.Name, "text": string(data[input.Offset:end])}
		if end < len(data) {
			page["next_offset"] = end
		}
		return jsonResult(page)
	}
	if input.Member != "" {
		return tool.Errorf("member not found"), nil
	}
	if input.Offset > len(names) {
		return tool.Errorf("invalid member list offset"), nil
	}
	end, size := input.Offset, 0
	for end < len(names) {
		encoded, _ := json.Marshal(names[end])
		if size+len(encoded)+1 > 24000 && end > input.Offset {
			break
		}
		size += len(encoded) + 1
		end++
	}
	page := map[string]any{"members": names[input.Offset:end]}
	if end < len(names) {
		page["next_offset"] = end
	}
	return jsonResult(page)
}

func runWXPackage(ctx context.Context, appID string, restore bool, data []byte) ([]byte, error) {
	select {
	case wxWorkerSlots <- struct{}{}:
		defer func() { <-wxWorkerSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, "-wxapkg-worker", "-wxapkg-appid="+appID, "-wxapkg-restore="+strconv.FormatBool(restore))
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = []string{"GOMEMLIMIT=128MiB"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	const maxArchive = wxOutputLimit + 1<<20
	result, err := io.ReadAll(io.LimitReader(stdout, maxArchive+1))
	if err != nil || len(result) > maxArchive {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("wxapkg worker output exceeds limit")
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("wxapkg worker rejected malformed or oversized package")
	}
	return result, nil
}
