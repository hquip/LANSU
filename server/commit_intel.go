package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lansu/db"
	"xbai/llm"
)

func (s *Server) commitIntelBaseDir() string {
	dir := strings.TrimSpace(s.dataDir)
	if dir == "" && s.m != nil {
		dir = strings.TrimSpace(s.m.dir)
	}
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "commit_intel")
}

// ── Commit Intelligence Heuristic Engine ────────────────────────────────────

var (
	reCVERef = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CNVD-\d{4}-\d{4,7})\b`)

	reMsgSecurity = regexp.MustCompile(`(?i)\b(security|vuln(?:erability)?|cve|ghsa|rce|sqli|sql\s*injection|xss|ssrf|csrf|xxe|ssti|idor|lfi|rfi|path\s*traversal|directory\s*traversal|auth(?:entication|orization)?\s*bypass|privilege\s*escalation|deserializ\w+|command\s*injection|arbitrary\s*file|prototype\s*pollution|buffer\s*overflow|out-of-bounds|use-after-free|memory\s*corruption|sanitize|escape\s*html|unsafe|exploit|pentest|harden|安全|漏洞|注入|越权|绕过|路径穿越|反序列化|命令执行|提权)\b`)

	reDiffAuthAdded = regexp.MustCompile(`(?i)(?:checkAuth|requireAuth|isAdmin|hasPermission|hasRole|authorize|verifyToken|verifySignature|PreAuthorize|canAccess|checkPermission|validateCSRF|csrfToken|Forbidden|StatusForbidden|StatusUnauthorized)`)
	reDiffPathGuard = regexp.MustCompile(`(?i)(?:filepath\.Clean|path\.normalize|getCanonicalPath|realpath|\.\.[/\\]|Contains\([^)]*"\.\."|isSubPath|startsWith\s*\([^)]*base|PathTraversal|secure_filename)`)
	reDiffSQLParam  = regexp.MustCompile(`(?i)(?:PreparedStatement|setString\s*\(|#\{[a-zA-Z0-9_.]+\}|parameterize|bindParam|escape_string|quote_ident)`)
	reDiffSQLVulnRm = regexp.MustCompile(`(?i)(?:\$\{[a-zA-Z0-9_.]+\}|fmt\.Sprintf\s*\([^)]*(?:SELECT|UPDATE|DELETE|INSERT)|executeQuery\s*\([^)]*\+)`)
	reDiffXSSGuard  = regexp.MustCompile(`(?i)(?:DOMPurify|html\.EscapeString|escapeHtml|sanitizeHtml|encodeURIComponent|Content-Security-Policy|HttpOnly|SameSite|textContent)`)
	reDiffXXEGuard  = regexp.MustCompile(`(?i)(?:disallow-doctype-decl|FEATURE_SECURE_PROCESSING|external-general-entities|defusedxml|SafeLoader|safe_load|SafeConstructor)`)
	reDiffSSRFGuard = regexp.MustCompile(`(?i)(?:IsLoopback|IsPrivate|169\.254\.169\.254|allowedHosts|allowlist|ssrf|validateURL|isSafeUrl)`)
	reDiffRCEGuard  = regexp.MustCompile(`(?i)(?:shell\s*=\s*False|escapeshellarg|execFile|ObjectInputFilter|allowed_classes.*false|SimpleEvaluationContext)`)
	reDiffRCERm     = regexp.MustCompile(`(?i)(?:shell\s*=\s*True|\beval\s*\(|Runtime\.getRuntime\(\)\.exec|pickle\.loads|yaml\.load\s*\(|unserialize\s*\()`)
	reDiffSecret    = regexp.MustCompile(`(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|LTAI[a-zA-Z0-9]{12,24}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,82}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?i)(?:api_secret|jwt_secret|secret_key|db_password)\s*[:=]\s*["'][a-zA-Z0-9_\-!@#$%^&*+=/.]{12,}["'])`)
	reSensitiveFile = regexp.MustCompile(`(?i)(?:auth|login|oauth|jwt|sso|rbac|acl|permission|middleware|security|filter|interceptor|crypto|upload|download|proxy|webhook|sql|query|exec|shell|template|xml|parse|deserializ|admin|\.env)`)
)

type commitAnalysisResult struct {
	RiskScore  int
	Severity   string
	Category   string // security_patch | silent_patch | secret_leak | risky_change | normal
	VulnType   string
	CVERefs    []string
	Signals    []string
	IsSecurity bool
}

func analyzeCommitSignals(message string, changedFiles []string, diffText string) commitAnalysisResult {
	res := commitAnalysisResult{
		Severity: "info",
		Category: "normal",
		CVERefs:  []string{},
		Signals:  []string{},
	}

	// 1. Extract CVE / GHSA / CNVD references
	seenCVE := map[string]bool{}
	for _, m := range reCVERef.FindAllString(message+"\n"+diffText, -1) {
		up := strings.ToUpper(m)
		if !seenCVE[up] {
			seenCVE[up] = true
			res.CVERefs = append(res.CVERefs, up)
		}
	}
	if len(res.CVERefs) > 0 {
		res.RiskScore += 45
		res.Signals = append(res.Signals, "引用公开漏洞编号: "+strings.Join(res.CVERefs, ", "))
	}

	// 2. Check commit message keywords
	msgHasSec := reMsgSecurity.MatchString(message)
	if msgHasSec {
		res.RiskScore += 30
		if m := reMsgSecurity.FindString(message); m != "" {
			res.Signals = append(res.Signals, "提交说明命中安全关键词: "+m)
		}
	}

	// 3. Split diff into added (+) and removed (-) lines
	var addedLines, removedLines []string
	for _, line := range strings.Split(strings.ReplaceAll(diffText, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			addedLines = append(addedLines, line[1:])
		} else if strings.HasPrefix(line, "-") {
			removedLines = append(removedLines, line[1:])
		}
	}
	added := strings.Join(addedLines, "\n")
	removed := strings.Join(removedLines, "\n")

	diffSecHits := 0
	vulnGuess := ""
	setVuln := func(v string) {
		if vulnGuess == "" {
			vulnGuess = v
		}
	}

	// 4. Secret leak in diff (added or deleted secrets are both high value!)
	if reDiffSecret.MatchString(added) {
		res.RiskScore += 65
		res.Signals = append(res.Signals, "diff:新增疑似明文密钥/私钥/凭据")
		res.Category = "secret_leak"
		setVuln("硬编码凭据泄露")
	} else if reDiffSecret.MatchString(removed) {
		res.RiskScore += 55
		res.Signals = append(res.Signals, "diff:删除历史明文密钥/凭据（疑似泄露后紧急清理）")
		res.Category = "secret_leak"
		setVuln("历史凭据泄露")
	}

	// 5. Security hardening / patch patterns in diff
	if reDiffAuthAdded.MatchString(added) && !reDiffAuthAdded.MatchString(removed) {
		res.RiskScore += 32
		diffSecHits++
		res.Signals = append(res.Signals, "diff:新增鉴权/权限/CSRF 校验逻辑")
		setVuln("越权/鉴权绕过")
	}
	if reDiffPathGuard.MatchString(added) && !reDiffPathGuard.MatchString(removed) {
		res.RiskScore += 35
		diffSecHits++
		res.Signals = append(res.Signals, "diff:新增路径规范化/目录穿越拦截")
		setVuln("路径穿越/任意文件读写")
	}
	if (reDiffSQLParam.MatchString(added) && !reDiffSQLParam.MatchString(removed)) || reDiffSQLVulnRm.MatchString(removed) {
		res.RiskScore += 38
		diffSecHits++
		res.Signals = append(res.Signals, "diff:移除 SQL 拼接或改用参数化预编译")
		setVuln("SQL 注入")
	}
	if reDiffXSSGuard.MatchString(added) && !reDiffXSSGuard.MatchString(removed) {
		res.RiskScore += 25
		diffSecHits++
		res.Signals = append(res.Signals, "diff:新增 HTML 转义/XSS 净化或安全响应头")
		setVuln("XSS")
	}
	if reDiffXXEGuard.MatchString(added) && !reDiffXXEGuard.MatchString(removed) {
		res.RiskScore += 40
		diffSecHits++
		res.Signals = append(res.Signals, "diff:新增 XML 外部实体(XXE)或安全反序列化限制")
		setVuln("XXE / 不安全反序列化")
	}
	if reDiffSSRFGuard.MatchString(added) && !reDiffSSRFGuard.MatchString(removed) {
		res.RiskScore += 35
		diffSecHits++
		res.Signals = append(res.Signals, "diff:新增内网/元数据地址校验（疑似 SSRF 修复）")
		setVuln("SSRF")
	}
	if reDiffRCEGuard.MatchString(added) || reDiffRCERm.MatchString(removed) {
		res.RiskScore += 42
		diffSecHits++
		res.Signals = append(res.Signals, "diff:移除高危命令/代码执行或反序列化调用")
		setVuln("命令执行 / 反序列化 RCE")
	}

	// 6. Newly introduced dangerous sink (risky_change)
	if reDiffRCERm.MatchString(added) && !reDiffRCERm.MatchString(removed) {
		res.RiskScore += 35
		res.Signals = append(res.Signals, "diff:新引入高危执行/反序列化 Sink")
		if res.Category == "normal" {
			res.Category = "risky_change"
		}
		setVuln("高危 Sink 引入")
	}

	// 7. Sensitive security file touched
	sensitiveHit := 0
	for _, f := range changedFiles {
		if reSensitiveFile.MatchString(f) {
			sensitiveHit++
		}
	}
	if sensitiveHit > 0 && res.RiskScore > 0 {
		res.RiskScore += 10
		res.Signals = append(res.Signals, fmt.Sprintf("触及 %d 个安全敏感路径文件", sensitiveHit))
	}

	if res.RiskScore > 100 {
		res.RiskScore = 100
	}

	// 8. Categorize
	if res.Category == "normal" {
		if len(res.CVERefs) > 0 || (msgHasSec && (diffSecHits > 0 || res.RiskScore >= 30)) {
			res.Category = "security_patch"
		} else if diffSecHits > 0 && !msgHasSec {
			res.Category = "silent_patch"
			res.Signals = append(res.Signals, "提交信息未提及安全问题但 Diff 含安全加固（疑似静默修复）")
		}
	}

	// 9. Infer vulnType from message if still empty
	if vulnGuess == "" && msgHasSec {
		lower := strings.ToLower(message)
		switch {
		case strings.Contains(lower, "sql"):
			vulnGuess = "SQL 注入"
		case strings.Contains(lower, "rce") || strings.Contains(lower, "command"):
			vulnGuess = "远程命令执行 (RCE)"
		case strings.Contains(lower, "ssrf"):
			vulnGuess = "SSRF"
		case strings.Contains(lower, "xss"):
			vulnGuess = "XSS"
		case strings.Contains(lower, "traversal") || strings.Contains(lower, "path"):
			vulnGuess = "路径穿越"
		case strings.Contains(lower, "auth") || strings.Contains(lower, "bypass") || strings.Contains(lower, "越权"):
			vulnGuess = "鉴权/越权漏洞"
		case strings.Contains(lower, "deserial"):
			vulnGuess = "反序列化"
		case strings.Contains(lower, "xxe"):
			vulnGuess = "XXE"
		default:
			vulnGuess = "安全补丁"
		}
	}
	res.VulnType = vulnGuess

	// 10. Severity & IsSecurity
	switch {
	case res.RiskScore >= 75:
		res.Severity = "critical"
		res.IsSecurity = true
	case res.RiskScore >= 50:
		res.Severity = "high"
		res.IsSecurity = true
	case res.RiskScore >= 30:
		res.Severity = "medium"
		res.IsSecurity = true
	case res.RiskScore >= 15:
		res.Severity = "low"
		res.IsSecurity = res.Category != "normal"
	default:
		res.Severity = "info"
		res.IsSecurity = false
	}

	return res
}

// ── Repository URL Parsing & Commit Fetching ────────────────────────────────

func normalizeCommitRepoInput(rawURL, provider string) (normURL, normProvider, defaultName string) {
	u := strings.TrimSpace(rawURL)
	// Support GitHub shorthand "owner/repo"
	if !strings.Contains(u, "://") && !strings.HasPrefix(u, "git@") && !filepath.IsAbs(u) && strings.Count(u, "/") == 1 {
		u = "https://github.com/" + u
	}
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		lower := strings.ToLower(u)
		switch {
		case strings.Contains(lower, "github.com/"):
			p = "github"
		case strings.Contains(lower, "gitlab"):
			p = "gitlab"
		default:
			p = "git"
		}
	}
	trimmed := strings.TrimSuffix(strings.TrimRight(u, "/\\"), ".git")
	parts := strings.Split(strings.ReplaceAll(trimmed, "\\", "/"), "/")
	if len(parts) >= 2 && (p == "github" || p == "gitlab") {
		defaultName = parts[len(parts)-2] + "/" + parts[len(parts)-1]
	} else if len(parts) >= 1 {
		defaultName = parts[len(parts)-1]
	}
	return u, p, defaultName
}

type fetchedCommit struct {
	SHA          string
	AuthorName   string
	AuthorEmail  string
	CommittedAt  time.Time
	Message      string
	HTMLURL      string
	FilesChanged int
	Additions    int
	Deletions    int
	ChangedFiles []string
	Diff         string
}

func (s *Server) fetchRepoCommits(ctx context.Context, repo *db.CommitIntelRepo) ([]fetchedCommit, error) {
	limit := repo.MaxCommits
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	if repo.Provider == "github" {
		if owner, name, ok := parseGitHubOwnerRepo(repo.RepoURL); ok {
			commits, err := fetchGitHubCommitsAPI(ctx, owner, name, repo.Branch, repo.Token, limit)
			if err == nil {
				return commits, nil
			}
			// Fall back to native git CLI if GitHub API rate-limited and git is available
			if _, gitErr := exec.LookPath("git"); gitErr != nil {
				return nil, err
			}
		}
	}
	return s.fetchCommitsViaGitCLI(ctx, repo, limit)
}

func parseGitHubOwnerRepo(rawURL string) (owner, repo string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Host, "github.com") {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

func fetchGitHubCommitsAPI(ctx context.Context, owner, repoName, branch, token string, limit int) ([]fetchedCommit, error) {
	client := &http.Client{Timeout: 25 * time.Second}
	listURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits?per_page=%d", url.PathEscape(owner), url.PathEscape(repoName), limit)
	if branch != "" {
		listURL += "&sha=" + url.QueryEscape(branch)
	}
	doReq := func(u string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "LANSU-CommitIntel/1.0")
		if strings.TrimSpace(token) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return body, resp.StatusCode, nil
	}

	body, code, err := doReq(listURL)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("GitHub API HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}

	var list []struct {
		SHA     string `json:"sha"`
		HTMLURL string `json:"html_url"`
		Commit  struct {
			Message string `json:"message"`
			Author  struct {
				Name  string `json:"name"`
				Email string `json:"email"`
				Date  string `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}

	out := make([]fetchedCommit, 0, len(list))
	// Fetch commit diff details for up to 15 newest commits (respecting GitHub API rate limit)
	detailCap := 15
	if strings.TrimSpace(token) != "" {
		detailCap = len(list)
	}
	for i, c := range list {
		tm, _ := time.Parse(time.RFC3339, c.Commit.Author.Date)
		if tm.IsZero() {
			tm = time.Now()
		}
		fc := fetchedCommit{
			SHA:         c.SHA,
			AuthorName:  c.Commit.Author.Name,
			AuthorEmail: c.Commit.Author.Email,
			CommittedAt: tm,
			Message:     strings.TrimSpace(c.Commit.Message),
			HTMLURL:     c.HTMLURL,
		}
		if i < detailCap {
			detailURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits/%s", url.PathEscape(owner), url.PathEscape(repoName), c.SHA)
			if dBody, dCode, dErr := doReq(detailURL); dErr == nil && dCode == 200 {
				var det struct {
					Stats struct {
						Additions int `json:"additions"`
						Deletions int `json:"deletions"`
					} `json:"stats"`
					Files []struct {
						Filename string `json:"filename"`
						Patch    string `json:"patch"`
					} `json:"files"`
				}
				if json.Unmarshal(dBody, &det) == nil {
					fc.Additions = det.Stats.Additions
					fc.Deletions = det.Stats.Deletions
					fc.FilesChanged = len(det.Files)
					var diffBuf strings.Builder
					for _, f := range det.Files {
						fc.ChangedFiles = append(fc.ChangedFiles, f.Filename)
						if f.Patch != "" && diffBuf.Len() < 60000 {
							fmt.Fprintf(&diffBuf, "diff --git a/%s b/%s\n%s\n", f.Filename, f.Filename, f.Patch)
						}
					}
					fc.Diff = diffBuf.String()
				}
			}
		}
		out = append(out, fc)
	}
	return out, nil
}

func (s *Server) fetchCommitsViaGitCLI(ctx context.Context, repo *db.CommitIntelRepo, limit int) ([]fetchedCommit, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, errors.New("未找到 git 可执行文件")
	}

	gitDir := repo.RepoURL
	isLocal := false
	if st, err := os.Stat(repo.RepoURL); err == nil && st.IsDir() {
		isLocal = true
	}

	if err := validateGitBranchName(repo.Branch); err != nil {
		return nil, err
	}
	if !isLocal {
		if err := validateGitRemoteURL(repo.RepoURL); err != nil {
			return nil, err
		}
		mirrorDir := filepath.Join(s.commitIntelBaseDir(), "repos", strconv.FormatInt(repo.ID, 10)+".git")
		if err := os.MkdirAll(filepath.Dir(mirrorDir), 0755); err != nil {
			return nil, err
		}
		authURL := injectGitTokenIfNeeded(repo.RepoURL, repo.Token)
		if _, err := os.Stat(filepath.Join(mirrorDir, "HEAD")); err != nil {
			args := []string{"clone", "--bare", fmt.Sprintf("--depth=%d", limit+5)}
			if repo.Branch != "" {
				args = append(args, "--branch", repo.Branch)
			}
			args = append(args, "--", authURL, mirrorDir)
			cmd := exec.CommandContext(ctx, "git", args...)
			cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, errors.New("git clone 失败: " + redactGitToken(strings.TrimSpace(string(out)), repo.Token))
			}
		} else {
			refspec := "+refs/heads/*:refs/heads/*"
			if repo.Branch != "" {
				refspec = fmt.Sprintf("+refs/heads/%s:refs/heads/%s", repo.Branch, repo.Branch)
			}
			cmd := exec.CommandContext(ctx, "git", "--git-dir", mirrorDir, "fetch", "--depth="+strconv.Itoa(limit+5), "--", authURL, refspec)
			cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, errors.New("git fetch 失败: " + redactGitToken(strings.TrimSpace(string(out)), repo.Token))
			}
		}
		gitDir = mirrorDir
	}

	runGit := func(args ...string) (string, error) {
		var full []string
		if isLocal {
			full = append([]string{"-C", gitDir}, args...)
		} else {
			full = append([]string{"--git-dir", gitDir}, args...)
		}
		cmd := exec.CommandContext(ctx, "git", full...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		b, err := cmd.Output()
		return string(b), err
	}

	logArgs := []string{"log", fmt.Sprintf("-n%d", limit), "--pretty=format:%H%x1f%an%x1f%ae%x1f%aI%x1f%B%x1e"}
	if repo.Branch != "" {
		logArgs = append(logArgs, repo.Branch)
	}
	rawLog, err := runGit(logArgs...)
	if err != nil {
		return nil, fmt.Errorf("读取 git log 失败: %w", err)
	}

	records := strings.Split(rawLog, "\x1e")
	out := make([]fetchedCommit, 0, len(records))
	baseHTML := strings.TrimSuffix(strings.TrimRight(repo.RepoURL, "/"), ".git")
	for _, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		parts := strings.SplitN(rec, "\x1f", 5)
		if len(parts) < 5 {
			continue
		}
		sha := strings.TrimSpace(parts[0])
		tm, _ := time.Parse(time.RFC3339, strings.TrimSpace(parts[3]))
		if tm.IsZero() {
			tm = time.Now()
		}
		fc := fetchedCommit{
			SHA:         sha,
			AuthorName:  strings.TrimSpace(parts[1]),
			AuthorEmail: strings.TrimSpace(parts[2]),
			CommittedAt: tm,
			Message:     strings.TrimSpace(parts[4]),
		}
		if strings.HasPrefix(baseHTML, "http://") || strings.HasPrefix(baseHTML, "https://") {
			fc.HTMLURL = baseHTML + "/commit/" + sha
		}

		// File names + numstat
		if statOut, err := runGit("show", "--numstat", "--format=", sha); err == nil {
			for _, line := range strings.Split(statOut, "\n") {
				fields := strings.Split(strings.TrimSpace(line), "\t")
				if len(fields) == 3 {
					if a, err := strconv.Atoi(fields[0]); err == nil {
						fc.Additions += a
					}
					if d, err := strconv.Atoi(fields[1]); err == nil {
						fc.Deletions += d
					}
					fc.ChangedFiles = append(fc.ChangedFiles, fields[2])
				}
			}
			fc.FilesChanged = len(fc.ChangedFiles)
		}

		// Patch diff (unified=3)
		if diffOut, err := runGit("show", "--format=", "--unified=3", sha); err == nil {
			if len(diffOut) > 64000 {
				diffOut = diffOut[:64000] + "\n... (diff 已截断)"
			}
			fc.Diff = diffOut
		}
		out = append(out, fc)
	}
	return out, nil
}

// ── Sync & AI Analysis Execution ────────────────────────────────────────────

func (s *Server) syncCommitIntelRepo(ctx context.Context, repoID int64) (insertedCount int, securityCount int, err error) {
	repo, err := s.m.pg.GetCommitIntelRepo(ctx, repoID)
	if err != nil {
		return 0, 0, err
	}
	_ = s.m.pg.UpdateCommitIntelRepoSyncState(ctx, repoID, "syncing", "", "", false)

	syncCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	commits, err := s.fetchRepoCommits(syncCtx, repo)
	if err != nil {
		_ = s.m.pg.UpdateCommitIntelRepoSyncState(context.Background(), repoID, "error", err.Error(), "", true)
		return 0, 0, err
	}

	var latestSHA string
	if len(commits) > 0 {
		latestSHA = commits[0].SHA
	}

	var aiCandidates []*db.CommitIntelItem
	for _, c := range commits {
		analysis := analyzeCommitSignals(c.Message, c.ChangedFiles, c.Diff)
		shortSHA := c.SHA
		if len(shortSHA) > 8 {
			shortSHA = shortSHA[:8]
		}
		diffExcerpt := c.Diff
		if len(diffExcerpt) > 64000 {
			diffExcerpt = diffExcerpt[:64000] + "\n... (已截断)"
		}
		item := &db.CommitIntelItem{
			RepoID:       repo.ID,
			SHA:          c.SHA,
			ShortSHA:     shortSHA,
			AuthorName:   c.AuthorName,
			AuthorEmail:  c.AuthorEmail,
			CommittedAt:  c.CommittedAt,
			Message:      c.Message,
			HTMLURL:      c.HTMLURL,
			FilesChanged: c.FilesChanged,
			Additions:    c.Additions,
			Deletions:    c.Deletions,
			ChangedFiles: c.ChangedFiles,
			DiffExcerpt:  diffExcerpt,
			RiskScore:    analysis.RiskScore,
			Severity:     analysis.Severity,
			Category:     analysis.Category,
			VulnType:     analysis.VulnType,
			CVERefs:      analysis.CVERefs,
			Signals:      analysis.Signals,
			IsSecurity:   analysis.IsSecurity,
			Status:       "new",
		}
		saved, inserted, upsertErr := s.m.pg.UpsertCommitIntelItem(context.Background(), item)
		if upsertErr != nil {
			continue
		}
		if inserted {
			insertedCount++
		}
		if saved.IsSecurity {
			securityCount++
			if repo.AutoAI && !saved.AIAnalyzed && saved.RiskScore >= 35 && len(aiCandidates) < 3 {
				aiCandidates = append(aiCandidates, saved)
			}
		}
	}

	// Optional background AI 1-day reverse analysis for newly discovered high-risk commits
	if len(aiCandidates) > 0 {
		if prov, err := s.resolveAuditLLMProvider(); err == nil {
			for _, cand := range aiCandidates {
				aiCtx, aiCancel := context.WithTimeout(context.Background(), 45*time.Second)
				_, _ = s.runCommitIntelAI(aiCtx, prov, repo.Name, cand)
				aiCancel()
			}
		}
	}

	_ = s.m.pg.UpdateCommitIntelRepoSyncState(context.Background(), repoID, "ok", "", latestSHA, true)
	return insertedCount, securityCount, nil
}

func (s *Server) runCommitIntelAI(ctx context.Context, prov llm.RequestProvider, repoName string, item *db.CommitIntelItem) (*db.CommitIntelItem, error) {
	diff := item.DiffExcerpt
	if len(diff) > 14000 {
		diff = diff[:14000] + "\n... (diff 已截断)"
	}
	sysPrompt := `你是资深漏洞研究与 1-Day 补丁逆向分析专家。请根据给定 Git Commit 元信息与 Diff，研判该提交是否涉及安全漏洞修复（含静默修复）、凭据泄露或新引入安全隐患。
严格返回 JSON：
{
  "is_security": true,
  "risk_score": 0-100,
  "severity": "critical|high|medium|low|info",
  "category": "security_patch|silent_patch|secret_leak|risky_change|normal",
  "vuln_type": "如 SQL注入 / 路径穿越 / 鉴权绕过 / SSRF / 凭据泄露 / 非安全改动",
  "summary": "补丁逆向摘要：修复前代码缺陷是什么、补丁如何修复（中文，3-5句）",
  "exploit_notes": "受影响入口、触发前置条件、历史版本 1-Day 排查与验证思路（中文）"
}`
	userPrompt := fmt.Sprintf(
		"仓库：%s\nCommit：%s\n作者：%s\n时间：%s\n提交信息：%s\n启发式信号：%s\n改动文件：%s\n\nDiff：\n```diff\n%s\n```",
		repoName, item.SHA, item.AuthorName, item.CommittedAt.Format(time.RFC3339),
		item.Message, strings.Join(item.Signals, "；"), strings.Join(item.ChangedFiles, ", "), diff,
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
		IsSecurity   bool   `json:"is_security"`
		RiskScore    int    `json:"risk_score"`
		Severity     string `json:"severity"`
		Category     string `json:"category"`
		VulnType     string `json:"vuln_type"`
		Summary      string `json:"summary"`
		ExploitNotes string `json:"exploit_notes"`
	}
	replyText := msg.Text()
	raw := extractJSONObject(replyText)
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return s.m.pg.SaveCommitIntelAI(context.Background(), item.ID, item.RiskScore, item.Severity, item.Category, item.VulnType, item.IsSecurity, strings.TrimSpace(replyText), "")
	}

	if parsed.RiskScore < 0 {
		parsed.RiskScore = 0
	}
	if parsed.RiskScore > 100 {
		parsed.RiskScore = 100
	}
	sev := strings.ToLower(strings.TrimSpace(parsed.Severity))
	switch sev {
	case "critical", "high", "medium", "low", "info":
	default:
		sev = item.Severity
	}
	cat := strings.ToLower(strings.TrimSpace(parsed.Category))
	switch cat {
	case "security_patch", "silent_patch", "secret_leak", "risky_change", "normal":
	default:
		cat = item.Category
	}
	vulnType := strings.TrimSpace(parsed.VulnType)
	if vulnType == "" {
		vulnType = item.VulnType
	}
	return s.m.pg.SaveCommitIntelAI(context.Background(), item.ID, parsed.RiskScore, sev, cat, vulnType, parsed.IsSecurity, strings.TrimSpace(parsed.Summary), strings.TrimSpace(parsed.ExploitNotes))
}

// pollDueCommitIntelRepos is called periodically by Scheduler to keep enabled watch repos up to date.
func (s *Server) pollDueCommitIntelRepos(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if !s.commitIntelPollBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.commitIntelPollBusy.Store(false)
		repos, err := s.m.pg.ListCommitIntelRepos(ctx)
		if err != nil {
			return
		}
		now := time.Now()
		for _, repo := range repos {
			if ctx.Err() != nil {
				return
			}
			if !repo.Enabled || repo.LastStatus == "syncing" {
				continue
			}
			interval := time.Duration(repo.PollIntervalMin) * time.Minute
			if interval < 10*time.Minute {
				interval = 10 * time.Minute
			}
			if repo.LastSyncAt != nil && now.Sub(*repo.LastSyncAt) < interval {
				continue
			}
			_, _, _ = s.syncCommitIntelRepo(ctx, repo.ID)
		}
	}()
}

// ── HTTP Handlers ───────────────────────────────────────────────────────────

func (s *Server) commitIntelStats(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	st, err := s.m.pg.GetCommitIntelStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) commitIntelListRepos(w http.ResponseWriter, r *http.Request) {
	repos, err := s.m.pg.ListCommitIntelRepos(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repos": repos, "total": len(repos)})
}

func (s *Server) commitIntelCreateRepo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string   `json:"name"`
		RepoURL         string   `json:"repo_url"`
		Provider        string   `json:"provider"`
		Branch          string   `json:"branch"`
		Token           string   `json:"token"`
		Enabled         *bool    `json:"enabled"`
		AutoAI          *bool    `json:"auto_ai"`
		PollIntervalMin int      `json:"poll_interval_min"`
		MaxCommits      int      `json:"max_commits"`
		Tags            []string `json:"tags"`
		SyncNow         bool     `json:"sync_now"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效参数")
		return
	}
	if strings.TrimSpace(req.RepoURL) == "" {
		writeErr(w, http.StatusBadRequest, "请填写仓库地址（支持 owner/repo 或完整 Git URL）")
		return
	}
	normURL, normProv, defName := normalizeCommitRepoInput(req.RepoURL, req.Provider)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defName
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	autoAI := true
	if req.AutoAI != nil {
		autoAI = *req.AutoAI
	}
	repo, err := s.m.pg.CreateCommitIntelRepo(r.Context(), &db.CommitIntelRepo{
		Name:            name,
		RepoURL:         normURL,
		Provider:        normProv,
		Branch:          strings.TrimSpace(req.Branch),
		Token:           strings.TrimSpace(req.Token),
		Enabled:         enabled,
		AutoAI:          autoAI,
		PollIntervalMin: req.PollIntervalMin,
		MaxCommits:      req.MaxCommits,
		Tags:            req.Tags,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "添加监控仓库失败: "+err.Error())
		return
	}
	if req.SyncNow {
		go func(id int64) { _, _, _ = s.syncCommitIntelRepo(s.ctx, id) }(repo.ID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"repo": repo})
}

func (s *Server) commitIntelUpdateRepo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的仓库 ID")
		return
	}
	cur, err := s.m.pg.GetCommitIntelRepo(r.Context(), id)
	if errors.Is(err, db.ErrCommitIntelRepoNotFound) {
		writeErr(w, http.StatusNotFound, "仓库不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var req struct {
		Name            *string  `json:"name"`
		RepoURL         *string  `json:"repo_url"`
		Provider        *string  `json:"provider"`
		Branch          *string  `json:"branch"`
		Token           *string  `json:"token"`
		Enabled         *bool    `json:"enabled"`
		AutoAI          *bool    `json:"auto_ai"`
		PollIntervalMin *int     `json:"poll_interval_min"`
		MaxCommits      *int     `json:"max_commits"`
		Tags            []string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效参数")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		cur.Name = strings.TrimSpace(*req.Name)
	}
	if req.RepoURL != nil && strings.TrimSpace(*req.RepoURL) != "" {
		cur.RepoURL, cur.Provider, _ = normalizeCommitRepoInput(*req.RepoURL, cur.Provider)
	}
	if req.Provider != nil && strings.TrimSpace(*req.Provider) != "" {
		cur.Provider = strings.ToLower(strings.TrimSpace(*req.Provider))
	}
	if req.Branch != nil {
		cur.Branch = strings.TrimSpace(*req.Branch)
	}
	updateToken := false
	if req.Token != nil && strings.TrimSpace(*req.Token) != "" {
		cur.Token = strings.TrimSpace(*req.Token)
		updateToken = true
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.AutoAI != nil {
		cur.AutoAI = *req.AutoAI
	}
	if req.PollIntervalMin != nil && *req.PollIntervalMin > 0 {
		cur.PollIntervalMin = *req.PollIntervalMin
	}
	if req.MaxCommits != nil && *req.MaxCommits > 0 {
		cur.MaxCommits = *req.MaxCommits
	}
	if req.Tags != nil {
		cur.Tags = req.Tags
	}
	updated, err := s.m.pg.UpdateCommitIntelRepo(r.Context(), cur, updateToken)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": updated})
}

func (s *Server) commitIntelDeleteRepo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的仓库 ID")
		return
	}
	if err := s.m.pg.DeleteCommitIntelRepo(r.Context(), id); errors.Is(err, db.ErrCommitIntelRepoNotFound) {
		writeErr(w, http.StatusNotFound, "仓库不存在")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.RemoveAll(filepath.Join(s.commitIntelBaseDir(), "repos", strconv.FormatInt(id, 10)+".git"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (s *Server) commitIntelSyncRepo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的仓库 ID")
		return
	}
	inserted, secCount, err := s.syncCommitIntelRepo(r.Context(), id)
	if errors.Is(err, db.ErrCommitIntelRepoNotFound) {
		writeErr(w, http.StatusNotFound, "仓库不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "同步仓库失败: "+err.Error())
		return
	}
	repo, _ := s.m.pg.GetCommitIntelRepo(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"inserted":         inserted,
		"security_commits": secCount,
		"repo":             repo,
	})
}

func (s *Server) commitIntelSyncAll(w http.ResponseWriter, r *http.Request) {
	repos, err := s.m.pg.ListCommitIntelRepos(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	started := 0
	for _, repo := range repos {
		if !repo.Enabled {
			continue
		}
		started++
		go func(id int64) { _, _, _ = s.syncCommitIntelRepo(s.ctx, id) }(repo.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "queued_repos": started})
}

func (s *Server) commitIntelListItems(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := db.CommitIntelFilter{
		SecurityOnly: q.Get("security_only") == "1" || q.Get("security_only") == "true",
		StarredOnly:  q.Get("starred") == "1" || q.Get("starred") == "true",
		Category:     q.Get("category"),
		Severity:     q.Get("severity"),
		Status:       q.Get("status"),
		Query:        q.Get("q"),
		Limit:        atoiDefault(q.Get("limit"), 50),
		Offset:       atoiDefault(q.Get("offset"), 0),
	}
	if v, err := strconv.ParseInt(q.Get("repo_id"), 10, 64); err == nil && v > 0 {
		filter.RepoID = v
	}
	items, total, err := s.m.pg.ListCommitIntelItems(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) commitIntelGetItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的情报 ID")
		return
	}
	it, err := s.m.pg.GetCommitIntelItem(r.Context(), id)
	if errors.Is(err, db.ErrCommitIntelItemNotFound) {
		writeErr(w, http.StatusNotFound, "提交情报不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": it})
}

func (s *Server) commitIntelUpdateItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的情报 ID")
		return
	}
	var req struct {
		Status  *string `json:"status"`
		Starred *bool   `json:"starred"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效参数")
		return
	}
	if req.Status != nil {
		v := strings.ToLower(strings.TrimSpace(*req.Status))
		if v != "new" && v != "investigating" && v != "confirmed" && v != "ignored" {
			writeErr(w, http.StatusBadRequest, "无效状态（new/investigating/confirmed/ignored）")
			return
		}
	}
	updated, err := s.m.pg.UpdateCommitIntelItem(r.Context(), id, req.Status, req.Starred)
	if errors.Is(err, db.ErrCommitIntelItemNotFound) {
		writeErr(w, http.StatusNotFound, "提交情报不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": updated})
}

func (s *Server) commitIntelAIAnalyzeItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的情报 ID")
		return
	}
	prov, err := s.resolveAuditLLMProvider()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	item, err := s.m.pg.GetCommitIntelItem(r.Context(), id)
	if errors.Is(err, db.ErrCommitIntelItemNotFound) {
		writeErr(w, http.StatusNotFound, "提交情报不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	updated, err := s.runCommitIntelAI(ctx, prov, item.RepoName, item)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "AI 1-Day 补丁研判失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": updated})
}
