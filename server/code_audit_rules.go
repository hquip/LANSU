package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type CodeAuditRule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"` // sql_injection, command_exec, ssrf, path_traversal, deserialization, ssti, xxe, xss, auth_bypass, file_upload, hardcoded_secret, weak_crypto, open_redirect, idor, other
	Severity    string   `json:"severity"` // critical, high, medium, low, info
	Confidence  string   `json:"confidence"`
	Languages   []string `json:"languages"` // empty = all languages
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`

	pattern     *regexp.Regexp
	exclude     *regexp.Regexp
	filePattern *regexp.Regexp
}

type CodeAuditHit struct {
	Rule        CodeAuditRule
	Language    string
	FilePath    string
	LineStart   int
	LineEnd     int
	Snippet     string
	RouteHint   string
	TaintHint   string
	Fingerprint string
}

var skipAuditDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, "vendor": true, ".next": true,
	"dist": true, "build": true, "target": true, "out": true,
	"__pycache__": true, ".venv": true, "venv": true, ".idea": true,
	".vscode": true, "coverage": true, "tmp": true, ".gradle": true,
}

var extToLanguage = map[string]string{
	".go":     "Go",
	".java":   "Java",
	".kt":     "Kotlin",
	".kts":    "Kotlin",
	".py":     "Python",
	".js":     "JavaScript",
	".jsx":    "JavaScript",
	".mjs":    "JavaScript",
	".cjs":    "JavaScript",
	".ts":     "TypeScript",
	".tsx":    "TypeScript",
	".php":    "PHP",
	".phtml":  "PHP",
	".rb":     "Ruby",
	".cs":     "C#",
	".c":      "C",
	".h":      "C",
	".cpp":    "C++",
	".cc":     "C++",
	".rs":     "Rust",
	".xml":    "XML",
	".yml":    "YAML",
	".yaml":   "YAML",
	".json":   "JSON",
	".env":    "Config",
	".ini":    "Config",
	".conf":   "Config",
	".toml":   "Config",
	".properties": "Config",
	".jsp":    "Java",
	".jspx":   "Java",
	".vue":    "JavaScript",
	".svelte": "JavaScript",
	".sh":     "Shell",
}

func detectCodeLanguage(path string) string {
	base := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(base, ".env") {
		return "Config"
	}
	ext := strings.ToLower(filepath.Ext(base))
	return extToLanguage[ext]
}

var routeHintPatterns = []*regexp.Regexp{
	regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']`),
	regexp.MustCompile(`\.(?:GET|POST|PUT|DELETE|PATCH|Any|Handle|HandleFunc|get|post|put|delete|patch|all)\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`@(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`#\[Route\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`(?:Route::(?:get|post|put|delete|patch|any))\s*\(\s*["']([^"']+)["']`),
}

func extractRouteHint(lines []string, hitIdx int) string {
	start := hitIdx - 45
	if start < 0 {
		start = 0
	}
	for i := hitIdx; i >= start; i-- {
		line := lines[i]
		for _, re := range routeHintPatterns {
			if m := re.FindStringSubmatch(line); len(m) > 1 {
				return strings.TrimSpace(m[1])
			}
		}
	}
	return ""
}

func buildBuiltinCodeAuditRules() []CodeAuditRule {
	must := func(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }
	return []CodeAuditRule{
		// ── SQL Injection ───────────────────────────────────────────────────
		{
			ID: "SQLI-GO-CONCAT", Title: "Go SQL 语句动态拼接（疑似 SQL 注入）", Category: "sql_injection",
			Severity: "high", Confidence: "high", Languages: []string{"Go"},
			Description: "在 Query/Exec 调用中通过 fmt.Sprintf 或字符串拼接构造 SQL，若包含外部可控输入将导致 SQL 注入。",
			Remediation: "改用参数化占位符（$1 / ?）传递变量，禁止将用户输入拼接进 SQL 语句。",
			pattern:     must(`\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\([^)]*(?:fmt\.Sprintf\s*\(|"\s*\+\s*[a-zA-Z0-9_.]+)`),
		},
		{
			ID: "SQLI-JAVA-MYBATIS", Title: "MyBatis ${...} 非预编译插值（高危 SQL 注入）", Category: "sql_injection",
			Severity: "critical", Confidence: "high", Languages: []string{"Java", "Kotlin", "XML"},
			Description: "MyBatis 使用 ${...} 直接做文本替换而非 PreparedStatement 参数绑定，常见于 order by / like / 表名注入。",
			Remediation: "将 ${...} 替换为 #{...}；若为动态排序字段或表名，必须使用严格白名单映射。",
			pattern:     must(`(?i)(?:select|update|delete|insert|where|order\s+by|group\s+by|like|in\s*\().*\$\{[a-zA-Z0-9_.]+\}`),
		},
		{
			ID: "SQLI-JAVA-JDBC", Title: "JDBC Statement 字符串拼接执行 SQL", Category: "sql_injection",
			Severity: "high", Confidence: "high", Languages: []string{"Java", "Kotlin"},
			Description: "使用 Statement.executeQuery/executeUpdate 或拼接字符串执行 SQL 查询。",
			Remediation: "改用 PreparedStatement 并使用 setString/setInt 等强类型参数绑定。",
			pattern:     must(`(?:executeQuery|executeUpdate|createNativeQuery|jdbcTemplate\.(?:query|execute|update))\s*\([^)]*(?:\+\s*[a-zA-Z0-9_.]+|String\.format)`),
		},
		{
			ID: "SQLI-PY-FORMAT", Title: "Python SQL 格式化/拼接执行（疑似 SQL 注入）", Category: "sql_injection",
			Severity: "high", Confidence: "high", Languages: []string{"Python"},
			Description: "在 cursor.execute / raw / extra 中使用 f-string、% 或 + 拼接 SQL。",
			Remediation: "使用 DB-API 参数化查询 cursor.execute(sql, (param,)) 或 ORM 安全过滤接口。",
			pattern:     must(`(?:\.execute|\.executemany|\.raw)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:%|\+|\.format))`),
		},
		{
			ID: "SQLI-JS-TEMPLATE", Title: "Node.js 模板字符串拼接 SQL 查询", Category: "sql_injection",
			Severity: "high", Confidence: "medium", Languages: []string{"JavaScript", "TypeScript"},
			Description: "在数据库查询中使用反引号模板插值 ${...} 直接嵌入变量。",
			Remediation: "改用驱动提供的参数化查询（? / $1 / named bindings）。",
			pattern:     must(`(?i)\.(?:query|execute|raw)\s*\(\s*` + "`" + `[^` + "`" + `]*(?:SELECT|INSERT|UPDATE|DELETE)[^` + "`" + `]*\$\{`),
		},
		{
			ID: "SQLI-PHP-CONCAT", Title: "PHP 直接拼接输入至 SQL 查询", Category: "sql_injection",
			Severity: "critical", Confidence: "high", Languages: []string{"PHP"},
			Description: "mysqli_query / PDO::query / mysql_query 中直接拼接 $_GET/$_POST/$_REQUEST 或变量。",
			Remediation: "改用 PDO::prepare + execute 或 mysqli_prepare 参数绑定。",
			pattern:     must(`(?i)(?:mysqli_query|mysql_query|->query|->exec)\s*\([^)]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|"\s*\.\s*\$)`),
		},

		// ── Command Injection / Code Execution ──────────────────────────────
		{
			ID: "CMDI-GO-EXEC", Title: "Go exec.Command 通过 Shell 执行动态命令", Category: "command_exec",
			Severity: "critical", Confidence: "high", Languages: []string{"Go"},
			Description: "使用 sh -c / bash -c / cmd /c 执行命令并传入非常量参数，易触发命令注入。",
			Remediation: "直接传递可执行文件路径与参数数组，避免调用 shell 解释器；必要时对参数做严格白名单校验。",
			pattern:     must(`exec\.Command(?:Context)?\s*\([^)]*["'](?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)["']`),
		},
		{
			ID: "CMDI-JAVA-RUNTIME", Title: "Java Runtime.exec / ProcessBuilder 命令执行", Category: "command_exec",
			Severity: "critical", Confidence: "medium", Languages: []string{"Java", "Kotlin"},
			Description: "调用 Runtime.getRuntime().exec 或 ProcessBuilder 执行系统命令，需检查参数是否可控。",
			Remediation: "避免将用户输入传入系统命令；使用参数数组并严格校验白名单字符。",
			pattern:     must(`(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(`),
		},
		{
			ID: "CMDI-PY-SHELL", Title: "Python os.system / subprocess shell=True 命令执行", Category: "command_exec",
			Severity: "critical", Confidence: "high", Languages: []string{"Python"},
			Description: "启用 shell=True 或调用 os.system / os.popen 会经过系统 Shell 解析元字符，极易造成 RCE。",
			Remediation: "改用 subprocess.run([...], shell=False) 传递参数列表，禁止拼接 shell 命令。",
			pattern:     must(`(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True)`),
		},
		{
			ID: "CMDI-JS-EXEC", Title: "Node.js child_process.exec / eval 动态执行", Category: "command_exec",
			Severity: "critical", Confidence: "high", Languages: []string{"JavaScript", "TypeScript"},
			Description: "child_process.exec/execSync 通过 shell 执行字符串命令，或使用 eval / new Function 动态执行代码。",
			Remediation: "改用 execFile/spawn 传递参数数组并关闭 shell；移除 eval / new Function。",
			pattern:     must(`(?:child_process\.exec(?:Sync)?|\bexecSync\s*\(|\beval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New)?Context\s*\()`),
		},
		{
			ID: "CMDI-PHP-EVAL", Title: "PHP 命令执行 / eval 动态代码执行", Category: "command_exec",
			Severity: "critical", Confidence: "high", Languages: []string{"PHP"},
			Description: "检测到 eval/assert/system/exec/shell_exec/passthru/popen/proc_open 等高危执行 sink。",
			Remediation: "禁用危险执行函数，或对输入使用严格白名单及 escapeshellarg。",
			pattern:     must(`\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$`),
		},

		// ── Deserialization / Expression Injection ──────────────────────────
		{
			ID: "DESER-JAVA-NATIVE", Title: "Java 原生反序列化 ObjectInputStream.readObject", Category: "deserialization",
			Severity: "critical", Confidence: "high", Languages: []string{"Java", "Kotlin"},
			Description: "直接对不可信数据流调用 readObject/readUnshared 可结合 Gadget 链触发远程代码执行。",
			Remediation: "改用 JSON 等安全数据格式，或配置 ObjectInputFilter 严格限制允许反序列化的类白名单。",
			pattern:     must(`(?:ObjectInputStream|readObject|readUnshared|XMLDecoder)\s*\(`),
		},
		{
			ID: "DESER-JAVA-LIBS", Title: "Java 第三方高危反序列化（Fastjson/SnakeYAML/XStream/Hessian）", Category: "deserialization",
			Severity: "high", Confidence: "medium", Languages: []string{"Java", "Kotlin"},
			Description: "Fastjson parseObject/parse、SnakeYAML new Yaml().load、XStream.fromXML 或 Hessian 反序列化存在 RCE 风险。",
			Remediation: "升级至 Fastjson2 / 开启 safeMode，SnakeYAML 使用 SafeConstructor，XStream 配置显式类型白名单。",
			pattern:     must(`(?:JSON\.parse(?:Object)?\s*\(|new\s+Yaml\s*\(\s*\)|XStream\s*\(\s*\)|Hessian2?Input|enableDefaultTyping\s*\()`),
		},
		{
			ID: "DESER-JAVA-SPEL", Title: "Java SpEL / OGNL / ScriptEngine 表达式注入", Category: "ssti",
			Severity: "critical", Confidence: "high", Languages: []string{"Java", "Kotlin"},
			Description: "SpelExpressionParser.parseExpression / Ognl.getValue / ScriptEngine.eval 若接收用户输入可直接 RCE。",
			Remediation: "使用 SimpleEvaluationContext 替代 StandardEvaluationContext，禁止将用户输入直接作为表达式求值。",
			pattern:     must(`(?:SpelExpressionParser|parseExpression\s*\(|Ognl\.getValue|ScriptEngineManager|MVEL\.eval)`),
		},
		{
			ID: "DESER-PY-PICKLE-YAML", Title: "Python pickle / 不安全 yaml.load 反序列化", Category: "deserialization",
			Severity: "critical", Confidence: "high", Languages: []string{"Python"},
			Description: "pickle.loads / marshal.loads 或未指定 SafeLoader 的 yaml.load 可在反序列化时执行任意 Python 代码。",
			Remediation: "使用 JSON 替代 pickle；YAML 统一使用 yaml.safe_load。",
			pattern:     must(`(?:pickle\.loads?\s*\(|cPickle\.loads?\s*\(|marshal\.loads?\s*\(|yaml\.load\s*\([^)]*\))`),
			exclude:     must(`SafeLoader|CSafeLoader|safe_load`),
		},
		{
			ID: "DESER-PHP-UNSERIALIZE", Title: "PHP unserialize 不可信输入反序列化", Category: "deserialization",
			Severity: "critical", Confidence: "high", Languages: []string{"PHP"},
			Description: "对用户输入调用 unserialize 可触发 POP 链代码执行或任意文件操作。",
			Remediation: "改用 json_decode；若必须反序列化，传入 ['allowed_classes' => false]。",
			pattern:     must(`\bunserialize\s*\([^)]*\$`),
			exclude:     must(`allowed_classes['"]?\s*=>\s*false`),
		},

		// ── SSTI & XXE ──────────────────────────────────────────────────────
		{
			ID: "SSTI-PY-JINJA", Title: "Python 模板注入（render_template_string / Template）", Category: "ssti",
			Severity: "critical", Confidence: "high", Languages: []string{"Python"},
			Description: "将动态字符串传入 Flask render_template_string 或 jinja2.Template 可能导致服务端模板注入 RCE。",
			Remediation: "使用静态模板文件配合 render_template 传入上下文变量，禁止将用户输入拼入模板源码。",
			pattern:     must(`(?:render_template_string|jinja2\.Template|mako\.template\.Template)\s*\(`),
		},
		{
			ID: "XXE-JAVA-XML", Title: "Java XML 解析器潜在 XXE（外部实体注入）", Category: "xxe",
			Severity: "high", Confidence: "medium", Languages: []string{"Java", "Kotlin"},
			Description: "使用 DocumentBuilderFactory / SAXParserFactory / XMLInputFactory / SAXReader 解析 XML 时需禁用外部实体。",
			Remediation: "显式设置 http://apache.org/xml/features/disallow-doctype-decl 为 true 并禁用外部通用/参数实体。",
			pattern:     must(`(?:DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLInputFactory\.newInstance|new\s+SAXReader|Unmarshaller)\s*\(`),
		},

		// ── SSRF ────────────────────────────────────────────────────────────
		{
			ID: "SSRF-GO-HTTP", Title: "Go 出网 HTTP 请求（需排查目标 URL 可控性）", Category: "ssrf",
			Severity: "medium", Confidence: "low", Languages: []string{"Go"},
			Description: "http.Get/Post 或 http.NewRequest 使用非常量 URL，若源自用户输入可能构成 SSRF（内网/云元数据探测）。",
			Remediation: "对目标 URL 校验协议白名单（仅 http/https），在 DialContext 层禁止访问内网/回环/169.254.169.254。",
			pattern:     must(`http\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\([^"'\n]*[a-zA-Z0-9_.]+\)`),
			exclude:     must(`http\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(\s*(?:ctx\s*,\s*)?["']`),
		},
		{
			ID: "SSRF-JAVA-NET", Title: "Java 服务端发起 HTTP 请求（潜在 SSRF）", Category: "ssrf",
			Severity: "medium", Confidence: "medium", Languages: []string{"Java", "Kotlin"},
			Description: "new URL(...).openConnection / RestTemplate / WebClient / OkHttp 若 URL 由用户可控可触发 SSRF。",
			Remediation: "实施域名/IP 白名单，解析 DNS 后拦截私网及 link-local 地址并禁用不安全重定向。",
			pattern:     must(`(?:new\s+URL\s*\([^"']+\)\.open(?:Connection|Stream)|restTemplate\.(?:getForObject|getForEntity|exchange)\s*\([^"']+|HttpClients\.createDefault)`),
		},
		{
			ID: "SSRF-PY-REQUESTS", Title: "Python requests/urllib 动态 URL 请求（潜在 SSRF）", Category: "ssrf",
			Severity: "medium", Confidence: "medium", Languages: []string{"Python"},
			Description: "requests.get/post/request 或 urllib.request.urlopen 接收变量 URL，需确认是否做内网地址校验。",
			Remediation: "解析目标主机 IP 并拒绝私有/回环/元数据网段，限制仅允许白名单域名与 http/https 协议。",
			pattern:     must(`(?:requests\.(?:get|post|put|delete|head|request)|urllib\.request\.urlopen|httpx\.(?:get|post|request))\s*\(\s*[a-zA-Z_][a-zA-Z0-9_.\[\]]*`),
		},
		{
			ID: "SSRF-JS-FETCH", Title: "Node.js axios/fetch 动态 URL 请求（潜在 SSRF）", Category: "ssrf",
			Severity: "medium", Confidence: "medium", Languages: []string{"JavaScript", "TypeScript"},
			Description: "服务端直接将请求参数透传给 axios/fetch/got 发起出网请求可能造成 SSRF。",
			Remediation: "校验目标协议与域名白名单，并在 socket 层阻止解析到内网 IP。",
			pattern:     must(`(?:axios(?:\.(?:get|post|put|request))?|fetch|got)\s*\(\s*(?:req\.|ctx\.|request\.|body\.|query\.)`),
		},
		{
			ID: "SSRF-PHP-CURL", Title: "PHP curl_setopt / file_get_contents 潜在 SSRF", Category: "ssrf",
			Severity: "high", Confidence: "medium", Languages: []string{"PHP"},
			Description: "file_get_contents 或 CURLOPT_URL 使用外部可控变量可引发 SSRF 或任意文件读取。",
			Remediation: "禁用 file:// / gopher:// 等协议，校验解析后的 IP 非内网地址。",
			pattern:     must(`(?:CURLOPT_URL\s*,\s*\$|file_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST))`),
		},

		// ── Path Traversal & File Upload ────────────────────────────────────
		{
			ID: "PATH-TRAVERSAL-GO", Title: "Go 文件读取/写入路径拼接（潜在目录穿越）", Category: "path_traversal",
			Severity: "high", Confidence: "medium", Languages: []string{"Go"},
			Description: "os.ReadFile/Open/Create 使用 filepath.Join 拼接请求参数，若未校验相对路径边界（..）可越界读写。",
			Remediation: "Clean 后使用 filepath.Abs 并校验 strings.HasPrefix(absPath, baseDir + string(os.PathSeparator))。",
			pattern:     must(`os\.(?:ReadFile|Open|OpenFile|Create|WriteFile|Remove)\s*\(\s*filepath\.Join\s*\(`),
		},
		{
			ID: "PATH-TRAVERSAL-JAVA", Title: "Java 文件流/上传路径直接拼接（潜在目录穿越）", Category: "path_traversal",
			Severity: "high", Confidence: "medium", Languages: []string{"Java", "Kotlin"},
			Description: "new File / Files.read / transferTo 使用未规范化路径或 getOriginalFilename() 可导致任意文件读写。",
			Remediation: "使用 getCanonicalPath() 校验目标位于基目录内，上传文件使用随机 UUID 命名并限制扩展名白名单。",
			pattern:     must(`(?:\.getOriginalFilename\s*\(\s*\)|\.transferTo\s*\(\s*new\s+File|Files\.(?:readAllBytes|readString|write|copy)\s*\(\s*Paths\.get\s*\([^)]*\+)`),
		},
		{
			ID: "PATH-TRAVERSAL-JS", Title: "Node.js fs 文件操作使用请求参数（潜在目录穿越）", Category: "path_traversal",
			Severity: "high", Confidence: "high", Languages: []string{"JavaScript", "TypeScript"},
			Description: "fs.readFile / createReadStream / sendFile 直接引用 req.query/params/body 路径参数。",
			Remediation: "使用 path.resolve 并校验结果严格以安全根目录开头，禁止 .. 穿越。",
			pattern:     must(`fs\.(?:readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|unlink(?:Sync)?)\s*\([^)]*(?:req\.|ctx\.|request\.)`),
		},
		{
			ID: "PATH-LFI-PHP", Title: "PHP 动态文件包含（LFI/RFI）", Category: "path_traversal",
			Severity: "critical", Confidence: "high", Languages: []string{"PHP"},
			Description: "include/require 直接拼接 $_GET/$_POST/$_REQUEST 参数，可能导致本地/远程文件包含 RCE。",
			Remediation: "使用固定映射白名单选择待包含文件，严禁将用户输入直接传入 include/require。",
			pattern:     must(`\b(?:include|include_once|require|require_once)\s*\(?[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)`),
		},

		// ── XSS / Open Redirect ─────────────────────────────────────────────
		{
			ID: "XSS-JS-DOM", Title: "前端/服务端未转义 HTML 注入（XSS 风险）", Category: "xss",
			Severity: "medium", Confidence: "medium", Languages: []string{"JavaScript", "TypeScript"},
			Description: "使用 dangerouslySetInnerHTML / innerHTML / document.write / v-html 渲染内容，若未经 DOMPurify 净化可触发 XSS。",
			Remediation: "改用文本节点渲染，或先经 DOMPurify.sanitize 严格净化后再注入 HTML。",
			pattern:     must(`(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|v-html\s*=)`),
			exclude:     must(`DOMPurify\.sanitize|sanitizeHtml`),
		},
		{
			ID: "XSS-GO-TEMPLATE", Title: "Go template.HTML 绕过自动转义", Category: "xss",
			Severity: "medium", Confidence: "medium", Languages: []string{"Go"},
			Description: "将字符串强制转换为 template.HTML / template.JS 会关闭 html/template 自动转义。",
			Remediation: "仅对可信或已由 bluemonday 净化的 HTML 使用 template.HTML。",
			pattern:     must(`template\.(?:HTML|JS|URL|HTMLAttr)\s*\([^"']+\)`),
		},
		{
			ID: "REDIRECT-OPEN", Title: "动态重定向目标可控（潜在开放重定向）", Category: "open_redirect",
			Severity: "medium", Confidence: "medium", Languages: []string{"Go", "Java", "Python", "JavaScript", "TypeScript", "PHP"},
			Description: "HTTP 重定向直接采用请求参数中的 URL，可能被用于钓鱼或 OAuth 令牌劫持。",
			Remediation: "仅允许站内相对路径（以单个 / 开头且非 //）或严格校验目标域名白名单。",
			pattern:     must(`(?:res\.redirect|sendRedirect|http\.Redirect|redirect\s*\()\s*\([^)]*(?:req\.|request\.|getParameter|FormValue|Query\s*\(|next|redirect_uri|return_url)`),
		},

		// ── Auth / JWT / Crypto / TLS ───────────────────────────────────────
		{
			ID: "AUTH-JWT-UNVERIFIED", Title: "JWT 未校验签名或允许 none 算法", Category: "auth_bypass",
			Severity: "critical", Confidence: "high", Languages: []string{"JavaScript", "TypeScript", "Python", "Go", "Java"},
			Description: "使用 jwt.decode 替代 verify、关闭 verify_signature 或允许 alg=none 会导致身份伪造与鉴权绕过。",
			Remediation: "始终使用强签名算法白名单（HS256/RS256/EdDSA）并强制校验签名与过期时间。",
			pattern:     must(`(?:verify_signature["']?\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False|algorithms\s*[:=]\s*\[[^\]]*["']none["']|ParseUnverified\s*\()`),
		},
		{
			ID: "AUTH-SPRING-PERMITALL", Title: "Spring Security 敏感路径放行或关闭 CSRF", Category: "auth_bypass",
			Severity: "medium", Confidence: "low", Languages: []string{"Java", "Kotlin"},
			Description: "检测到 permitAll() 放行路由或通配 CORS/CSRF 关闭，需核对管理端或敏感 API 是否暴露。",
			Remediation: "对管理端、Actuator 与写操作接口强制鉴权，限制 CORS 来源白名单。",
			pattern:     must(`(?:antMatchers|requestMatchers)\s*\([^)]*(?:admin|actuator|api|internal|\*\*)[^)]*\)\.permitAll\s*\(`),
		},
		{
			ID: "TLS-INSECURE-SKIP", Title: "禁用 TLS 证书校验（中间人攻击风险）", Category: "weak_crypto",
			Severity: "medium", Confidence: "high", Languages: []string{"Go", "Python", "JavaScript", "TypeScript", "Java", "PHP"},
			Description: "关闭 TLS 证书验证（InsecureSkipVerify / verify=False / NODE_TLS_REJECT_UNAUTHORIZED=0 / CURLOPT_SSL_VERIFYPEER=false）。",
			Remediation: "开启默认证书链与主机名校验，必要时配置私有 CA 根证书池而非全局跳过校验。",
			pattern:     must(`(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|rejectUnauthorized\s*:\s*false)`),
		},
		{
			ID: "CRYPTO-WEAK-HASH", Title: "使用弱哈希或弱对称加密算法（MD5/SHA1/DES/ECB）", Category: "weak_crypto",
			Severity: "low", Confidence: "medium", Languages: []string{"Go", "Java", "Python", "JavaScript", "TypeScript", "PHP"},
			Description: "检测到 DES / RC4 / AES-ECB 或将 MD5/SHA1 用于凭据/签名场景。",
			Remediation: "密码存储改用 Argon2id/bcrypt，加密改用 AES-256-GCM 或 ChaCha20-Poly1305，签名使用 SHA-256 及以上。",
			pattern:     must(`(?:AES/ECB|DES/ECB|Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES)["']|des\.NewCipher|rc4\.NewCipher)`),
		},

		// ── Hardcoded Secrets & Credentials (All Languages) ─────────────────
		{
			ID: "SECRET-AWS-KEY", Title: "硬编码 AWS Access Key ID", Category: "hardcoded_secret",
			Severity: "critical", Confidence: "high",
			Description: "源码或配置文件中出现明文 AWS Access Key（AKIA/ASIA 开头）。",
			Remediation: "立即轮换该凭据并从代码库及 Git 历史中清除，改用环境变量或 KMS/IAM Role 注入。",
			pattern:     must(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		},
		{
			ID: "SECRET-ALIYUN-KEY", Title: "硬编码阿里云 AccessKey ID", Category: "hardcoded_secret",
			Severity: "critical", Confidence: "high",
			Description: "源码中检测到明文阿里云 AccessKey（LTAI 开头）。",
			Remediation: "立即在 RAM 控制台禁用/轮换 AccessKey，改由运行时环境变量或 RAM 角色读取。",
			pattern:     must(`\bLTAI[a-zA-Z0-9]{12,24}\b`),
		},
		{
			ID: "SECRET-GITHUB-TOKEN", Title: "硬编码 GitHub Personal Access Token", Category: "hardcoded_secret",
			Severity: "critical", Confidence: "high",
			Description: "源码中检测到 GitHub PAT（ghp_ / github_pat_ / gho_）。",
			Remediation: "立即吊销该 Token 并改用短期凭据或 CI Secret 注入。",
			pattern:     must(`\b(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,82}|gho_[a-zA-Z0-9]{36})\b`),
		},
		{
			ID: "SECRET-PRIVATE-KEY", Title: "源码包含明文私钥（PEM Private Key）", Category: "hardcoded_secret",
			Severity: "critical", Confidence: "high",
			Description: "源码中直接嵌入了 RSA/EC/OpenSSH/PGP 私钥块。",
			Remediation: "将私钥移出仓库并重新签发密钥对，使用密钥管理系统托管。",
			pattern:     must(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`),
		},
		{
			ID: "SECRET-HARDCODED-CRED", Title: "硬编码密钥/密码/Token 字面量", Category: "hardcoded_secret",
			Severity: "high", Confidence: "medium",
			Description: "配置或代码中疑似硬编码了非占位符密码、API Secret 或 JWT Secret。",
			Remediation: "通过环境变量或凭据管理服务加载敏感配置，禁止提交真实密钥至代码仓库。",
			pattern:     must(`(?i)(?:jwt_secret|api_secret|app_secret|secret_key|db_password|private_token|access_token)\s*[:=]\s*["'][a-zA-Z0-9_\-!@#$%^&*+=/.]{12,}["']`),
			exclude:     must(`(?i)(?:example|changeme|your_|placeholder|dummy|test_|xxx|123456|redact|sample|default_)`),
		},
		{
			ID: "SECRET-DB-DSN", Title: "硬编码数据库连接串含明文密码", Category: "hardcoded_secret",
			Severity: "high", Confidence: "high",
			Description: "检测到包含明文用户名和密码的 PostgreSQL/MySQL/MongoDB/Redis 连接串。",
			Remediation: "将 DSN 移入环境变量或受保护的运行时配置文件，并轮换数据库密码。",
			pattern:     must(`(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^/\s:@'"]+:[^/\s@'"{}$]{6,}@[^\s'"]+`),
			exclude:     must(`(?i)(?:localhost|127\.0\.0\.1|example\.com|password|changeme|user:pass)`),
		},
		// ---- AI-Generated Code Shortcut Archetypes (arXiv:2609.17817) ----
		{
			ID: "AI-SHORTCUT-001", Title: "JWT 仅解码未校验签名（Unverified JWT Decode）", Category: "auth_bypass",
			Severity: "critical", Confidence: "high",
			Languages:   []string{"Python", "JavaScript", "TypeScript", "Go", "Java"},
			Description: "检测到直接调用无验签的 JWT 解码接口（如 verify_signature=False、decodeJwt、ParseUnverified），常见于 AI 生成胶水鉴权逻辑。",
			Remediation: "使用强制校验签名算法白名单与密钥的验证接口（如 jwt.verify / ParseWithClaims），严禁信任未验签载荷。",
			pattern:     must(`(?:verify_signature["']?\s*:\s*(?:False|false)|jose\.decodeJwt\s*\(|jwt\.decode\s*\([^)]*verify\s*=\s*False|\.ParseUnverified\s*\()`),
		},
		{
			ID: "AI-SHORTCUT-002", Title: "出站 TLS 证书校验被显式关闭", Category: "weak_crypto",
			Severity: "high", Confidence: "high",
			Languages:   []string{"Go", "Python", "JavaScript", "TypeScript"},
			Description: "检测到显式禁用 TLS 服务端证书校验（InsecureSkipVerify: true / NODE_TLS_REJECT_UNAUTHORIZED=0 / rejectUnauthorized: false）。",
			Remediation: "恢复标准 CA 证书链与主机名校验，使用受信任根证书池而非全局关闭验证。",
			pattern:     must(`(?:InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|rejectUnauthorized\s*:\s*false)`),
		},
		{
			ID: "AI-SHORTCUT-003", Title: "信任未签名上游身份请求头（X-User-Id / Middleware Header）", Category: "auth_bypass",
			Severity: "high", Confidence: "medium",
			Languages:   []string{"JavaScript", "TypeScript", "Python", "Go", "Java"},
			Description: "应用层直接从请求头（x-user-id / x-tenant-id / x-authenticated-user / x-middleware-subrequest）读取用户身份，若网关未剥离可导致身份伪造。",
			Remediation: "在边缘网关无条件剥离外部传入的内部身份头，或改用双向 mTLS / 签名令牌传递上游身份。",
			pattern:     must(`(?i)(?:headers(?:\.get)?\s*\[\s*["']x-(?:user-id|tenant-id|authenticated-user|middleware-subrequest)["']\s*\]|headers\.get\s*\(\s*["']x-(?:user-id|tenant-id|authenticated-user|middleware-subrequest)["']\s*\)|Header\.Get\s*\(\s*["']X-(?:User-Id|Tenant-Id|Authenticated-User)["']\s*\))`),
		},
		{
			ID: "AI-SHORTCUT-004", Title: "鉴权/签名校验异常分支默认放行（Fail-Open Catch）", Category: "auth_bypass",
			Severity: "high", Confidence: "medium",
			Languages:   []string{"JavaScript", "TypeScript", "Go", "Python"},
			Description: "校验逻辑在异常或失败回退中使用 NextResponse.next() 或默认放行布尔值，导致畸形输入绕过安全门禁。",
			Remediation: "所有鉴权与签名校验必须遵循默认拒绝（Fail-Closed）原则，异常分支立即返回 401/403。",
			pattern:     must(`(?:catch\s*\([^)]*\)\s*\{\s*return\s+(?:true|NextResponse\.next\s*\(\s*\))|except\s+Exception[^:]*:\s*return\s+True)`),
		},
		{
			ID: "AI-SHORTCUT-005", Title: "OAuth / Webhook 回调跳过 State 或签名核验占位注释", Category: "auth_bypass",
			Severity: "medium", Confidence: "medium",
			Description: "检测到回调处理逻辑中残留跳过签名/State 校验的占位实现或空校验分支。",
			Remediation: "强制执行一次性高熵 OAuth state 绑定核验与常量时间 Webhook HMAC 签名比对。",
			pattern:     must(`(?i)(?:todo:\s*(?:verify|validate|check)\s+(?:signature|webhook|state|jwt|auth)|skip[_\s]*(?:signature|webhook|state)[_\s]*(?:check|verify)\s*[:=]\s*true)`),
		},
	}
}

func (r CodeAuditRule) matchesLang(lang string) bool {
	if len(r.Languages) == 0 {
		return true
	}
	for _, l := range r.Languages {
		if strings.EqualFold(l, lang) {
			return true
		}
	}
	return false
}

type projectWalkStats struct {
	FileCount  int
	TotalLines int64
	Languages  map[string]int
	Files      []string // relative slash paths
}

func walkCodeAuditProject(root string, maxFiles int) (*projectWalkStats, error) {
	if maxFiles <= 0 {
		maxFiles = 4000
	}
	stats := &projectWalkStats{
		Languages: map[string]int{},
		Files:     []string{},
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (skipAuditDirs[strings.ToLower(name)] || strings.HasPrefix(name, ".git")) {
				return filepath.SkipDir
			}
			return nil
		}
		if stats.FileCount >= maxFiles {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil || info.Size() == 0 || info.Size() > 2*1024*1024 {
			return nil
		}
		lang := detectCodeLanguage(path)
		if lang == "" {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		stats.FileCount++
		stats.Languages[lang]++
		stats.Files = append(stats.Files, rel)

		raw, readErr := os.ReadFile(path)
		if readErr == nil {
			stats.TotalLines += int64(strings.Count(string(raw), "\n") + 1)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(stats.Files)
	return stats, nil
}

func scanSingleFileWithRules(root, relPath string, rules []CodeAuditRule) ([]CodeAuditHit, string, error) {
	full := filepath.Join(root, filepath.FromSlash(relPath))
	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, "", err
	}
	// Skip binary files containing NUL bytes in first 1KB
	checkLen := len(raw)
	if checkLen > 1024 {
		checkLen = 1024
	}
	for i := 0; i < checkLen; i++ {
		if raw[i] == 0 {
			return nil, "", nil
		}
	}
	lang := detectCodeLanguage(relPath)
	if lang == "" {
		return nil, "", nil
	}
	// Filter applicable rules
	var applicable []CodeAuditRule
	for _, r := range rules {
		if r.matchesLang(lang) {
			applicable = append(applicable, r)
		}
	}
	if len(applicable) == 0 {
		return nil, lang, nil
	}

	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(content, "\n")
	var hits []CodeAuditHit

	isTestFile := strings.Contains(strings.ToLower(relPath), "_test.") ||
		strings.Contains(strings.ToLower(relPath), ".test.") ||
		strings.Contains(strings.ToLower(relPath), ".spec.") ||
		strings.HasPrefix(strings.ToLower(relPath), "test/") ||
		strings.HasPrefix(strings.ToLower(relPath), "tests/")

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if len(trimmed) > 1200 {
			// Skip minified JS/CSS lines to prevent catastrophic false positives
			continue
		}
		for _, rule := range applicable {
			if !rule.pattern.MatchString(line) {
				continue
			}
			if rule.exclude != nil && rule.exclude.MatchString(line) {
				continue
			}
			// Slightly lower confidence in test files for non-secret rules
			hitRule := rule
			if isTestFile && hitRule.Category != "hardcoded_secret" {
				if hitRule.Severity == "critical" {
					hitRule.Severity = "medium"
				} else if hitRule.Severity == "high" {
					hitRule.Severity = "low"
				}
				hitRule.Confidence = "low"
			}

			// Extract surrounding snippet (±5 lines)
			sStart := idx - 5
			if sStart < 0 {
				sStart = 0
			}
			sEnd := idx + 5
			if sEnd >= len(lines) {
				sEnd = len(lines) - 1
			}
			var sb strings.Builder
			for j := sStart; j <= sEnd; j++ {
				marker := " "
				if j == idx {
					marker = ">"
				}
				l := lines[j]
				if len(l) > 260 {
					l = l[:260] + "..."
				}
				fmt.Fprintf(&sb, "%s %4d | %s\n", marker, j+1, l)
			}

			fpSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", rule.ID, relPath, idx+1, trimmed)))
			route := extractRouteHint(lines, idx)
			taint := fmt.Sprintf("规则 %s 命中 %s:%d；%s", rule.ID, relPath, idx+1, rule.Description)
			if route != "" {
				taint = fmt.Sprintf("关联路由 %s · %s", route, taint)
			}

			hits = append(hits, CodeAuditHit{
				Rule:        hitRule,
				Language:    lang,
				FilePath:    relPath,
				LineStart:   idx + 1,
				LineEnd:     idx + 1,
				Snippet:     strings.TrimRight(sb.String(), "\n"),
				RouteHint:   route,
				TaintHint:   taint,
				Fingerprint: hex.EncodeToString(fpSum[:12]),
			})
		}
	}
	return hits, lang, nil
}
