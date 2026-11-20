> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# recon-and-methodology

> **测绘节奏只认** `dig-scope` §1.0.1 / §2.1：只搜**当前这一个**种子；本种子剩余活面没挖完禁止新搜。认到短表形态只打当前站，禁止拿 Morph 去全网 FOFA。优质根域只回灌，本种子挖完才搜。
>
> **全量 nuclei 不当进度。** nuclei 只在需要已知 CVE / 暴露面（actuator、swagger、已知中间件）时辅助；禁止把「全量模板扫一遍」当本站矩阵。
>
> 当前 Claude 框架没有独立的 `fofa` MCP。调搜统一用 `cehui`：常规扩面调用 `cehui_search(target=...)`，需要原生 FOFA DSL 时调用 `fofa_search(query=...)`；不要自己 curl。各引擎 key 在 `mcp-servers/cehui_MCP/.env`，由服务按引擎自动轮换。限流闸认 `dig-scope` §2.1.4。**禁止**把 email / key 写进本文件或对话。

### FOFA 最短语法（备忘，不是开场）

```
qbase64：查询语句 UTF-8 再 Base64
fields：host,ip,port,title,server
size：先小后翻；本种子结果可翻页，不是换种子

domain="target.com"
header="application/json"
body="actuator"
port="8080"
server="nginx" && domain="target.com"
cert.subject="品牌"
icon_hash="xxx"
status_code="200"
组合 && ；排除 !=
```

Quake / 凤鸟只补**当前种子**缺口，不当开场必跑。语法对照与 ROI 过滤见下文各节；过滤仍服从 `dig-scope` 去废 / 去非存活 / 股权闸。

# Recon and Methodology


## 1. RECON HIERARCHY

```
Target Selection
└── Scope Definition (in-scope assets)
    └── Asset Discovery (subdomains, IPs, domains)
        └── Tech Fingerprinting (what's running)
            └── Endpoint Discovery (attack surface)
                └── Vulnerability Testing (per vulnerability type)
```

---

## 1.1 SCOPE DEFINITION — 起手先抓 SRC 规则/靶（在铺子域·指纹之前）

> 层级图第二层 `Scope Definition` 的展开。**新开任务第一步**，和写种子队列同时做；**不是** SSRF/RCE 探到一半才临时外出翻公告——那个时机实测不会发生（回测任务夹的 SSRF 行零公告痕迹）。

**动作：** 抓目标 SRC 平台的「规则 / 测试说明 / 漏洞提交须知 / 公告」页，提取四样落 `资产/SRC情报.md`：

| 提取项 | 用途 |
|--------|------|
| **官方带外靶** | SSRF/RCE/XXE 验证的指定 dnslog·oast·回连域——有些 SRC 强制用自家靶，用别的不认甚至算越界 |
| **禁测项** | 红线：禁 DoS·禁社工·禁扫段·禁改他人数据·账号/频率限制 |
| **测试范围** | in-scope 域/业务线 + 排除项：补种子队列，也防挖出圈 |
| **验证规范** | 要求的 POC 形式：是否要带标记 header/UA、是否禁自动化扫描器 |

**抓法：** 主动定位并读取当前SRC官网规则/SSRF测试说明/公告，登录后页面用当前可用浏览器会话取得正文；未登录curl返回403/登录页不算读到规则。保存found/confirmed_absent/unresolved/not_checked、官方页URL、查询时间、摘录引用及完整专用地址。有地址先按官方要求验证；已记录自建DNSLog可作独立无回显补充观察，无官方靶时须已读资料并有依据确认未指定才使用其它主验证接收端。抓不到写unresolved与恢复条件，不以DNSLog配置冒充已查证官方资料。规范与结构化策略见框架根 `rules/ssrf-proof-target.md`。

**复用（前移的意义所在）：** 后续SSRF及相关带外验证先复用 `资产/SRC情报.md` 中当前有效、同一SRC且用途相符的官网查证材料；核来源/查询时间/适用范围和更新。缺失、失效或未决时主动补查官网，不能以旧文件或域名字样跳过查证。SSRF专用完整地址有指定先用，确认未指定才其它可控目标，见 `rules/ssrf-proof-target.md`。

---

## 2. SUBDOMAIN ENUMERATION (CRITICAL FIRST STEP)

### Passive (no DNS queries to target)
```bash
# Subfinder (aggregates multiple sources):
subfinder -d target.com -o subdomains.txt

# Amass passive:
amass enum -passive -d target.com

# Certsh (certificate transparency):
curl -s "https://crt.sh/?q=%.target.com&output=json" | jq -r '.[].name_value' | sort -u

# SecurityTrails API, Shodan:
# Web: https://securitytrails.com/list/apex_domain/target.com

# Wayback / CDX 历史资产找回（发现下线·废弃·内部应用——常是没人维护的肥洞）：
# 历史子域（从归档 URL 抽 host）：
curl -s "http://web.archive.org/cdx/search/cdx?url=*.target.com&output=text&fl=original&collapse=urlkey" \
  | awk -F/ '{print $3}' | sort -u
# 历史 URL 全量（含已下线路径/参数）：
gau --subs target.com | sort -u > gau_all.txt
waybackurls target.com | sort -u > wb_all.txt
# 用途：CDX/Wayback 抽出的子域再过 httpx 存活——「归档里有、DNS 还在、但官网已不再链接」= 废弃应用，
#       鉴权/版本常年没跟上（报告里从历史域找到 ecp-exfresh.* 废弃应用即此路）。
```

### Active (授权例外；默认不执行)

> 当前框架默认不做 DNS 爆破、vhost 扫描或端口扫描。优先复用 assetx、FOFA/cehui、证书透明度、历史材料和已见业务 host。只有用户明确授权了主动侦察、目标范围包含相应域名/IP/端口、并记录了频率/总量预算与停止条件时，才可从下面选择最小的一项；不能因为被动材料为空就自动开启整段扫描。

```bash
# Massdns + wordlist:
# 仅在上述授权例外成立时使用；不要把输出直接当成已存活或在范围内资产
massdns -r /path/to/resolvers.txt -t A -o S -w output.txt \
  <(cat wordlist.txt | sed 's/$/.target.com/')

# ffuf for subdomain brute:
# 仅在明确允许主动子域探测时使用，并限制候选字典和速率
ffuf -w subdomains-wordlist.txt -u https://FUZZ.target.com \
  -mc 200,301,302,403 -H "Host: FUZZ.target.com"

# DNSx for bulk resolution:
cat subdomains.txt | dnsx -a -resp -o resolved.txt

# Recommended wordlist: SecLists/Discovery/DNS/
```

### Virtual Host Discovery

仅在授权范围明确包含 vhost 探测且有预算时使用；备用、预发、管理或内网 host 未经范围核对只记录候选，不发送请求。
```bash
# ffuf vhost mode:
ffuf -w wordlist.txt -u https://target.com \
  -H "Host: FUZZ.target.com" -mc 200,301,403

# gobuster vhost:
gobuster vhost -u https://target.com -w wordlist.txt
```

---

## 3. SERVICE AND PORT DISCOVERY

默认不执行 nmap/端口扫描。公网端口和服务优先读取已有资产库、FOFA/cehui、证书或目标公开材料；用户明确授权端口扫描时，另建主动侦察记录、限定端口/速率并按任务范围核对结果。

```bash
# Fast port scan (common ports):
# 仅作为获得明确授权后的示例，不是 SRC 默认步骤
nmap -T4 -F target.com -oN ports.txt

# Comprehensive scan on resolved subdomains:
cat resolved_ips.txt | nmap -iL - --open -p 80,443,8080,8443,8888,3000,5000 -oG scan.txt

# httpx for HTTP probing:
cat subdomains.txt | httpx -title -tech-detect -status-code -o live_hosts.txt

# masscan for speed on large IP ranges:
masscan -p 80,443,8080,8443 10.0.0.0/8 --rate=1000
```

---

## 4. WEB TECHNOLOGY FINGERPRINTING

> 指纹请求也属于主动流量。优先复用已捕获页面/响应和资产库；需要主动请求时限定已授权 host、速率和数量，不对候选子域或历史域批量探测。

```bash
# Wappalyzer (browser extension) or:
whatweb https://target.com

# httpx with tech detection:
httpx -u https://target.com -tech-detect

# Check headers manually:
curl -sI https://target.com | grep -i "server\|x-powered-by\|x-generator\|cf-ray"

# Fingerprint from:
- Server header: nginx/1.18, Apache/2.4, IIS/10.0
- X-Powered-By: PHP/7.4, ASP.NET
- Cookies: PHPSESSID (PHP), JSESSIONID (Java), _rails_session (Rails)
- HTML comments: <!-- Drupal 9 -->
- Meta generator: <meta name="generator" content="WordPress 6.2">
- JS framework files: /static/js/angular.min.js
```

---

## 5. ENDPOINT DISCOVERY（默认证据驱动）

> 默认从页面、JS、OpenAPI、assetx 路径和已见请求生成候选，并使用当前 `apitest.probeEndpoints` 做有界校准。下面的字典工具只在目标范围、主动探测方式和预算明确允许时使用；不要把 200/403 命中或路径数量当作漏洞/覆盖结论。

### Directory Brute Force
```bash
# ffuf (fastest):
ffuf -u https://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -mc 200,301,302,403 -t 50 -o dirs.txt

# Gobuster:
gobuster dir -u https://target.com -w wordlist.txt -x php,html,js,json

# feroxbuster (recursive):
feroxbuster -u https://target.com -w wordlist.txt -x php,html,txt -r
```

### Parameter Discovery（授权例外）

仅对已确认的单个业务接口、明确授权的参数探测和受控速率使用；优先从源码/schema/正常请求恢复字段，不对整站批量猜参数。
```bash
# Arjun (hidden parameter finder):
arjun -u https://target.com/api/endpoint

# x8:
x8 -u https://target.com/api/endpoint -w params-wordlist.txt
```

### JavaScript Source Mining（优先现有材料）

优先使用当前任务已保存的 JS、页面加载记录和 assetx 正文；`gau/waybackurls` 只补明确缺口，下载和解析必须限定 host/URL 范围，不批量抓取整个品牌或历史域集合。
```bash
# Extract endpoints from JS files:
gau target.com | grep '\.js$' | httpx -mc 200 | xargs -I{} curl -s {} | \
  grep -oE '"/[a-zA-Z0-9/_-]+"' | sort -u

# LinkFinder:
python3 linkfinder.py -i https://target.com -d -o output.html

# GetAllURLs (gau):
gau target.com | sort -u > all_urls.txt

# Wayback URLs:
waybackurls target.com | sort -u > wayback_urls.txt
```

### API Endpoint Discovery（授权例外）

优先使用 JS、schema、页面和已见请求生成候选；静态 wordlist 只在明确授权和预算下使用，默认不对全站喷路径。
```bash
# Common API paths:
ffuf -u https://target.com/FUZZ -w /SecLists/Discovery/Web-Content/api/api-endpoints.txt

# Swagger/OpenAPI:
test: /swagger.json /api-docs /openapi.json /v2/api-docs /.well-known/ /docs/

# GraphQL:
test: /graphql /gql /v1/graphql /api/graphql
```

---

## 6. SOURCE CODE RECON

> 仅审计用户提供或明确授权的源码/仓库。不得因为目标名称出现在公开代码平台就自动 clone、搜索或扫描组织仓库；发现公开材料后先记录来源和归属，再按范围取证。

### GitHub / GitLab Exposure
```bash
# trufflehog (secret scanner in git history):
trufflehog git https://github.com/target-org/target-repo

# gitleaks:
gitleaks detect --source /path/to/cloned/repo

# Manual GitHub search:
# site:github.com "target.com" "api_key" OR "secret" OR "password"
# site:github.com "target.com" ".env" OR "config.php" OR "db_password"

# GitHub dorks:
# "target.com" extension:env
# "target.com" filename:*.config password
# org:target-org secret OR password OR apikey
```

### Exposed Environment Files
```
# Check common paths:
https://target.com/.env
https://target.com/.git/config
https://target.com/config.json
https://target.com/config.yaml
https://target.com/credentials.json
https://target.com/secrets.json
https://target.com/wp-config.php
https://target.com/backup.sql
https://target.com/backup.zip
```

---

## 7. ZSEANO'S TESTING METHODOLOGY

> **节奏不听本节。** 自由跳 / 一种子 / 力气先砸哪认 `dig-scope` + `src-value` §1.1。本节只当：参数怎么想、错误页/旧版本/移动端 API 别漏。命令和思路仍用。

### Core Philosophy
1. **Go deep on one program** rather than spread across many — learn the application thoroughly
2. **Build a profile of the company** — tech stack, developers, processes
3. **Look where others don't** — check error pages, admin paths, old versions, mobile API
4. **Follow the filter** — if input is filtered somewhere, that functionality exists and may be bypassed

### Testing Sequence (One Page / Feature)
```
For each input point:
1. Non-malicious HTML tags (<h2>, <img>) → are they reflected?
2. Incomplete tags → what happens? (<iframe src=//evil.com )
3. Encoding tests → %0d, %0a, %09, <%00
4. Observe the OUTPUT too (not just response) — where does your input appear?
5. Test same input in ALL similarly-structured pages (shared code → shared vuln)
6. Check if the same parameter exists in mobile/API endpoint (less protected)
```

### Parameter Insights
```
- Each parameter tells a story: "what does this do server-side?"
- Filename → OS interaction → Path Traversal / CMDi
- URL/location → HTTP fetch → SSRF
- Template/HTML parameter → render function → SSTI
- XML field → parser → XXE
- SQL filter → query → SQLi
- User-content → storage → Stored XSS
```

---

## 8. BUG BOUNTY PROGRAM TRIAGE (WHERE TO SPEND TIME)

> **节奏不听本节。** 自由跳种子/换站认 `dig-scope`；力气先砸哪认 `src-value` §1.1。下面 Priority 不是第二套测绘，也不是 SRC 定级。命令和参数思路仍用。

### High-Value Target Selection
```
✓ Programs with large scope (*.target.com)
✓ Programs that pay for P2/P3 (not just RCE)
✓ Programs with recent tech changes (migrations = new bugs)
✓ Programs with active development (new features = new attack surface)
× Avoid: frozen/old codebases with well-known CVEs (already claimed)
× Avoid: strict programs with narrow scope (less surface)
```

### High-Value Feature Focus (by bug probability)
```
Priority 1: Authentication, password reset, 2FA → account takeover
Priority 2: File upload, profile edit, API endpoints → stored XSS, IDOR
Priority 3: Admin panels, user management → BFLA, privilege escalation
Priority 4: Payment flows, subscription → business logic
Priority 5: Import/export, template rendering → XXE, SSTI
```

---

## 9. NUCLEI TEMPLATES (AUTOMATED SCANNING)

全量模板扫一遍不当进度。只在已知 CVE / 暴露面需要时收窄模板。

```bash
# 收窄：已知 CVE / 暴露面，不要当开场全量
nuclei -u https://target.com -t cves/ -severity critical,high
nuclei -u https://target.com -t exposures/
nuclei -u https://target.com -t misconfiguration/

# On subdomain list:
cat subdomains.txt | nuclei -t exposures/ -t misconfiguration/ -o exposed.txt
```

---

## 10. COMMON MISCONFIGURATIONS (QUICK WINS)

```
□ CORS: SRC 永久跳过（不挖不写；见 cors-vuln-report-priority）— 勿当 quick win
□ S3 bucket public: curl https://target.s3.amazonaws.com/
□ Directory listing: response contains "Index of /"
□ .git exposed: curl https://target.com/.git/config
□ .env exposed: curl https://target.com/.env
□ Debug mode: stack traces in production (source code exposure)
□ Default credentials: admin:admin, admin:password on admin panels
□ phpinfo.php: curl https://target.com/phpinfo.php
□ Backup files: config.bak, database.sql.gz, app.zip
□ GraphQL introspection enabled: POST /graphql {"query":"{__schema{types{name}}}"}
□ Admin panels: /admin /manager /console /phpmyadmin /wp-admin
```

---

## 11. QUICK REFERENCE TOOLS

| Category | Tool |
|---|---|
| Subdomain enum | subfinder, amass, massdns |
| Port scan | nmap, masscan |
| HTTP probe | httpx |
| Dir brute | ffuf, feroxbuster, gobuster |
| JS mining | LinkFinder, gau, waybackurls |
| Secret scan | trufflehog, gitleaks |
| Parameter fuzz | arjun, x8 |
| Vuln scan | nuclei |
| Proxy/intercept | Burp Suite Pro |
| JWT attacks | jwt_tool |
| SQLi | sqlmap |
| XSS | dalfox, XSStrike |
| SSRF | SSRFmap, Gopherus |

---

## 12. JAVA MIDDLEWARE FINGERPRINT MATRIX

| Middleware | Detection Path | Key Indicators |
|---|---|---|
| Apache Tomcat | `/manager/html`, `/manager/status` | Default creds: `tomcat:tomcat`, `admin:admin` |
| JBoss / WildFly | `/jmx-console/`, `/web-console/` | JMX MBean access, WAR deployment |
| WebLogic | `/console/`, `/wls-wsat/` | T3 protocol on 7001/7002, IIOP |
| Spring Boot Actuator | `/actuator/`, `/actuator/env`, `/actuator/heapdump` | JSON endpoint listing, heap dump contains secrets |
| Spring Boot (alt paths) | `/actuator/jolokia`, `/actuator/gateway/routes` | Jolokia JMX bridge, Gateway route injection |
| Jenkins | `/script`, `/manage` | Groovy console, API token in cookie |
| GlassFish | `/common/`, `/theme/` | Admin on 4848, default empty password |
| Jetty | `/jolokia/` | JMX access |
| Resin | `/resin-admin/` | Admin panel |

### Spring Boot Actuator Exploitation Priority

```
/actuator/env          → Leak environment variables (DB creds, API keys)
/actuator/heapdump     → Download JVM heap → search for passwords in memory
/actuator/jolokia      → JMX → possible RCE via MBean manipulation
/actuator/gateway/routes → Spring Cloud Gateway → SpEL injection (CVE-2022-22947)
/actuator/configprops  → All configuration properties
/actuator/mappings     → All URL mappings (hidden endpoints)
/actuator/beans        → All Spring beans
/actuator/shutdown     → POST to shutdown application (DoS)
```

---

## 13. INFORMATION LEAK DETECTION CHECKLIST

### Version Control & Backup Leaks

```
/.git/HEAD                    → Git repository exposed
/.svn/entries                 → SVN metadata
/.svn/wc.db                   → SVN SQLite database
/.hg/requires                 → Mercurial
/.bzr/README                  → Bazaar
/.DS_Store                    → macOS directory listing
```

### Backup File Patterns

```
/backup.zip    /backup.tar.gz    /backup.sql
/wwwroot.rar   /www.zip          /web.zip
/db.sql        /database.sql     /dump.sql
/config.php.bak    /config.php~    /config.php.swp
/.config.php.swp   /wp-config.php.bak
/.env          /.env.bak         /.env.production
```

### API Documentation & Debug

```
/swagger-ui.html              → Swagger/OpenAPI
/swagger-ui/                  → Swagger UI
/api-docs                     → API documentation
/graphql                      → GraphQL playground
/graphiql                     → GraphQL IDE
/debug/                       → Debug endpoints
/phpinfo.php                  → PHP configuration
/server-status                → Apache status
/server-info                  → Apache info
/nginx_status                 → Nginx status
```

### Cloud & Infrastructure

```
/.aws/credentials             → AWS credentials
/.docker/config.json          → Docker registry auth
/robots.txt                   → Disallowed paths (hint list)
/sitemap.xml                  → Full URL listing
/crossdomain.xml              → Flash cross-domain policy
/.well-known/                 → Various well-known URIs
```

---

## 14. 验证码 / 人机校验：默认不磨，例外与技法

> **默认纪律（对齐 `剧本/登录认证口.md`）**：SRC 场景里图形验证码 OCR、滑块、行为验证**默认是空转，见了先找旁路绕过它、不硬刚**——识别/爆破验证码本身几乎不成洞，还容易触发风控封 IP。

**只有全部满足才值得花力气绕**：① 验证码是**唯一**拦你的闸；② 闸后是**高价值**面（未授权数据 / 接管 / 批量遍历）；③ 没有免验证码的旁路（换 v2/v3 口、换移动端 API、换未加验证码的同功能接口）。

先找旁路，绕不过再上技法：

- **降维**：验证码强度被参数降级——`type=char`/`type=digit`/`len=4` 把复杂验证码降成 4 位纯数字，撞几次即过（报告里的 `type=char` 降维绕过）。
- **逻辑绕过（优先，不用识别）**：验证码可复用（不刷新，一个过码用到底）、空值/删参放行、`code=0000`/万能码、校验只在前端、返回包里带明文答案、验证与业务两步不绑定（先过验证码步再跳过直接打业务口）。
- **识别（最后手段）**：`ddddocr`（`pip install ddddocr`）识别纯图形验证码；滑块用缺口识别+轨迹模拟。**仅在①②③全满足时用，控制频率不触发封禁**。

命中「验证码可绕/可复用/前端校验」本身就是可写的认证缺陷，按 `authbypass-test.md` / `vuln-report-format` 判。**但别为绕而绕**——绕开是为了打闸后的高价值面，不是把识别验证码当成果。
