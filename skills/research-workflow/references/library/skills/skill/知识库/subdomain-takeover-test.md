> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# subdomain-takeover

# Subdomain Takeover — Detection & Exploitation Playbook

> **默认是检测，不是接管。** CNAME、NXDOMAIN、provider 404 或默认错误页只构成 takeover candidate；它们不能证明资源可注册、目标域名归用户授权范围，也不能授权创建同名云资源、绑定目标域名、上传页面或改变第三方状态。实际 claim 仅在当前 SRC/项目明确允许该动作、CNAME 归属和资源名已核对、使用隔离测试账号/资源、预算和清理证据已登记后进行；否则保留静态/被动证据和 `blocked`，不要执行外部注册。


## 1. CORE CONCEPT

Subdomain takeover occurs when:

1. `sub.target.com` has a DNS record (CNAME, NS, A) pointing to an external service
2. The external resource is **no longer provisioned** (deleted S3 bucket, removed Heroku app, etc.)
3. The provider may allow an authorized owner to register/claim that exact resource name
4. The attacker now controls content served under `sub.target.com`

**Impact**: cookie theft (parent domain cookies), OAuth token interception, phishing under trusted domain, CSP bypass via whitelisted subdomain.  
（历史文案里的 CORS bypass：仅作危害链理解；**SRC 不单独挖/写 CORS**。）

---

## 2. DETECTION METHODOLOGY

### 2.1 CNAME Enumeration

```
1. Collect subdomains (amass, subfinder, assetfinder, crt.sh, SecurityTrails)
2. Resolve DNS for each:
   dig CNAME sub.target.com +short
3. For each CNAME → check if the CNAME target returns NXDOMAIN or a provider error
4. Match error response against fingerprint table (Section 3)
```

### 2.2 Key Signals

| Signal | Meaning |
|---|---|
| CNAME → `xxx.s3.amazonaws.com` + HTTP 404 "NoSuchBucket" | Candidate; bucket state and claim policy require verification |
| CNAME → `xxx.herokuapp.com` + "No such app" | Heroku app deleted |
| CNAME → `xxx.github.io` + 404 "There isn't a GitHub Pages site here" | Candidate; Pages ownership and verification require checking |
| NXDOMAIN on the CNAME target domain itself | Target domain expired or never existed |
| CNAME → provider but HTTP 200 with default parking page | May or may not be claimable — verify |

### 2.3 Automated Tools

> 自动化 takeover 检查仍会产生 DNS/HTTP 请求。只对已确认范围内的 host 使用，限制速率并保留来源；不要对公开品牌或历史子域集合直接批量运行。工具命中只生成 candidate，不自动 claim 或提交漏洞。

| Tool | Purpose |
|---|---|
| `subjack` | Automated CNAME takeover checking |
| `nuclei -t takeovers/` | Nuclei takeover detection templates |
| `can-i-take-over-xyz` (GitHub) | Reference for which services are vulnerable |
| `dnsreaper` | Multi-provider takeover scanner |
| `subzy` | Fast subdomain takeover verification |

---

## 3. SERVICE PROVIDER FINGERPRINT TABLE

| Provider | CNAME Pattern | Fingerprint (HTTP Response) | Claimable? |
|---|---|---|---|
| **AWS S3** | `*.s3.amazonaws.com` / `*.s3-website-*.amazonaws.com` | `NoSuchBucket` (404) | Candidate only — check current provider policy and ownership |
| **GitHub Pages** | `*.github.io` | `There isn't a GitHub Pages site here` (404) | Candidate only — check current provider policy and ownership |
| **Heroku** | `*.herokuapp.com` / `*.herokudns.com` | `No such app` | Candidate only — check current provider policy and ownership |
| **Azure** | `*.azurewebsites.net` / `*.cloudapp.azure.com` / `*.trafficmanager.net` | Various default pages, NXDOMAIN | Candidate only — verify policy, region and ownership |
| **Shopify** | `*.myshopify.com` | `Sorry, this shop is currently unavailable` | Candidate only — verify policy and authorization |
| **Fastly** | CNAME to Fastly edge | `Fastly error: unknown domain` | Candidate only — verify policy and authorization |
| **Pantheon** | `*.pantheonsite.io` | `404 Site Not Found` with Pantheon branding | Candidate only |
| **Tumblr** | `*.tumblr.com` (custom domain CNAME) | `There's nothing here` / `Whatever you were looking for doesn't exist` | Candidate only |
| **WordPress.com** | CNAME to `*.wordpress.com` | `Do you want to register` | Candidate only |
| **Zendesk** | `*.zendesk.com` | `Help Center Closed` / Zendesk branding on error | Candidate only |
| **Unbounce** | `*.unbouncepages.com` | `The requested URL was not found` | Candidate only |
| **Ghost** | `*.ghost.io` | `404 Not Found` Ghost error | Candidate only |
| **Surge.sh** | `*.surge.sh` | `project not found` | Candidate only |
| **Fly.io** | CNAME to `*.fly.dev` | Fly.io default 404 | Candidate only |

---

## 4. AUTHORIZED CANARY VALIDATION — COMMON PROVIDERS

### 4.1 AWS S3

```
1. 记录 CNAME、解析时间、HTTP 状态和完整 provider 错误页。
2. 核对当前 AWS 官方命名/注册策略、CNAME 归属和项目授权；NoSuchBucket 仍只是 candidate。
3. 未取得明确授权时停止，不创建同名 bucket、不上传对象、不启用 website hosting。
4. 只有授权的隔离验证才由人工执行创建、唯一 canary、最小读取和清理，并保存创建/清理回执。
```

### 4.2 GitHub Pages

```
1. 记录 GitHub Pages 指纹、DNS/CNAME、时间和当前授权范围。
2. 核对当前 GitHub 自定义域策略、目标域名归属和是否允许 claim 验证。
3. 未取得明确授权时停止，不创建仓库、不绑定目标域名、不发布页面。
4. 只有授权的隔离验证才使用唯一 canary、短时绑定和可核对清理回执。
```

### 4.3 Heroku

```
1. 记录 provider 错误、CNAME、应用名候选和时间。
2. 核对当前 Heroku 命名、区域、注册限制和目标项目授权。
3. 未取得明确授权时停止，不创建 app、不绑定域名、不部署内容。
4. 授权验证必须使用隔离 app、唯一 canary、明确截止时间和删除回执。
```

---

## 5. NS TAKEOVER — HIGH SEVERITY

> NS findings are detection candidates by default. Do not register an expired parent domain, change delegation, or test zone control unless the current authorization explicitly covers provider-side DNS changes, the domain ownership is verified, and rollback/monitoring are recorded.

NS takeover is **far more dangerous** than CNAME takeover: you control **all DNS resolution** for the zone.

### How It Happens

```
target.com NS → ns1.expireddomain.com
                 ↓
provider-side claim may be possible; do not register it without explicit authorization
                 ↓
attacker now controls ALL DNS for target.com
(A records, MX records, TXT records — everything)
```

### Detection

```
1. Enumerate NS records: dig NS target.com +short
2. Check each NS domain: whois ns1.example.com → is the domain expired or available?
3. Also check: dig A ns1.example.com → NXDOMAIN/SERVFAIL?
4. Subdelegated zones: check NS for sub.target.com specifically
```

### Impact

- Full domain takeover (serve any content, intercept email, issue TLS certs via DNS-01)
- Issue DV certificates from any CA using DNS challenge
- Modify SPF/DKIM/DMARC → send authenticated email as target

---

## 6. MX TAKEOVER — EMAIL INTERCEPTION

> MX/tenant findings remain candidates until ownership and provider policy are independently verified. Do not create a mail tenant, alter MX records, or send test mail to target addresses without explicit authorization and a reversible canary plan.

When MX records point to deprovisioned mail services:

```
target.com MX → mail.deadservice.com (service discontinued)
```

If attacker can claim `mail.deadservice.com` or the mail tenant:
- Receive password reset emails
- Intercept sensitive communications
- Potentially reset accounts that use email-based auth

### Common Scenario

Expired Google Workspace / Microsoft 365 tenant → MX still points to Google/Microsoft → provider-side tenant claim may be possible; verify policy and authorization before any change.

---

## 7. WILDCARD DNS RISKS

If `*.target.com` has a wildcard CNAME to a claimable service:
- **Every** undefined subdomain is vulnerable
- `anything.target.com` can be taken over
- Massively increases attack surface

Detection: `dig A random1234567.target.com` — if it resolves, wildcard exists.

---

## 8. DETECTION & EXPLOITATION DECISION TREE

```
Subdomain discovered (sub.target.com)?
├── Resolve DNS records
│   ├── Has CNAME → external service?
│   │   ├── HTTP response matches known fingerprint? (Section 3)
│   │   │   ├── YES → Attempt claim on provider (Section 4)
│   │   │   │   ├── Authorized canary claim + target-domain observation + cleanup proof → takeover behavior reproduced
│   │   │   │   └── Claim blocked or authorization missing → candidate/blocked; do not try name variations
│   │   │   └── NO → Service active, no takeover
│   │   └── CNAME target NXDOMAIN?
│   │       ├── Target is a registrable domain? → Register it → full control
│   │       └── Target is a subdomain of active provider → check provider claim process
│   │
│   ├── Has NS records → external nameserver?
│   │   ├── NS domain expired/available? → Candidate; do not register without explicit DNS-change authorization
│   │   └── NS domain active → no takeover
│   │
│   ├── Has MX → external mail service?
│   │   ├── Mail service deprovisioned/claimable? → Candidate; do not claim tenant or alter MX without explicit authorization
│   │   └── Active mail service → no takeover
│   │
│   └── Has A record → IP address?
│       ├── IP belongs to elastic cloud (AWS EIP, Azure, GCP)?
│       │   ├── IP unassigned? → Claim IP → serve content
│       │   └── IP assigned to another customer → no takeover
│       └── IP belongs to dedicated server → no takeover
│
└── Post-takeover impact assessment
    ├── Shared cookies with parent domain? → Session hijacking
    ├── （勿单独报 CORS）子域 XSS / 接管后的敏感读/写 → 写主业务洞
    ├── CSP whitelists *.target.com? → XSS via taken-over subdomain
    ├── OAuth redirect_uri allows sub.target.com? → Token theft
    └── Can issue TLS cert for sub.target.com? → Full MITM
```

---

## 9. DEFENSE & REMEDIATION

| Action | Priority |
|---|---|
| Remove DNS records when deprovisioning cloud resources | Critical |
| Monitor CNAME targets for NXDOMAIN responses | High |
| Use DNS monitoring tools (SecurityTrails, DNSHistory) | High |
| Claim/reserve resource names before deleting DNS records | High |
| Audit NS delegations — ensure NS domains are owned and renewed | Critical |
| Avoid wildcard CNAMEs to third-party services | Medium |
| Implement Certificate Transparency monitoring | Medium |

---

## 10. TRICK NOTES — WHAT AI MODELS MISS

1. **CNAME ≠ takeover**: A CNAME to S3 that returns 403 (bucket exists, private) is NOT vulnerable. Only `NoSuchBucket` (404) is.
2. **Region matters for S3**: Bucket names are global, but website endpoints are regional. Try matching the region from the CNAME.
3. **GitHub Pages verification**: GitHub added domain verification — org-verified domains cannot be claimed by others. Check if target uses this.
4. **Edge cases**: Some providers (e.g., Cloudfront) require specific distribution configuration, not just domain claiming.
5. **Second-order takeover**: `sub.target.com CNAME → other.target.com CNAME → dead-service.com` — the chain must be followed fully.
6. **SPF subdomain takeover**: If SPF includes `include:sub.target.com` and you take over `sub.target.com`, you can modify its SPF TXT record to authorize your mail server → send spoofed email as `target.com`.
