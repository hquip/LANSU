package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProgramScope represents the resolved public SRC / VRP asset boundary for a
// vendor or enterprise program.
type ProgramScope struct {
	Vendor         string   `json:"vendor"`
	ProgramName    string   `json:"program_name"`
	Platform       string   `json:"platform"` // official_vrp | hackerone | bugcrowd | intigriti | yeswehack | assetx | heuristic
	ReferenceURL   string   `json:"reference_url,omitempty"`
	RootDomains    []string `json:"root_domains"`
	SeedHosts      []string `json:"seed_hosts,omitempty"`
	OutOfScope     []string `json:"out_of_scope,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	AssetXVendorID int64    `json:"assetx_vendor_id,omitempty"`
	FilteredCount  int      `json:"filtered_count,omitempty"`
}

// AssetXVendorHit carries vendor scope & asset hints returned by an optional
// server-wired AssetX lookup hook.
type AssetXVendorHit struct {
	VendorID    int64
	VendorName  string
	RootDomains []string
	Subdomains  []string
	LiveURLs    []string
}

// AssetXLookupFunc queries the operator's AssetX instance (if configured) for a
// vendor name or explicit domain list. Nil disables AssetX enrichment.
type AssetXLookupFunc func(ctx context.Context, vendor string, domains []string) (*AssetXVendorHit, error)

type builtinProgram struct {
	aliases      []string
	programName  string
	platform     string
	referenceURL string
	rootDomains  []string
	seedHosts    []string
	outOfScope   []string
}

// curatedPrograms covers major independent VRP / SRC programs (many of which
// run outside HackerOne/Bugcrowd, such as Google & Alphabet VRP, Apple, MSRC,
// and major Chinese SRCs) with their documented public in-scope root domains
// and explicit exclusions.
var curatedPrograms = []builtinProgram{
	{
		aliases:      []string{"google", "alphabet", "谷歌", "google vrp", "google src", "google ai", "google ai vrp", "bughunters"},
		programName:  "Google and Alphabet Vulnerability Reward Program (VRP)",
		platform:     "official_vrp",
		referenceURL: "https://bughunters.google.com/about/rules/google-friends/6625378258649088/google-and-alphabet-vulnerability-reward-program-vrp-rules",
		rootDomains: []string{
			"google.com",
			"youtube.com",
			"withgoogle.com",
			"deepmind.google",
			"labs.google",
			"blogger.com",
			"googleapis.com",
			"kaggle.com",
			"waze.com",
			"fitbit.com",
			"nest.com",
			"waymo.com",
			"android.com",
			"chromium.org",
			"apigee.com",
			"looker.com",
			"virustotal.com",
			"mandiant.com",
		},
		seedHosts: []string{
			"aistudio.google.com",
			"gemini.google.com",
			"notebooklm.google.com",
			"cloud.google.com",
			"console.cloud.google.com",
			"developers.google.com",
			"workspace.google.com",
			"docs.google.com",
			"drive.google.com",
			"accounts.google.com",
			"play.google.com",
			"pay.google.com",
			"ads.google.com",
			"analytics.google.com",
			"colab.research.google.com",
			"firebase.google.com",
			"labs.google",
			"deepmind.google",
			"bughunters.google.com",
			"www.youtube.com",
			"studio.youtube.com",
			"www.kaggle.com",
		},
		outOfScope: []string{
			"*.googleusercontent.com",
			"googleusercontent.com",
			"*.appspot.com",
			"appspot.com",
			"*.web.app",
			"web.app",
			"*.firebaseapp.com",
			"firebaseapp.com",
			"*.cloudfunctions.net",
			"cloudfunctions.net",
			"*.run.app",
			"run.app",
			"*.googlevideo.com",
			"*.gvt1.com",
			"*.gvt2.com",
			"*.1e100.net",
			"*.googlehosted.com",
			"*.blogspot.com",
			"*.ggpht.com",
			"*.ytimg.com",
			"*.gstatic.com",
		},
	},
	{
		aliases:      []string{"microsoft", "msrc", "微软", "azure"},
		programName:  "Microsoft Security Response Center (MSRC)",
		platform:     "official_vrp",
		referenceURL: "https://www.microsoft.com/en-us/msrc/bounty",
		rootDomains:  []string{"microsoft.com", "live.com", "office.com", "azure.com", "dynamics.com", "xbox.com", "bing.com", "linkedin.com"},
		seedHosts:    []string{"portal.azure.com", "login.microsoftonline.com", "account.microsoft.com", "www.office.com", "developer.microsoft.com"},
		outOfScope:   []string{"*.azurewebsites.net", "*.blob.core.windows.net", "*.cloudapp.net", "*.github.io"},
	},
	{
		aliases:      []string{"apple", "苹果", "icloud"},
		programName:  "Apple Security Bounty",
		platform:     "official_vrp",
		referenceURL: "https://security.apple.com/bounty/",
		rootDomains:  []string{"apple.com", "icloud.com", "me.com", "apple.news"},
		seedHosts:    []string{"www.icloud.com", "developer.apple.com", "appleid.apple.com", "appstoreconnect.apple.com"},
		outOfScope:   []string{"*.icloud-content.com", "*.mzstatic.com"},
	},
	{
		aliases:      []string{"meta", "facebook", "instagram", "whatsapp", "fb"},
		programName:  "Meta Bug Bounty",
		platform:     "official_vrp",
		referenceURL: "https://bugbounty.meta.com/",
		rootDomains:  []string{"facebook.com", "meta.com", "instagram.com", "whatsapp.com", "threads.net", "oculus.com"},
		seedHosts:    []string{"www.facebook.com", "developers.facebook.com", "business.facebook.com", "www.instagram.com", "www.meta.com"},
		outOfScope:   []string{"*.fbcdn.net", "*.cdninstagram.com"},
	},
	{
		aliases:      []string{"github", "gh"},
		programName:  "GitHub Security Bug Bounty",
		platform:     "hackerone",
		referenceURL: "https://bounty.github.com/",
		rootDomains:  []string{"github.com", "githubusercontent.com", "githubapp.com", "npmjs.com", "npmjs.org"},
		seedHosts:    []string{"github.com", "api.github.com", "gist.github.com", "education.github.com", "www.npmjs.com"},
		outOfScope:   []string{"*.github.io", "*.githubusercontent.com"},
	},
	{
		aliases:      []string{"cloudflare", "cf"},
		programName:  "Cloudflare Vulnerability Disclosure & Bug Bounty",
		platform:     "hackerone",
		referenceURL: "https://hackerone.com/cloudflare",
		rootDomains:  []string{"cloudflare.com", "cloudflarestatus.com", "cloudflareaccess.com"},
		seedHosts:    []string{"dash.cloudflare.com", "api.cloudflare.com", "developers.cloudflare.com"},
		outOfScope:   []string{"*.workers.dev", "*.pages.dev", "*.r2.dev"},
	},
	{
		aliases:      []string{"openai", "chatgpt"},
		programName:  "OpenAI Bug Bounty Program",
		platform:     "bugcrowd",
		referenceURL: "https://bugcrowd.com/engagements/openai",
		rootDomains:  []string{"openai.com", "chatgpt.com"},
		seedHosts:    []string{"chatgpt.com", "platform.openai.com", "api.openai.com", "auth.openai.com"},
		outOfScope:   []string{"*.oaiusercontent.com"},
	},
	{
		aliases:      []string{"anthropic", "claude"},
		programName:  "Anthropic Bug Bounty Program",
		platform:     "hackerone",
		referenceURL: "https://hackerone.com/anthropic-vdp",
		rootDomains:  []string{"anthropic.com", "claude.ai"},
		seedHosts:    []string{"claude.ai", "console.anthropic.com", "api.anthropic.com", "docs.anthropic.com"},
	},
	{
		aliases:      []string{"tencent", "腾讯", "tsrc", "腾讯src"},
		programName:  "腾讯安全应急响应中心 (TSRC)",
		platform:     "official_vrp",
		referenceURL: "https://security.tencent.com/",
		rootDomains:  []string{"qq.com", "tencent.com", "weixin.qq.com", "wechat.com", "cloud.tencent.com", "myqcloud.com", "weiyun.com", "gtimg.cn"},
		seedHosts:    []string{"cloud.tencent.com", "console.cloud.tencent.com", "security.tencent.com", "open.weixin.qq.com", "work.weixin.qq.com"},
		outOfScope:   []string{"*.myqcloud.com", "*.cos.ap-*.myqcloud.com"},
	},
	{
		aliases:      []string{"alibaba", "aliyun", "阿里", "阿里巴巴", "阿里云", "asrc", "阿里src"},
		programName:  "阿里安全响应中心 (ASRC)",
		platform:     "official_vrp",
		referenceURL: "https://security.alibaba.com/",
		rootDomains:  []string{"alibaba.com", "aliyun.com", "taobao.com", "tmall.com", "alipay.com", "dingtalk.com", "1688.com", "youku.com", "fliggy.com"},
		seedHosts:    []string{"www.aliyun.com", "account.aliyun.com", "open.dingtalk.com", "security.alibaba.com"},
		outOfScope:   []string{"*.aliyuncs.com", "*.oss-*.aliyuncs.com"},
	},
	{
		aliases:      []string{"bytedance", "字节", "字节跳动", "抖音", "tiktok", "bsrc", "字节src"},
		programName:  "字节跳动安全中心 (ByteSRC)",
		platform:     "official_vrp",
		referenceURL: "https://src.bytedance.com/",
		rootDomains:  []string{"bytedance.com", "douyin.com", "toutiao.com", "feishu.cn", "larksuite.com", "volcengine.com", "tiktok.com", "ixigua.com"},
		seedHosts:    []string{"www.volcengine.com", "console.volcengine.com", "open.feishu.cn", "www.douyin.com", "www.tiktok.com"},
	},
	{
		aliases:      []string{"baidu", "百度", "bsrc-baidu", "百度src"},
		programName:  "百度安全应急响应中心 (BSRC)",
		platform:     "official_vrp",
		referenceURL: "https://bsrc.baidu.com/",
		rootDomains:  []string{"baidu.com", "bcebos.com", "bdstatic.com", "baidubce.com"},
		seedHosts:    []string{"cloud.baidu.com", "console.bce.baidu.com", "pan.baidu.com", "ai.baidu.com"},
		outOfScope:   []string{"*.bcebos.com"},
	},
	{
		aliases:      []string{"jd", "jingdong", "京东", "jsrc", "京东src"},
		programName:  "京东安全应急响应中心 (JSRC)",
		platform:     "official_vrp",
		referenceURL: "https://security.jd.com/",
		rootDomains:  []string{"jd.com", "jdcloud.com", "jdl.com", "jdpay.com"},
		seedHosts:    []string{"www.jd.com", "www.jdcloud.com", "console.jdcloud.com", "open.jd.com"},
	},
	{
		aliases:      []string{"meituan", "美团", "msrc-meituan", "美团src"},
		programName:  "美团安全应急响应中心 (Meituan SRC)",
		platform:     "official_vrp",
		referenceURL: "https://security.meituan.com/",
		rootDomains:  []string{"meituan.com", "dianping.com", "sankuai.com"},
		seedHosts:    []string{"www.meituan.com", "www.dianping.com", "open.meituan.com"},
	},
	{
		aliases:      []string{"xiaomi", "小米", "misrc", "小米src"},
		programName:  "小米安全中心 (MiSRC)",
		platform:     "official_vrp",
		referenceURL: "https://sec.xiaomi.com/",
		rootDomains:  []string{"mi.com", "xiaomi.com", "miui.com", "xiaomi.net"},
		seedHosts:    []string{"www.mi.com", "account.xiaomi.com", "dev.mi.com", "i.mi.com"},
	},
	{
		aliases:      []string{"huawei", "华为", "华为云"},
		programName:  "Huawei PSIRT / Huawei Cloud SRC",
		platform:     "official_vrp",
		referenceURL: "https://www.huawei.com/en/psirt",
		rootDomains:  []string{"huawei.com", "huaweicloud.com", "vmall.com", "hicloud.com"},
		seedHosts:    []string{"www.huaweicloud.com", "console.huaweicloud.com", "developer.huawei.com"},
	},
	{
		aliases:      []string{"netease", "网易", "nsrc", "网易src"},
		programName:  "网易安全应急响应中心 (NSRC)",
		platform:     "official_vrp",
		referenceURL: "https://aq.163.com/",
		rootDomains:  []string{"163.com", "126.com", "netease.com", "youdao.com", "lofter.com"},
		seedHosts:    []string{"mail.163.com", "music.163.com", "open.163.com", "www.youdao.com"},
	},
}

// lookupBuiltinProgramScope matches a vendor query against the curated official
// SRC/VRP program catalog.
func lookupBuiltinProgramScope(vendor string) *ProgramScope {
	q := normalizeVendorToken(vendor)
	if q == "" {
		return nil
	}
	for _, p := range curatedPrograms {
		for _, alias := range p.aliases {
			na := normalizeVendorToken(alias)
			if na == q || (len(na) >= 2 && (strings.Contains(q, na) || strings.Contains(na, q))) {
				return &ProgramScope{
					Vendor:       strings.TrimSpace(vendor),
					ProgramName:  p.programName,
					Platform:     p.platform,
					ReferenceURL: p.referenceURL,
					RootDomains:  append([]string(nil), p.rootDomains...),
					SeedHosts:    append([]string(nil), p.seedHosts...),
					OutOfScope:   append([]string(nil), p.outOfScope...),
					Sources:      []string{"builtin_vrp_catalog"},
				}
			}
		}
	}
	return nil
}

func normalizeVendorToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	repl := strings.NewReplacer(
		"安全应急响应中心", "", "应急响应中心", "", "漏洞奖励计划", "", "漏洞赏金", "",
		"全部资产", "", "所有资产", "", "全量资产", "", "全部", "", "所有", "",
		"的漏洞", "", "漏洞", "", "资产", "", "产品", "", "项目", "",
		"vrp", "", "src", "", "bounty", "", "program", "",
		" ", "", "-", "", "_", "", ".", "",
	)
	return strings.TrimSpace(repl.Replace(s))
}

var (
	reHuntVendorCN = regexp.MustCompile(`(?:挖|测|审计|挖掘|打)\s*([A-Za-z0-9\p{Han}][A-Za-z0-9\p{Han}\s&_-]{0,28})`)
)

// ExtractVendorFromText extracts the target vendor/company name from a broad
// SRC task description/goal (e.g. "挖Google的漏洞" -> "Google", "腾讯 SRC 全部资产" -> "腾讯").
func ExtractVendorFromText(parts ...string) string {
	joined := strings.TrimSpace(strings.Join(parts, "\n"))
	if joined == "" {
		return ""
	}
	// First check curated known vendors directly in text (highest precision).
	lower := strings.ToLower(joined)
	for _, p := range curatedPrograms {
		for _, alias := range p.aliases {
			a := strings.ToLower(strings.TrimSpace(alias))
			if len(a) < 2 {
				continue
			}
			if containsVendorWord(lower, a) {
				return p.aliases[0]
			}
		}
	}
	// Fall back to Chinese/English hunt phrasing ("挖 <Vendor> 的漏洞" / "<Vendor> SRC").
	if m := reHuntVendorCN.FindStringSubmatch(joined); len(m) >= 2 {
		cand := cleanExtractedVendor(m[1])
		if cand != "" {
			return cand
		}
	}
	return ""
}

func containsVendorWord(lower, alias string) bool {
	idx := strings.Index(lower, alias)
	if idx < 0 {
		return false
	}
	// For pure ASCII aliases, require non-alphanumeric boundaries so "fb" doesn't match "foobar".
	ascii := true
	for i := 0; i < len(alias); i++ {
		if alias[i] >= 128 {
			ascii = false
			break
		}
	}
	if !ascii {
		return true
	}
	for offset := 0; offset < len(lower); {
		i := strings.Index(lower[offset:], alias)
		if i < 0 {
			return false
		}
		pos := offset + i
		end := pos + len(alias)
		prevOK := pos == 0 || !isASCIIAlphaNum(lower[pos-1])
		nextOK := end == len(lower) || !isASCIIAlphaNum(lower[end])
		if prevOK && nextOK {
			return true
		}
		offset = end
	}
	return false
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func cleanExtractedVendor(s string) string {
	s = strings.TrimSpace(s)
	for _, cut := range []string{"的漏洞", "漏洞", "全部", "所有", "未授权", "SRC", "src", "VRP", "vrp", "资产", "产品", "范围", "，", ",", "。", "\n", "（", "("} {
		if idx := strings.Index(s, cut); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	s = strings.Trim(s, " \t\r\n:：-—")
	if len(s) < 2 {
		return ""
	}
	switch strings.ToLower(s) {
	case "洞", "一下", "一个", "目标", "站点", "网站", "系统", "任务", "企业", "公司":
		return ""
	}
	return s
}

// IsExcludedHost reports whether host matches any exact domain or wildcard
// (*.example.com) exclusion rule.
func IsExcludedHost(host string, exclusions []string) bool {
	h := normalizeHost(host)
	if h == "" {
		return true
	}
	for _, raw := range exclusions {
		rule := strings.ToLower(strings.TrimSpace(raw))
		if rule == "" {
			continue
		}
		if strings.HasPrefix(rule, "*.") {
			suffix := strings.TrimPrefix(rule, "*.")
			if h == suffix || strings.HasSuffix(h, "."+suffix) {
				return true
			}
			continue
		}
		if h == rule || strings.HasSuffix(h, "."+rule) {
			return true
		}
	}
	return false
}

// normalizeHost canonicalizes a raw domain, wildcard, or URL string into a
// lowercase bare FQDN without trailing dot, port, scheme, or wildcard prefix.
func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndex(s, ":"); idx >= 0 && !strings.Contains(s, "]") {
		s = s[:idx]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") || strings.ContainsAny(s, " \t\r\n*\"'<>\\@") {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return s
}

// extractRootDomain derives the registrable root domain (approximating eTLD+1,
// including common two-level public suffixes like co.uk / com.cn / edu.kg).
func extractRootDomain(host string) string {
	h := normalizeHost(host)
	if h == "" {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	twoLevelTLDs := map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true, "go.jp": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.hk": true, "com.tw": true, "com.sg": true,
		"co.kr": true, "co.in": true, "edu.kg": true,
	}
	if twoLevelTLDs[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

// ---------- Live public bounty-targets-data lookup (cached on disk) ----------

const (
	bountyTargetsBaseURL  = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/"
	bountyTargetsCacheTTL = 12 * time.Hour
)

var bountyFeedMu sync.Mutex

type bountyFeedSpec struct {
	file     string
	platform string
}

var bountyFeeds = []bountyFeedSpec{
	{file: "bugcrowd_data.json", platform: "bugcrowd"},
	{file: "intigriti_data.json", platform: "intigriti"},
	{file: "yeswehack_data.json", platform: "yeswehack"},
	{file: "hackerone_data.json", platform: "hackerone"},
}

type genericBountyProgram struct {
	Name    string `json:"name"`
	Handle  string `json:"handle"`
	URL     string `json:"url"`
	Targets struct {
		InScope []struct {
			AssetIdentifier string `json:"asset_identifier"`
			Endpoint        string `json:"endpoint"`
			Target          string `json:"target"`
			Type            string `json:"type"`
			AssetType       string `json:"asset_type"`
		} `json:"in_scope"`
		OutOfScope []struct {
			AssetIdentifier string `json:"asset_identifier"`
			Endpoint        string `json:"endpoint"`
			Target          string `json:"target"`
		} `json:"out_of_scope"`
	} `json:"targets"`
}

// fetchBountyTargetsScope looks up vendor across arkadiyt/bounty-targets-data
// (Bugcrowd, Intigriti, YesWeHack, HackerOne) using an optional on-disk cache.
func fetchBountyTargetsScope(ctx context.Context, vendor, cacheDir string, client *http.Client) *ProgramScope {
	q := normalizeVendorToken(vendor)
	if len(q) < 2 {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 18 * time.Second}
	}
	var merged ProgramScope
	merged.Vendor = strings.TrimSpace(vendor)
	rootSet := map[string]bool{}
	seedSet := map[string]bool{}
	outSet := map[string]bool{}
	srcSet := map[string]bool{}

	for _, feed := range bountyFeeds {
		if ctx.Err() != nil {
			break
		}
		raw, err := loadBountyFeed(ctx, feed.file, cacheDir, client)
		if err != nil || len(raw) == 0 {
			continue
		}
		var programs []genericBountyProgram
		if json.Unmarshal(raw, &programs) != nil {
			continue
		}
		for _, p := range programs {
			if !bountyProgramMatches(p, q) {
				continue
			}
			if merged.ProgramName == "" {
				merged.ProgramName = strings.TrimSpace(p.Name)
				merged.Platform = feed.platform
				merged.ReferenceURL = strings.TrimSpace(p.URL)
			}
			srcSet["bounty_targets:"+feed.platform] = true
			for _, item := range p.Targets.InScope {
				rawTarget := firstNonEmptyStr(item.AssetIdentifier, item.Target, item.Endpoint)
				if rawTarget == "" {
					continue
				}
				// Skip non-web asset identifiers (mobile bundle IDs, source repos, etc.)
				lowerType := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(item.AssetType, item.Type)))
				if strings.Contains(lowerType, "android") || strings.Contains(lowerType, "ios") || strings.Contains(lowerType, "apple") || strings.Contains(lowerType, "hardware") || strings.Contains(lowerType, "source") {
					continue
				}
				host := normalizeHost(rawTarget)
				if host == "" {
					continue
				}
				if strings.HasPrefix(strings.TrimSpace(rawTarget), "*.") {
					rootSet[host] = true
				} else {
					root := extractRootDomain(host)
					if root != "" {
						rootSet[root] = true
					}
					if host != root {
						seedSet[host] = true
					}
				}
			}
			for _, item := range p.Targets.OutOfScope {
				rawTarget := firstNonEmptyStr(item.AssetIdentifier, item.Target, item.Endpoint)
				if h := normalizeHost(rawTarget); h != "" {
					if strings.HasPrefix(strings.TrimSpace(rawTarget), "*.") {
						outSet["*."+h] = true
					} else {
						outSet[h] = true
					}
				}
			}
		}
	}
	if len(rootSet) == 0 && len(seedSet) == 0 {
		return nil
	}
	merged.RootDomains = sortedMapKeys(rootSet)
	merged.SeedHosts = sortedMapKeys(seedSet)
	merged.OutOfScope = sortedMapKeys(outSet)
	merged.Sources = sortedMapKeys(srcSet)
	return &merged
}

func bountyProgramMatches(p genericBountyProgram, normQuery string) bool {
	if normQuery == "" {
		return false
	}
	for _, field := range []string{p.Handle, p.Name} {
		nf := normalizeVendorToken(field)
		if nf == "" {
			continue
		}
		if nf == normQuery {
			return true
		}
		if len(normQuery) >= 4 && strings.Contains(nf, normQuery) {
			return true
		}
	}
	return false
}

func loadBountyFeed(ctx context.Context, filename, cacheDir string, client *http.Client) ([]byte, error) {
	var cachePath string
	if strings.TrimSpace(cacheDir) != "" {
		cachePath = filepath.Join(cacheDir, "bounty-targets", filename)
		if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < bountyTargetsCacheTTL && st.Size() > 2 {
			if data, rerr := os.ReadFile(cachePath); rerr == nil && len(data) > 2 {
				return data, nil
			}
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, bountyTargetsBaseURL+filename, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LANSU-AssetDiscovery/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Limit to 25MB (hackerone_data.json is ~18MB).
	data, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	if err != nil {
		return nil, err
	}
	if cachePath != "" && len(data) > 2 {
		bountyFeedMu.Lock()
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
		_ = os.WriteFile(cachePath, data, 0o644)
		bountyFeedMu.Unlock()
	}
	return data, nil
}

// ResolveProgramScope resolves a vendor/enterprise SRC program's in-scope roots,
// seed hosts, and official exclusions by merging:
//  1. Curated official VRP/SRC catalog (e.g. Google & Alphabet VRP, MSRC, TSRC, ASRC, ByteSRC)
//  2. Operator's AssetX vendor records (when assetxLookup is wired and vendor matches)
//  3. Live public bounty-targets-data (HackerOne / Bugcrowd / Intigriti / YesWeHack)
//  4. Heuristic root domain fallback (<vendor>.com) if nothing matched above.
func ResolveProgramScope(ctx context.Context, vendor, cacheDir string, client *http.Client, assetxLookup AssetXLookupFunc, skipRemoteBountyFeeds bool) *ProgramScope {
	vendor = strings.TrimSpace(vendor)
	out := &ProgramScope{Vendor: vendor}
	rootSet := map[string]bool{}
	seedSet := map[string]bool{}
	outSet := map[string]bool{}
	srcSet := map[string]bool{}

	merge := func(ps *ProgramScope) {
		if ps == nil {
			return
		}
		if out.ProgramName == "" && ps.ProgramName != "" {
			out.ProgramName = ps.ProgramName
			out.Platform = ps.Platform
			out.ReferenceURL = ps.ReferenceURL
		}
		for _, r := range ps.RootDomains {
			if h := normalizeHost(r); h != "" {
				rootSet[h] = true
			}
		}
		for _, s := range ps.SeedHosts {
			if h := normalizeHost(s); h != "" {
				seedSet[h] = true
			}
		}
		for _, e := range ps.OutOfScope {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				outSet[e] = true
			}
		}
		for _, src := range ps.Sources {
			if src != "" {
				srcSet[src] = true
			}
		}
	}

	// 1. Curated official catalog (instant, offline, high precision).
	builtin := lookupBuiltinProgramScope(vendor)
	merge(builtin)

	// 2. Operator AssetX vendor lookup (if configured & vendor actually exists in AssetX).
	if assetxLookup != nil && ctx.Err() == nil {
		axCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		hit, err := assetxLookup(axCtx, vendor, nil)
		cancel()
		if err == nil && hit != nil && (len(hit.RootDomains) > 0 || len(hit.Subdomains) > 0) {
			out.AssetXVendorID = hit.VendorID
			if out.ProgramName == "" && hit.VendorName != "" {
				out.ProgramName = hit.VendorName
				out.Platform = "assetx"
			}
			for _, r := range hit.RootDomains {
				if h := normalizeHost(r); h != "" {
					rootSet[h] = true
				}
			}
			for _, s := range hit.Subdomains {
				if h := normalizeHost(s); h != "" {
					seedSet[h] = true
				}
			}
			srcSet["assetx"] = true
		}
	}

	// 3. Live public bounty-targets-data (skipped when builtin official VRP already
	// provides authoritative scope or caller explicitly opts out for unit tests).
	if builtin == nil && !skipRemoteBountyFeeds && ctx.Err() == nil {
		merge(fetchBountyTargetsScope(ctx, vendor, cacheDir, client))
	}

	// 4. Last-resort heuristic: if caller passed a clean ASCII brand name (e.g. "acme")
	// and nothing matched, try <brand>.com so passive CT/DNS still has a concrete root.
	if len(rootSet) == 0 {
		if h := normalizeHost(vendor); h != "" {
			rootSet[extractRootDomain(h)] = true
			if h != extractRootDomain(h) {
				seedSet[h] = true
			}
			srcSet["input_domain"] = true
		} else if slug := asciiVendorSlug(vendor); slug != "" {
			rootSet[slug+".com"] = true
			out.ProgramName = vendor + " SRC (heuristic)"
			out.Platform = "heuristic"
			srcSet["heuristic_root"] = true
		}
	}

	out.OutOfScope = sortedMapKeys(outSet)
	// Strip any excluded root/seed that snuck in from mixed sources.
	filtered := 0
	var roots []string
	for _, r := range sortedMapKeys(rootSet) {
		if !IsExcludedHost(r, out.OutOfScope) {
			roots = append(roots, r)
		} else {
			filtered++
		}
	}
	var seeds []string
	for _, s := range sortedMapKeys(seedSet) {
		if !IsExcludedHost(s, out.OutOfScope) {
			seeds = append(seeds, s)
		} else {
			filtered++
		}
	}
	out.FilteredCount = filtered
	// Preserve curated root ordering when builtin matched (highest-value roots first).
	if builtin != nil && len(builtin.RootDomains) > 0 {
		ordered := make([]string, 0, len(roots))
		seen := map[string]bool{}
		for _, r := range builtin.RootDomains {
			h := normalizeHost(r)
			if h != "" && rootSet[h] && !IsExcludedHost(h, out.OutOfScope) && !seen[h] {
				ordered = append(ordered, h)
				seen[h] = true
			}
		}
		for _, r := range roots {
			if !seen[r] {
				ordered = append(ordered, r)
				seen[r] = true
			}
		}
		roots = ordered
	}
	out.RootDomains = roots
	out.SeedHosts = seeds
	out.Sources = sortedMapKeys(srcSet)
	return out
}

func asciiVendorSlug(vendor string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(vendor)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) < 2 || len(s) > 40 {
		return ""
	}
	return s
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
