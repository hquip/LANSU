package agent

import (
	"strings"
	"testing"
)

func TestNormalizeEngagementMode(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"breach", EngagementModeBreach},
		{" BREACH ", EngagementModeBreach},
		{"redteam", EngagementModeBreach},
		{"intranet", EngagementModeBreach},
		{"打穿", EngagementModeBreach},
		{"进内网", EngagementModeBreach},
		{"直入内网", EngagementModeBreach},
		{"src", EngagementModeSRC},
		{"SRC", EngagementModeSRC},
		{"bounty", EngagementModeSRC},
		{"bugbounty", EngagementModeSRC},
		{"挖洞", EngagementModeSRC},
		{"众测", EngagementModeSRC},
		{"赏金", EngagementModeSRC},
		{"", ""},
		{"invalid", ""},
	}
	for _, tc := range cases {
		if got := NormalizeEngagementMode(tc.in); got != tc.want {
			t.Errorf("NormalizeEngagementMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDetectEngagementMode(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"breach_keyword", "帮我把这个站打穿", EngagementModeBreach},
		{"breach_intranet", "目标 10.1.1.1 直接到内网", EngagementModeBreach},
		{"breach_lateral", "外网进内网做横向渗透", EngagementModeBreach},
		{"breach_direct_in", "给我打到内网核心区", EngagementModeBreach},
		{"src_keyword", "对 example.com 挖洞", EngagementModeSRC},
		{"src_redline", "按照我src的红线走，测一下这个业务", EngagementModeSRC},
		{"src_spaced", "按我 SRC 红线测一下", EngagementModeSRC},
		{"src_standalone", "跑个 src 看看有没有越权", EngagementModeSRC},
		{"src_hunt_vendor_short", "挖Google", EngagementModeSRC},
		{"src_hunt_vendor_vuln", "挖Google的漏洞", EngagementModeSRC},
		{"src_hunt_vendor_help", "帮我挖腾讯", EngagementModeSRC},
		{"src_vrp", "Google AI VRP 漏洞挖掘", EngagementModeSRC},
		{"src_later_after_breach", "之前想打穿，现在改挖 Google 的漏洞", EngagementModeSRC},
		{"breach_after_hunt", "挖 example.com 的漏洞，直接打穿进内网", EngagementModeBreach},
		{"false_pos_mining", "检测这台机器有没有挖矿木马", ""},
		{"false_pos_data_mining", "写一个数据挖掘脚本分析日志", ""},
		{"false_pos_deep_check", "深挖这个接口的鉴权逻辑", ""},
		{"neg_breach_pick_src", "别打穿，按挖洞走", EngagementModeSRC},
		{"neg_src_pick_breach", "不是挖洞，直接打穿进内网", EngagementModeBreach},
		{"neg_src_no_follow", "这次别按 src 红线，直接打穿", EngagementModeBreach},
		{"both_later_breach", "以前是挖洞，这次改打穿", EngagementModeBreach},
		{"both_later_src", "之前想打穿，现在改挖洞走 src", EngagementModeSRC},
		{"false_pos_html_src", `测试 XSS payload <img src=x onerror=alert(1)>`, ""},
		{"false_pos_path_src", "查看 /src/app/page.tsx 的路由逻辑", ""},
		{"false_pos_ident_src", "检查 my_src 和 src_url 参数", ""},
		{"plain_neutral", "帮我看看当前任务进度和资产列表", ""},
		{"empty", "   ", ""},
		// Re-detecting already stamped task/chat directives must stay stable
		// even though breach mentions SRC and src mentions 内网横向.
		{"stamped_breach_task", EngagementModeTaskDirective(EngagementModeBreach), EngagementModeBreach},
		{"stamped_src_task", EngagementModeTaskDirective(EngagementModeSRC), EngagementModeSRC},
		{"stamped_breach_chat", EngagementModeChatDirective(EngagementModeBreach), EngagementModeBreach},
		{"stamped_src_chat", EngagementModeChatDirective(EngagementModeSRC), EngagementModeSRC},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectEngagementMode(tc.in); got != tc.want {
				t.Fatalf("DetectEngagementMode(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEngagementModeFromTask(t *testing.T) {
	if got := EngagementModeFromTask("常规测试", "目标 example.com\n"+EngagementModeTaskDirective(EngagementModeBreach)); got != EngagementModeBreach {
		t.Fatalf("expected breach from goal directive, got %q", got)
	}
	if got := EngagementModeFromTask("内网打穿演练", "测一下 192.168.1.10"); got != EngagementModeBreach {
		t.Fatalf("expected breach fallback from description, got %q", got)
	}
	if got := EngagementModeFromTask("打穿演练", "本次改挖洞走 src 红线"); got != EngagementModeSRC {
		t.Fatalf("expected goal mode to override description, got %q", got)
	}
	if got := EngagementModeFromTask("接口分析", "检查 /src/api 鉴权"); got != "" {
		t.Fatalf("expected empty mode for neutral task, got %q", got)
	}
}

func TestEngagementModeDirectives(t *testing.T) {
	if got := EngagementModeChatDirective(""); got != "" {
		t.Fatalf("empty chat directive expected, got %q", got)
	}
	if got := EngagementModeTaskDirective(""); got != "" {
		t.Fatalf("empty task directive expected, got %q", got)
	}
	if got := EngagementModeChatDirective(EngagementModeBreach); !strings.Contains(got, `engagement_mode="breach"`) || !strings.Contains(got, "engagement-mode") {
		t.Fatalf("unexpected breach chat directive: %q", got)
	}
	if got := EngagementModeChatDirective(EngagementModeSRC); !strings.Contains(got, `engagement_mode="src"`) || !strings.Contains(got, "SRC") {
		t.Fatalf("unexpected src chat directive: %q", got)
	}
	if got := EngagementModeTaskDirective(EngagementModeBreach); !strings.Contains(got, "【作战模式：打穿") {
		t.Fatalf("unexpected breach task directive: %q", got)
	}
	if got := EngagementModeTaskDirective(EngagementModeSRC); !strings.Contains(got, "【作战模式：挖洞") {
		t.Fatalf("unexpected src task directive: %q", got)
	}
}

func TestDetectScopeModeAndExplicitTargetDetection(t *testing.T) {
	explicitCases := []struct {
		text string
		want bool
	}{
		{"https://aistudio.google.com/prompts", true},
		{"挖 cloud.google.com 的漏洞", true},
		{"测试 *.google.com 子域", true},
		{"目标 10.0.0.0/24 扫描", true},
		{"目标 192.168.1.10:8080", true},
		{"挖Google", false},
		{"挖Google的漏洞", false},
		{"检查 /src/app/page.tsx 和 main.go 以及 report.docx", false},
		{"读取 bundle.js 和 config.json 里的路由", false},
	}
	for _, tc := range explicitCases {
		if got := HasExplicitAssetTarget(tc.text); got != tc.want {
			t.Errorf("HasExplicitAssetTarget(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}

	scopeCases := []struct {
		name string
		in   string
		want string
	}{
		{"broad_google_short", "挖Google", ScopeModeAutonomous},
		{"broad_google_vuln", "挖Google的漏洞", ScopeModeAutonomous},
		{"broad_google_src_all", "挖Google，全部Google SRC资产自己收集", ScopeModeAutonomous},
		{"broad_ai_vrp_products_no_domain", "挖 Google AI 产品未授权漏洞，范围 Google AI VRP，你自己收集子域名和资产面", ScopeModeAutonomous},
		{"explicit_domain", "挖 cloud.google.com 的漏洞", ScopeModeExplicit},
		{"explicit_multiple_domains", "测 aistudio.google.com 和 notebooklm.google.com", ScopeModeExplicit},
		{"explicit_ip_breach", "目标 10.1.1.1 直接到内网", ScopeModeExplicit},
		{"neutral_chat", "帮我看看当前任务进度和资产列表", ""},
		{"stamped_autonomous_beats_reference_url", ScopeModeTaskDirective(ScopeModeAutonomous) + "\n参考官方页 https://bughunters.google.com", ScopeModeAutonomous},
		{"stamped_explicit", ScopeModeTaskDirective(ScopeModeExplicit), ScopeModeExplicit},
	}
	for _, tc := range scopeCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectScopeMode(tc.in); got != tc.want {
				t.Fatalf("DetectScopeMode(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	if got := ScopeModeFromTask("Google SRC 全部资产", ScopeModeTaskDirective(ScopeModeAutonomous)); got != ScopeModeAutonomous {
		t.Fatalf("ScopeModeFromTask expected autonomous, got %q", got)
	}
	if got := ScopeModeChatDirective(ScopeModeAutonomous); !strings.Contains(got, `scope_mode="autonomous"`) || !strings.Contains(got, "自主收集") {
		t.Fatalf("unexpected autonomous chat directive: %q", got)
	}
	if got := ScopeModeChatDirective(ScopeModeExplicit); !strings.Contains(got, `scope_mode="explicit"`) {
		t.Fatalf("unexpected explicit chat directive: %q", got)
	}
}
