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
