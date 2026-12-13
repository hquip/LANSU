package db

import (
	"testing"
	"unicode/utf8"
)

func TestAssetDSLChineseUTF8ContinuationBytes(t *testing.T) {
	// These common Chinese words contain UTF-8 continuation bytes 0x85 (NEL) or 0xA0 (NBSP):
	// 内 (E5 86 85), 全 (E5 85 A8), 公 (E5 85 AC), 关 (E5 85 B3).
	queries := []string{
		`内网`,
		`安全 AND 网关`,
		`company=某公司 AND title=内部安全门户`,
		`(内网 OR 安全) AND port=443`,
	}
	for _, q := range queries {
		node, err := ParseDSL(q)
		if err != nil {
			t.Fatalf("ParseDSL(%q) error: %v", q, err)
		}
		sqlText, args, err := buildDSLWhere(node)
		if err != nil {
			t.Fatalf("buildDSLWhere(%q) error: %v", q, err)
		}
		if sqlText == "" {
			t.Fatalf("buildDSLWhere(%q) returned empty SQL", q)
		}
		for i, a := range args {
			if s, ok := a.(string); ok && !utf8.ValidString(s) {
				t.Fatalf("buildDSLWhere(%q) arg[%d] produced invalid UTF-8: %x", q, i, []byte(s))
			}
		}
	}
}

func TestMarshalStringArrayEscapesBackslash(t *testing.T) {
	got := marshalStringArray([]string{`C:\temp\a"b`, `plain`})
	want := `{"C:\\temp\\a\"b","plain"}`
	if got != want {
		t.Fatalf("marshalStringArray got %s, want %s", got, want)
	}
}

func TestLiveExecutionToolIncludesNativeProbes(t *testing.T) {
	for _, name := range []string{
		"Bash",
		"batch_probe",
		"auth_diff_readonly",
		"auth_browser",
		"oast_poll",
		"reprobe_finding_readonly",
		"browser_get",
		"http_get",
		"send_http_request",
	} {
		if !liveExecutionTool(name) {
			t.Fatalf("expected liveExecutionTool(%q) == true", name)
		}
	}
	for _, staticName := range []string{"Read", "Grep", "record_fact", "report_finding"} {
		if liveExecutionTool(staticName) {
			t.Fatalf("expected liveExecutionTool(%q) == false", staticName)
		}
	}
}
