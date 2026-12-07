package db

import "testing"

func TestResolveExplorationMode(t *testing.T) {
	cases := []struct {
		name, configured, goal, desc, want string
	}{
		{"显式cover压过文本", "cover", "找到一个RCE即可", "", ExplorationModeCover},
		{"显式achieve压过文本", "achieve", "全站全面覆盖枚举所有接口", "", ExplorationModeAchieve},
		{"文本推断覆盖型-全站", "", "对目标做全站覆盖测试", "", ExplorationModeCover},
		{"文本推断覆盖型-枚举接口", "", "", "逐一枚举所有接口找漏洞", ExplorationModeCover},
		{"文本推断覆盖型-英文", "", "enumerate all endpoints", "", ExplorationModeCover},
		{"文本推断达成型-默认", "", "拿到管理员权限即可", "找一个可利用入口", ExplorationModeAchieve},
		{"未知配置回落推断", "weird", "全面覆盖", "", ExplorationModeCover},
		{"英文显式覆盖率", "", "Require 90% coverage", "", ExplorationModeCover},
		{"中文否定枚举", "", "不要枚举，只验证登录接口", "", ExplorationModeAchieve},
		{"英文否定枚举", "", "do not enumerate, just check /login", "", ExplorationModeAchieve},
		{"否定后仍有肯定", "", "不要遍历静态资源，但要枚举所有接口", "", ExplorationModeCover},
		{"否定不跨句", "", "Do not log. Enumerate endpoints.", "", ExplorationModeCover},
		{"不低于不是否定", "", "要求不低于 95% 的覆盖率", "", ExplorationModeCover},
		{"顿号列表共享否定", "", "不要扫描、枚举接口，只验证登录", "", ExplorationModeAchieve},
		{"否定的显式覆盖率", "", "No need for 95% coverage, just check /login", "", ExplorationModeAchieve},
		{"描述里的显式覆盖率", "", "check the app", "Require 95% coverage", ExplorationModeCover},
	}
	for _, c := range cases {
		if got := ResolveExplorationMode(c.configured, c.goal, c.desc); got != c.want {
			t.Errorf("%s: ResolveExplorationMode(%q,%q,%q)=%q want %q", c.name, c.configured, c.goal, c.desc, got, c.want)
		}
	}
}

func TestParseCoverageTarget(t *testing.T) {
	cases := []struct {
		goal  string
		want  float64
		wantB bool
	}{
		{"覆盖度达 90%", 0.90, true},
		{"覆盖率100%", 1.0, true},
		{"需要 80% 覆盖", 0.80, true},
		{"coverage 75%", 0.75, true},
		{"99.5% coverage", 0.995, true},
		{"覆盖率 60%\n覆盖率 90%", 0.90, true},
		{"No need for 95% coverage", 0, false},
		{"要求不低于 95% 的覆盖率", 0.95, true},
		{"Improve API coverage\n95% of requests are authenticated", 0, false},
		{"全站覆盖，不写比例", 0, false},
		{"覆盖率 150%", 0, false},
		{"没有百分比", 0, false},
	}
	for _, c := range cases {
		got, ok := ParseCoverageTarget(c.goal)
		if ok != c.wantB || (ok && got != c.want) {
			t.Errorf("ParseCoverageTarget(%q)=(%v,%v) want (%v,%v)", c.goal, got, ok, c.want, c.wantB)
		}
	}
	if CoverageTargetFor("随便写写", "") != DefaultCoverageTarget {
		t.Errorf("CoverageTargetFor 默认值应为 %v", DefaultCoverageTarget)
	}
	if CoverageTargetFor("全站测试", "Require 95% coverage") != 0.95 {
		t.Errorf("CoverageTargetFor 应读取描述里的显式阈值 0.95")
	}
	if CoverageTargetFor("覆盖率达 60%", "") != 0.60 {
		t.Errorf("CoverageTargetFor 显式值应为 0.60")
	}
}

func f64(v float64) *float64 { return &v }

func TestCoverageHoldsCompletion(t *testing.T) {
	cases := []struct {
		name   string
		mode   string
		fr     *CoverageFrontier
		target float64
		want   bool
	}{
		{"达成型不介入", ExplorationModeAchieve, &CoverageFrontier{TotalRouteMethods: 10, Pct: f64(0.1)}, 0.85, false},
		{"nil前沿", ExplorationModeCover, nil, 0.85, false},
		{"无覆盖面", ExplorationModeCover, &CoverageFrontier{TotalRouteMethods: 0}, 0.85, false},
		{"前沿已耗尽", ExplorationModeCover, &CoverageFrontier{TotalRouteMethods: 5, CoveredRouteMethods: 5, Pct: f64(1), FrontierExhausted: true}, 0.85, false},
		{"有面但尚无已测", ExplorationModeCover, &CoverageFrontier{TotalRouteMethods: 5, Pct: nil}, 0.85, true},
		{"未达标", ExplorationModeCover, &CoverageFrontier{TotalRouteMethods: 10, CoveredRouteMethods: 5, Pct: f64(0.5)}, 0.85, true},
		{"已达标", ExplorationModeCover, &CoverageFrontier{TotalRouteMethods: 10, CoveredRouteMethods: 9, Pct: f64(0.9)}, 0.85, false},
	}
	for _, c := range cases {
		if got := CoverageHoldsCompletion(c.mode, c.fr, c.target); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestParamPositions(t *testing.T) {
	got := paramPositions(`[{"location":"query","name":"id"},{"location":"body","name":"x"},{"location":"query","name":"id"}]`)
	if len(got) != 2 || got[0] != "query:id" || got[1] != "body:x" {
		t.Fatalf("paramPositions 去重/解析错误: %v", got)
	}
	if none := paramPositions(`[]`); len(none) != 1 || none[0] != "<none>" {
		t.Fatalf("空参数应为 [<none>]: %v", none)
	}
}

func TestAuthProfileLabel(t *testing.T) {
	cases := []struct {
		meta string
		id   string
		want string
	}{
		{`{"label":"admin"}`, "p1", "admin"},
		{`{"name":"u2"}`, "p1", "u2"},
		{`{"role":"editor"}`, "p1", "editor"},
		{`{}`, "p9", "p9"},
		{``, "p7", "p7"},
	}
	for _, c := range cases {
		var raw []byte
		if c.meta != "" {
			raw = []byte(c.meta)
		}
		got := authProfileLabel(AuthProfileRecord{ID: c.id, Metadata: raw})
		if got != c.want {
			t.Errorf("authProfileLabel(meta=%s,id=%s)=%q want %q", c.meta, c.id, got, c.want)
		}
	}
}
