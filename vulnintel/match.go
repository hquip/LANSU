package vulnintel

import "strings"

// 本文件把资产图联动(link.go)里用于「技术指纹 → CPE product」的归一逻辑，
// 以稳定的导出 API 暴露给 agent 侧的按需检索工具(component_intel)。刻意复用
// 同一套 techTokens / isVersionish / techAliases，避免前台按需查询与后台联动
// 用两套不一致的组件归一规则。

// ProductTokens 把一条自由文本的组件/技术指纹串（如 "Apache httpd 2.4.49"、
// "nginx/1.24"、"ThinkPHP 5.0"）归一成候选 CPE product 查询词。
//
// 复用 link.go 的 techTokens：小写、去版本号、拆分隔符、连字符三重形态，并补上
// 常见 CPE product 别名（httpd→http_server、tomcat→apache_tomcat 等），让资产侧
// 写 "httpd" 也能命中 CPE 侧的 "http_server"。
func ProductTokens(s string) []string { return techTokens(s) }

// ExtractVersion 从指纹串里取第一个版本样式的字段（"Apache httpd 2.4.49"→
// "2.4.49"、"nginx/1.24"→"1.24"、"Tomcat"→""），并去掉 "v" 前缀。
//
// 复用 link.go 的 isVersionish，保证「什么算版本」与联动归一器一致。返回空串
// 表示该指纹没有可用的结构化版本（调用方据此把命中标为「版本待确认」）。
func ExtractVersion(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("/", " ", "_", " ", "(", " ", ")", " ", ",", " ").Replace(s)
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, ".,:;!?")
		if isVersionish(f) {
			return strings.TrimPrefix(f, "v")
		}
	}
	return ""
}

// ProductQueries 把指纹拆成两组 CPE product 查询词：versioned 是产品本体及其别名，
// 可携带观察到的版本做区间判定；contextOnly 是首个厂商/横幅词（如 "Apache httpd
// 2.4.49" 里的 "apache"），只能做无版本的粗筛，避免把 httpd 的版本套到同厂商的
// Tomcat 等其它产品上。
func ProductQueries(s string) (versioned, contextOnly []string) {
	toks := techTokens(s)
	norm := strings.NewReplacer("/", " ", "_", " ", "(", " ", ")", " ").Replace(strings.ToLower(s))
	var base []string
	for _, f := range strings.Fields(norm) {
		f = strings.Trim(f, ".,:;!?")
		if len(f) < 2 || f == "v" || isVersionish(f) {
			continue
		}
		base = append(base, f)
	}
	if len(base) < 2 {
		return toks, nil
	}
	ctx := map[string]bool{}
	for _, t := range techTokens(base[0]) {
		ctx[t] = true
	}
	for _, t := range toks {
		if ctx[t] {
			contextOnly = append(contextOnly, t)
		} else {
			versioned = append(versioned, t)
		}
	}
	if len(versioned) == 0 {
		return toks, nil
	}
	return versioned, contextOnly
}
