package mcp

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type mcpRoute struct {
	Name        string
	Description string
	Method      string // GET POST DELETE
	Path        string // may contain {id} {sid} {name} {subdomain}
	Active      bool   // requires CAPX_MCP_ACTIVE
	Query       []string
	PathParams  []string
	Body        bool
	MaxLimit    int
}

func (r mcpRoute) schema() map[string]any {
	if r.Name == "capx_runtime_shutdown" {
		return runtimeShutdownSchema()
	}
	props := map[string]any{}
	required := []string{}
	for _, p := range r.PathParams {
		props[p] = map[string]any{"type": "string", "description": "path parameter " + p}
		required = append(required, p)
	}
	for _, q := range r.Query {
		props[q] = map[string]any{"type": "string"}
	}
	if r.MaxLimit > 0 {
		props["limit"] = map[string]any{"type": "integer"}
		props["offset"] = map[string]any{"type": "integer"}
	}
	if r.Body {
		props["body"] = map[string]any{"type": "object", "description": "JSON body fields for this API", "additionalProperties": true}
	}
	sch := map[string]any{"type": "object", "properties": props, "additionalProperties": r.Body}
	if len(required) > 0 {
		sch["required"] = required
	}
	return sch
}

func allRoutes() []mcpRoute {
	qHTTP := []string{"host", "method", "status", "scheme", "q", "scope", "filter"}
	return []mcpRoute{
		{Name: "capx_health", Description: "守护进程健康检查", Method: "GET", Path: "/health"},
		{Name: "capx_proxy_lan_status", Description: "手机 Wi-Fi 代理状态与电脑局域网 IP", Method: "GET", Path: "/api/proxy/lan"},
		{Name: "capx_proxy_lan_start", Description: "在指定电脑局域网 IP 和端口开启手机 Wi-Fi 代理；与当前 MITM 共享证书、上游和历史", Method: "POST", Path: "/api/proxy/lan/start", Body: true, Active: true},
		{Name: "capx_proxy_lan_stop", Description: "关闭本实例的手机 Wi-Fi 代理入口", Method: "POST", Path: "/api/proxy/lan/stop", Body: true},
		{Name: "capx_ifaces", Description: "列出网卡（需 pcap 构建）", Method: "GET", Path: "/api/ifaces"},
		{Name: "capx_captures", Description: "列出抓包会话", Method: "GET", Path: "/api/captures"},
		{Name: "capx_capture_start", Description: "启动 L3/L4 抓包", Method: "POST", Path: "/api/captures", Body: true},
		{Name: "capx_capture_stop", Description: "停止抓包会话", Method: "POST", Path: "/api/captures/{id}/stop", PathParams: []string{"id"}},
		{Name: "capx_flows", Description: "列出传输层流", Method: "GET", Path: "/api/flows", Query: []string{"limit"}},
		{Name: "capx_packets", Description: "列出已缓存原始包摘要", Method: "GET", Path: "/api/packets", Query: []string{"limit", "capture"}},
		{Name: "capx_export_pcap", Description: "导出 pcap 元数据/下载信息", Method: "GET", Path: "/api/export/pcap", Query: []string{"format", "capture"}},
		{Name: "capx_list_http", Description: "HTTP 历史摘要", Method: "GET", Path: "/api/http", Query: qHTTP, MaxLimit: 200},
		{Name: "capx_clear_history", Description: "清空 HTTP/WS 历史", Method: "DELETE", Path: "/api/history", Active: true},
		{Name: "capx_http_export", Description: "导出 HTTP HAR", Method: "GET", Path: "/api/http/export"},
		{Name: "capx_http_decrypt", Description: "解密已捕获交易的业务密文：side=request/response、json_pointer=/data/ciphertext、algorithm/mode/input_enc；支持 CAPX_APP_ 前缀的 key_env/iv_env/private_key_env。需要有效密钥，不改写原始流量，AES-GCM 会验证认证标签", Method: "POST", Path: "/api/http/{id}/decrypt", PathParams: []string{"id"}, Body: true},
		{Name: "capx_get_http", Description: "按 id 取完整 HTTP 交易", Method: "GET", Path: "/api/http/{id}", PathParams: []string{"id"}},
		{Name: "capx_http_curl", Description: "把交易导出为 curl", Method: "GET", Path: "/api/http/{id}/curl", PathParams: []string{"id"}},
		{Name: "capx_list_ws", Description: "WebSocket 帧", Method: "GET", Path: "/api/ws", Query: []string{"url", "dir", "opcode", "q"}},
		{Name: "capx_proxy_status", Description: "MITM 代理状态", Method: "GET", Path: "/api/proxy/status"},
		{Name: "capx_proxy_start", Description: "启动 MITM 代理", Method: "POST", Path: "/api/proxy/start", Body: true},
		{Name: "capx_proxy_stop", Description: "停止 MITM 代理", Method: "POST", Path: "/api/proxy/stop"},
		{Name: "capx_transparent_status", Description: "透明 MITM 状态", Method: "GET", Path: "/api/proxy/transparent"},
		{Name: "capx_transparent_start", Description: "启动透明监听（OS 重定向视 build tag）", Method: "POST", Path: "/api/proxy/transparent/start", Body: true, Active: true},
		{Name: "capx_transparent_stop", Description: "停止透明 MITM", Method: "POST", Path: "/api/proxy/transparent/stop", Active: true},
		{Name: "capx_intercept_toggle", Description: "开关请求/响应/WS 拦截", Method: "POST", Path: "/api/proxy/intercept", Body: true},
		{Name: "capx_http2_toggle", Description: "开关上游 HTTP/2", Method: "POST", Path: "/api/proxy/http2", Body: true},
		{Name: "capx_body_capture", Description: "设置历史正文捕获上限", Method: "POST", Path: "/api/proxy/body-capture", Body: true},
		{Name: "capx_intercept_queue", Description: "拦截队列", Method: "GET", Path: "/api/proxy/intercept/queue"},
		{Name: "capx_intercept_decide", Description: "放行/丢弃/改写拦截中的请求", Method: "POST", Path: "/api/proxy/intercept/decide", Body: true, Active: true},
		{Name: "capx_intercept_rules", Description: "读取拦截条件", Method: "GET", Path: "/api/proxy/intercept/rules"},
		{Name: "capx_intercept_rules_set", Description: "设置拦截条件", Method: "POST", Path: "/api/proxy/intercept/rules", Body: true},
		{Name: "capx_ws_conns", Description: "活动 WebSocket 连接", Method: "GET", Path: "/api/proxy/ws/conns"},
		{Name: "capx_ws_replay", Description: "向活动 WS 注入一帧", Method: "POST", Path: "/api/proxy/ws/replay", Body: true, Active: true},
		{Name: "capx_ca", Description: "下载 CA PEM 文本", Method: "GET", Path: "/api/proxy/ca"},
		{Name: "capx_ca_pem", Description: "下载 CA（/capx-ca.pem 别名）", Method: "GET", Path: "/capx-ca.pem"},
		{Name: "capx_stream", Description: "SSE 事件短读：读 /api/stream 前若干条后断开（stdio 不适合作长连接推流）", Method: "GET", Path: "/api/stream", Query: []string{"max"}},
		{Name: "capx_setup_status", Description: "本机 CA/代理/HTTP3 状态", Method: "GET", Path: "/api/setup"},
		{Name: "capx_ca_install", Description: "安装 capx 根证书", Method: "POST", Path: "/api/setup/ca/install", Active: true},
		{Name: "capx_ca_uninstall", Description: "卸载 capx 根证书", Method: "POST", Path: "/api/setup/ca/uninstall", Active: true},
		{Name: "capx_sysproxy_on", Description: "打开系统代理", Method: "POST", Path: "/api/setup/sysproxy/on", Active: true},
		{Name: "capx_sysproxy_off", Description: "还原系统代理", Method: "POST", Path: "/api/setup/sysproxy/off", Active: true},
		{Name: "capx_http3_off", Description: "写策略关闭浏览器 HTTP/3", Method: "POST", Path: "/api/setup/http3/off", Active: true},
		{Name: "capx_launch_browser", Description: "打开独立抓包浏览器", Method: "POST", Path: "/api/setup/browser", Body: true},
		{Name: "capx_prepare", Description: "一键准备（默认不开系统代理）", Method: "POST", Path: "/api/setup/prepare", Body: true},
		{Name: "capx_restart_browsers", Description: "重启本机 Chrome/Edge", Method: "POST", Path: "/api/setup/browsers/restart", Active: true},
		{Name: "capx_get_scope", Description: "读取 Target scope", Method: "GET", Path: "/api/scope"},
		{Name: "capx_set_scope", Description: "设置 Target scope", Method: "POST", Path: "/api/scope", Body: true},
		{Name: "capx_sitemap", Description: "站点地图", Method: "GET", Path: "/api/sitemap"},
		{Name: "capx_repeater_send", Description: "Repeater 重放原文", Method: "POST", Path: "/api/repeater/send", Body: true},
		{Name: "capx_intruder_run", Description: "Intruder 批量", Method: "POST", Path: "/api/intruder/run", Body: true, Active: true},
		{Name: "capx_turbo_run", Description: "Turbo 并发重放", Method: "POST", Path: "/api/turbo/run", Body: true, Active: true},
		{Name: "capx_intruder_export", Description: "导出 Intruder CSV", Method: "POST", Path: "/api/intruder/export", Body: true, Active: true},
		{Name: "capx_session_get", Description: "会话宏/变量", Method: "GET", Path: "/api/session"},
		{Name: "capx_session_set", Description: "设置会话宏/变量", Method: "POST", Path: "/api/session", Body: true},
		{Name: "capx_session_run", Description: "跑 HTTP 会话宏", Method: "POST", Path: "/api/session/run", Body: true, Active: true},
		{Name: "capx_session_ws_run", Description: "跑 WS 会话宏", Method: "POST", Path: "/api/session/ws/run", Body: true, Active: true},

		{Name: "capx_mem_processes", Description: "进程列表", Method: "GET", Path: "/api/mem/processes"},
		{Name: "capx_mem_open", Description: "附加进程", Method: "POST", Path: "/api/mem/open", Body: true, Active: true},
		{Name: "capx_mem_first", Description: "首次扫描", Method: "POST", Path: "/api/mem/{sid}/first", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_snapshot", Description: "快照", Method: "POST", Path: "/api/mem/{sid}/snapshot", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_next", Description: "下一轮扫描", Method: "POST", Path: "/api/mem/{sid}/next", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_string", Description: "字符串扫描", Method: "POST", Path: "/api/mem/{sid}/string", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_round", Description: "扫描轮次", Method: "POST", Path: "/api/mem/{sid}/round", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_opts", Description: "扫描选项", Method: "POST", Path: "/api/mem/{sid}/opts", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_aob", Description: "AOB 扫描", Method: "POST", Path: "/api/mem/{sid}/aob", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_results", Description: "扫描结果", Method: "GET", Path: "/api/mem/{sid}/results", PathParams: []string{"sid"}, Query: []string{"limit", "offset"}},
		{Name: "capx_mem_ptrscan", Description: "指针扫描", Method: "POST", Path: "/api/mem/{sid}/ptrscan", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_ptrpaths", Description: "指针路径", Method: "GET", Path: "/api/mem/{sid}/ptrpaths", PathParams: []string{"sid"}},
		{Name: "capx_mem_ptrfilter", Description: "指针过滤", Method: "POST", Path: "/api/mem/{sid}/ptrfilter", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_ptrmap", Description: "导出指针图", Method: "GET", Path: "/api/mem/{sid}/ptrmap", PathParams: []string{"sid"}},
		{Name: "capx_mem_ptrmap_check", Description: "校验指针图", Method: "POST", Path: "/api/mem/{sid}/ptrmap/check", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_write", Description: "写内存", Method: "POST", Path: "/api/mem/{sid}/write", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_patch", Description: "代码补丁", Method: "POST", Path: "/api/mem/{sid}/patch", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_alloc", Description: "目标内分配", Method: "POST", Path: "/api/mem/{sid}/alloc", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_assemble", Description: "汇编", Method: "POST", Path: "/api/mem/{sid}/assemble", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_freeze", Description: "冻结地址", Method: "POST", Path: "/api/mem/{sid}/freeze", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_unfreeze", Description: "解冻", Method: "POST", Path: "/api/mem/{sid}/unfreeze", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_freezes", Description: "冻结列表", Method: "GET", Path: "/api/mem/{sid}/freezes", PathParams: []string{"sid"}},
		{Name: "capx_mem_close", Description: "关闭内存会话", Method: "POST", Path: "/api/mem/{sid}/close", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_addrlist", Description: "地址表", Method: "GET", Path: "/api/mem/addrlist"},
		{Name: "capx_mem_addr_add", Description: "加入地址表", Method: "POST", Path: "/api/mem/addrlist", Body: true, Active: true},
		{Name: "capx_mem_addr_del", Description: "删除地址表项", Method: "DELETE", Path: "/api/mem/addrlist/{id}", PathParams: []string{"id"}, Active: true},
		{Name: "capx_mem_addr_freeze", Description: "冻结地址表项", Method: "POST", Path: "/api/mem/addrlist/{id}/freeze", PathParams: []string{"id"}, Active: true},
		{Name: "capx_mem_addr_unfreeze", Description: "解冻地址表项", Method: "POST", Path: "/api/mem/addrlist/{id}/unfreeze", PathParams: []string{"id"}, Active: true},
		{Name: "capx_mem_modules", Description: "模块列表", Method: "GET", Path: "/api/mem/{sid}/modules", PathParams: []string{"sid"}},
		{Name: "capx_mem_resolve", Description: "解析地址表达式", Method: "POST", Path: "/api/mem/{sid}/resolve", PathParams: []string{"sid"}, Body: true},
		{Name: "capx_mem_regions", Description: "内存区", Method: "GET", Path: "/api/mem/{sid}/regions", PathParams: []string{"sid"}},
		{Name: "capx_mem_view", Description: "读内存视图", Method: "GET", Path: "/api/mem/{sid}/view", PathParams: []string{"sid"}, Query: []string{"addr", "len"}},
		{Name: "capx_mem_disasm", Description: "反汇编", Method: "GET", Path: "/api/mem/{sid}/disasm", PathParams: []string{"sid"}, Query: []string{"addr", "len"}},
		{Name: "capx_mem_savefirst", Description: "保存首次", Method: "POST", Path: "/api/mem/{sid}/savefirst", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_allfirst", Description: "全部首次", Method: "POST", Path: "/api/mem/{sid}/allfirst", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_groupscan", Description: "分组扫描", Method: "POST", Path: "/api/mem/{sid}/groupscan", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_binscan", Description: "二进制扫描", Method: "POST", Path: "/api/mem/{sid}/binscan", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_undo", Description: "撤销扫描", Method: "POST", Path: "/api/mem/{sid}/undo", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_history", Description: "扫描历史", Method: "GET", Path: "/api/mem/{sid}/history", PathParams: []string{"sid"}},
		{Name: "capx_mem_dissect", Description: "结构剖析", Method: "POST", Path: "/api/mem/{sid}/dissect", PathParams: []string{"sid"}, Body: true},
		{Name: "capx_mem_table_export", Description: "导出地址表", Method: "GET", Path: "/api/mem/table/export"},
		{Name: "capx_mem_table_import", Description: "导入地址表", Method: "POST", Path: "/api/mem/table/import", Body: true, Active: true},
		{Name: "capx_mem_watch", Description: "硬件断点监视", Method: "POST", Path: "/api/mem/{sid}/watch", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_watch_status", Description: "监视状态", Method: "GET", Path: "/api/mem/{sid}/watch", PathParams: []string{"sid"}},
		{Name: "capx_mem_unwatch", Description: "停止监视", Method: "POST", Path: "/api/mem/{sid}/unwatch", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_debug_disasm", Description: "调试反汇编", Method: "GET", Path: "/api/mem/{sid}/debug/disasm", PathParams: []string{"sid"}, Query: []string{"addr"}},
		{Name: "capx_mem_debug_stack", Description: "调试栈", Method: "GET", Path: "/api/mem/{sid}/debug/stack", PathParams: []string{"sid"}},
		{Name: "capx_mem_ptrmap_save", Description: "保存指针图", Method: "POST", Path: "/api/mem/{sid}/ptrmap/save", PathParams: []string{"sid"}, Body: true, Active: true},
		{Name: "capx_mem_reattach", Description: "重新附加", Method: "POST", Path: "/api/mem/{sid}/reattach", PathParams: []string{"sid"}, Active: true},
		{Name: "capx_mem_link_http", Description: "内存命中关联 HTTP", Method: "GET", Path: "/api/mem/{sid}/link/http", PathParams: []string{"sid"}},

		{Name: "capx_hook_status", Description: "Frida/hook 后端状态", Method: "GET", Path: "/api/hook/status"},
		{Name: "capx_hook_procs", Description: "可 Hook 进程", Method: "GET", Path: "/api/hook/procs"},
		{Name: "capx_hook_sessions", Description: "Hook 会话", Method: "GET", Path: "/api/hook/sessions"},
		{Name: "capx_hook_attach", Description: "Frida attach", Method: "POST", Path: "/api/hook/attach", Body: true, Active: true},
		{Name: "capx_hook_detach", Description: "Frida detach", Method: "POST", Path: "/api/hook/detach", Body: true, Active: true},
		{Name: "capx_hook_events", Description: "Hook 事件", Method: "GET", Path: "/api/hook/events", Query: []string{"limit"}},
		{Name: "capx_hook_native_attach", Description: "原生 DLL 注入 hook", Method: "POST", Path: "/api/hook/native/attach", Body: true, Active: true},
		{Name: "capx_hook_native_status", Description: "原生 hook 状态", Method: "GET", Path: "/api/hook/native/status"},
		{Name: "capx_hook_agents", Description: "Frida agent 列表", Method: "GET", Path: "/api/hook/agents"},
		{Name: "capx_hook_agent_upload", Description: "上传 Frida agent", Method: "POST", Path: "/api/hook/agents", Body: true, Active: true},
		{Name: "capx_hook_agent_delete", Description: "删除 Frida agent", Method: "DELETE", Path: "/api/hook/agents/{name}", PathParams: []string{"name"}, Active: true},

		{Name: "capx_keylog", Description: "TLS keylog 状态", Method: "GET", Path: "/api/keylog"},
		{Name: "capx_keylog_add", Description: "追加 keylog 行", Method: "POST", Path: "/api/keylog", Body: true},
		{Name: "capx_keylog_export", Description: "导出 SSLKEYLOG", Method: "GET", Path: "/api/keylog/export"},
		{Name: "capx_decode_protobuf", Description: "解码 protobuf", Method: "POST", Path: "/api/decode/protobuf", Body: true},
		{Name: "capx_decode_grpc", Description: "解码 gRPC 帧", Method: "POST", Path: "/api/decode/grpc", Body: true},
		{Name: "capx_decode_packet", Description: "解码原始包", Method: "POST", Path: "/api/decode/packet", Body: true},
		{Name: "capx_decode_quic", Description: "解密 QUIC Initial", Method: "POST", Path: "/api/decode/quic", Body: true},
		{Name: "capx_crypto_codec", Description: "编解码", Method: "POST", Path: "/api/crypto/codec", Body: true},
		{Name: "capx_crypto_digest", Description: "摘要", Method: "POST", Path: "/api/crypto/digest", Body: true},
		{Name: "capx_scan_passive", Description: "被动问题检测", Method: "GET", Path: "/api/scan/passive"},
		{Name: "capx_scan_passive_tx", Description: "单条被动检测", Method: "GET", Path: "/api/scan/passive/{id}", PathParams: []string{"id"}},
		{Name: "capx_hae", Description: "HaE 状态", Method: "GET", Path: "/api/hae"},
		{Name: "capx_hae_rules", Description: "HaE 规则", Method: "GET", Path: "/api/hae/rules"},
		{Name: "capx_hae_rules_upload", Description: "上传 HaE Rules.yml", Method: "POST", Path: "/api/hae/rules", Body: true},
		{Name: "capx_hae_scan", Description: "HaE 扫描历史", Method: "GET", Path: "/api/hae/scan"},
		{Name: "capx_hae_tx", Description: "HaE 单条", Method: "GET", Path: "/api/hae/tx/{id}", PathParams: []string{"id"}},
		{Name: "capx_oob_start", Description: "启动 OOB 捕获", Method: "POST", Path: "/api/oob/start", Body: true, Active: true},
		{Name: "capx_oob_stop", Description: "停止 OOB", Method: "POST", Path: "/api/oob/stop", Active: true},
		{Name: "capx_oob_status", Description: "OOB 状态", Method: "GET", Path: "/api/oob/status"},
		{Name: "capx_oob_hits", Description: "OOB 命中", Method: "GET", Path: "/api/oob/hits"},
		{Name: "capx_oob_payload", Description: "生成 OOB payload", Method: "POST", Path: "/api/oob/payload", Body: true},
		{Name: "capx_wxapkg_scan", Description: "扫描微信小程序缓存；root 留空自动检测，dir 为旧参数别名", Method: "GET", Path: "/api/wxapkg/scan", Query: []string{"root", "dir"}},
		{Name: "capx_wxapkg_rules", Description: "wxapkg 规则", Method: "GET", Path: "/api/wxapkg/rules"},
		{Name: "capx_wxapkg_unpack", Description: "解包 wxapkg", Method: "POST", Path: "/api/wxapkg/unpack", Body: true, Active: true},
		{Name: "capx_wxapkg_read", Description: "读取解包文件；dir 为解包目录，name 为目录内的相对文件名", Method: "GET", Path: "/api/wxapkg/read", Query: []string{"dir", "name"}},
		{Name: "capx_collect", Description: "CaA 风格提取", Method: "GET", Path: "/api/collect"},
		{Name: "capx_collect_wordlist", Description: "导出 fuzz 字典", Method: "GET", Path: "/api/collect/wordlist", Query: []string{"type"}},
		{Name: "capx_project_export", Description: "导出项目", Method: "GET", Path: "/api/project/export"},
		{Name: "capx_project_import", Description: "导入项目", Method: "POST", Path: "/api/project/import", Body: true, Active: true},
		{Name: "capx_spoof_status", Description: "ARP 欺骗状态", Method: "GET", Path: "/api/spoof/arp"},
		{Name: "capx_spoof_start", Description: "启动 ARP 欺骗", Method: "POST", Path: "/api/spoof/arp/start", Body: true, Active: true},
		{Name: "capx_spoof_stop", Description: "停止 ARP 欺骗", Method: "POST", Path: "/api/spoof/arp/stop", Active: true},
		{Name: "capx_rules", Description: "HTTP Match&Replace", Method: "GET", Path: "/api/rules"},
		{Name: "capx_rules_add", Description: "添加 HTTP 规则", Method: "POST", Path: "/api/rules", Body: true},
		{Name: "capx_rules_delete", Description: "删除 HTTP 规则", Method: "DELETE", Path: "/api/rules/{id}", PathParams: []string{"id"}},
		{Name: "capx_wsrules", Description: "WS Match&Replace", Method: "GET", Path: "/api/wsrules"},
		{Name: "capx_wsrules_add", Description: "添加 WS 规则", Method: "POST", Path: "/api/wsrules", Body: true},
		{Name: "capx_wsrules_delete", Description: "删除 WS 规则", Method: "DELETE", Path: "/api/wsrules/{id}", PathParams: []string{"id"}},
		{Name: "capx_inline_status", Description: "内联改包后端", Method: "GET", Path: "/api/inline/status"},
		{Name: "capx_inline_start", Description: "启动 WinDivert/NFQUEUE", Method: "POST", Path: "/api/inline/start", Body: true, Active: true},
		{Name: "capx_inline_stop", Description: "停止内联改包", Method: "POST", Path: "/api/inline/stop", Active: true},
		{Name: "capx_inline_send", Description: "注入原始包", Method: "POST", Path: "/api/inline/send", Body: true, Active: true},
		{Name: "capx_inline_rules", Description: "内联规则", Method: "GET", Path: "/api/inline/rules"},
		{Name: "capx_inline_rules_add", Description: "添加内联规则", Method: "POST", Path: "/api/inline/rules", Body: true, Active: true},
		{Name: "capx_inline_rules_delete", Description: "删除内联规则", Method: "DELETE", Path: "/api/inline/rules/{id}", PathParams: []string{"id"}, Active: true},

		{Name: "capx_wxhook_status", Description: "小程序 hook 状态", Method: "GET", Path: "/api/wxhook/status"},
		{Name: "capx_wxhook_procs", Description: "微信相关进程", Method: "GET", Path: "/api/wxhook/procs"},
		{Name: "capx_wxhook_enable", Description: "强制 F12", Method: "POST", Path: "/api/wxhook/enable", Body: true, Active: true},
		{Name: "capx_wxhook_disable", Description: "关闭 F12 hook", Method: "POST", Path: "/api/wxhook/disable", Active: true},
		{Name: "capx_wxhook_capture_start", Description: "小程序抓流量", Method: "POST", Path: "/api/wxhook/capture/start", Body: true, Active: true},
		{Name: "capx_wxhook_capture_stop", Description: "停止小程序抓流量", Method: "POST", Path: "/api/wxhook/capture/stop", Active: true},
		{Name: "capx_wxhook_cdp_status", Description: "小程序 CDP", Method: "GET", Path: "/api/wxhook/cdp/status"},
		{Name: "capx_wxhook_cdp_start", Description: "连 CDP", Method: "POST", Path: "/api/wxhook/cdp/start", Body: true, Active: true},
		{Name: "capx_wxhook_cdp_stop", Description: "停 CDP", Method: "POST", Path: "/api/wxhook/cdp/stop", Active: true},
		{Name: "capx_wxhook_cdp_eval", Description: "CDP eval", Method: "POST", Path: "/api/wxhook/cdp/eval", Body: true, Active: true},
		{Name: "capx_wxhook_cdp_call", Description: "CDP call", Method: "POST", Path: "/api/wxhook/cdp/call", Body: true, Active: true},
		{Name: "capx_wxhook_net_start", Description: "开启 CDP 网络抓包(Network 域)", Method: "POST", Path: "/api/wxhook/net/start", Active: true},
		{Name: "capx_wxhook_net_stop", Description: "关闭 CDP 网络抓包", Method: "POST", Path: "/api/wxhook/net/stop", Active: true},
		{Name: "capx_wxhook_net_status", Description: "CDP 网络抓包状态", Method: "GET", Path: "/api/wxhook/net/status"},
		{Name: "capx_wxhook_net_events", Description: "获取 CDP 网络事件(请求/响应/响应体)", Method: "GET", Path: "/api/wxhook/net/events", Query: []string{"kind", "limit", "bodies"}, MaxLimit: 200},
		{Name: "capx_wxhook_net_clear", Description: "清空 CDP 网络事件", Method: "POST", Path: "/api/wxhook/net/clear", Active: true},
		{Name: "capx_wxhook_gate_status", Description: "加密门禁扫描状态(离线定位 LaunchApplet 拒绝分支)", Method: "GET", Path: "/api/wxhook/gate/status"},
		{Name: "capx_wxhook_gate_scan", Description: "扫描 runtime 的加密门禁分支", Method: "GET", Path: "/api/wxhook/gate/scan", Query: []string{"runtime_dir"}},
		{Name: "capx_wxhook_gate_enable", Description: "注入加密门禁 bypass；body 可给 pid（自研宿主实例 pid），省略则取主 WMPF 宿主", Method: "POST", Path: "/api/wxhook/gate/enable", Body: true, Active: true},
		{Name: "capx_wxhook_gate_disable", Description: "撤销加密门禁 bypass", Method: "POST", Path: "/api/wxhook/gate/disable", Active: true},
		{Name: "capx_wxhook_ilink_enable", Description: "在自研 WMPF 宿主内建 iLink 服务实例并 emit 小程序启动（三段按消息泵推进；body 给 app_id，pid 省略取本 daemon 启动的实例）", Method: "POST", Path: "/api/wxhook/ilink/enable", Body: true, Active: true},
		{Name: "capx_wxhook_ilink_status", Description: "iLink 建链阶段状态（idle/ensure/patch/emit/emitted 与失败原因）", Method: "GET", Path: "/api/wxhook/ilink/status"},
		{Name: "capx_wxauto_snapshot", Description: "小程序页面快照", Method: "GET", Path: "/api/wxhook/auto/snapshot", Query: []string{"screenshot"}},
		{Name: "capx_wxauto_screenshot", Description: "小程序截图", Method: "GET", Path: "/api/wxhook/auto/screenshot"},
		{Name: "capx_wxauto_click", Description: "小程序点击", Method: "POST", Path: "/api/wxhook/auto/click", Body: true, Active: true},
		{Name: "capx_wxauto_input", Description: "小程序输入", Method: "POST", Path: "/api/wxhook/auto/input", Body: true, Active: true},
		{Name: "capx_wxauto_scroll", Description: "小程序滚动", Method: "POST", Path: "/api/wxhook/auto/scroll", Body: true, Active: true},
		{Name: "capx_wxauto_back", Description: "小程序返回", Method: "POST", Path: "/api/wxhook/auto/back", Active: true},
		{Name: "capx_wxauto_start", Description: "自动遍历小程序", Method: "POST", Path: "/api/wxhook/auto/start", Body: true, Active: true},
		{Name: "capx_wxauto_stop", Description: "停止自动遍历", Method: "POST", Path: "/api/wxhook/auto/stop", Active: true},
		{Name: "capx_wxauto_status", Description: "自动遍历状态", Method: "GET", Path: "/api/wxhook/auto/status"},
		{Name: "capx_wxdesk_environment", Description: "读取自研 WMPF 小程序宿主状态（不用微信客户端、不用 Windows 沙箱）", Method: "GET", Path: "/api/wxdesk/environment"},
		{Name: "capx_wxdesk_windows", Description: "列出自研宿主实例；每项对应一个 WeChatAppEx 宿主进程树，connected 表示小程序已回连 CDP", Method: "GET", Path: "/api/wxdesk/windows"},
		{Name: "capx_wxdesk_keys", Description: "列出自研宿主支持的按键名", Method: "GET", Path: "/api/wxdesk/keys"},
		{Name: "capx_wxdesk_screenshot", Description: "通过 CDP 读取小程序画面（PNG），像素坐标；window_id 从 windows 工具取得", Method: "GET", Path: "/api/wxdesk/screenshot", Query: []string{"window_id"}},
		{Name: "capx_wxdesk_launch", Description: "启动一个自研零补丁 WMPF 宿主实例；body 可给 window_id、root_dir（指定加载目录）、display_mode（embedded=内置页面内 / external=外部独立窗口）、product_id、可选 app_id/entry_path/use_envelope；不启动微信客户端", Method: "POST", Path: "/api/wxdesk/launch", Body: true, Active: true},
		{Name: "capx_wxdesk_open", Description: "在自研零补丁 WMPF broker 上一键打开指定小程序（自动启动 broker、注入已扫码的 login_buffer、挂载 25819 F12/CDP 桥接并 LaunchApplet）；body 必含 app_id，可选 window_id、root_dir（指定加载位置）、display_mode（embedded/external）、entry_path、product_id、use_envelope", Method: "POST", Path: "/api/wxdesk/open", Body: true, Active: true},
		{Name: "capx_wxdesk_config_get", Description: "读取自研宿主当前小程序加载目录（root_dir）、显示模式（display_mode: embedded/external）及可选预设路径", Method: "GET", Path: "/api/wxdesk/config"},
		{Name: "capx_wxdesk_config_set", Description: "设置并持久化自研宿主的小程序加载位置（root_dir）或默认显示模式（display_mode: embedded/external，可选 window_id 限定当前生效窗口）", Method: "POST", Path: "/api/wxdesk/config", Body: true, Active: true},
		{Name: "capx_wxdesk_display_mode", Description: "切换并保存小程序测试显示方式：embedded（在 Capx 页面内显示，原生窗口离屏）或 external（弹出独立原生窗口）；body 传 display_mode 和可选 window_id，不指定时应用到全部宿主实例", Method: "POST", Path: "/api/wxdesk/display-mode", Body: true, Active: true},
		{Name: "capx_wxdesk_local_scan", Description: "扫描本地目录或单个 .wxapkg 文件，发现本地小程序包（app_id、名称、版本、大小、是否加密）；dir 留空默认扫当前加载位置", Method: "GET", Path: "/api/wxdesk/local/scan", Query: []string{"dir"}},
		{Name: "capx_wxdesk_local_files", Description: "解密并列出本地 .wxapkg 内部所有文件与页面路由列表；body 传 path 和可选 app_id", Method: "POST", Path: "/api/wxdesk/local/files", Body: true},
		{Name: "capx_wxdesk_local_read", Description: "读取本地 .wxapkg 内部指定源码文件明文；body 传 path、file 和可选 app_id", Method: "POST", Path: "/api/wxdesk/local/read", Body: true},
		{Name: "capx_wxdesk_stop", Description: "停止一个自研宿主实例，body 使用 window_id", Method: "POST", Path: "/api/wxdesk/stop", Body: true, Active: true},
		{Name: "capx_wxdesk_show", Description: "外部模式下置前显示原生小程序独立窗口；内置模式下刷新所选小程序画面与尺寸，body 使用 window_id", Method: "POST", Path: "/api/wxdesk/show", Body: true, Active: true},
		{Name: "capx_wxdesk_tap", Description: "点击截图坐标，body 必须含 window_id、x、y、width、height，尺寸应取自当前截图", Method: "POST", Path: "/api/wxdesk/tap", Body: true, Active: true},
		{Name: "capx_wxdesk_input", Description: "向小程序焦点输入文本，body 使用 window_id、value；先确认焦点位于目标输入框", Method: "POST", Path: "/api/wxdesk/input", Body: true, Active: true},
		{Name: "capx_wxdesk_key", Description: "所选小程序按键：ESC/ENTER/TAB/BACKSPACE/UP/DOWN/LEFT/RIGHT/CTRL_A/CTRL_F，body 使用 window_id、key", Method: "POST", Path: "/api/wxdesk/key", Body: true, Active: true},
		{Name: "capx_wxdesk_scroll", Description: "所选小程序滚动，body 使用 window_id、delta（向下负数，例如 -360）", Method: "POST", Path: "/api/wxdesk/scroll", Body: true, Active: true},
		{Name: "capx_mp_shells", Description: "列出可用于承载公众号的 Chromium 壳（Edge/WebView2/Chrome）与建议 UA", Method: "GET", Path: "/api/mp/shells"},
		{Name: "capx_mp_open", Description: "启动一个公众号壳（独立 profile + 移动端 UA，不需要微信客户端）；body 可给 id、url、visible", Method: "POST", Path: "/api/mp/open", Body: true, Active: true},
		{Name: "capx_mp_instances", Description: "列出公众号壳实例", Method: "GET", Path: "/api/mp/instances"},
		{Name: "capx_mp_status", Description: "读取单个公众号壳状态", Method: "GET", Path: "/api/mp/status", Query: []string{"id"}},
		{Name: "capx_mp_stop", Description: "关闭一个公众号壳及其子进程", Method: "POST", Path: "/api/mp/stop", Body: true, Active: true},
		{Name: "capx_mp_stop_all", Description: "关闭所有公众号壳", Method: "POST", Path: "/api/mp/stop-all", Active: true},
		{Name: "capx_ilink_status", Description: "列出 ilink 登录凭据（cloud session 永不过期），可脱离微信客户端复用；root 可选", Method: "GET", Path: "/api/ilink/status", Query: []string{"root"}},
		{Name: "capx_ilink_probe", Description: "在 daemon 进程内加载 ilink_wrapper.dll 并报告 context/vtable，证明该库无需微信即可用；同时说明仍未验证的环节", Method: "GET", Path: "/api/ilink/probe", Query: []string{"runtime_dir"}},
		{Name: "capx_ilink_wrapper", Description: "定位 ilink_wrapper.dll 的实际路径", Method: "GET", Path: "/api/ilink/wrapper", Query: []string{"runtime_dir"}},
		{Name: "capx_ilink_start_config", Description: "生成 ilink Init 的 IlinkStartConfig 二进制（hex + 字段表），可直接喂给 Init", Method: "GET", Path: "/api/ilink/start-config", Query: []string{"app_dir"}},
		{Name: "capx_ilink_reuse", Description: "在 daemon 进程内用存档 cloud session 驱动 ilink2.dll：Init→CloudSession::Config→LockToUseCustomAuth→DeviceSession→AuthManager→UserInfo，逐步报告到哪一步为止", Method: "POST", Path: "/api/ilink/reuse", Body: true, Active: true},
		{Name: "capx_ilink_auth_info", Description: "解码 AuthManagerNoPB::UserInfo 返回的 protobuf（默认读本机实测的 0801 登出态）", Method: "GET", Path: "/api/ilink/auth-info", Query: []string{"hex"}},
		{Name: "capx_wxhost_environment", Description: "独立小程序宿主就绪状态：发现到的 WMPF 运行时、是否自洽、是否已在腾讯安装目录外、能否启动；不需要微信客户端", Method: "GET", Path: "/api/wxhost/environment"},
		{Name: "capx_wxhost_runtimes", Description: "列出本机所有 WMPF 运行时布局（大小、版本、是否自洽、FlueMain 入口）", Method: "GET", Path: "/api/wxhost/runtimes"},
		{Name: "capx_wxhost_markers", Description: "检查 flue.dll 的校准标记是否仍在该构建中；runtime_dir 留空用默认运行时", Method: "GET", Path: "/api/wxhost/markers", Query: []string{"runtime_dir"}},
		{Name: "capx_wxhost_shim", Description: "静态分析宿主 shim（wmpf_host_export_x64.dll）：列出 LaunchProcessAndApplet/LaunchAppletStandalone/IAppletManagerV3 等入口的 RVA 与所属函数区间，并从 LaunchAppletStandalone 反汇编解出它的前置校验（remote 字段偏移 + 第四个参数是否按可移动 remote 消费），判断能否不靠 mojo 父端自建 browser", Method: "GET", Path: "/api/wxhost/shim", Query: []string{"runtime_dir"}},
		{Name: "capx_wxhost_shim_probe", Description: "在本进程加载宿主 shim 并读取 GetBrowsingService 对象：vtable 槽位、+0x18 上的 applet host 指针；只读，不调用任何 init 槽", Method: "GET", Path: "/api/wxhost/shim-probe", Query: []string{"runtime_dir"}},
		{Name: "capx_wxhost_shim_run", Description: "在一次性子进程里调用宿主 shim 的入口（mode=dump/status/init-browsing/init-applet/init-core/slot-run/launch-standalone/launch-applet/manager-launch/broker-launch/parent-read）：其中 broker-launch 走零补丁官方顺序（GetBrowsingService 等 task_thread 初始化 broker mojo → slot 5 挂 16 槽 s_handler 并 InitilizeBrowsingCore → 可选 product_id=1002 + login_uin 走 slot 9 bservice_on_login_finish 跳过 LoginGate 与 force-encrypt → 5 参 IAppletManagerV3::LaunchApplet 并采集全部 s_handler/JSAPI 回调）；binary 留空自动找 daemon 同目录的 capx-wxshim.exe", Method: "GET", Path: "/api/wxhost/shim-run", Query: []string{"runtime_dir", "mode", "binary", "config", "arg3", "arg4", "this", "app_id", "slots", "product_id", "login_uin", "login_user", "remote", "then_launch", "timeout_ms"}},
		{Name: "capx_wxhost_launch", Description: "启动一个不依赖微信客户端的 WMPF 宿主实例；body 可给 instance_index、root_dir、wait_ms（等待到 browser_init 再返回）、no_mojo（对照组）、patch_unpin（先在 runtime 旁生成 runtime-stage 副本并改掉 BrowserProcessImpl::Unpin 的自毁判定，不补丁时宿主约 11 秒必退，补丁后实测 30 秒以上仍存活）、replay_invitation（十六进制帧，宿主写出引导帧后立即回灌，是让它完成 browser 初始化的唯一已观测手段）", Method: "POST", Path: "/api/wxhost/launch", Body: true, Active: true},
		{Name: "capx_wxhost_instances", Description: "列出 capx 启动的宿主实例及存活、子进程、verdict", Method: "GET", Path: "/api/wxhost/instances"},
		{Name: "capx_wxhost_status", Description: "读取单个宿主实例状态，id 为启动时给的实例名", Method: "GET", Path: "/api/wxhost/status", Query: []string{"id"}},
		{Name: "capx_wxhost_channel", Description: "读取宿主平台通道的全部收发帧与结论（silent / host-spoke-awaiting-reply / parent-spoke-host-silent / handshake-in-progress），用来确认宿主是真的开了口还是只是活了一段时间", Method: "GET", Path: "/api/wxhost/channel", Query: []string{"id"}},
		{Name: "capx_wxhost_channels", Description: "列出宿主这棵树里的命名管道，只保留两端分属不同进程的那些；宿主自己建的 CreateMessagePipe 对（两端都在宿主进程内）会被滤掉，因为它们看着像通道却送不到浏览器", Method: "GET", Path: "/api/wxhost/channels", Query: []string{"id"}},
		{Name: "capx_wxhost_frames", Description: "读取浏览器写回 embedder 的帧（问候、报告、launch 瞬间的五帧），从跨进程通道的 server 端取出并按声明长度切帧；这是父端消费浏览器 emit 的唯一入口", Method: "GET", Path: "/api/wxhost/frames", Query: []string{"id", "want", "timeout_ms"}},
		{Name: "capx_wxhost_send", Description: "把十六进制帧写进宿主平台通道；body 给 id 与 hex 或 frames 数组，用于回灌从官方父进程抓到的 invitation", Method: "POST", Path: "/api/wxhost/send", Body: true, Active: true},
		{Name: "capx_wxhost_stop", Description: "停止一个宿主实例及其子进程树", Method: "POST", Path: "/api/wxhost/stop", Body: true, Active: true},
		{Name: "capx_wxhost_stop_all", Description: "停止全部宿主实例", Method: "POST", Path: "/api/wxhost/stop-all", Active: true},
		{Name: "capx_wxhost_reap", Description: "清理已自行退出的实例记录", Method: "POST", Path: "/api/wxhost/reap", Active: true},
		{Name: "capx_wxhost_broker_start", Description: "启动常驻零补丁自研 WMPF broker 宿主（capx-wxshim -mode broker-serve）：不启动微信客户端、不补丁二进制，自动拉起 Browser/NetworkService/GPU/ILinkServiceHost 与预加载渲染进程；body 可给 id、product_id（1002/2888/3000）、login_uin、login_user、root_dir", Method: "POST", Path: "/api/wxhost/broker/start", Body: true, Active: true},
		{Name: "capx_wxhost_broker_status", Description: "查询常驻自研 broker 宿主状态、子进程数、browser/ilink PID 与近期 s_handler/JSAPI 事件；id 留空列全部", Method: "GET", Path: "/api/wxhost/broker/status", Query: []string{"id"}},
		{Name: "capx_wxhost_broker_launch_applet", Description: "向常驻 broker 发送 5 参 IAppletManagerV3::LaunchApplet 启动指定小程序；body 给 id（单实例可省）、app_id、可选 entry_path、config_b64 或 use_envelope=true（自动签发 f27）", Method: "POST", Path: "/api/wxhost/broker/launch-applet", Body: true, Active: true},
		{Name: "capx_wxhost_broker_login", Description: "在常驻 broker 上执行登录：mode=login_finish（传 uin/username 触发 bservice_on_login_finish）、third_app_login（login_buffer 留空自动用扫码态签发并调 IILinkAuthManager::ThirdAppLogin）或 get_user_info", Method: "POST", Path: "/api/wxhost/broker/login", Body: true, Active: true},
		{Name: "capx_wxhost_broker_stop", Description: "停止指定或全部常驻 broker 宿主并经 Job Object 清理全部 WeChatAppEx 子进程树", Method: "POST", Path: "/api/wxhost/broker/stop", Body: true, Active: true},
		{Name: "capx_wxhost_auth_status", Description: "查询自研宿主独立微信 PCSDK 扫码登录状态（不含敏感 token 原文）", Method: "GET", Path: "/api/wxhost/auth/status"},
		{Name: "capx_wxhost_auth_qr", Description: "生成自研宿主微信扫码登录二维码（返回 session_id 与 image_data_uri），无需启动 PC 微信客户端", Method: "POST", Path: "/api/wxhost/auth/qr", Active: true},
		{Name: "capx_wxhost_auth_poll", Description: "长轮询微信扫码状态；扫码确认后自动换取 login_buffer 并持久化，body 传 session_id", Method: "POST", Path: "/api/wxhost/auth/poll", Body: true, Active: true},
		{Name: "capx_wxhost_auth_logout", Description: "退出并清除本地保存的自研宿主微信扫码凭据", Method: "POST", Path: "/api/wxhost/auth/logout", Active: true},
		{Name: "capx_wxhost_auth_mint", Description: "用已扫码的 PCSDK 凭据签发指定小程序的 field-27 LaunchConfig 信封（config_b64），body 传 app_id 和可选 entry_path", Method: "POST", Path: "/api/wxhost/auth/mint", Body: true, Active: true},
		{Name: "capx_wxhost_processes", Description: "列出 WeChatAppEx 进程及其角色（主宿主/gpu/network/renderer）", Method: "GET", Path: "/api/wxhost/processes"},
		{Name: "capx_wxhost_ports", Description: "调试端口与运行时探测摘要，区分“桥没起”和“桥坏了”", Method: "GET", Path: "/api/wxhost/ports"},
		{Name: "capx_mobile_ios_setup", Description: "检查 go-ios、USB 设备、签名配置及 WDA 准备状态", Method: "GET", Path: "/api/mobile/ios/setup"},
		{Name: "capx_mobile_ios_prepare", Description: "异步准备 WDA：检查签名、自动签名/安装、准备开发镜像与隧道、启动 XCTest 和 USB 转发并连接；口令只接受本地 password_env 名称", Method: "POST", Path: "/api/mobile/ios/prepare", Body: true, Active: true},
		{Name: "capx_mobile_ios_prepare_status", Description: "读取 WDA 准备任务阶段与明确失败原因", Method: "GET", Path: "/api/mobile/ios/setup/status"},
		{Name: "capx_mobile_ios_prepare_stop", Description: "取消本实例的 WDA 准备任务，仅停止本实例启动的辅助进程", Method: "POST", Path: "/api/mobile/ios/prepare/stop"},
		{Name: "capx_mobile_ios_connect", Description: "连接已运行的 iOS WDA：body endpoint 为本机转发地址，可选 session_id；不安装 WDA", Method: "POST", Path: "/api/mobile/ios/connect", Body: true, Active: true},
		{Name: "capx_mobile_ios_disconnect", Description: "断开 Capx 的 WDA 连接，保留手机 App 和 XCTest", Method: "POST", Path: "/api/mobile/ios/disconnect", Body: true},
		{Name: "capx_mobile_home", Description: "手机返回桌面", Method: "POST", Path: "/api/mobile/home", Query: []string{"serial", "platform"}, Active: true},
		{Name: "capx_mobile_devices", Description: "列出手机设备；platform 为 android（默认）或 ios", Method: "GET", Path: "/api/mobile/devices", Query: []string{"platform"}},
		{Name: "capx_mobile_status", Description: "手机代理链路状态", Method: "GET", Path: "/api/mobile/status", Query: []string{"serial", "platform"}},
		{Name: "capx_mobile_snapshot", Description: "手机元素树及来源能力", Method: "GET", Path: "/api/mobile/snapshot", Query: []string{"serial", "platform"}},
		{Name: "capx_mobile_screenshot", Description: "手机截图（MCP 图片）", Method: "GET", Path: "/api/mobile/screenshot", Query: []string{"serial", "platform"}},
		{Name: "capx_mobile_foreground", Description: "手机当前前台 App", Method: "GET", Path: "/api/mobile/foreground", Query: []string{"serial", "platform"}},
		{Name: "capx_mobile_capture_start", Description: "配置手机代理抓包", Method: "POST", Path: "/api/mobile/capture/start", Query: []string{"serial", "platform"}, Body: true, Active: true},
		{Name: "capx_mobile_capture_stop", Description: "停止并恢复手机代理", Method: "POST", Path: "/api/mobile/capture/stop", Query: []string{"serial", "platform"}, Body: true},
		{Name: "capx_mobile_ca", Description: "推送 CA 并打开手机证书设置", Method: "POST", Path: "/api/mobile/ca", Query: []string{"serial", "platform"}, Active: true},
		{Name: "capx_mobile_tap", Description: "手机点击：body 使用 x/y 或 resource_id/text/content_desc；iOS x/y 使用 status.screen 的 points，须将截图像素按比例换算", Method: "POST", Path: "/api/mobile/tap", Query: []string{"serial", "platform"}, Body: true, Active: true},
		{Name: "capx_mobile_input", Description: "手机输入：body 使用 value；Android 为 ASCII，iOS 支持中文", Method: "POST", Path: "/api/mobile/input", Query: []string{"serial", "platform"}, Body: true, Active: true},
		{Name: "capx_mobile_swipe", Description: "手机滑动：body 使用 x1/y1/x2/y2/duration_ms；iOS 坐标使用 points", Method: "POST", Path: "/api/mobile/swipe", Query: []string{"serial", "platform"}, Body: true, Active: true},
		{Name: "capx_mobile_key", Description: "手机按键：body 使用 keycode", Method: "POST", Path: "/api/mobile/key", Query: []string{"serial", "platform"}, Body: true, Active: true},
		{Name: "capx_mobile_back", Description: "手机返回", Method: "POST", Path: "/api/mobile/back", Query: []string{"serial", "platform"}, Active: true},
		{Name: "capx_mobile_launch", Description: "启动手机 App：body 使用 package，Android 微信为 com.tencent.mm，iOS 为 com.tencent.xin", Method: "POST", Path: "/api/mobile/launch", Query: []string{"serial", "platform"}, Body: true, Active: true},

		{Name: "capx_policy", Description: "安全策略", Method: "GET", Path: "/api/policy"},
		{Name: "capx_policy_set", Description: "开关 allow_active", Method: "POST", Path: "/api/policy", Body: true, Active: true},
		{Name: "capx_audit", Description: "审计日志", Method: "GET", Path: "/api/audit"},
		{Name: "capx_correlate", Description: "跨层关联", Method: "GET", Path: "/api/correlate", Query: []string{"id", "kind"}},
		{Name: "capx_scripts", Description: "Lua 脚本列表", Method: "GET", Path: "/api/scripts"},
		{Name: "capx_scripts_add", Description: "加载 Lua 脚本", Method: "POST", Path: "/api/scripts", Body: true, Active: true},
		{Name: "capx_scripts_delete", Description: "删除 Lua 脚本", Method: "DELETE", Path: "/api/scripts/{id}", PathParams: []string{"id"}, Active: true},
		{Name: "capx_scripts_log", Description: "脚本日志", Method: "GET", Path: "/api/scripts/{id}/log", PathParams: []string{"id"}},
		{Name: "capx_dnslog_status", Description: "DNSLog 状态", Method: "GET", Path: "/api/dnslog/status"},
		{Name: "capx_dnslog_logs", Description: "分页读取 DNS 日志；page 默认1，page_size 默认20，可按 subdomain 筛选", Method: "GET", Path: "/api/dnslog/logs", Query: []string{"page", "page_size", "subdomain"}},
		{Name: "capx_dnslog_config", Description: "配置 DNSLog", Method: "POST", Path: "/api/dnslog/config", Body: true},
		{Name: "capx_dnslog_payloads", Description: "DNSLog payloads", Method: "GET", Path: "/api/dnslog/payloads"},
		{Name: "capx_dnslog_new_payload", Description: "新 DNSLog payload", Method: "POST", Path: "/api/dnslog/payloads", Body: true},
		{Name: "capx_dnslog_forget", Description: "删除 payload", Method: "DELETE", Path: "/api/dnslog/payloads/{subdomain}", PathParams: []string{"subdomain"}},
		{Name: "capx_dnslog_check", Description: "检查 DNSLog 命中", Method: "GET", Path: "/api/dnslog/check", Query: []string{"subdomain"}},
		{Name: "capx_dnslog_poll", Description: "轮询 DNSLog", Method: "POST", Path: "/api/dnslog/poll"},
		{Name: "capx_runtime_shutdown", Description: "核对健康与实例身份后条件关闭 captured；可指定 expected_instance_id / expected_generation，身份变化时拒绝停止", Method: "POST", Path: "/api/runtime/shutdown", Active: true, Body: true},
	}
}

func catalogTool(r mcpRoute) toolSpec {
	desc := r.Description + " → " + r.Method + " " + r.Path
	if r.Active {
		desc += "（需 CAPX_MCP_ACTIVE=1）"
	}
	return toolSpec{Name: r.Name, Description: desc, InputSchema: r.schema()}
}

func findRoute(name string) (mcpRoute, bool) {
	for _, r := range allRoutes() {
		if r.Name == name {
			return r, true
		}
	}
	return mcpRoute{}, false
}

func (s *Server) dispatchRoute(r mcpRoute, m map[string]any) (any, error) {
	if r.Active && !s.api.active {
		return nil, fmt.Errorf("%s requires CAPX_MCP_ACTIVE=1", r.Name)
	}
	if r.Name == "capx_runtime_shutdown" {
		return s.shutdownRuntime(m)
	}
	path := r.Path
	for _, p := range r.PathParams {
		v := strArg(m, p)
		if v == "" {
			v = strconv.Itoa(intArg(m, p, 0))
			if v == "0" && strArg(m, p) == "" {
				return nil, fmt.Errorf("missing path parameter %s", p)
			}
		}
		if strings.Contains(v, "/") || strings.Contains(v, "..") {
			return nil, fmt.Errorf("invalid path parameter %s", p)
		}
		path = strings.ReplaceAll(path, "{"+p+"}", url.PathEscape(v))
	}
	q := url.Values{}
	for _, k := range r.Query {
		if v := strArg(m, k); v != "" {
			q.Set(k, v)
		}
	}
	if r.Name == "capx_wxapkg_scan" {
		if q.Get("root") == "" && q.Get("dir") != "" {
			q.Set("root", q.Get("dir"))
		}
		q.Del("dir")
	}
	if r.Name == "capx_wxapkg_read" && (q.Get("dir") == "" || q.Get("name") == "") {
		return nil, fmt.Errorf("capx_wxapkg_read requires dir and name from the unpack result")
	}
	if r.MaxLimit > 0 {
		limit := intArg(m, "limit", 50)
		if limit > r.MaxLimit {
			limit = r.MaxLimit
		}
		if limit < 1 {
			limit = 50
		}
		q.Set("limit", strconv.Itoa(limit))
		if off := intArg(m, "offset", 0); off > 0 {
			q.Set("offset", strconv.Itoa(off))
		}
	}
	var body any
	if r.Body {
		if nested, ok := m["body"].(map[string]any); ok {
			body = nested
		} else {
			b := map[string]any{}
			skip := map[string]struct{}{}
			for _, p := range r.PathParams {
				skip[p] = struct{}{}
			}
			for _, q := range r.Query {
				skip[q] = struct{}{}
			}
			for k, v := range m {
				if _, ok := skip[k]; ok {
					continue
				}
				b[k] = v
			}
			delete(b, "body")
			body = b
		}
	}
	switch r.Name {
	case "capx_prepare":
		b, _ := body.(map[string]any)
		if b == nil {
			b = map[string]any{}
		}
		if _, ok := b["system_proxy"]; !ok {
			b["system_proxy"] = false
		}
		body = b
	case "capx_repeater_send":
		raw := strArg(m, "raw")
		if nested, ok := m["body"].(map[string]any); ok && raw == "" {
			raw = strArg(nested, "raw")
		}
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("raw request is required")
		}
		method := firstMethod(raw)
		if !s.api.active && !safeMethod(method) {
			return nil, fmt.Errorf("refusing %s replay; set CAPX_MCP_ACTIVE=1 for PUT/PATCH/DELETE", method)
		}
	}
	switch strings.ToUpper(r.Method) {
	case "GET":
		v, err := s.api.getJSON(path, q)
		if err == nil && r.Name == "capx_get_http" {
			v = clipHTTP(v)
		}
		return v, err
	case "POST":
		if body == nil {
			body = map[string]any{}
		}
		return s.api.postJSON(withQuery(path, q), body)
	case "DELETE":
		return s.api.deleteJSON(withQuery(path, q))
	default:
		return nil, fmt.Errorf("unsupported method %s", r.Method)
	}
}

func extraTools() []toolSpec {
	return []toolSpec{{
		Name:        "capx_api",
		Description: "通用 REST 转发：任意 GET/POST/DELETE /health 或 /api/*。高危写操作仍建议 CAPX_MCP_ACTIVE=1。path 例 /api/http",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"method", "path"},
			"properties": map[string]any{
				"method": map[string]any{"type": "string", "description": "GET POST DELETE"},
				"path":   map[string]any{"type": "string", "description": "以 /health 或 /api/ 开头"},
				"query":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"body":   map[string]any{"type": "object"},
			},
			"additionalProperties": false,
		},
	}}
}

func (s *Server) callGenericAPI(m map[string]any) (any, error) {
	method := strings.ToUpper(strArg(m, "method"))
	path := strArg(m, "path")
	parsedPath, err := url.ParseRequestURI(path)
	if err != nil || parsedPath.IsAbs() || parsedPath.Host != "" {
		return nil, fmt.Errorf("invalid API path")
	}
	routePath := parsedPath.Path
	if !strings.HasPrefix(routePath, "/api/") && routePath != "/health" && routePath != "/capx-ca.pem" {
		return nil, fmt.Errorf("path must be /health, /capx-ca.pem, or /api/...")
	}
	if strings.Contains(routePath, "..") {
		return nil, fmt.Errorf("invalid path")
	}
	q := url.Values{}
	if qm, ok := m["query"].(map[string]any); ok {
		for k, v := range qm {
			q.Set(k, fmt.Sprint(v))
		}
	}
	activeNeeded := method != "GET" && (strings.Contains(routePath, "/mem/") || strings.Contains(routePath, "/hook/") ||
		routePath == "/api/wxapkg/unpack" || routePath == "/api/proxy/lan/start" ||
		strings.Contains(routePath, "/inline") || strings.Contains(routePath, "/spoof") ||
		strings.Contains(routePath, "/wxhook") || strings.HasPrefix(routePath, "/api/wxdesk/") || strings.HasPrefix(routePath, "/api/wxhost/") || strings.HasPrefix(routePath, "/api/mp/") || strings.HasPrefix(routePath, "/api/mobile/") || routePath == "/api/runtime/shutdown" ||
		routePath == "/api/history" || strings.Contains(routePath, "/intruder") || strings.Contains(routePath, "/turbo"))
	if activeNeeded && !s.api.active {
		return nil, fmt.Errorf("this path requires CAPX_MCP_ACTIVE=1")
	}
	switch method {
	case "GET":
		return s.api.getJSON(path, q)
	case "POST":
		body := m["body"]
		if body == nil {
			body = map[string]any{}
		}
		return s.api.postJSON(withQuery(path, q), body)
	case "DELETE":
		return s.api.deleteJSON(withQuery(path, q))
	default:
		return nil, fmt.Errorf("method must be GET, POST, or DELETE")
	}
}

func withQuery(path string, query url.Values) string {
	if len(query) == 0 {
		return path
	}
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + query.Encode()
}
