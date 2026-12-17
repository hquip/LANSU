"use client";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  CircleHelp,
  ExternalLink,
  Loader2,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { auth } from "@/lib/auth";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaptureLinkage } from "@/components/capture-linkage";

type Field = { type?: string; description?: string; enum?: string[]; properties?: Record<string, Field> };
type Feature = {
  name: string;
  description: string;
  method: string;
  path: string;
  schema: Field & { required?: string[] };
  active: boolean;
};
type RuntimeInfo = {
  active_allowed: boolean;
  sniffer_backend: string;
  inline_backend: string;
  inline_available: boolean;
  inline_error?: string;
  hook_backend: string;
  hook_available: boolean;
  pcap_error?: string;
  interfaces?: unknown[];
  device_recovery?: { serial: string; port: number }[];
};
type NativeResult = {
  content?: { type: string; text?: string; data?: string; mimeType?: string }[];
  isError?: boolean;
};
const groups = [
  { id: "traffic", title: "流量与连接", note: "HTTP、WebSocket、网卡与原始包" },
  { id: "proxy", title: "代理与拦截", note: "监听、透明代理、证书与连接设置" },
  { id: "device", title: "设备与微信", note: "Android、iOS、微信窗口与小程序" },
  { id: "replay", title: "重放与测试", note: "请求重发、并发测试与会话" },
  { id: "analysis", title: "分析与编解码", note: "编码、解密、对比与跨层关联" },
  { id: "hook", title: "Hook 与内存", note: "进程、明文流与内存记录" },
  { id: "rules", title: "规则与脚本", note: "改包、Lua、DNSLog 与自动化" },
  { id: "settings", title: "环境与设置", note: "运行状态、日志、策略与恢复" },
];
function featureGroup(feature: Feature) {
  const key = feature.name;
  if (/wx|mobile|^capx_mp_|^capx_ilink_/.test(key)) return "device";
  if (/repeater|intruder|turbo|session|macro/.test(key)) return "replay";
  if (/mem|hook|process/.test(key)) return "hook";
  if (/decode|encode|crypto|decrypt|diff|compare|correlat|analy/.test(key)) return "analysis";
  if (/rule|script|dnslog|spoof|inline/.test(key)) return "rules";
  if (/proxy|transparent|intercept|cert|ca_|setup/.test(key)) return "proxy";
  if (/http|ws|capture|packet|flow|iface|pcap|export/.test(key)) return "traffic";
  return "settings";
}
async function captureRequest<T>(path: string, body?: unknown): Promise<T> {
  const token = auth.getToken();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers,
    credentials: "same-origin",
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const raw = await response.text();
  let data: { error?: string } | null = null;
  if (raw) {
    try {
      data = JSON.parse(raw);
    } catch {
      data = null;
    }
  }
  if (!response.ok) throw new Error(data?.error || raw.trim() || `请求未完成 (HTTP ${response.status})`);
  if (data === null) throw new Error("采集接口返回了无效 JSON");
  return data as T;
}
function Output({ value }: { value: unknown }) {
  const result = value as NativeResult | null;
  if (Array.isArray(result?.content))
    return (
      <div className="space-y-3">
        {result.content.map((part, index) => {
          if (part.type === "image" && part.data && /^image\/(png|jpeg|webp)$/.test(part.mimeType || ""))
            return (
              <img
                key={index}
                alt="采集设备截图"
                src={"data:" + part.mimeType + ";base64," + part.data}
                className="max-h-[640px] max-w-full rounded-lg border object-contain"
              />
            );
          if (part.type === "text") {
            let data: unknown = part.text;
            try {
              data = JSON.parse(part.text || "");
            } catch {}
            return <Output key={index} value={data} />;
          }
          return null;
        })}
      </div>
    );
  if (value == null) return <p className="text-sm text-muted-foreground">选择功能后执行，结果会显示在这里。</p>;
  if (typeof value === "object") {
    const items = Array.isArray(value)
      ? value
      : Object.values(value as Record<string, unknown>).find(
          (item) => Array.isArray(item) && item.length > 0 && typeof item[0] === "object",
        );
    if (
      Array.isArray(items) &&
      items.length > 0 &&
      items.every((item) => item && typeof item === "object" && !Array.isArray(item))
    ) {
      const rows = items as Record<string, unknown>[];
      const available = Array.from(
        new Set(
          rows
            .slice(0, 10)
            .flatMap((row) =>
              Object.keys(row).filter(
                (key) =>
                  ["string", "number", "boolean"].includes(typeof row[key]) && !/raw|body|data|payload/i.test(key),
              ),
            ),
        ),
      );
      const priority = ["id", "method", "url", "status", "mime", "resp_len", "ts", "name", "pid", "state", "host"];
      const keys = [
        ...priority.filter((key) => available.includes(key)),
        ...available.filter((key) => !priority.includes(key)),
      ].slice(0, 7);
      const labels: Record<string, string> = {
        id: "ID",
        method: "方法",
        url: "请求地址",
        status: "状态码",
        mime: "内容类型",
        resp_len: "响应字节",
        ts: "采集时间",
        name: "名称",
        pid: "PID",
        state: "状态",
        host: "目标",
      };
      if (keys.length)
        return (
          <div className="space-y-2">
            <div className="max-h-[580px] overflow-auto rounded-lg border">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-muted/50">
                    {keys.map((key) => (
                      <th className="p-2" key={key}>
                        {labels[key] || key}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.slice(0, 200).map((row, index) => (
                    <tr className="border-t" key={index}>
                      {keys.map((key) => (
                        <td className="max-w-sm break-all p-2 align-top" key={key}>
                          {String(row[key] ?? "").slice(0, 200)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <details>
              <summary className="cursor-pointer text-xs text-muted-foreground">查看完整结构</summary>
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all p-3 text-xs">
                {JSON.stringify(value, null, 2).slice(0, 200000)}
              </pre>
            </details>
          </div>
        );
    }
  }
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre className="max-h-[680px] overflow-auto whitespace-pre-wrap break-all rounded-xl bg-muted/50 p-4 font-mono text-xs leading-6">
      {text.slice(0, 200000)}
      {text.length > 200000 ? "\n…结果较大，请使用分页或导出。" : ""}
    </pre>
  );
}
export function CaptureWorkbench() {
  const [catalog, setCatalog] = useState<Feature[]>([]);
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [group, setGroup] = useState("traffic");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [result, setResult] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [lastRun, setLastRun] = useState("");
  const refresh = useCallback(async (probe = false) => {
    const info = await captureRequest<RuntimeInfo>("/api/capture/runtime" + (probe ? "?probe=1" : ""));
    setRuntime((previous) => (probe ? info : { ...previous, ...info }));
  }, []);
  useEffect(() => {
    let live = true;
    Promise.all([
      captureRequest<Feature[]>("/api/capture/catalog"),
      captureRequest<RuntimeInfo>("/api/capture/runtime"),
    ])
      .then(([features, info]) => {
        if (live) {
          setCatalog(features);
          setRuntime(info);
          setSelected("capx_list_http");
        }
      })
      .catch((e) => {
        if (live) setError(String(e));
      });
    return () => {
      live = false;
    };
  }, []);
  const visible = useMemo(
    () =>
      catalog.filter((feature) =>
        search
          ? (feature.description + feature.name).toLowerCase().includes(search.toLowerCase())
          : featureGroup(feature) === group,
      ),
    [catalog, search, group],
  );
  const feature = catalog.find((item) => item.name === selected);
  useEffect(() => {
    if (!feature) return;
    setFields(
      feature.name === "capx_proxy_start"
        ? { body: JSON.stringify({ addr: "127.0.0.1:18080" }, null, 2) }
        : feature.name === "capx_list_http"
          ? { limit: "50", offset: "0" }
          : {},
    );
    setResult(null);
    setError("");
  }, [feature]);
  async function execute() {
    if (!feature || busy) return;
    setBusy(true);
    setError("");
    try {
      const args: Record<string, unknown> = {};
      for (const [key, spec] of Object.entries(feature.schema.properties || {})) {
        const value = fields[key]?.trim();
        if (!value) {
          if (feature.schema.required?.includes(key)) throw new Error("请填写 " + key);
          continue;
        }
        if (spec.type === "object" || spec.type === "array") args[key] = JSON.parse(value);
        else if (spec.type === "integer" || spec.type === "number") {
          const number = Number(value);
          if (!Number.isFinite(number) || (spec.type === "integer" && !Number.isInteger(number)))
            throw new Error(key + " 需要有效数字");
          args[key] = number;
        } else if (spec.type === "boolean") args[key] = value === "true";
        else args[key] = value;
      }
      const output = await captureRequest<NativeResult>("/api/capture/tools/run", { name: feature.name, args });
      setResult(output);
      setLastRun(new Date().toLocaleTimeString());
      if (output.isError) setError("功能返回失败，详情见结果。");
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  async function downloadResult() {
    if (!feature) return;
    const destinations: Record<string, [string, string]> = {
      capx_export_pcap: ["/capture/api/export/pcap", "lansu-capture.pcap"],
      capx_http_export: ["/capture/api/http/export", "lansu-http.har"],
      capx_ca: ["/capture/api/proxy/ca", "lansu-ca.pem"],
      capx_ca_pem: ["/capture/capx-ca.pem", "lansu-ca.pem"],
    };
    const destination = destinations[feature.name];
    if (!destination) return;
    setBusy(true);
    setError("");
    try {
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(fields)) {
        if (value.trim()) query.set(key, value);
      }
      const response = await fetch(destination[0] + (query.size ? "?" + query.toString() : ""), {
        headers: { Authorization: "Bearer " + auth.getToken() },
      });
      if (!response.ok) throw new Error("导出失败：" + response.status);
      const url = URL.createObjectURL(await response.blob());
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = destination[1];
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function toggleActive() {
    if (!runtime || busy) return;
    setBusy(true);
    setError("");
    try {
      await captureRequest("/capture/api/policy", { allow_active: !runtime.active_allowed });
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-[10px] tracking-[.2em] text-muted-foreground">LANSU / CAPTURE</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">采集工作空间</h1>
          <p className="mt-1 text-sm text-muted-foreground">连接设备，观察流量，让每一条证据保留来源。</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            disabled={busy}
            onClick={async () => {
              try {
                const res = await captureRequest<{ url?: string }>("/api/capture/session", {});
                window.open(res.url || "/capture/", "_blank", "noopener,noreferrer");
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              }
            }}
          >
            <ExternalLink />
            打开原生抓包台（自研小程序/扫码）
          </Button>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => void refresh(true).catch((e) => setError(String(e)))}
          >
            <RefreshCw />
            检查环境
          </Button>
          <Button
            variant={runtime?.active_allowed ? "default" : "outline"}
            disabled={busy || !runtime}
            onClick={() => void toggleActive()}
          >
            <ShieldCheck />
            {runtime?.active_allowed ? "主动操作已开启" : "开启主动操作"}
          </Button>
        </div>
      </div>
      {error && (
        <div
          role="alert"
          className="rounded-xl border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive"
        >
          {error}
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-3">
        {[
          {
            title: "网卡采集",
            value: runtime?.sniffer_backend || "读取中",
            ok: !!runtime?.interfaces?.length,
            detail:
              runtime?.pcap_error ||
              (runtime?.interfaces
                ? "已发现 " + runtime.interfaces.length + " 个采集接口"
                : "检查环境以确认 Npcap / libpcap"),
          },
          {
            title: "透明拦截",
            value: runtime?.inline_backend || "读取中",
            ok: runtime?.inline_available && !runtime?.inline_error,
            detail:
              runtime?.inline_error ||
              (runtime?.inline_available ? "驱动库可用，启动需对应权限" : "需要对应驱动与权限"),
          },
          {
            title: "进程明文",
            value: runtime?.hook_backend || "读取中",
            ok: runtime?.hook_available,
            detail: runtime?.hook_available ? "已检测到 Hook 运行时" : "需要配置 Frida 运行时",
          },
        ].map((card) => (
          <div key={card.title} className="rounded-xl border bg-card p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">{card.title}</span>
              {card.ok ? (
                <CheckCircle2 className="size-4 text-emerald-600" />
              ) : (
                <CircleHelp className="size-4 text-amber-600" />
              )}
            </div>
            <p className="mt-2 text-lg font-semibold">{card.value}</p>
            <p className="mt-1 break-all text-xs text-muted-foreground">{card.detail}</p>
          </div>
        ))}
      </div>
      {!!runtime?.device_recovery?.length && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-sm">
          <p>有 {runtime.device_recovery.length} 条设备路由需要核查或恢复。仅恢复本实例保存的代理与转发。</p>
          <Button
            className="mt-2"
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await captureRequest("/api/capture/runtime/recover", {});
                await refresh();
              } catch (e) {
                setError(String(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            重试恢复设备路由
          </Button>
        </div>
      )}
      <CaptureLinkage />
      <section className="overflow-hidden rounded-2xl border bg-card">
        <div className="border-b p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold">功能工作台</h2>
              <p className="mt-1 text-xs text-muted-foreground">采集、设备、重放与分析共用引擎及流量库。</p>
            </div>
            <div className="relative w-full sm:w-56">
              <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
              <Input
                className="pl-8"
                aria-label="搜索采集功能"
                placeholder="搜索功能…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>
        </div>
        <div className="flex flex-wrap gap-1 border-b bg-muted/25 p-2">
          {groups.map((item) => (
            <Button
              key={item.id}
              size="sm"
              variant={item.id === group && !search ? "default" : "ghost"}
              onClick={() => {
                setGroup(item.id);
                setSearch("");
                const first = catalog.find((spec) => featureGroup(spec) === item.id);
                if (first) setSelected(first.name);
              }}
            >
              {item.title}
            </Button>
          ))}
        </div>
        <div className="grid min-h-[460px] lg:grid-cols-[260px_minmax(0,1fr)]">
          <div className="max-h-[680px] overflow-auto border-b bg-muted/10 p-2 lg:border-b-0 lg:border-r">
            <p className="px-2 py-2 text-[11px] text-muted-foreground">
              {search ? "搜索结果" : groups.find((item) => item.id === group)?.note} · {visible.length} 项
            </p>
            {visible.map((spec) => (
              <button
                type="button"
                key={spec.name}
                className={
                  "mb-1 flex w-full items-start gap-2 rounded-lg px-3 py-2.5 text-left text-xs transition-colors " +
                  (spec.name === selected ? "bg-primary/10 text-primary" : "hover:bg-muted")
                }
                onClick={() => setSelected(spec.name)}
              >
                <span className="min-w-0 flex-1 leading-5">{spec.description.split("；")[0]}</span>
                <ArrowRight className="mt-1 size-3 shrink-0 opacity-40" />
              </button>
            ))}
            {!visible.length && <p className="p-3 text-sm text-muted-foreground">暂无匹配功能</p>}
          </div>
          <div className="min-w-0 space-y-4 p-4 md:p-5">
            {feature ? (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <h3 className="font-medium">{feature.description.split("；")[0]}</h3>
                    <p className="mt-1 text-xs leading-5 text-muted-foreground">{feature.description}</p>
                  </div>
                  <span className="rounded-md border px-2 py-1 text-[10px]">
                    {feature.active ? "主动操作" : feature.method === "GET" ? "读取" : "操作"}
                  </span>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  {Object.entries(feature.schema.properties || {}).map(([key, spec]) => (
                    <label
                      className={
                        "space-y-1.5 text-xs " +
                        (spec.type === "object" || spec.type === "array" ? "sm:col-span-2" : "")
                      }
                      key={key}
                    >
                      <span className="font-medium">
                        {key}
                        {feature.schema.required?.includes(key) ? " *" : ""}
                      </span>
                      {spec.type === "object" || spec.type === "array" ? (
                        <textarea
                          aria-label={key}
                          className="min-h-28 w-full rounded-lg border bg-background p-3 font-mono text-base md:text-xs"
                          spellCheck={false}
                          placeholder={spec.type === "array" ? "[]" : "{}"}
                          value={fields[key] || ""}
                          onChange={(e) => setFields((current) => ({ ...current, [key]: e.target.value }))}
                        />
                      ) : spec.enum || spec.type === "boolean" ? (
                        <select
                          aria-label={key}
                          className="h-8 w-full rounded-lg border bg-background px-2"
                          value={fields[key] || ""}
                          onChange={(e) => setFields((current) => ({ ...current, [key]: e.target.value }))}
                        >
                          <option value="">使用默认值</option>
                          {(spec.enum || ["true", "false"]).map((value) => (
                            <option key={value}>{value}</option>
                          ))}
                        </select>
                      ) : (
                        <Input
                          aria-label={key}
                          value={fields[key] || ""}
                          onChange={(e) => setFields((current) => ({ ...current, [key]: e.target.value }))}
                        />
                      )}
                      {spec.description && <p className="text-[11px] text-muted-foreground">{spec.description}</p>}
                    </label>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <Button
                    disabled={
                      busy || (feature.active && !runtime?.active_allowed) || feature.name === "capx_policy_set"
                    }
                    onClick={() => void execute()}
                  >
                    {busy ? <Loader2 className="animate-spin" /> : <Play />}
                    {feature.method === "GET" ? "读取结果" : "执行操作"}
                  </Button>
                  {["capx_export_pcap", "capx_http_export", "capx_ca", "capx_ca_pem"].includes(feature.name) && (
                    <Button variant="outline" disabled={busy} onClick={() => void downloadResult()}>
                      下载文件
                    </Button>
                  )}
                  <span className="text-xs text-muted-foreground">
                    {feature.active && !runtime?.active_allowed
                      ? "请先开启主动操作"
                      : lastRun
                        ? "上次执行 " + lastRun
                        : "操作结果将在下方显示"}
                  </span>
                </div>
                <div className="border-t pt-4">
                  <Output value={result} />
                </div>
              </>
            ) : (
              <div className="grid min-h-64 place-content-center gap-2 text-center text-muted-foreground">
                <Activity className="mx-auto size-7" />
                <p className="text-sm">正在连接采集引擎…</p>
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
