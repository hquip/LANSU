"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { apiUrl } from "@/lib/server-endpoint";
import type { Task } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

type Binding = {
  id: string;
  task_id: number;
  platform: string;
  device: string;
  app: string;
  pid: number;
  hook_session: string;
  address: string;
  state: string;
};
type RecordItem = {
  traffic_id: string;
  method: string;
  url: string;
  status: number;
  relation?: string;
  body_truncated?: boolean;
  mode: string;
};
type Hook = {
  event_id: string;
  pid: number;
  hook_session: string;
  peer: string;
  direction: string;
  source_length: number;
  stored_length: number;
  truncated: boolean;
  stream_id?: string;
  stream_offset?: number;
};
type Action = {
  id: string;
  kind: string;
  state: string;
  error: string;
  traffic: { traffic_id: string; relation: string }[];
};
type Detail = {
  device_config?: {
    wda_endpoint?: string;
    vpn?: { listen_addr: string; endpoint: string; routes: string[] };
  };
  binding: Binding;
  traffic: RecordItem[];
  hooks: Hook[];
  actions: Action[];
};
const selectStyle = "h-8 rounded-lg border bg-background px-2 text-sm";
const relationLabels: Record<string, string> = {
  channel_observed: "通道记录",
  operator_assigned: "手动归属",
  operator_confirmed_pair: "人工配对",
  candidate: "候选",
  operator_confirmed: "已核对",
  stream_reassembled: "流重组",
};
const stateLabels: Record<string, string> = {
  active: "通道就绪",
  frozen: "归档冻结",
  stopped: "已停止",
  interrupted: "已中断",
  running: "进行中",
  completed: "已结束",
  failed: "失败",
};

async function request<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const token = auth.getToken();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(apiUrl("/api/capture" + path), {
    method: body === undefined ? "GET" : "POST",
    signal,
    headers,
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
  if (!response.ok) throw new Error(data?.error || raw.trim() || `采集联动请求失败 (HTTP ${response.status})`);
  if (data === null) throw new Error("采集联动接口返回了无效 JSON");
  return data as T;
}

export function CaptureLinkage() {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [bindings, setBindings] = useState<Binding[]>([]);
  const [selected, setSelected] = useState("");
  const [detail, setDetail] = useState<Detail | null>(null);
  const [unassigned, setUnassigned] = useState<RecordItem[]>([]);
  const [taskID, setTaskID] = useState("");
  const [platform, setPlatform] = useState("browser");
  const [device, setDevice] = useState("");
  const [app, setApp] = useState("");
  const [pid, setPID] = useState("");
  const [session, setSession] = useState("");
  const [kind, setKind] = useState("");
  const [checked, setChecked] = useState<string[]>([]);
  const [assigned, setAssigned] = useState<string[]>([]);
  const [requestID, setRequestID] = useState("");
  const [responseID, setResponseID] = useState("");
  const [scheme, setScheme] = useState("https");
  const [raw, setRaw] = useState("");
  const [installCA, setInstallCA] = useState(false);
  const [routing, setRouting] = useState("");
  const [vpnListen, setVPNListen] = useState("0.0.0.0:51820");
  const [vpnEndpoint, setVPNEndpoint] = useState("");
  const [vpnRoutes, setVPNRoutes] = useState("");
  const [wdaEndpoint, setWDAEndpoint] = useState("");
  const [hookStream, setHookStream] = useState("");
  const [deviceTool, setDeviceTool] = useState("capx_mobile_screenshot");
  const [deviceArgs, setDeviceArgs] = useState("{}");
  const [deviceResult, setDeviceResult] = useState("");
  const [exchangePreview, setExchangePreview] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const revision = useRef(0);
  const latestSelection = useRef(selected);
  latestSelection.current = selected;

  const refresh = useCallback(
    async (signal?: AbortSignal) => {
      const current = ++revision.current;
      const [items, pending, data] = await Promise.all([
        request<Binding[]>("/bindings", undefined, signal),
        request<RecordItem[]>("/unassigned", undefined, signal),
        selected ? request<Detail>("/bindings/" + selected, undefined, signal) : Promise.resolve(null),
      ]);
      if (current !== revision.current || latestSelection.current !== selected) return;
      setBindings(items);
      setUnassigned(pending);
      setDetail(data);
    },
    [selected],
  );

  useEffect(() => {
    let live = true;
    api
      .tasks()
      .then((data) => {
        if (live) setTasks(data.tasks);
      })
      .catch((e) => {
        if (live) setError(String(e));
      });
    return () => {
      live = false;
    };
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    const poll = () =>
      refresh(controller.signal).catch((e) => {
        if (!controller.signal.aborted) setError(String(e));
      });
    poll();
    const timer = setInterval(() => {
      if (typeof document === "undefined" || !document.hidden) void poll();
    }, 5000);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) void poll();
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    return () => {
      controller.abort();
      clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
    };
  }, [refresh]);
  useEffect(() => {
    setDetail(null);
    setChecked([]);
    setAssigned([]);
    setRequestID("");
    setResponseID("");
    setRaw("");
    setRouting("");
    setVPNListen("0.0.0.0:51820");
    setVPNEndpoint("");
    setVPNRoutes("");
    setWDAEndpoint("");
    setHookStream("");
    setDeviceResult("");
    setExchangePreview("");
  }, [selected]);

  useEffect(() => {
    setWDAEndpoint(detail?.device_config?.wda_endpoint || "");
    const config = detail?.device_config?.vpn;
    if (config?.routes?.length) {
      setVPNListen(config.listen_addr);
      setVPNEndpoint(config.endpoint);
      setVPNRoutes(config.routes.join(","));
    }
  }, [detail?.binding.id]);

  async function act(operation: () => Promise<unknown>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await operation();
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  function toggle(id: string, values: string[], setter: (next: string[]) => void) {
    setter(values.includes(id) ? values.filter((value) => value !== id) : [...values, id]);
  }
  const base = "/bindings/" + selected;
  return (
    <details className="rounded-xl border bg-card p-4" open>
      <summary className="cursor-pointer font-medium">任务与设备联动</summary>
      <p className="my-2 text-xs text-muted-foreground">
        为任务建立独立代理通道，或核对共享采集中的请求。设备与 App 名称由你指定；通道归属不代表 App 身份已经验证。
      </p>
      {error && (
        <p role="alert" className="mb-3 text-sm text-destructive">
          {error}
        </p>
      )}
      <form
        className="grid gap-2 md:grid-cols-4"
        onSubmit={(e) => {
          e.preventDefault();
          void act(async () => {
            const binding = await request<Binding>("/bindings", {
              task_id: Number(taskID),
              platform,
              device,
              app,
              pid: Number(pid) || 0,
              hook_session: session.trim(),
            });
            setSelected(binding.id);
          });
        }}
      >
        <select
          aria-label="所属任务"
          className={selectStyle}
          required
          value={taskID}
          onChange={(e) => setTaskID(e.target.value)}
        >
          <option value="">选择已有任务</option>
          {tasks.map((task) => (
            <option key={task.id} value={task.id}>
              {task.name || task.description || task.id}
            </option>
          ))}
        </select>
        <select
          aria-label="采集平台"
          className={selectStyle}
          value={platform}
          onChange={(e) => setPlatform(e.target.value)}
        >
          <option value="browser">浏览器</option>
          <option value="wechat">微信 / 小程序</option>
          <option value="android">Android App</option>
          <option value="ios">iOS App</option>
          <option value="generic">其他</option>
        </select>
        <Input
          aria-label={platform === "android" ? "ADB serial" : "设备名称"}
          placeholder={platform === "android" ? "ADB serial（连接设备时必填）" : "设备名称（可选）"}
          maxLength={256}
          value={device}
          onChange={(e) => setDevice(e.target.value)}
        />
        <Input
          aria-label="App 名称或包名"
          placeholder="App 名称 / 包名（可选）"
          maxLength={256}
          value={app}
          onChange={(e) => setApp(e.target.value)}
        />
        <Input
          aria-label="Hook 会话 ID"
          placeholder="Hook 会话 ID（可选）"
          maxLength={128}
          value={session}
          onChange={(e) => setSession(e.target.value)}
        />
        <Input
          aria-label="Hook PID"
          placeholder="Hook PID（与会话一起填写）"
          type="number"
          min={1}
          max={4294967295}
          value={pid}
          onChange={(e) => setPID(e.target.value)}
        />
        <Button disabled={busy || !taskID} type="submit">
          建立采集通道
        </Button>
      </form>
      <div className="my-3 flex flex-wrap items-center gap-2">
        <select
          aria-label="当前采集通道"
          className={selectStyle + " min-w-0 max-w-full flex-1"}
          value={selected}
          onChange={(e) => {
            setDetail(null);
            setSelected(e.target.value);
          }}
        >
          <option value="">选择采集通道</option>
          {bindings.map((b) => (
            <option key={b.id} value={b.id}>
              任务 {b.task_id} · {b.device || b.platform} · {b.app || "未指定 App"} · {stateLabels[b.state] || b.state}{" "}
              · {b.id.slice(0, 8)}
            </option>
          ))}
        </select>
        <Button variant="outline" disabled={busy} onClick={() => void act(() => refresh())}>
          刷新
        </Button>
        {detail && detail.binding.state !== "active" && (
          <Button variant="outline" disabled={busy} onClick={() => void act(() => request(base + "/resume", {}))}>
            恢复通道
          </Button>
        )}
        {detail?.binding.state === "active" && (
          <Button variant="outline" disabled={busy} onClick={() => void act(() => request(base + "/stop", {}))}>
            停止通道
          </Button>
        )}
      </div>
      {detail && (
        <div className="space-y-4">
          <div className="rounded-lg bg-muted/60 p-3 text-sm">
            <p className="break-all">
              通道 ID：<code>{detail.binding.id}</code>
            </p>
            {detail.binding.address ? (
              <>
                <p className="break-all">
                  代理地址：<code>{detail.binding.address}</code>
                </p>
                <p className="mt-1 text-xs text-muted-foreground">
                  地址仅监听本机。浏览器可直接使用；手机需配置 USB / ADB
                  转发。建立通道不会自动修改设备代理，已停止的通道需重新建立。
                </p>
              </>
            ) : (
              <p>通道已停止，历史记录保留。</p>
            )}
          </div>
          {detail.binding.platform === "android" && detail.binding.state === "active" && (
            <div className="space-y-2 rounded-lg border p-3 text-sm">
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-xs">
                  <input type="checkbox" checked={installCA} onChange={(e) => setInstallCA(e.target.checked)} />
                  推送 CA 安装入口
                </label>
                <Button
                  size="sm"
                  disabled={busy || !detail.binding.device}
                  onClick={() =>
                    void act(async () => {
                      const result = await request<{ serial: string; proxy: string; ca_note?: string }>(
                        base + "/android/start",
                        { install_ca: installCA },
                      );
                      setRouting(
                        "已配置 " +
                          result.serial +
                          " → " +
                          result.proxy +
                          (result.ca_note ? "；" + result.ca_note : ""),
                      );
                    })
                  }
                >
                  通过 ADB 连接本通道
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                需已授权的 Android 设备、ADB 和工作台主动操作开关。此按钮会配置设备代理与 USB
                转发；停止通道时恢复本次修改。CA 安装仍需手机确认，App 是否使用代理以实际流量为准。
              </p>
              {routing && (
                <p role="status" className="break-all text-xs">
                  {routing}
                </p>
              )}
            </div>
          )}
          {detail.binding.platform === "wechat" && detail.binding.state === "active" && (
            <div className="space-y-2 rounded-lg border p-3 text-sm">
              <p>本任务微信进程：{detail.binding.pid || "未填写 PID"}。连接后只接管指定 PID，新流量自动进入本任务。</p>
              <Button
                size="sm"
                disabled={busy || !detail.binding.pid}
                onClick={() =>
                  void act(async () => {
                    const value = await request(base + "/device/start", { pids: [detail.binding.pid] });
                    setRouting(JSON.stringify(value, null, 2));
                  })
                }
              >
                连接微信独立采集入口
              </Button>
              {routing && <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">{routing}</pre>}
            </div>
          )}
          {detail.binding.platform === "ios" && detail.binding.state === "active" && (
            <div className="space-y-2 rounded-lg border p-3 text-sm">
              <p>
                为本任务建立独立 WireGuard 入口，HTTP 按已认证的客户端连接归属。手机需导入配置并确认 VPN 与证书信任。
              </p>
              <div className="grid gap-2 md:grid-cols-3">
                <Input
                  aria-label="VPN 监听地址"
                  value={vpnListen}
                  onChange={(e) => setVPNListen(e.target.value)}
                  placeholder="电脑监听地址"
                />
                <Input
                  aria-label="手机可达 VPN 地址"
                  value={vpnEndpoint}
                  onChange={(e) => setVPNEndpoint(e.target.value)}
                  placeholder="电脑局域网 IP:51820"
                />
                <Input
                  aria-label="VPN 目标网段"
                  value={vpnRoutes}
                  onChange={(e) => setVPNRoutes(e.target.value)}
                  placeholder="授权目标 CIDR，逗号分隔"
                />
              </div>
              <Input
                aria-label="本任务 WDA 地址"
                value={wdaEndpoint}
                onChange={(e) => setWDAEndpoint(e.target.value)}
                placeholder="WDA 本机转发地址（操作 iPhone 时填写，例如 http://127.0.0.1:8100）"
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  disabled={busy || !vpnEndpoint || !vpnRoutes}
                  onClick={() =>
                    void act(async () => {
                      const value = await request(base + "/device/start", {
                        wda_endpoint: wdaEndpoint,
                        vpn: {
                          listen_addr: vpnListen,
                          endpoint: vpnEndpoint,
                          routes: vpnRoutes
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean),
                          intercept_http: true,
                        },
                      });
                      setRouting(JSON.stringify(value, null, 2));
                    })
                  }
                >
                  开启本任务 iOS VPN
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    void act(async () => {
                      const response = await fetch(apiUrl("/api/capture" + base + "/vpn/config"), {
                        headers: { Authorization: "Bearer " + auth.getToken() },
                      });
                      if (!response.ok) {
                        const value = await response.json();
                        throw new Error(value.error || "配置下载失败");
                      }
                      const url = URL.createObjectURL(await response.blob());
                      const link = document.createElement("a");
                      link.href = url;
                      link.download = "lansu-phone.conf";
                      link.click();
                      setTimeout(() => URL.revokeObjectURL(url), 1000);
                    })
                  }
                >
                  下载手机 VPN 配置
                </Button>
              </div>
              {routing && <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">{routing}</pre>}
            </div>
          )}
          {detail.binding.state === "active" && ["android", "ios", "wechat"].includes(detail.binding.platform) && (
            <details>
              <summary className="cursor-pointer text-sm">执行设备操作并记录流量</summary>
              <p className="my-2 text-xs text-muted-foreground">
                操作仅针对本通道的设备或微信 PID 对应窗口；返回候选流量，仍需核对证据。
              </p>
              <div className="flex flex-wrap gap-2">
                <Input
                  aria-label="设备操作名称"
                  className="max-w-sm"
                  value={deviceTool}
                  onChange={(e) => setDeviceTool(e.target.value)}
                />
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() =>
                    void act(async () => {
                      const value = await request(base + "/device/step", {
                        name: deviceTool,
                        args: JSON.parse(deviceArgs),
                        settle_ms: 1000,
                      });
                      setDeviceResult(JSON.stringify(value, null, 2));
                    })
                  }
                >
                  执行并收集
                </Button>
              </div>
              <textarea
                aria-label="设备操作参数"
                className="my-2 min-h-24 w-full rounded-lg border bg-background p-2 font-mono text-base md:text-xs"
                value={deviceArgs}
                onChange={(e) => setDeviceArgs(e.target.value)}
              />
              {deviceResult && (
                <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">
                  {deviceResult.slice(0, 30000)}
                </pre>
              )}
            </details>
          )}
          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-sm"
              aria-label="操作名称"
              placeholder="操作名称，例如打开登录页"
              maxLength={128}
              value={kind}
              onChange={(e) => setKind(e.target.value)}
            />
            <Button
              disabled={busy || detail.binding.state !== "active" || !kind.trim()}
              onClick={() => void act(() => request(base + "/actions", { kind }))}
            >
              开始记录操作
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">
            先开始记录，再在工作台操作设备，完成后结束记录。时间窗口只产生候选请求；选择下面的完整流量后，可对指定操作确认关联。
          </p>
          <div className="max-h-56 space-y-2 overflow-auto">
            {detail.actions.length === 0 && <p className="text-sm text-muted-foreground">暂无操作记录</p>}
            {detail.actions.map((a) => (
              <div key={a.id} className="rounded-lg border p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="flex-1">
                    {a.kind} · {stateLabels[a.state] || a.state}
                  </span>
                  {a.state === "running" ? (
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={busy}
                      onClick={() => void act(() => request(base + "/actions/" + a.id + "/finish", {}))}
                    >
                      结束记录
                    </Button>
                  ) : (
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={busy || !checked.length}
                      onClick={() =>
                        void act(() => request(base + "/actions/" + a.id + "/confirm", { traffic_ids: checked }))
                      }
                    >
                      确认所选流量
                    </Button>
                  )}
                </div>
                {a.error && <p className="text-destructive">{a.error}</p>}
                {a.traffic.map((r) => (
                  <p className="break-all text-muted-foreground" key={r.traffic_id}>
                    {relationLabels[r.relation] || r.relation}：{r.traffic_id}
                  </p>
                ))}
              </div>
            ))}
          </div>
          <div className="max-h-64 overflow-auto rounded-lg border">
            <table className="w-full text-left text-xs">
              <caption className="p-2 text-left font-medium">本通道 HTTP 流量（最近 200 条）</caption>
              <thead>
                <tr>
                  <th className="p-2">选择</th>
                  <th>请求</th>
                  <th>状态</th>
                  <th>归属依据</th>
                </tr>
              </thead>
              <tbody>
                {detail.traffic.map((r) => (
                  <tr key={r.traffic_id} className="border-t">
                    <td className="p-2">
                      <input
                        type="checkbox"
                        aria-label={"选择 " + r.traffic_id}
                        disabled={r.body_truncated || busy}
                        checked={checked.includes(r.traffic_id)}
                        onChange={() => toggle(r.traffic_id, checked, setChecked)}
                      />
                    </td>
                    <td className="max-w-md break-all py-2">
                      {r.method} {r.url}
                      <p className="text-muted-foreground">{r.traffic_id}</p>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={busy}
                        onClick={() =>
                          void act(async () => {
                            const value = await request<Record<string, unknown>>(
                              base + "/traffic/" + encodeURIComponent(r.traffic_id),
                            );
                            setExchangePreview(JSON.stringify(value, null, 2));
                          })
                        }
                      >
                        查看报文
                      </Button>
                    </td>
                    <td className="px-2">
                      {r.status}
                      {r.body_truncated && "（截断）"}
                    </td>
                    <td className="whitespace-nowrap p-2">{relationLabels[r.relation || ""] || r.mode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!detail.traffic.length && (
              <p className="p-3 text-xs text-muted-foreground">
                暂无流量。请将实际请求路由到上面的代理通道，或核对下方共享采集记录。
              </p>
            )}
          </div>
          {exchangePreview && (
            <details open>
              <summary className="cursor-pointer text-sm">请求与响应预览</summary>
              <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/40 p-3 text-xs">
                {exchangePreview}
              </pre>
            </details>
          )}
          <details>
            <summary className="cursor-pointer text-sm">共享采集归属核对（最近 100 条）</summary>
            <p className="my-2 text-xs text-muted-foreground">
              微信与手机共享入口的请求可在这里逐条核对。选择后标为“手动归属”，不会冒充自动识别结果。
            </p>
            <div className="max-h-48 overflow-auto">
              {unassigned.map((r) => (
                <label key={r.traffic_id} className="flex items-start gap-2 border-b py-2 text-xs">
                  <input
                    className="mt-1"
                    type="checkbox"
                    disabled={busy}
                    checked={assigned.includes(r.traffic_id)}
                    onChange={() => toggle(r.traffic_id, assigned, setAssigned)}
                  />
                  <span className="break-all">
                    {r.method} {r.url} · {r.status}
                    <br />
                    {r.traffic_id} · {r.mode}
                  </span>
                </label>
              ))}
            </div>
            {!unassigned.length && <p className="my-2 text-xs text-muted-foreground">暂无未归属请求</p>}
            <Button
              className="mt-2"
              size="sm"
              disabled={busy || !assigned.length}
              onClick={() =>
                void act(async () => {
                  await request(base + "/assign", { traffic_ids: assigned });
                  setAssigned([]);
                })
              }
            >
              将所选请求归入本任务
            </Button>
          </details>
          <details>
            <summary className="cursor-pointer text-sm">Hook 原始记录与 HTTP 配对</summary>
            <p className="my-2 text-xs text-muted-foreground">
              原始事件保留会话、PID、连接 ID 和字节偏移。连续分片可重组 HTTP/1 与
              HTTP/2；缺片、截断或无法解析的记录保留原文。旧记录仍可人工配对完整 HTTP/1。
            </p>
            <div className="max-h-48 overflow-auto">
              {detail.hooks.map((h) => (
                <div className="flex flex-wrap items-center gap-2 border-b py-2 text-xs" key={h.event_id}>
                  <span className="min-w-0 flex-1 break-all">
                    {h.direction} · PID {h.pid} · {h.peer || "未知对端"} · {h.stored_length}/{h.source_length} 字节
                    {h.truncated && " · 截断"}
                    <br />
                    {h.event_id}
                  </span>
                  <Button
                    size="xs"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      void act(async () => {
                        const data = await request<{ content: string; complete: boolean }>(
                          base + "/hooks/" + h.event_id,
                        );
                        setRaw(data.content + (data.complete ? "" : "\n（仅显示前 8192 字节，可通过接口分页读取）"));
                      })
                    }
                  >
                    查看 Base64
                  </Button>
                </div>
              ))}
            </div>
            <div className="my-2 flex flex-wrap gap-2">
              <select
                className={selectStyle + " max-w-full"}
                aria-label="原始连接 ID"
                value={hookStream}
                onChange={(e) => setHookStream(e.target.value)}
              >
                <option value="">选择原始连接 ID</option>
                {Array.from(new Set(detail.hooks.map((h) => h.stream_id).filter((id): id is string => !!id))).map(
                  (id) => (
                    <option key={id}>{id}</option>
                  ),
                )}
              </select>
              <Button
                size="sm"
                disabled={busy || !hookStream}
                onClick={() =>
                  void act(async () => {
                    const value = await request(base + "/reassemble", { stream_id: hookStream, scheme });
                    setRaw(JSON.stringify(value, null, 2));
                  })
                }
              >
                重组 HTTP/1 与 HTTP/2
              </Button>
            </div>
            {!detail.hooks.length && (
              <p className="my-2 text-xs text-muted-foreground">
                暂无匹配的 Hook 事件；先在工作台启动 Hook，再填写其会话 ID 与 PID 建立通道。
              </p>
            )}
            {raw && (
              <pre className="my-2 max-h-32 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 text-xs">
                {raw}
              </pre>
            )}
            <div className="mt-2 flex flex-wrap gap-2">
              <select
                className={selectStyle + " max-w-full"}
                aria-label="Hook 请求记录"
                value={requestID}
                onChange={(e) => setRequestID(e.target.value)}
              >
                <option value="">选择完整 send 请求</option>
                {detail.hooks
                  .filter((h) => h.direction === "send" && !h.truncated)
                  .map((h) => (
                    <option key={h.event_id} value={h.event_id}>
                      {h.event_id}
                    </option>
                  ))}
              </select>
              <select
                className={selectStyle + " max-w-full"}
                aria-label="Hook 响应记录"
                value={responseID}
                onChange={(e) => setResponseID(e.target.value)}
              >
                <option value="">选择完整 recv 响应</option>
                {detail.hooks
                  .filter((h) => h.direction === "recv" && !h.truncated)
                  .map((h) => (
                    <option key={h.event_id} value={h.event_id}>
                      {h.event_id}
                    </option>
                  ))}
              </select>
              <select
                className={selectStyle}
                aria-label="人工指定 Hook HTTP 协议"
                value={scheme}
                onChange={(e) => setScheme(e.target.value)}
              >
                <option value="https">HTTPS</option>
                <option value="http">HTTP</option>
              </select>
              <Button
                size="sm"
                disabled={busy || !requestID || !responseID}
                onClick={() =>
                  void act(() =>
                    request(base + "/promote-hook", { request_id: requestID, response_id: responseID, scheme }),
                  )
                }
              >
                核对并生成 HTTP 记录
              </Button>
            </div>
          </details>
        </div>
      )}
    </details>
  );
}
