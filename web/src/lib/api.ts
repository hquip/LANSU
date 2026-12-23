// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import type { TaskWorkflowView } from "@/lib/task-workflow";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle, mockTaskFileURL } from "@/lib/mock/handler";
import { apiUrl, getApiOrigin, readStoredToken, removeStoredToken } from "@/lib/server-endpoint";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentRuntimeSettings,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  AssetXScope,
  AssetXStatus,
  AssetXSyncResult,
  AssetXTask,
  AssetXVendor,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  BranchHealth,
  ChatAttachment,
  CodeAuditFileContent,
  CodeAuditFinding,
  CodeAuditProject,
  CodeAuditRule,
  CodeAuditScan,
  HostEnvStatus,
  HostInstallJob,
  InstallProxyCheckResult,
  LocalProxyCandidate,
  MihomoDelayResult,
  MihomoStatus,
  ProxyPoolSnapshot,
  SSHJumpProvider,
  SubscriptionFetchResult,
  KnowledgeEntry,
  KnowledgeEntryInput,
  KnowledgeFacets,
  KnowledgeRetrievalStats,
  CouncilConfig,
  CouncilConfigResponse,
  CouncilRecord,
  TaskCouncilResponse,
  SwarmQuotaConfig,
  SwarmQuotaResponse,
  VulnIntelConfigPatch,
  VulnIntelProbeRow,
  VulnIntelSearchResult,
  VulnIntelStatus,
  CommandRecord,
  CommitIntelItem,
  CommitIntelRepo,
  CommitIntelStats,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConversationProject,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  CredentialTrafficDetail,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EgressReport,
  EvidenceBodyPreview,
  EvolutionAutoEvent,
  EvolutionAutomationConfig,
  EvolutionAutomationRunReport,
  EvolutionAutomationState,
  EvolutionGovernStats,
  EvolutionBenchmarkCase,
  EvolutionBenchmarksResp,
  EvolutionMemoryEntry,
  EvolutionMemoryListResp,
  EvolutionPromptEvalCaseInput,
  EvolutionPromptPatch,
  EvolutionPromptPatchesResp,
  EvolutionRunsResp,
  EvolutionSkillPatch,
  EvolutionSkillPatchesResp,
  EvolutionStatus,
  EvolutionTournamentResult,
  ExplorationNodePage,
  ExplorationNodeQuery,
  ExplorationStrategyConfig,
  Finding,
  FindingAssetTree,
  FindingCaseDetail,
  FindingCasePage,
  FindingCaseReviewRun,
  FindingCaseSuggestion,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntelligencePage,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NativeAgentSession,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PromptVar,
  PromptVersion,
  ProxyPoolEntry,
  ProxySwitchLog,
  RepeaterSendRequest,
  RepeaterSendResponse,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  Stats,
  SystemMetrics,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskFileListing,
  TaskGoal,
  TaskIntelligence,
  TaskLLMResolutions,
  TaskNode,
  ContextAssemblyPolicy,
  CounterfactualReplayReport,
  CounterfactualSlice,
  CrossTargetPriorEntry,
  ExoStatusResp,
  ExoTaskRuntimePolicy,
  CalibrationSample,
  MacroStep,
  MetacognitionReport,
  SynthesizedMacro,
  TrajectoryProcessReport,
  FindingGradeEvaluation,
  FindingGraderSpec,
  GraderAnchor,
  GraderEvolutionRun,
  GraderStatusResp,
  Harness2ConsolidateReport,
  Harness2CycleRecord,
  Harness2LibraryEntry,
  Harness2Plugin,
  Harness2PluginKind,
  Harness2Status,
  HyperStatusResp,
  RawIntentTraceReport,
  TaskReflection,
  TrustGuardStatusResp,
  TrustQuarantineReport,
  TaskSchedule,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UpdateSettings,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

/**
 * Read a download name from Content-Disposition. RFC 5987's filename* is
 * preferred because it preserves UTF-8 names; older filename remains the
 * fallback for clients that do not understand it.
 */
export function downloadFilename(contentDisposition: string, fallback: string): string {
  const encoded = contentDisposition.match(/(?:^|;)\s*filename\*\s*=\s*UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return decodeURIComponent(encoded.replace(/^"|"$/g, ""));
    } catch {
      // Fall through to the legacy token when a malformed header is received.
    }
  }
  const legacy = contentDisposition.match(/(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i);
  return (legacy?.[1] ?? legacy?.[2] ?? fallback).trim() || fallback;
}

function getToken(): string | null {
  return readStoredToken();
}

let basicAuthReloading = false;
let basicAuthProbe: Promise<void> | null = null;

// Renew the outer gate through a page navigation, where the browser can send
// Basic credentials without replacing an API request's Bearer authorization.
// Keep the admin token and collapse concurrent failures into one reload.
export async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  if (basicAuthReloading) throw new Error("访问验证已过期，正在重新验证");
  const resolved = input.startsWith("/api") ? apiUrl(input) : input;
  const response = await fetch(resolved, init);
  if (basicAuthReloading) throw new Error("访问验证已过期，正在重新验证");
  if (response.status === 401 && response.headers?.get?.("X-Lansu-Auth") === "basic") {
    basicAuthReloading = true;
    window.location.reload();
    throw new Error("访问验证已过期，正在重新验证");
  }
  return response;
}

export type McpServerScope = "read" | "task:create" | "task:control";

export interface McpServerSettings {
  enabled: boolean;
  path: string;
  basic_auth_enabled: boolean;
  allowed_ips: string[];
  trusted_proxies: string[];
  // 服务端按 /mcp 的同一套规则解析出的、当前管理员请求的来源地址。
  client_ip?: string;
}

export interface McpServerToken {
  id: number;
  name: string;
  token_prefix: string;
  scopes: McpServerScope[];
  company_ids: number[];
  max_active_tasks: number;
  max_tasks_per_hour: number;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface McpServerTokenInput {
  name: string;
  scopes: McpServerScope[];
  company_ids: number[];
  max_active_tasks: number;
  max_tasks_per_hour: number;
  expires_in_days: number;
}

export interface McpServerAuditEntry {
  id: number;
  token_id: number;
  token_name: string;
  tool: string;
  args: string;
  ok: boolean;
  result: string;
  remote_addr: string;
  duration_ms: number;
  created_at: string;
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await apiFetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  // Invalid credentials are an expected login-form response. Keep the form
  // mounted so it can display the error; expired authenticated requests still
  // clear the session and return to the login page.
  if (r.status === 401 && path !== "/auth/login") {
    if (typeof window !== "undefined") {
      removeStoredToken();
      document.cookie = "lansu_token=; path=/; max-age=0";
      window.location.href = "/login";
    }
    throw new Error("未授权");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    const err = new Error(message) as Error & { status?: number };
    err.status = r.status;
    throw err;
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// Token is appended as ?token= because SSE can't carry cookies cross-origin.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# LANSU 渗透测试报告 — Acme Corp

## 概览
- 范围：acme.com（含 www / admin / api / shop / vpn 子域）
- 已确认发现：6 项（高危 3 · 中危 3 · 低危 2）
- 引擎模式：exploring

## 关键发现
1. **[高] 后台默认口令** admin.acme.com admin/admin123 → 可完全接管后台。
2. **[高] SQL 注入** www.acme.com/search?q= → 可读取 acme_prod 库。
3. **[高] IDOR** api.acme.com/v1/orders?id= → 可越权读取他人订单（含手机号/地址）。
4. **[中] 反射型 XSS**、**暴露 .git 源码**、**登录无速率限制**。

## 建议
- 后台强制改密 + 启用 MFA、封禁默认口令。
- search 接口参数化查询、输出编码。
- API 增加对象级授权校验（IDOR）、更换强 JWT 密钥。

> （demo）本报告由 mock 数据生成，仅用于界面演示。`;
}

export function sseUrl(path: string): string {
  const desktopOrigin = getApiOrigin();
  const base =
    desktopOrigin ||
    (process.env.NEXT_PUBLIC_SSE_BASE ??
      (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
        ? `${window.location.protocol}//${window.location.hostname}:8787`
        : ""));
  const token = getToken();
  const sep = path.includes("?") ? "&" : "?";
  return token ? `${base}${path}${sep}token=${encodeURIComponent(token)}` : `${base}${path}`;
}

export function openSSE(path: string): EventSource {
  const url = sseUrl(path);
  const target = new URL(url, window.location.href);
  // Same-origin streams already send cookies. Only opt into cross-port cookies
  // for the local Next/Go dev pair; keep custom remote SSE endpoints unchanged.
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname);
  const source = new EventSource(url, { withCredentials: local && target.hostname === window.location.hostname });
  source.addEventListener("error", () => {
    // EventSource hides the response status. Probe a same-origin auth endpoint
    // to distinguish an expired gate from an ordinary stream/network failure.
    if (basicAuthProbe !== null || basicAuthReloading) return;
    basicAuthProbe = apiFetch("/api/auth/status", { cache: "no-store" })
      .then(() => undefined)
      .catch(() => undefined)
      .finally(() => {
        basicAuthProbe = null;
      });
  });
  return source;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];

// Empty Go slices can arrive as null from older servers. Keep proxy-pool
// consumers safe across initial load, import, and health-check refreshes.
function normalizeProxyPool<T extends { entries: ProxyPoolEntry[]; switch_log: ProxySwitchLog[] }>(pool: T): T {
  return { ...pool, entries: arr(pool.entries), switch_log: arr(pool.switch_log) };
}

const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams 把发现页的筛选条件序列化成 query string。列表 / 分组 /
// 资产树 / 导出共用同一份,新增筛选项只改这里(后端也只解析这一份)。
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.timeDirection) p.set("time_direction", q.timeDirection);
  if (q.from) p.set("from", q.from);
  if (q.to) p.set("to", q.to);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.q?.trim()) query.set("q", filter.q.trim());
  if (filter.from) query.set("from", filter.from);
  if (filter.to) query.set("to", filter.to);
  return query.toString();
}

export type ScheduleInput = {
  name: string;
  enabled?: boolean;
  timezone_mode?: "beijing" | "system";
  schedule_type: "once" | "weekly";
  run_date?: string;
  end_date?: string;
  weekdays?: number[];
  start_time: string;
  end_time?: string;
  start_immediately?: boolean;
  task_ids: number[];
};

function schedulePayload(input: ScheduleInput) {
  return {
    name: input.name,
    enabled: input.enabled ?? true,
    timezone_mode: input.timezone_mode ?? "beijing",
    schedule_type: input.schedule_type,
    run_date: input.run_date ?? "",
    end_date: input.end_date ?? "",
    weekdays: input.weekdays ?? [],
    start_time: input.start_time,
    end_time: input.end_time ?? "",
    start_immediately: input.start_immediately ?? false,
    task_ids: input.task_ids,
  };
}

export type C2LabSettingsValue = { enabled: boolean; endpoint: string; configured: boolean; mode: "local_simulation"; agent_key: string };

export const api = {
  c2LabSettings: () => get<C2LabSettingsValue>("/c2/local/settings"),
  saveC2LabSettings: (value: Pick<C2LabSettingsValue, "enabled" | "endpoint">) =>
    put<C2LabSettingsValue>("/c2/local/settings", { enabled: value.enabled, endpoint: value.endpoint }),
  probeC2Lab: () => post<{ protocol: string; simulated: boolean; ready: boolean }>("/c2/local/probe", {}),
  agentRuntimeSettings: () => get<AgentRuntimeSettings>("/agent-runtime/settings"),
  coordinationSettings: () => get<{global_limit:number;per_controller_limit:number;active:number;queued:number}>("/agent-coordination/settings"),
  saveCoordinationSettings: (value:{global_limit:number;per_controller_limit:number}) => put<{global_limit:number;per_controller_limit:number;active:number;queued:number}>("/agent-coordination/settings",value),
  saveAgentRuntimeSettings: (value: AgentRuntimeSettings) =>
    put<AgentRuntimeSettings>("/agent-runtime/settings", value),
  nativeAgentSessions: () => get<NativeAgentSession[]>("/agent-runtime/sessions"),
  cancelNativeAgentSession: (id: string, generation: string) =>
    post<{ cancel_requested: boolean }>(`/agent-runtime/sessions/${encodeURIComponent(id)}/cancel`, { generation }),

  // 健康检查受可选 Basic Auth 保护且不返回应用名称或版本；版本号仅向已登录管理员提供。
  health: () => get<{ ok: boolean }>("/health"),
  version: () => http<{ version: string }>("/version", { cache: "no-store" }),
  systemMetrics: () => get<SystemMetrics>("/system/metrics"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string) => post<{ token: string }>("/auth/init", { password }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token?: string }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    remark?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    noResultSeconds?: number;
    noResultMinFindings?: number;
    noResultMinSeverity?: "" | "low" | "medium" | "high" | "critical";
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    shareGlobalAssets?: boolean;
    coverageEnabled?: boolean;
    workerCount?: number;
    interceptRules?: AssetInterceptRuleInput[];
    schedule?: ScheduleInput;
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      remark: input.remark ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      no_result_seconds: input.noResultSeconds ?? 0,
      no_result_min_findings: input.noResultMinFindings ?? 1,
      no_result_min_severity: input.noResultMinSeverity ?? "",
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = 后端归一到默认 600(10min)
      share_global_assets: input.shareGlobalAssets ?? false,
      coverage_enabled: input.coverageEnabled ?? true, // 默认开;false=关闭资产覆盖度功能
      worker_count: input.workerCount ?? 0, // 0 = 用全局默认 workers
      intercept_rules: input.interceptRules ?? [], // 任务级资产拦截规则
      schedule: input.schedule ? schedulePayload(input.schedule) : undefined,
    }),
  schedules: () => get<{ schedules: TaskSchedule[] }>("/schedules").then((r) => arr(r.schedules)),
  renameSchedule: (id: number, name: string) => patch<TaskSchedule>(`/schedules/${id}/metadata`, { name }),
  updateScheduleRemark: (id: number, remark: string) => patch<TaskSchedule>(`/schedules/${id}/remark`, { remark }),
  schedule: (id: number) => get<TaskSchedule>(`/schedules/${id}`),
  createSchedule: (input: ScheduleInput) => post<TaskSchedule>("/schedules", schedulePayload(input)),
  updateSchedule: (id: number, input: ScheduleInput) => patch<TaskSchedule>(`/schedules/${id}`, schedulePayload(input)),
  deleteSchedule: (id: number) => del<{ ok: boolean }>(`/schedules/${id}`),
  pauseSchedule: (id: number) => post<{ ok: boolean }>(`/schedules/${id}/pause`, {}),
  resumeSchedule: (id: number) => post<{ ok: boolean }>(`/schedules/${id}/resume`, {}),
  runScheduleNow: (id: number) =>
    post<{ ok: boolean; started: number; errors?: string[] }>(`/schedules/${id}/run-now`, {}),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (
    id: string,
    input: { name?: string; pinned?: boolean; remark?: string; share_global_assets?: boolean },
  ) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId 省略/undefined = 移出分类（后端收到 null）
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<
      TaskTemplate,
      "name" | "description" | "goal" | "remark" | "category_id" | "intercept_rules" | "worker_count"
    >,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<
      Pick<
        TaskTemplate,
        "name" | "description" | "goal" | "remark" | "category_id" | "intercept_rules" | "worker_count"
      >
    >,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel 专用:soft(默认,假删除,意图置 deleted + 记删除原因)| hard(真删除,级联移除独占子孙)。
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // 重跑一条没跑成功的意图(blocked/exhausted/stopped)：置回 open，worker 会重新认领、从头再跑。
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // 批量重跑本任务全部 blocked 意图（一次网络/LLM 断连导致多条 blocked 时一键全部重试）。
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // 资产测试覆盖度(粗估，供参考)：范围内资产被 fact 碰过的占比 + 按类型的 总数/已测。
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // 资产覆盖度功能是否开启；false 时其余字段为零值
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // 资产覆盖图：范围内全部资产 + 连接用的根域名/公司节点，含 tested/in_scope。
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  startTopologyMapping: (id: string) =>
    post<{ status: string; agent_key: string; conversation_id: number }>(`/tasks/${id}/topology-mapping`, {}),
  topologyMappingStatus: (id: string) =>
    get<{ running: boolean; conversation_id?: number }>(`/tasks/${id}/topology-mapping/status`),
  // 全局 llm_usage 聚合（仪表盘新版 token 视图）：按 profile 总量 + 按模型总量 + 按天分桶。
  usageStats: (days = 365) =>
    get<{ by_profile?: UsageStats["by_profile"]; by_model?: UsageStats["by_model"]; daily?: UsageStats["daily"] }>(
      `/tokens/usage?days=${days}`,
    ).then((r) => ({
      by_profile: arr(r.by_profile),
      by_model: arr(r.by_model),
      daily: arr(r.daily),
    })),
  // ---- 目标管理（总览）----
  // 本任务全部目标（text/vulnclass/state）。
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // 人工新增目标：写入图谱并通知 planner、复活任务。
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // 人工修改目标文本（及 vulnclass）：通知 planner「由 old 变为 new」、复活任务。
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // 人工删除目标（硬删除）：通知 planner，删除不复活任务。
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- 操作约束管理（总览）----
  // 本任务全部操作约束（allow/deny）。
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // 新增约束（不通知 planner，下一轮规划自然读到）。
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // 修改约束（文本 + allow/deny）。
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // 删除约束。
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- 任务级资产拦截/允许规则（总览）----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // 本任务测试范围列表（含继承自来源任务的范围）。
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // 手动新增一条测试范围（kind=company/root_domain/subdomain/ip/cidr）。
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // 删除本任务的一条测试范围。
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // 某资产在本任务里关联的意图 / 事实 / 发现（覆盖图节点抽屉用）。
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  taskFiles: (id: string, path = "") => get<TaskFileListing>(`/tasks/${id}/files?path=${encodeURIComponent(path)}`),
  taskFilesAll: (id: string) => get<TaskFileListing>(`/tasks/${id}/files/all`),
  taskFileRead: (id: string, path: string) =>
    get<WorkspaceFile>(`/tasks/${id}/files/read?path=${encodeURIComponent(path)}`),
  // Browser downloads stream to disk using the same auth cookie as SSE. Avoid
  // fetching ZIPs into a Blob, which would buffer the entire archive in memory.
  taskFileDownload: async (id: string, path: string, archive = false) => {
    const action = archive ? "archive" : "download";
    if (!MOCK) {
      const token = getToken();
      const response = await apiFetch(`/api/tasks/${id}/files/${action}?path=${encodeURIComponent(path)}`, {
        method: "HEAD",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!response.ok) throw new Error(response.status === 404 ? "taskFiles.unavailable" : "taskFiles.failed");
    }
    const a = document.createElement("a");
    const dlToken = getToken();
    const rawHref = apiUrl(`/api/tasks/${id}/files/${action}?path=${encodeURIComponent(path)}`);
    a.href = MOCK
      ? mockTaskFileURL(path, action)
      : getApiOrigin() && dlToken
        ? `${rawHref}&token=${encodeURIComponent(dlToken)}`
        : rawHref;
    a.download = archive ? `${path.split("/").pop() || `task-${id}`}.zip` : path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    if (MOCK && a.href.startsWith("blob:")) setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
  },
  taskFilePreview: (id: string, path: string) => {
    if (MOCK) return mockTaskFileURL(path, "preview");
    const baseHref = apiUrl(`/api/tasks/${id}/files/preview?path=${encodeURIComponent(path)}`);
    const tok = getToken();
    return getApiOrigin() && tok ? `${baseHref}&token=${encodeURIComponent(tok)}` : baseHref;
  },

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await apiFetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  reportTemplateDownload: async () => {
    const token = getToken();
    const response = await apiFetch("/api/research/report-template.docx", {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!response.ok) throw new Error(`下载失败: ${response.status}`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "vuln-report-template.docx";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    let contentDisposition = "";
    if (MOCK) {
      blob = new Blob([`（demo）${path} 的下载内容示例。`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await apiFetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(`下载失败: ${r.status}`);
      contentDisposition = r.headers.get("Content-Disposition") ?? "";
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = downloadFilename(contentDisposition, path.split("/").pop() || "download");
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (企业 + 资产范围；归属唯一来源) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree 取「按资产」视图的左侧树:只含有发现的资产及其祖先,
  // 节点带子树聚合计数。不分页——树是导航结构,一次取完。
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),

  findingCases: (q: FindingQuery, originalRows = false) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    if (originalRows) p.set("original_rows", "1");
    return get<FindingCasePage>(`/exploration/finding-cases?${p}`);
  },
  getFindingCase: (id: string, contextTask?: string) =>
    get<FindingCaseDetail>(
      `/exploration/finding-cases/${id}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingCaseMembers: (id: string, page = 1, contextTask?: string, pageSize = 20) =>
    get<FindingsPage>(
      `/exploration/finding-cases/${id}/members?page=${page}&limit=${pageSize}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  removeFindingCaseMember: (id: string, fid: string, reason: string) =>
    http<{ ok: boolean }>(`/exploration/finding-cases/${id}/members/${fid}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    }),
  findingCaseSuggestions: (task?: string) =>
    get<FindingCaseSuggestion[]>(
      `/exploration/finding-case-suggestions${task ? `?task_id=${encodeURIComponent(task)}` : ""}`,
    ),
  resolveFindingCaseSuggestion: (id: string, accept: boolean, excludeIds?: string[]) =>
    post<{ case_id: string }>(`/exploration/finding-case-suggestions/${id}`, {
      accept,
      ...(excludeIds && excludeIds.length > 0 ? { exclude_ids: excludeIds } : {}),
    }),
  reviewFindingCases: (ids: string[]) =>
    post<{ runs: { conversation_id: number; task_id: string }[] }>("/exploration/finding-case-review", {
      finding_ids: ids,
    }),
  regenerateFindingCase: (id: string, contextTask?: string) =>
    post<{ runs: { conversation_id: number; task_id: string }[] }>(
      `/exploration/finding-case-review${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { case_id: id },
    ),
  findingCaseReviewRuns: () => get<FindingCaseReviewRun[]>("/exploration/finding-case-review"),
  findingStats: (q: Omit<FindingQuery, "page" | "pageSize"> = {}) =>
    get<FindingStats>(`/exploration/findings/stats?${findingFilterParams(q).toString()}`),
  // exportFindings 触发发现页导出并下载文件。scope=selected 时传 ids(finding_id 列表);
  // scope=filtered 时传当前筛选(沿用 FindingQuery 的筛选字段);scope=all 忽略筛选。
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
    includeOriginals?: boolean;
    consolidated?: boolean;
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    p.set("mode", opts.consolidated === false ? "raw" : "consolidated");
    p.set("include_originals", String(opts.includeOriginals ?? false));
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await apiFetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // 文件名优先取后端 Content-Disposition,取不到则用默认名。
    const disp = r.headers.get("Content-Disposition") ?? "";
    const filename = downloadFilename(disp, `findings-export`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  generateFindingReport: (id: string) =>
    post<{ queued: boolean; agent_key: "reporter"; finding_id: number; finding_node_id: number }>(
      `/exploration/findings/${encodeURIComponent(id)}/generate-report`,
      {},
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  repeaterSend: (req: RepeaterSendRequest) => post<RepeaterSendResponse>("/repeater/send", req),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await apiFetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "下载失败" }));
      throw new Error(error.error ?? "下载失败");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // 漏洞链路:该漏洞节点回溯到任务初始节点的子图(节点 + 关系)。
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // 一次保存漏洞的名称/类别/严重等级(发现列表行内编辑用),只传出现的字段。
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // 删除漏洞:移除 findings 记录 + 来源探索节点(从发现列表/任务发现 Tab/探索图一并消失)。
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string, lite = false) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (lite) q.set("lite", "1");
    const qs = q.toString();
    return get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${qs ? `?${qs}` : ""}`);
  },
  explorationNodeDetail: (task: string, id: string) => {
    const q = new URLSearchParams({ task, id });
    return get<TaskNode>(`/exploration/node?${q.toString()}`);
  },
  // 播报板:服务端按创建顺序分页的探索节点(默认最新在前)。
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      taskId?: string;
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (opts.taskId ? `&task_id=${encodeURIComponent(opts.taskId)}` : "") +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: (taskId?: string) =>
    get<{ hosts: TrafficHost[] }>(`/traffic/hosts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  intelligence: (scope: "tasks" | "assets", id: string, query: URLSearchParams) =>
    get<IntelligencePage>(`/${scope}/${id}/intelligence?${query.toString()}`),
  intelligenceDetail: (scope: "tasks" | "assets", id: string, intelligenceId: number) =>
    get<TaskIntelligence>(`/${scope}/${id}/intelligence/${intelligenceId}`),
  updateIntelligence: (taskId: number, intelligenceId: number, status: string) =>
    patch<{ updated: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}`, { status }),
  retryCredentials: (taskId: number, intelligenceId: number) =>
    post<{ queued: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}/credentials/retry`),
  credentialTraffic: (scope: "tasks" | "assets", scopeId: string, intelligenceId: number, trafficId: string) =>
    get<CredentialTrafficDetail>(
      `/${scope}/${scopeId}/intelligence/${intelligenceId}/traffic/${encodeURIComponent(trafficId)}`,
    ),
  settings: () => get<Settings>(`/settings`),
  basicAuthSettings: () => get<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth"),
  setBasicAuthSettings: (settings: { enabled: boolean; username: string; password: string }) =>
    put<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth", settings),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),

  // ---- MCP 服务端（LANSU 对外暴露的 /mcp）：开关、访问令牌、调用审计 ----
  mcpServerSettings: () => get<McpServerSettings>("/mcp-server/settings"),
  setMcpServerEnabled: (enabled: boolean) => put<McpServerSettings>("/mcp-server/settings", { enabled }),
  setMcpServerAccess: (access: { allowed_ips: string[]; trusted_proxies: string[] }) =>
    put<McpServerSettings>("/mcp-server/settings", access),
  mcpServerTokens: () => get<{ tokens: McpServerToken[] }>("/mcp-server/tokens").then((r) => arr(r.tokens)),
  // 明文令牌只在创建响应里返回这一次。
  createMcpServerToken: (input: McpServerTokenInput) =>
    post<{ token: string; item: McpServerToken }>("/mcp-server/tokens", input),
  revokeMcpServerToken: (id: number) => post<{ ok: boolean }>(`/mcp-server/tokens/${id}/revoke`),
  deleteMcpServerToken: (id: number) => del<{ ok: boolean }>(`/mcp-server/tokens/${id}`),
  mcpServerAudit: (limit = 50) =>
    get<{ entries: McpServerAuditEntry[] }>(`/mcp-server/audit?limit=${limit}`).then((r) => arr(r.entries)),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
    serper_search_api_key?: string;
    deepseek_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // global_proxy 传空=测直连；probe_url 省略=已保存地址，空串=默认，非空=临时覆盖。
  testEgressProxy: (patch: { global_proxy?: string; probe_url?: string; resume?: boolean }) =>
    post<EgressReport>(`/settings/proxy/test`, patch),
  proxyPool: () => get<ProxyPoolSnapshot>(`/settings/proxy-pool`).then(normalizeProxyPool),
  importProxyPool: (payload: Record<string, unknown>) =>
    post<{
      entries: ProxyPoolEntry[];
      active_id: string;
      switch_log: ProxySwitchLog[];
      errors: Array<{ line: number; input: string; error: string }>;
    }>(`/settings/proxy-pool/import`, payload).then((r) => ({ ...normalizeProxyPool(r), errors: arr(r.errors) })),
  updateProxyPool: (id: string, payload: Partial<Pick<ProxyPoolEntry, "url" | "name" | "remark" | "enabled">>) =>
    put<{ entry: ProxyPoolEntry }>(`/settings/proxy-pool/${encodeURIComponent(id)}`, payload),
  deleteProxyPool: (id: string) => del<{ ok: boolean }>(`/settings/proxy-pool/${encodeURIComponent(id)}`),
  testProxyPoolEntry: (id: string) =>
    post<{ ok: boolean; result?: EgressReport["checks"][number]["result"] }>(
      `/settings/proxy-pool/${encodeURIComponent(id)}/test`,
      {},
    ),
  testAllProxyPool: () =>
    post<{ entries: ProxyPoolEntry[]; active_id: string; switch_log: ProxySwitchLog[] }>(
      `/settings/proxy-pool/test-all`,
      {},
    ).then(normalizeProxyPool),
  activateProxyPool: (id: string) =>
    post<{ ok: boolean; active_id: string; active_proxy: string }>(
      `/settings/proxy-pool/${encodeURIComponent(id)}/activate`,
      {},
    ),
  // ---- Phase 1: 代理订阅 / 本机探测 / Clash(mihomo) / SSH 跳板 / 宿主环境 ----
  fetchProxySubscription: (url: string, includeYaml = true) =>
    post<SubscriptionFetchResult>(`/proxypool/subscription/fetch`, { url, include_yaml: includeYaml }),
  detectLocalProxies: (payload: { ports?: number[]; apply?: boolean; target?: string } = {}) =>
    post<{ ok: boolean; candidates: LocalProxyCandidate[]; added: number }>(`/proxypool/detect-local`, payload).then(
      (r) => ({ ...r, candidates: arr(r.candidates) }),
    ),
  mihomoStatus: () => get<{ ok: boolean; status: MihomoStatus; path: string }>(`/proxypool/mihomo`),
  mihomoInstall: (payload: { proxy?: string; url?: string; sha256?: string; path?: string } = {}) =>
    post<{ ok: boolean; install: { path: string; version: string; sha256: string; source_url: string } }>(
      `/proxypool/mihomo/install`,
      payload,
    ),
  mihomoStart: (payload: {
    yaml?: string;
    url?: string;
    port?: number;
    binary?: string;
    outbound?: string;
    mode?: string;
    nodes?: string[];
    use?: boolean;
  }) =>
    post<{ ok: boolean; status: MihomoStatus; proxy: string; added: boolean }>(`/proxypool/mihomo/start`, payload),
  mihomoDelays: (payload: { names?: string[]; target?: string; timeout_seconds?: number } = {}) =>
    post<{ target: string; results: MihomoDelayResult[] }>(`/proxypool/mihomo/delays`, payload).then((r) => ({
      ...r,
      results: arr(r.results),
    })),
  mihomoStop: () => post<{ ok: boolean; removed: number }>(`/proxypool/mihomo/stop`, {}),

  sshProviders: () =>
    get<{ providers: SSHJumpProvider[]; vault_ready: boolean }>(`/egress/ssh`).then((r) => ({
      providers: arr(r.providers),
      vault_ready: !!r.vault_ready,
    })),
  createSSHProvider: (payload: {
    name?: string;
    host: string;
    port: number;
    user: string;
    auth_kind: "key" | "password";
    secret: string;
  }) => post<{ provider: SSHJumpProvider }>(`/egress/ssh`, payload),
  deleteSSHProvider: (id: number) => del<{ ok: boolean }>(`/egress/ssh/${id}`),
  startSSHProvider: (id: number) => post<{ ok: boolean; socks_addr: string }>(`/egress/ssh/${id}/start`, {}),
  stopSSHProvider: (id: number) => post<{ stopped: boolean }>(`/egress/ssh/${id}/stop`, {}),
  useSSHProvider: (id: number) => post<{ ok: boolean; socks_addr: string }>(`/egress/ssh/${id}/use`, {}),

  hostenvStatus: () => get<HostEnvStatus>(`/hostenv/status`),
  hostenvInstall: (id: string, proxy?: string) =>
    post<{ job: HostInstallJob }>(`/hostenv/install`, { id, proxy: proxy || undefined }),
  hostenvInstallBatch: (ids: string[], proxy?: string) =>
    post<{ job: HostInstallJob }>(`/hostenv/install-batch`, { ids, proxy: proxy || undefined }),
  hostenvJob: (id: string) => get<{ job: HostInstallJob }>(`/hostenv/jobs/${encodeURIComponent(id)}`),
  hostenvCancel: (id: string) => post<{ cancelled: boolean }>(`/hostenv/jobs/${encodeURIComponent(id)}/cancel`, {}),
  hostenvProxyCheck: (proxy: string) => post<InstallProxyCheckResult>(`/hostenv/proxy-check`, { proxy }),
  hostenvSaveInstallProxy: (proxy: string) =>
    put<{ ok: boolean; install_proxy: string }>(`/hostenv/install-proxy`, { proxy }),
  testTaskProxy: (taskID: string) => post<{ ok: boolean; error?: string }>(`/tasks/${taskID}/proxy/test`, {}),

  // ---- 漏洞 IM 推送 ----
  // 渠道是多实例资源（同一类型可配多个机器人、各有过滤规则），因此独立成组，
  // 不塞进扁平的 settings 键值里。
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH 语义：只提交要改的字段。config 里的掩码值原样回传即表示「保持原值」。
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // 同步发一条测试消息；失败时后端会把渠道的原始错误回传，供排查配置。
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await apiFetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // 方式1 文件上传:落到会话/任务工作目录 uploads/，返回可供 agent Read 的相对路径。
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await apiFetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // 用该配置真实的收发模式来测，别让"流式能通、非流式不通"漏到会话里
    session_header_key = "", // 非空=测试请求也带该自定义会话头（值为一次性 session id）
  ) =>
    // reply = 模型实际回复(已截断);一个字都不回的配置后端直接判失败
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(不发送)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(不发送)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // 轮询顺位，越大越先用
    pool_exclude?: boolean; // true=不作为故障转移目标
    streaming?: boolean; // true(默认)=流式 | false=非流式
    max_tokens?: number; // 单次回复输出上限；0=不发送，由服务端默认值决定
    max_tokens_field?: string; // ""=max_tokens(默认) | "max_completion_tokens"（仅 openai 格式）
    session_header_key?: string; // 非空=每次请求带该 HTTP 头，头值=当前会话 session id；""=不发送
    retry?: LLMRetryOverride; // 本配置的重试覆盖；各项留 0 = 跟随全局重试策略
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // 轮询链的实际顺序 + 各配置的熔断状态。
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // 清除熔断，让下一次调用立刻重试该配置；不传 id = 全部清除。
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // 全局重试策略（五层各自的次数+间隔）。全 0 = 全部走内置默认。
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  controlTaskWorkflowStep: (id: string, step: number, action: "retry" | "cancel", requestKey?: string) =>
    post<{ original_task_resumed: boolean }>(`/tasks/${encodeURIComponent(id)}/agent-workflow/steps/${step}/${action}`, {request_key:requestKey}),
  probeTaskWorkflow: (id: string) => post<{state:string}>(`/tasks/${encodeURIComponent(id)}/agent-workflow/preflight`, {}),
  downloadTaskWorkflowSummary: async (id:string) => {
    const token=getToken();const response=await apiFetch(`/api/tasks/${encodeURIComponent(id)}/agent-workflow/summary`,{headers:token?{Authorization:`Bearer ${token}`}:{}});
    if(!response.ok)throw new Error("任务总结暂不可下载");const url=URL.createObjectURL(await response.blob());const anchor=document.createElement("a");anchor.href=url;anchor.download=`task-${id}-summary.md`;anchor.click();setTimeout(()=>URL.revokeObjectURL(url),0);
  },
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  conversationSidebar: () =>
    get<{ conversations: Conversation[]; projects?: ConversationProject[] }>("/conversations").then((r) => ({
      conversations: arr(r.conversations),
      projects: arr(r.projects),
    })),
  createConversationProject: (name: string) => post<ConversationProject>("/conversation-projects", { name }),
  renameConversationProject: (id: number, name: string) =>
    patch<ConversationProject>(`/conversation-projects/${id}`, { name }),
  deleteConversationProject: (id: number) => del<{ deleted: number }>(`/conversation-projects/${id}`),
  moveConversation: (id: number, project_id: number | null) =>
    patch<Conversation>(`/conversations/${id}/project`, { project_id }),
  agentDelegations: (id: number) => get<{
    items: Array<{ id: number; agent_key: string; agent_name: string; executor: "native" | "claude_sdk"; state: string; result: string; error: string; child_conversation_id: number; artifacts: Array<{path:string;size:number}>; delivered: boolean;requested_by_agent?:string;requested_by_intent_id?:number;executor_collected?:boolean }>;
    tasks?: Array<{execution?:import("./task-execution").TaskExecution;task_id:string;name:string;execution_agent:"worker"|"pentest"|"js_analyst"|"component_analyst";executor_analysis_enabled?:boolean;status:string;queued:boolean;paused:boolean;review_verdict:"pending"|"accepted"|"incomplete"|"blocked";review_note:string;collected:boolean;traffic_count:number;workflow?:TaskWorkflowView}>;
    concurrency?:{global_limit:number;per_controller_limit:number};
    task_mode:"collaborative"|"single";
    task_workers:number;
    executor: "agent" | "native" | "claude_sdk";
    can_delegate: boolean;
    parent: {id:number;parent_conversation_id:number;state:string;requested_by_agent?:string;requested_by_intent_id?:number} | null;
  }>(`/conversations/${id}/delegations`),
  setDelegationExecutor: (id: number, executor: "agent" | "native" | "claude_sdk") => patch<{ok:boolean}>(`/conversations/${id}/delegation-executor`, {executor}),
  setTaskMode:(id:number,mode:"collaborative"|"single",workers?:number)=>patch<{ok:boolean;task_workers:number}>(`/conversations/${id}/task-mode`,{mode,workers}),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null, task_context?: string, project_id?: number) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null, ...(task_context ? { task_context } : {}), project_id }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean; task_context?: string }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{
      items: Activity[];
      cursor: number;
      running: boolean;
      run_state?: Conversation["run_state"];
      supports_steer?: boolean;
      pending_steer?: number;
      pending_follow_up?: number;
    }>(`/conversations/${id}/messages?since=${since}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
      running: !!r.running,
      run_state: r.run_state ?? (r.running ? "running" : "idle"),
      supports_steer: r.supports_steer === true,
      pending_steer: r.pending_steer ?? 0,
      pending_follow_up: r.pending_follow_up ?? 0,
    })),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{
      items: Activity[];
      cursor: number;
      running: boolean;
      run_state?: Conversation["run_state"];
      hasMore: boolean;
      supports_steer?: boolean;
      pending_steer?: number;
      pending_follow_up?: number;
    }>(`/conversations/${id}/messages?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
      running: !!r.running,
      run_state: r.run_state ?? (r.running ? "running" : "idle"),
      hasMore: !!r.hasMore,
      supports_steer: r.supports_steer === true,
      pending_steer: r.pending_steer ?? 0,
      pending_follow_up: r.pending_follow_up ?? 0,
    }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (
    id: number,
    message: string,
    attachments?: ChatAttachment[],
    mode?: "steer" | "follow_up",
    thinkingLevel?: "adaptive" | "off" | "low" | "medium" | "high" | "",
  ) => {
    const body: Record<string, unknown> = { message, attachments };
    if (mode) body.mode = mode;
    if (thinkingLevel) body.thinking_level = thinkingLevel;
    return post<{ status: string; mode?: string; pending_steer?: number; pending_follow_up?: number }>(
      `/conversations/${id}/messages`,
      body,
    );
  },
  conversationBranches: (id: number) =>
    get<{
      session_id: string;
      leaf_id?: string;
      running: boolean;
      switching?: boolean;
      message_count: number;
      active_messages_preview: { role: string; preview: string }[];
      nodes: {
        entry_id: string;
        parent_entry_id?: string;
        kind: string;
        role?: string;
        preview?: string;
        branch_label?: string;
        depth: number;
        time?: string;
        safe?: boolean;
      }[];
      branches: {
        leaf_id: string;
        label?: string;
        depth: number;
        preview?: string;
        time?: string;
        active: boolean;
      }[];
    }>(`/conversations/${id}/branches`).then((r) => ({
      session_id: r.session_id ?? "",
      leaf_id: r.leaf_id ?? "",
      running: !!r.running,
      switching: !!r.switching,
      message_count: r.message_count,
      active_messages_preview: arr(r.active_messages_preview),
      nodes: arr(r.nodes),
      branches: arr(r.branches),
    })),
  switchConversationBranch: (
    id: number,
    payload: { target_entry_id: string; summarize?: boolean; summary?: string; label?: string },
  ) =>
    post<{
      previous_leaf_id?: string;
      target_entry_id?: string;
      leaf_id?: string;
      summary?: string;
      abandoned_count: number;
      message_count: number;
      active_messages_preview?: { role: string; preview: string }[];
      queue_clear_error?: string;
    }>(`/conversations/${id}/branches/switch`, payload),
  stopConversation: (id: number) => post<{ status: string; queue_clear_error?: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // 收尾提示词(超时/步数耗尽的 settlement 提示);prompt 空串=清除覆盖、用内置默认;
  // max_turns 省略则不动、传 0=用内置默认轮数
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // 任务级超时收尾词(仅 worker/planner);prompt 空=清除、用内置默认
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (仅自定义 agent)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      executor?: "native" | "claude_sdk";
      delegatable?: boolean;
      llm_profile_id?: number | null; // number=绑定；null=解绑(跟随任务/全局)；缺省=不动
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (内置工具目录) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (自定义工具)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- 资产同步 (AssetX x.bai.edu.kg 数据源) ----
  axStatus: () => get<AssetXStatus>("/sync/assetx/status"),
  axDatasource: (body: { url?: string; token?: string }) =>
    post<{ ok: boolean; url: string; configured: boolean; source: string }>("/sync/assetx/datasource", body),
  axVendors: (page = 1, size = 50, search = "") =>
    get<{ items: AssetXVendor[]; total: number; has_more: boolean }>(
      `/sync/assetx/vendors?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ items: arr(r.items), total: r.total ?? 0, has_more: !!r.has_more })),
  axScopes: (page = 1, size = 50, search = "") =>
    get<{ items: AssetXScope[]; total: number; has_more: boolean }>(
      `/sync/assetx/scopes?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ items: arr(r.items), total: r.total ?? 0, has_more: !!r.has_more })),
  axTasks: (page = 1, size = 50, search = "") =>
    get<{ items: AssetXTask[]; total: number; has_more: boolean }>(
      `/sync/assetx/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ items: arr(r.items), total: r.total ?? 0, has_more: !!r.has_more })),
  axSync: (body: {
    dimension: "vendor" | "scope" | "task" | "query";
    targets: string[];
    target_names?: Record<string, string>;
    query?: string;
    asset_types?: string[];
    create_company?: boolean;
    max_per_target?: number;
  }) => post<AssetXSyncResult>("/sync/assetx/sync", body),

  // ---- skills (文件系统) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. 已存在 / 缺少 SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await apiFetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `上传失败(${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill，按名称) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules（资产拦截：全局黑名单） ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (全局工具拦截范围) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await apiFetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await apiFetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (模型兜底审批,全局配置) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // 各工具调用次数；沿用列表的 task/q 筛选，统计的是整个结果集而非当前页。
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // 按模型聚合本任务的 token 用量（来自常开的 llm_usage 计量账本，逐次调用精确，
  // per-agent 绑定 / 轮询 / 中断消耗都覆盖）。
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- 一键更新 ----
  // 检查以后端为准：下载是后端做的，浏览器能连 GitHub 而服务器连不上的情况很常见
  // （服务器在内网、代理只配在浏览器上），那时点更新必然失败。
  // 后端对 GitHub 的查询结果有 30 分钟缓存（未认证的 GitHub API 是 60 次/小时/IP，
  // 顶栏每次整页加载都会查一次，不缓存会很快耗光配额）。force=true 强制回源，
  // 留给用户显式点「检查更新」时用。
  getUpdateSettings: () => get<UpdateSettings>("/update/settings"),
  saveUpdateSettings: (settings: UpdateSettings) => put<UpdateSettings>("/update/settings", settings),
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  // 202 即返回，实际下载在后台跑，进度走 /api/update/stream。
  applyUpdate: () => post<{ ok: boolean; target: string }>(`/update/apply`),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),

  // ---- 自进化中心（第 1 层经验记忆 + 第 2 层 Skill 补丁 + 第 3 层 Prompt 门禁演进） ----
  evolutionStatus: () => get<EvolutionStatus>("/evolution/status"),
  evolutionMemoryList: (params?: {
    status?: string;
    category?: string;
    keyword?: string;
    tags?: string;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.category) sp.set("category", params.category);
    if (params?.keyword) sp.set("keyword", params.keyword);
    if (params?.tags) sp.set("tags", params.tags);
    if (params?.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return get<EvolutionMemoryListResp>(`/evolution/memory${qs ? `?${qs}` : ""}`);
  },
  evolutionMemoryCreate: (body: {
    title: string;
    content: string;
    category?: string;
    status?: string;
    tags?: string[];
    trust?: number;
  }) => post<{ ok: boolean; entry: EvolutionMemoryEntry }>("/evolution/memory", body),
  evolutionMemoryPromote: (id: string, reviewedBy = "operator") =>
    post<{ ok: boolean; entry: EvolutionMemoryEntry }>(`/evolution/memory/${encodeURIComponent(id)}/promote`, {
      reviewed_by: reviewedBy,
    }),
  evolutionMemoryDeprecate: (id: string, reason = "operator_rollback") =>
    post<{ ok: boolean; entry: EvolutionMemoryEntry }>(`/evolution/memory/${encodeURIComponent(id)}/deprecate`, {
      reason,
    }),
  evolutionMemoryFeedback: (id: string, outcome: "success" | "failure" | "neutral") =>
    post<{ ok: boolean; entry: EvolutionMemoryEntry }>(`/evolution/memory/${encodeURIComponent(id)}/feedback`, {
      outcome,
    }),
  evolutionMemoryGovern: (opts?: { dry_run?: boolean; min_trust?: number; max_failure_rate?: number }) =>
    post<{ ok: boolean; stats: EvolutionGovernStats }>("/evolution/memory/govern", opts ?? {}),

  evolutionRuns: (params?: { task_id?: number; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return get<EvolutionRunsResp>(`/evolution/runs${qs ? `?${qs}` : ""}`);
  },

  evolutionSkillPatches: (status?: string) =>
    get<EvolutionSkillPatchesResp>(`/evolution/skill-patches${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  evolutionSkillPatchApply: (id: string, reviewedBy = "operator") =>
    post<{ ok: boolean; patch: EvolutionSkillPatch }>(
      `/evolution/skill-patches/${encodeURIComponent(id)}/apply`,
      { reviewed_by: reviewedBy },
    ),
  evolutionSkillPatchReject: (id: string, reason = "") =>
    post<{ ok: boolean; patch: EvolutionSkillPatch }>(
      `/evolution/skill-patches/${encodeURIComponent(id)}/reject`,
      { reason },
    ),
  evolutionSkillPatchRevert: (id: string, reason = "") =>
    post<{ ok: boolean; patch: EvolutionSkillPatch }>(
      `/evolution/skill-patches/${encodeURIComponent(id)}/revert`,
      { reason },
    ),

  evolutionPromptPatches: (status?: string) =>
    get<EvolutionPromptPatchesResp>(
      `/evolution/prompt-patches${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  evolutionPromptPatchCreate: (body: {
    target_agent: "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";
    patch_mode: "append" | "replace";
    title: string;
    rationale?: string;
    content: string;
  }) => post<{ ok: boolean; patch: EvolutionPromptPatch }>("/evolution/prompt-patches", body),
  evolutionPromptPatchEvaluate: (id: string, cases: EvolutionPromptEvalCaseInput[]) =>
    post<{ ok: boolean; patch: EvolutionPromptPatch }>(
      `/evolution/prompt-patches/${encodeURIComponent(id)}/evaluate`,
      { cases },
    ),
  evolutionPromptPatchAutoEvaluate: (
    id: string,
    opts?: { auto_apply?: boolean; trials?: number; concurrency?: number; case_ids?: string[] },
  ) =>
    post<{ ok: boolean; patch: EvolutionPromptPatch }>(
      `/evolution/prompt-patches/${encodeURIComponent(id)}/auto-evaluate`,
      opts ?? {},
    ),
  evolutionBenchmarks: (targetAgent?: string) =>
    get<EvolutionBenchmarksResp>(
      `/evolution/benchmarks${targetAgent ? `?target_agent=${encodeURIComponent(targetAgent)}` : ""}`,
    ),
  evolutionBenchmarkSave: (body: {
    id?: string;
    name: string;
    target_agent: "all" | "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";
    enabled?: boolean;
    weight?: number;
    tags?: string[];
    scenario_prompt: string;
    must_include_any?: string[][];
    must_not_include?: string[];
    expect_negative?: boolean;
  }) => post<{ ok: boolean; case: EvolutionBenchmarkCase }>("/evolution/benchmarks", body),
  evolutionBenchmarkDelete: (id: string) =>
    del<{ ok: boolean; deleted: string }>(`/evolution/benchmarks/${encodeURIComponent(id)}`),
  evolutionBenchmarkFromFinding: (findingId: number) =>
    post<{ ok: boolean; case: EvolutionBenchmarkCase }>(`/evolution/benchmarks/from-finding/${findingId}`, {}),
  evolutionTournament: (body: {
    target_agent: "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";
    focus?: string;
    variant_count?: number;
    auto_apply?: boolean;
    trials?: number;
  }) => post<{ ok: boolean; tournament: EvolutionTournamentResult }>("/evolution/tournament", body),
  evolutionPromptPatchApply: (id: string, opts?: { force?: boolean; reviewed_by?: string }) =>
    post<{ ok: boolean; patch: EvolutionPromptPatch }>(
      `/evolution/prompt-patches/${encodeURIComponent(id)}/apply`,
      opts ?? {},
    ),
  evolutionPromptPatchReject: (id: string, reason = "") =>
    post<{ ok: boolean; patch: EvolutionPromptPatch }>(
      `/evolution/prompt-patches/${encodeURIComponent(id)}/reject`,
      { reason },
    ),
  evolutionPromptPatchRevert: (id: string, reason = "") =>
    post<{ ok: boolean; patch: EvolutionPromptPatch }>(
      `/evolution/prompt-patches/${encodeURIComponent(id)}/revert`,
      { reason },
    ),
  evolutionTaskReflect: (taskId: number) =>
    post<{ ok: boolean; task_id: number; conversation_id: number; queued: boolean }>(
      `/evolution/tasks/${taskId}/reflect`,
      {},
    ),
  evolutionAutomationGet: () => get<EvolutionAutomationState>("/evolution/automation"),
  evolutionAutomationSave: (body: EvolutionAutomationConfig) =>
    put<{ ok: boolean; config: EvolutionAutomationConfig }>("/evolution/automation", body),
  evolutionAutomationRun: () =>
    post<{ ok: boolean; report: EvolutionAutomationRunReport }>("/evolution/automation/run", {}),
  evolutionAutomationEvents: (limit = 50) =>
    get<{ count: number; events: EvolutionAutoEvent[] }>(`/evolution/automation/events?limit=${limit}`),

  // ---- Harness² 2.0 递归护栏与双盲对比精炼 ----
  harness2Status: () => get<Harness2Status>("/evolution/harness2/status"),
  harness2Plugins: (params?: { scope?: string; agent_key?: string }) => {
    const sp = new URLSearchParams();
    if (params?.scope && params.scope !== "all") sp.set("scope", params.scope);
    if (params?.agent_key && params.agent_key !== "all") sp.set("agent_key", params.agent_key);
    const qs = sp.toString();
    return get<{ count: number; plugins: Harness2Plugin[] }>(`/evolution/harness2/plugins${qs ? `?${qs}` : ""}`);
  },
  harness2SavePlugin: (
    body: Partial<Harness2Plugin> & {
      name: string;
      scope: "invariant" | "domain";
      kind: Harness2PluginKind;
      message: string;
    },
  ) => post<{ ok: boolean; plugin: Harness2Plugin }>("/evolution/harness2/plugins", body),
  harness2TogglePlugin: (id: string, enabled: boolean) =>
    post<{ ok: boolean; plugin: Harness2Plugin }>(
      `/evolution/harness2/plugins/${encodeURIComponent(id)}/toggle`,
      { enabled },
    ),
  harness2DeletePlugin: (id: string) =>
    del<{ ok: boolean; deleted: string }>(`/evolution/harness2/plugins/${encodeURIComponent(id)}`),
  harness2Library: (params?: { scope?: string; domain_tag?: string; target_agent?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.scope && params.scope !== "all") sp.set("scope", params.scope);
    if (params?.domain_tag) sp.set("domain_tag", params.domain_tag);
    if (params?.target_agent && params.target_agent !== "all") sp.set("target_agent", params.target_agent);
    if (params?.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return get<{ count: number; entries: Harness2LibraryEntry[] }>(`/evolution/harness2/library${qs ? `?${qs}` : ""}`);
  },
  harness2Cycles: (limit = 15) =>
    get<{ count: number; cycles: Harness2CycleRecord[] }>(`/evolution/harness2/cycles?limit=${limit}`),
  harness2Refine: (body: {
    target_agent: string;
    task_id?: number;
    domain_tag?: string;
    focus?: string;
    mode?: "parallel" | "sequential";
    budget_k?: number;
    auto_apply?: boolean;
  }) => post<{ ok: boolean; cycle: Harness2CycleRecord }>("/evolution/harness2/refine", body),
  harness2Consolidate: () =>
    post<{ ok: boolean; report: Harness2ConsolidateReport }>("/evolution/harness2/consolidate", {}),

  // ---- P0: 黄金锚点库与双棘轮可解释初筛裁判 (2610.11464) ----
  graderStatus: () => get<GraderStatusResp>("/evolution/grader/status"),
  graderAnchors: () => get<{ count: number; anchors: GraderAnchor[] }>("/evolution/grader/anchors"),
  graderSaveAnchor: (body: Partial<GraderAnchor> & { title: string; gold_label: "confirmed" | "false_positive"; proof_snippet: string }) =>
    post<{ ok: boolean; anchor: GraderAnchor }>("/evolution/grader/anchors", body),
  graderDeleteAnchor: (id: string) =>
    del<{ ok: boolean; deleted: string }>(`/evolution/grader/anchors/${encodeURIComponent(id)}`),
  graderAnchorFromFinding: (findingId: number, goldLabel?: "confirmed" | "false_positive") =>
    post<{ ok: boolean; anchor: GraderAnchor }>(`/evolution/grader/anchors/from-finding/${findingId}`, {
      gold_label: goldLabel ?? "",
    }),
  graderSyncVerifiedAnchors: () =>
    post<{ ok: boolean; imported: number }>("/evolution/grader/anchors/sync-verified", {}),
  graderGradeFinding: (findingId: number) =>
    post<{ ok: boolean; evaluation: FindingGradeEvaluation }>(`/evolution/grader/grade/${findingId}`, {}),
  graderGradeBatch: () =>
    post<{ ok: boolean; graded: number; likely_true: number; high_fp_risk: number }>(
      "/evolution/grader/grade-batch",
      {},
    ),
  graderEvolve: (focus?: string) =>
    post<{ ok: boolean; run: GraderEvolutionRun }>("/evolution/grader/evolve", { focus: focus ?? "" }),
  graderActivateVersion: (id: string, autoHoldHighFPRisk?: boolean) =>
    post<{ ok: boolean; active_grader: FindingGraderSpec }>(
      `/evolution/grader/versions/${encodeURIComponent(id)}/activate`,
      autoHoldHighFPRisk !== undefined ? { auto_hold_high_fp_risk: autoHoldHighFPRisk } : {},
    ),

  // ---- P1: Exo 运行时热换打法与受保护内核 (2611.00463) ----
  exoStatus: () => get<ExoStatusResp>("/evolution/exo/status"),
  exoSavePolicy: (
    body: Partial<ExoTaskRuntimePolicy> & { task_id: number; active_profile: string },
  ) => post<{ ok: boolean; policy: ExoTaskRuntimePolicy }>("/evolution/exo/policies", body),
  exoResetPolicy: (taskId: number) =>
    del<{ ok: boolean; reset_task_id: number }>(`/evolution/exo/policies/${taskId}`),

  // ---- P2: Trusting Trust 反捷径防火墙与谱系隔离 (2609.17817) ----
  trustStatus: () => get<TrustGuardStatusResp>("/evolution/trust/status"),
  trustQuarantineTask: (taskId: number, reason?: string) =>
    post<{ ok: boolean; report: TrustQuarantineReport }>(`/evolution/trust/quarantine-task/${taskId}`, {
      reason: reason ?? "",
    }),

  // ---- P3: Hyperagents 跨站先验账本 & Meta-Harness 原始轨迹切片 (2603.19461 / 2603.28052) ----
  hyperStatus: () => get<HyperStatusResp>("/evolution/hyper/status"),
  hyperSaveContextPolicy: (body: Partial<ContextAssemblyPolicy>) =>
    put<{ ok: boolean; context_policy: ContextAssemblyPolicy }>("/evolution/hyper/context-policy", body),
  hyperRebuildPriors: () =>
    post<{ ok: boolean; count: number; priors: CrossTargetPriorEntry[] }>("/evolution/hyper/rebuild-priors", {}),
  hyperTraceSlice: (taskId: number, intentId?: number, maxSteps = 50) => {
    const sp = new URLSearchParams({ task_id: String(taskId), max_steps: String(maxSteps) });
    if (intentId && intentId > 0) sp.set("intent_id", String(intentId));
    return get<{ ok: boolean; trace: RawIntentTraceReport }>(`/evolution/hyper/trace-slice?${sp.toString()}`);
  },

  // ---- Next-Gen Evolution: Layer-2.5 Macros, Process Rewards, Metacognition & Counterfactual Replay ----
  evolutionMacros: (status?: string) =>
    get<{ count: number; macros: SynthesizedMacro[]; allowed_tools: string[] }>(
      `/evolution/macros${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  evolutionMacroCreate: (body: {
    name: string;
    description: string;
    domain_tag?: string;
    steps: MacroStep[];
    source_task_ids?: number[];
  }) => post<{ macro: SynthesizedMacro }>("/evolution/macros", body),
  evolutionMacrosMine: (body?: { task_id?: number; min_occurrences?: number }) =>
    post<{ count: number; mined: SynthesizedMacro[] }>("/evolution/macros/mine", body ?? {}),
  evolutionMacroApprove: (id: string, reviewedBy = "operator") =>
    post<{ macro: SynthesizedMacro }>(`/evolution/macros/${encodeURIComponent(id)}/approve`, {
      reviewed_by: reviewedBy,
    }),
  evolutionMacroRevert: (id: string, reviewedBy = "operator") =>
    post<{ macro: SynthesizedMacro }>(`/evolution/macros/${encodeURIComponent(id)}/revert`, {
      reviewed_by: reviewedBy,
    }),
  evolutionProcessRewards: (taskId?: number, limit = 30) => {
    const sp = new URLSearchParams({ limit: String(limit) });
    if (taskId && taskId > 0) sp.set("task_id", String(taskId));
    return get<{ count: number; reports: TrajectoryProcessReport[] }>(`/evolution/process-rewards?${sp.toString()}`);
  },
  evolutionMetacognition: () => get<MetacognitionReport>("/evolution/metacognition"),
  evolutionMetacognitionRecord: (body: {
    agent_key: string;
    task_id?: number;
    finding_id?: number;
    category?: string;
    predicted_prob: number;
    outcome: number;
    source?: string;
  }) =>
    post<{ sample: CalibrationSample; report: MetacognitionReport }>("/evolution/metacognition/record", body),
  evolutionCounterfactualSlices: (agent?: string, limit = 50) => {
    const sp = new URLSearchParams({ limit: String(limit) });
    if (agent) sp.set("agent", agent);
    return get<{ count: number; slices: CounterfactualSlice[] }>(`/evolution/counterfactual/slices?${sp.toString()}`);
  },
  evolutionCounterfactualSliceCreate: (body: {
    agent_key: string;
    task_id?: number;
    category?: string;
    context_excerpt: string;
    original_failed_action: string;
    root_cause: string;
    expected_pivot: string;
    forbidden_pattern?: string;
  }) => post<{ slice: CounterfactualSlice }>("/evolution/counterfactual/slices", body),
  evolutionCounterfactualReplay: (body: {
    patch_id?: string;
    target_agent?: string;
    baseline_prompt?: string;
    candidate_prompt?: string;
    max_slices?: number;
    use_llm?: boolean;
  }) => post<CounterfactualReplayReport>("/evolution/counterfactual/replay", body),

  // ---- 源码审计 (Code Audit) ----
  codeAuditRules: () =>
    get<{ rules: CodeAuditRule[]; total: number; categories: Record<string, number> }>("/code-audit/rules"),
  codeAuditProjects: () =>
    get<{ projects: CodeAuditProject[]; total: number }>("/code-audit/projects"),
  codeAuditProject: (id: number) =>
    get<{ project: CodeAuditProject; scans: CodeAuditScan[] }>(`/code-audit/projects/${id}`),
  codeAuditCreateProject: (body: {
    name?: string;
    source_type: "git" | "local";
    source_url: string;
    branch?: string;
    token?: string;
    task_id?: number;
    auto_scan?: boolean;
    scan_mode?: "static" | "hybrid";
  }) => post<{ project: CodeAuditProject; scan?: CodeAuditScan }>("/code-audit/projects", body),
  codeAuditUploadProject: async (
    file: File,
    opts?: { name?: string; task_id?: number; auto_scan?: boolean; scan_mode?: "static" | "hybrid" },
  ) => {
    const fd = new FormData();
    fd.append("file", file);
    if (opts?.name) fd.append("name", opts.name);
    if (opts?.task_id) fd.append("task_id", String(opts.task_id));
    if (opts?.auto_scan) fd.append("auto_scan", "1");
    if (opts?.scan_mode) fd.append("scan_mode", opts.scan_mode);
    const token = getToken();
    const r = await apiFetch("/api/code-audit/projects/upload", {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({ error: `上传失败 (${r.status})` }));
      throw new Error(err.error ?? `上传失败 (${r.status})`);
    }
    return r.json() as Promise<{ project: CodeAuditProject; scan?: CodeAuditScan }>;
  },
  codeAuditDeleteProject: (id: number) =>
    del<{ ok: boolean; deleted: number }>(`/code-audit/projects/${id}`),
  codeAuditSyncProject: (id: number) =>
    post<{ project: CodeAuditProject }>(`/code-audit/projects/${id}/sync`, {}),
  codeAuditProjectTree: (id: number, q = "") =>
    get<{ files: string[]; total: number; languages: Record<string, number> }>(
      `/code-audit/projects/${id}/tree${q ? `?q=${encodeURIComponent(q)}` : ""}`,
    ),
  codeAuditReadFile: (id: number, path: string) =>
    get<CodeAuditFileContent>(`/code-audit/projects/${id}/file?path=${encodeURIComponent(path)}`),
  codeAuditStartScan: (id: number, opts?: { mode?: "static" | "hybrid"; rule_packs?: string[] }) =>
    post<{ scan: CodeAuditScan }>(`/code-audit/projects/${id}/scans`, opts ?? {}),
  codeAuditListScans: (id: number) =>
    get<{ scans: CodeAuditScan[] }>(`/code-audit/projects/${id}/scans`),
  codeAuditCancelScan: (scanId: number) =>
    post<{ ok: boolean }>(`/code-audit/scans/${scanId}/cancel`, {}),
  codeAuditFindings: (params?: {
    project_id?: number;
    scan_id?: number;
    severity?: string;
    category?: string;
    status?: string;
    language?: string;
    q?: string;
    limit?: number;
    offset?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.project_id) sp.set("project_id", String(params.project_id));
    if (params?.scan_id) sp.set("scan_id", String(params.scan_id));
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.category) sp.set("category", params.category);
    if (params?.status) sp.set("status", params.status);
    if (params?.language) sp.set("language", params.language);
    if (params?.q) sp.set("q", params.q);
    if (params?.limit) sp.set("limit", String(params.limit));
    if (params?.offset) sp.set("offset", String(params.offset));
    const qs = sp.toString();
    return get<{ items: CodeAuditFinding[]; total: number }>(`/code-audit/findings${qs ? `?${qs}` : ""}`);
  },
  codeAuditUpdateFinding: (id: number, status: CodeAuditFinding["status"]) =>
    patch<{ finding: CodeAuditFinding }>(`/code-audit/findings/${id}`, { status }),
  codeAuditAIAnalyzeFinding: (id: number) =>
    post<{ finding: CodeAuditFinding }>(`/code-audit/findings/${id}/ai-analyze`, {}),
  codeAuditPromoteFinding: (id: number, body: { task_id: number; route_path?: string; http_method?: string }) =>
    post<{ ok: boolean; source_sink_id: number; task_id: number; finding: CodeAuditFinding }>(
      `/code-audit/findings/${id}/promote`,
      body,
    ),

  // ---- Commit 情报 (Commit Intelligence) ----
  commitIntelStats: () => get<CommitIntelStats>("/commit-intel/stats"),
  commitIntelRepos: () => get<{ repos: CommitIntelRepo[]; total: number }>("/commit-intel/repos"),
  commitIntelCreateRepo: (body: {
    name?: string;
    repo_url: string;
    provider?: "github" | "gitlab" | "git";
    branch?: string;
    token?: string;
    enabled?: boolean;
    auto_ai?: boolean;
    poll_interval_min?: number;
    max_commits?: number;
    tags?: string[];
    sync_now?: boolean;
  }) => post<{ repo: CommitIntelRepo }>("/commit-intel/repos", body),
  commitIntelUpdateRepo: (
    id: number,
    body: Partial<{
      name: string;
      repo_url: string;
      provider: "github" | "gitlab" | "git";
      branch: string;
      token: string;
      enabled: boolean;
      auto_ai: boolean;
      poll_interval_min: number;
      max_commits: number;
      tags: string[];
    }>,
  ) => put<{ repo: CommitIntelRepo }>(`/commit-intel/repos/${id}`, body),
  commitIntelDeleteRepo: (id: number) =>
    del<{ ok: boolean; deleted: number }>(`/commit-intel/repos/${id}`),
  commitIntelSyncRepo: (id: number) =>
    post<{ ok: boolean; inserted: number; security_commits: number; repo: CommitIntelRepo }>(
      `/commit-intel/repos/${id}/sync`,
      {},
    ),
  commitIntelSyncAll: () =>
    post<{ ok: boolean; queued_repos: number }>("/commit-intel/sync-all", {}),
  commitIntelItems: (params?: {
    repo_id?: number;
    security_only?: boolean;
    category?: string;
    severity?: string;
    status?: string;
    starred?: boolean;
    q?: string;
    limit?: number;
    offset?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.repo_id) sp.set("repo_id", String(params.repo_id));
    if (params?.security_only) sp.set("security_only", "1");
    if (params?.starred) sp.set("starred", "1");
    if (params?.category) sp.set("category", params.category);
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.status) sp.set("status", params.status);
    if (params?.q) sp.set("q", params.q);
    if (params?.limit) sp.set("limit", String(params.limit));
    if (params?.offset) sp.set("offset", String(params.offset));
    const qs = sp.toString();
    return get<{ items: CommitIntelItem[]; total: number }>(`/commit-intel/items${qs ? `?${qs}` : ""}`);
  },
  commitIntelItem: (id: number) =>
    get<{ item: CommitIntelItem }>(`/commit-intel/items/${id}`),
  commitIntelUpdateItem: (id: number, body: { status?: CommitIntelItem["status"]; starred?: boolean }) =>
    patch<{ item: CommitIntelItem }>(`/commit-intel/items/${id}`, body),
  commitIntelAIAnalyze: (id: number) =>
    post<{ item: CommitIntelItem }>(`/commit-intel/items/${id}/ai-analyze`, {}),

  // Online Reflexion 共享反思板 + LATS 分支健康度 + Bootstrap 策略
  taskReflections: (taskId: string, activeOnly = false, limit = 100) =>
    get<{
      reflections: TaskReflection[];
      active_total?: number;
      total?: number;
      branch_health: BranchHealth[];
      strategy: ExplorationStrategyConfig;
    }>(`/tasks/${taskId}/reflections?limit=${limit}${activeOnly ? "&active=true" : ""}`),
  createTaskReflection: (
    taskId: string,
    body: {
      category: TaskReflection["category"];
      target?: string;
      failed_action: string;
      root_cause: string;
      next_strategy?: string;
      severity?: TaskReflection["severity"];
      intent_id?: number;
    },
  ) =>
    post<{ id: number; deduplicated: boolean; reflection?: TaskReflection }>(
      `/tasks/${taskId}/reflections`,
      body,
    ),
  toggleTaskReflection: (taskId: string, rid: number, active: boolean) =>
    patch<{ ok: boolean; id: number; active: boolean }>(
      `/tasks/${taskId}/reflections/${rid}`,
      { active },
    ),
  deleteTaskReflection: (taskId: string, rid: number) =>
    del<{ ok: boolean; id: number }>(`/tasks/${taskId}/reflections/${rid}`),
  explorationStrategy: () =>
    get<ExplorationStrategyConfig>("/settings/exploration-strategy"),
  updateExplorationStrategy: (cfg: ExplorationStrategyConfig) =>
    put<ExplorationStrategyConfig>("/settings/exploration-strategy", cfg),

  // ---- Phase 2: 漏洞情报（vulnintel） ----
  vulnintelStatus: () =>
    get<VulnIntelStatus>("/vulnintel/status").then((r) => ({
      ...r,
      sources: arr(r.sources),
      counts: r.counts ?? { cves: 0, kev: 0, pocs: 0, epss: 0 },
    })),
  vulnintelSaveConfig: (patchBody: VulnIntelConfigPatch) =>
    put<{ ok: boolean }>("/vulnintel/config", patchBody),
  vulnintelSyncNow: () => post<{ accepted: boolean }>("/vulnintel/sync", {}),
  vulnintelSyncCancel: () => post<{ cancelling: boolean }>("/vulnintel/sync/cancel", {}),
  vulnintelProbe: (proxy?: string) =>
    post<{ proxy: string; effective: boolean; results: VulnIntelProbeRow[] }>("/vulnintel/probe", {
      proxy: proxy || undefined,
    }).then((r) => ({ ...r, results: arr(r.results) })),
  vulnintelSearch: (q: {
    product?: string;
    vendor?: string;
    version?: string;
    kev?: boolean;
    days?: number;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.product?.trim()) p.set("product", q.product.trim());
    if (q.vendor?.trim()) p.set("vendor", q.vendor.trim());
    if (q.version?.trim()) p.set("version", q.version.trim());
    if (q.kev) p.set("kev", "true");
    if (q.days && q.days > 0) p.set("days", String(q.days));
    if (q.limit && q.limit > 0) p.set("limit", String(q.limit));
    return get<VulnIntelSearchResult>(`/vulnintel/search?${p.toString()}`).then((r) => ({
      count: r.count ?? 0,
      vulnerabilities: arr(r.vulnerabilities),
      recent: arr(r.recent),
    }));
  },

  // ---- Phase 2: 知识库（KB v2） ----
  knowledgeList: (params?: {
    q?: string;
    status?: string;
    layer?: string;
    origin?: string;
    product?: string;
    vuln_class?: string;
    min_quality?: number;
    page?: number;
    page_size?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set("q", params.q);
    if (params?.status) sp.set("status", params.status);
    if (params?.layer) sp.set("layer", params.layer);
    if (params?.origin) sp.set("origin", params.origin);
    if (params?.product) sp.set("product", params.product);
    if (params?.vuln_class) sp.set("vuln_class", params.vuln_class);
    if (params?.min_quality && params.min_quality > 0) sp.set("min_quality", String(params.min_quality));
    if (params?.page) sp.set("page", String(params.page));
    if (params?.page_size) sp.set("page_size", String(params.page_size));
    const qs = sp.toString();
    return get<{ entries: KnowledgeEntry[]; total: number; page: number; page_size: number }>(
      `/knowledge${qs ? `?${qs}` : ""}`,
    ).then((r) => ({ ...r, entries: arr(r.entries) }));
  },
  knowledgeStats: () =>
    get<{ counts: Record<string, number> }>("/knowledge/stats").then((r) => r.counts ?? {}),
  knowledgeFacets: (status?: string) =>
    get<{ facets: KnowledgeFacets }>(
      `/knowledge/facets${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ).then((r) => ({
      products: arr(r.facets?.products),
      vuln_classes: arr(r.facets?.vuln_classes),
      platforms: arr(r.facets?.platforms),
      cve_ids: arr(r.facets?.cve_ids),
    })),
  knowledgeRetrievalStats: (days = 7) =>
    get<KnowledgeRetrievalStats>(`/knowledge/retrieval-stats?days=${days}`),
  createKnowledge: (input: KnowledgeEntryInput) => post<KnowledgeEntry>("/knowledge", input),
  updateKnowledge: (id: number, input: KnowledgeEntryInput) =>
    patch<KnowledgeEntry>(`/knowledge/${id}`, input),
  deleteKnowledge: (id: number) => del<{ deleted?: boolean }>(`/knowledge/${id}`),

  // ---- 多模型合议 & 高阶方案升阶 ----
  councilConfig: () =>
    get<CouncilConfigResponse>("/council/config").then((r) => ({
      config: {
        ...r.config,
        council_profile_ids: arr(r.config?.council_profile_ids),
      },
      profiles: arr(r.profiles),
    })),
  saveCouncilConfig: (cfg: CouncilConfig) =>
    put<{ config: CouncilConfig }>("/council/config", cfg).then((r) => ({
      ...r.config,
      council_profile_ids: arr(r.config?.council_profile_ids),
    })),
  // ---- 双层蜂群全局 Worker 配额调度 ----
  swarmQuota: () =>
    get<SwarmQuotaResponse>("/swarm/quota").then((r) => ({
      config: r.config,
      snapshot: {
        ...r.snapshot,
        tasks: arr(r.snapshot?.tasks),
      },
    })),
  saveSwarmQuota: (cfg: SwarmQuotaConfig) =>
    put<SwarmQuotaResponse>("/swarm/quota", cfg).then((r) => ({
      config: r.config,
      snapshot: {
        ...r.snapshot,
        tasks: arr(r.snapshot?.tasks),
      },
    })),
  taskCouncilHistory: (taskId: string | number) =>
    get<TaskCouncilResponse>(`/tasks/${encodeURIComponent(String(taskId))}/council`).then((r) => ({
      ...r,
      items: arr(r.items).map((item) => ({ ...item, opinions: arr(item.opinions) })),
    })),
  triggerTaskCouncil: (taskId: string | number, focus?: string) =>
    post<CouncilRecord>(`/tasks/${encodeURIComponent(String(taskId))}/council`, { focus: focus ?? "" }).then((r) => ({
      ...r,
      opinions: arr(r.opinions),
    })),
};
