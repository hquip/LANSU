// LANSU domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

// Keep these limits aligned with db.MaxTaskRemarkRunes and db.MaxTaskWorkerCount.
export const MAX_TASK_REMARK_RUNES = 2000;
export const MAX_TASK_WORKER_COUNT = 50;

// Parse the optional worker-count input without silently changing invalid values.
// An empty field means 0 (use the global default); every other value must be an
// integer in the backend's accepted range.
export function parseWorkerCountInput(value: string): number | null {
  const trimmed = value.trim();
  if (trimmed === "") return 0;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return null;
  if (parsed < 0 || parsed > MAX_TASK_WORKER_COUNT) return null;
  return parsed;
}

export interface Task {
  distinct_findings?: FindingDistinctStats;
  id: string;
  remark?: string;
  worker_count?: number; // 本任务 Worker 数;0/缺省=用全局默认
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  no_result_seconds?: number;
  no_result_min_findings?: number;
  no_result_min_severity?: "" | "low" | "medium" | "high" | "critical";
  stop_reason?: string;
  created_at: string;
  created_unix?: number;
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  run_seconds?: number; // backend-computed active runtime seconds
  active_run_seconds?: number; // completed running segments in seconds
  run_segment_started_unix?: number; // current running segment start; 0 when inactive
  paused?: boolean;
  pause_reason?: string;
  reconnect?: { attempt: number; max: number; next_at?: number; exhausted: boolean; last_error?: string };
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  share_global_assets?: boolean; // opt-in global asset visibility; default false
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  remark?: string; // 预设备注
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  worker_count?: number; // 预设 Worker 数;0/缺省=用全局默认
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
  zone?: "internet" | "boundary" | "internal";
  zone_reason?: string;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  content_version?: number;
  lite?: boolean;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  verification_state?: string;
  verification_version?: number;
  case_id?: string;
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  report_conversation_id?: number;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  task_stop_reason?: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 的计数跟随列表筛选，不受分页影响；类型和任务选项保留全局范围。
export interface FindingStats {
  verification?: {
    auto_review: boolean;
    confirmed: number;
    candidate: number;
    evidence_ready: number;
    inconclusive: number;
    false_positive: number;
    suppressed: number;
    legacy: number;
    human_confirmed: number;
    human_false_positive: number;
    human_precision: number | null;
    severity: Record<string, number>;
  };
  distinct?: FindingDistinctStats;
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  timeDirection?: "asc" | "desc"; // Missing = newest first; secondary to severity when sort="severity".
  from?: string; // ISO timestamp, inclusive
  to?: string; // ISO timestamp, inclusive
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "progress" // transient engine status (e.g. waiting for the model); shown only while latest
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface PhaseTelemetry {
  queue_wait_ms?: number;
  compaction_ms?: number;
  model_ms?: number;
  first_token_ms?: number;
  tool_ms?: number;
  elapsed_ms?: number;
  steps?: number;
  model_calls?: number;
  tool_calls?: number;
  compactions?: number;
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
    read_memo_hit?: boolean;
    telemetry?: PhaseTelemetry;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

export interface TaskSchedule {
  id: number;
  name: string;
  remark?: string;
  enabled: boolean;
  timezone_mode: "beijing" | "system";
  timezone?: string;
  schedule_type: "once" | "weekly";
  run_date?: string;
  end_date?: string;
  weekdays: number[];
  start_time: string;
  end_time?: string;
  start_immediately: boolean;
  status: "waiting" | "running" | "outside" | "completed" | "error" | "paused";
  last_window_key?: string;
  last_transition_at?: string;
  last_error?: string;
  next_start?: string;
  next_end?: string;
  run_count?: number;
  last_run_at?: string;
  task_ids: number[];
  history?: Array<{
    id: number;
    task_id?: number;
    action: string;
    success: boolean;
    message: string;
    created_at: string;
  }>;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ConversationProject {
  id: number;
  name: string;
}

export interface Conversation {
  task_context?: string;
  parent_conversation_id?: number | null;
  executions?: import("./task-execution").TaskExecution[];
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  run_state?: "idle" | "queued" | "running";
  agent_key: string;
  title: string;
  project_id?: number | null;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Global per-model token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ModelUsage {
  model: string;
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  by_model: ModelUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  /** 是否向可见 Agent 暴露浏览器 MCP 的截图工具。默认关闭。 */
  browser_screenshot_enabled?: boolean;
  /** 是否在报告截图右上角显示截图保存时间。默认关闭。 */
  browser_screenshot_timestamp_enabled?: boolean;
  /** 是否向 Agent 注入统一 OPSEC 准则。默认关闭。 */
  opsec_enabled?: boolean;
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  task_intelligence_enabled: boolean; // 默认关闭；关闭不注入情报工具或提示
  task_auto_title_enabled: boolean; // Agent 创建任务时自动生成任务名称
  chat_auto_title_enabled: boolean; // 对话首条消息后自动生成会话标题
  aux_llm_profile_id?: number | null; // 可选辅助轻量 LLM（压缩摘要/自动标题/分支摘要/浅层侦察）
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set / serper_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "serper" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  serper_key_set: boolean;
  deepseek_search_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  serper_search_api_key?: string;
  deepseek_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  proxy_pool?: ProxyPoolEntry[];
  proxy_pool_active_id?: string;
  proxy_pool_switch_log?: ProxySwitchLog[];
  proxy_rotate_timed_enabled?: boolean;
  proxy_rotate_interval_seconds?: number;
  proxy_rotate_on_failure?: boolean;
  proxy_rotate_strategy?: "sequential" | "random" | "sticky_host";
  proxy_health_fail_threshold?: number;
  proxy_health_cooldown_seconds?: number;
  proxy_health_check_interval_seconds?: number;
  proxy_reconnect_max_attempts?: number;
  proxy_reconnect_interval_seconds?: number;
  show_egress_ip?: boolean; // 在顶栏显示直连 / 全局代理出口 IP；默认关闭
  egress_probe_url?: string; // 自定义 IP 探测服务；空=默认公共回显服务
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  worker_pools: WorkerPool[];
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // Native xbai context archives. The old field is a read-compatible alias.
  xbai_context?: boolean;
  noa_compaction?: boolean;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

export interface ProxyPoolEntry {
  id: string;
  url: string;
  name?: string;
  remark?: string;
  enabled: boolean;
  egress_ip?: string;
  latency_ms?: number;
  last_error?: string;
  last_checked_at?: string;
  consecutive_failures: number;
  health: "healthy" | "unhealthy-cooling" | "disabled" | string;
}

export interface ProxySwitchLog {
  at: string;
  from: string;
  to: string;
  reason: string;
}

export interface WorkerPool {
  profile_id: string;
  workers: number;
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses" | "gemini" | "jev";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  delegatable?: boolean;
  executor?: "native" | "claude_sdk";
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  runtime_state?: string;
  runtime_reason?: string;
  effective_enabled?: boolean;
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

export interface SystemMetricValue {
  used_bytes: number;
  total_bytes: number;
  percent: number;
}

export interface SystemMetrics {
  scope: "container" | "unsupported" | string;
  supported: boolean;
  timestamp: string;
  container_metrics: boolean;
  cpu: SystemMetricValue;
  memory: SystemMetricValue;
  disk: SystemMetricValue;
  data_disk: SystemMetricValue;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "manual" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 每次模型审批调用的超时
  retry_count: number; // 审批失败后的额外重试次数，0 = 不重试
  retry_interval_ms: number; // 审批重试间隔（毫秒），0 = 立即重试
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
  incomplete_script_action: "ask" | "model"; // 脚本快照不完整时：人工审查或继续模型审查
  confidence_threshold: number; // Jev 置信度低于此值时转人工
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "manual" | "unknown";
  q?: string;
  from?: string;
  to?: string;
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  script_capture_status?: "not_applicable" | "complete" | "incomplete";
  script_files?: {
    path: string;
    source?: "file" | "command";
    sha256?: string;
    bytes?: number;
    content?: string;
    complete?: boolean;
    truncated?: boolean;
    read_error?: string;
  }[];
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  capture_source?: {
    binding_id: string;
    task_id: number;
    mode: string;
    relation: string;
    peer: string;
    flow_id: string;
    observed_at_ns: number;
  };
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

export interface RepeaterSendRequest {
  method: string;
  http_version?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout_ms?: number;
  insecure_skip_verify?: boolean;
  use_recording_proxy?: boolean;
}

export interface RepeaterSendResponse {
  status: number;
  status_text: string;
  proto: string;
  headers: Record<string, string[]>;
  body: string;
  body_truncated: boolean;
  body_bytes: number;
  elapsed_ms: number;
  url: string;
  error?: string;
}

export interface UpdateSettings {
  proxy: string;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（lansu.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}
export interface FindingCase {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: Severity | "";
  severity_reason: string;
  report?: string;
  version: number;
  report_version: number;
  active: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  created_at: string;
}
export interface FindingCaseListRow {
  task_name?: string;
  task_description?: string;
  assets?: FindingAsset[];
  asset_count?: number;
  last_found_at?: string;
  case?: FindingCase | null;
  finding?: Finding;
  matched_ids: number[];
}
export interface FindingCasePage {
  matching_reports?: number;
  items: FindingCaseListRow[];
  total: number;
  page: number;
  page_size: number;
  stats: FindingDistinctStats;
}
export interface FindingCaseEvent {
  id: string;
  action: string;
  actor: string;
  reason: string;
  finding_ids: number[];
  created_at: string;
}
export interface FindingCaseDetail {
  case: FindingCase;
  events: FindingCaseEvent[];
}
export interface FindingCaseSuggestion {
  id: string;
  task_id: string;
  left_id: string;
  right_id: string;
  finding_ids: string[];
  title: string;
  reason: string;
  state: string;
}
export interface FindingCaseReviewRun {
  conversation_id: number;
  task_id: string;
  state: "queued" | "running" | "done" | "failed";
  error: string;
}

export type IntelligenceKind = "credential" | "lead" | "sensitive_data";
export interface CredentialAccount {
  label?: string;
  username?: string;
  password?: string;
  token?: string;
  cookie?: string;
  endpoint?: string;
  protocol?: string;
}
export interface CredentialTraffic {
  id: string;
  url: string;
  method: string;
  status: number;
  side: string;
  excerpt: string;
  accounts: number[];
}
export interface CredentialAnalysis {
  state: "queued" | "processing" | "ready" | "error";
  method?: "rules" | "agent";
  accounts: CredentialAccount[] | null;
  traffic: CredentialTraffic[] | null;
  traffic_state: string;
  traffic_note?: string;
  note?: string;
  error?: string;
  model?: string;
  input_tokens: number;
  output_tokens: number;
  processed_at?: string;
}
export interface CredentialTrafficDetail {
  reference: CredentialTraffic;
  req?: string;
  resp?: string;
  unavailable: boolean;
}
export interface TaskIntelligence {
  credentials?: CredentialAnalysis;
  source_session?: string;
  id: number;
  task_id: number;
  node_id?: number;
  kind: IntelligenceKind;
  title: string;
  content: string;
  evidence: string;
  confidence: "observed" | "inferred";
  status: string;
  asset_ids: number[];
  worker: string;
  created_at: string;
  updated_at: string;
  inherited: boolean;
}
export interface IntelligencePage {
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  items: TaskIntelligence[];
  total: number;
  counts: Record<IntelligenceKind, number>;
  enabled: boolean;
}

// ---- 出口代理连通性测试（POST /api/settings/proxy/test）----
export interface EgressProbeResult {
  ok: boolean;
  exit_ip?: string;
  via?: "direct" | "http" | "https" | "socks5";
  via_label?: string;
  latency_ms: number;
  error?: string;
  // 每个地址的明细：区分"连不上代理"和"代理通但出不了网"。
  probes: {
    url: string;
    ok: boolean;
    ip?: string;
    latency_ms: number;
    error?: string;
  }[];
}

// 报告里的一行：① 直连 / ② 经全局代理。
export interface EgressCheck {
  key: "direct" | "global";
  label: string;
  path?: string;
  skipped?: boolean;
  skip_reason?: string;
  result: EgressProbeResult;
}

export interface EgressReport {
  ok: boolean;
  capture: boolean;
  configured: string;
  // agent_proxy 是 Agent 实际使用的代理地址：捕获开时是流量捕获的地址，不是输入框里的值。
  agent_proxy: string;
  checks: EgressCheck[];
  warnings?: string[];
}

export type AgentRuntimeSettings = {
  lean_mode?: boolean;
  finding_judge?: boolean;
  finding_judge_profile_id?: number;
  subagents: boolean;
  max_depth: number;
  max_parallel: number;
  child_max_turns: number;
  max_agents: number;
  max_models: number;
  per_endpoint: number;
  sandbox: {
    backend: string;
    profile?: string;
    worker: string;
    image: string;
    network: string;
    memory_mb: number;
    cpus?: number;
    tmpfs_mb?: number;
    pids_limit?: number;
    idle_ttl_seconds?: number;
    allow_net_raw?: boolean;
    allow_cidrs?: string[];
    callback_ports?: string;
    timeout_seconds: number;
  };
};
export type NativeAgentSession = {
  id: string;
  parent_id?: string;
  name?: string;
  role?: string;
  generation: string;
  state: string;
  phase: string;
  last_tool?: string;
  error?: string;
  verified: boolean;
  usage?: { input: number; output: number };
  created: string;
};

// Task-relative, read-only file browser.
export interface TaskFileEntry extends WorkspaceEntry {
  symlink: boolean;
  intent_id?: number;
  intent_title?: string;
  intent_state?: string;
}
export interface TaskFileListing {
  path: string;
  entries: TaskFileEntry[];
  total: number;
  size: number;
  truncated: boolean;
  missing: boolean;
}

// ---- Evolution (3-layer self-evolution + role division) ----

export interface EvolutionRoleInfo {
  role: string;
  responsibility: string;
  memory_access: string;
}

export interface EvolutionAutomationConfig {
  enabled: boolean;
  cycle_interval_minutes: number;
  auto_benchmark_from_finding: boolean;
  auto_promote_memory: boolean;
  auto_promote_min_success: number;
  auto_promote_min_trust: number;
  auto_apply_skill_patches: boolean;
  auto_evaluate_prompts: boolean;
  auto_apply_prompt_patches: boolean;
  max_draft_prompts_per_cycle: number;
  use_llm_judge: boolean;
  auto_tournament_enabled: boolean;
  tournament_interval_hours: number;
  max_tournaments_per_day: number;
  tournament_min_new_runs: number;
  tournament_roles: string[];
  canary_rollback_enabled: boolean;
  canary_window_runs: number;
  canary_max_tool_failure_rate: number;
  canary_max_false_positives: number;
  auto_harness2_enabled?: boolean;
  harness2_interval_hours?: number;
  harness2_min_failed_runs?: number;
}

export interface EvolutionAutomationRuntime {
  last_cycle_at?: string;
  last_tournament_at?: string;
  last_tournament_role?: string;
  tournament_day?: string;
  tournaments_today: number;
  last_run_count_at_trn: number;
  last_harness2_at?: string;
  last_harness2_role?: string;
}

export interface EvolutionAutoEvent {
  id: string;
  timestamp: string;
  kind: string;
  target?: string;
  status: "ok" | "skipped" | "rolled_back" | "error" | string;
  summary: string;
  detail?: string;
}

export interface EvolutionAutomationState {
  config: EvolutionAutomationConfig;
  runtime: EvolutionAutomationRuntime;
  running: boolean;
  observing_canaries: number;
  events?: EvolutionAutoEvent[];
  recent_events?: EvolutionAutoEvent[];
}

export interface EvolutionAutomationRunReport {
  started_at: string;
  finished_at: string;
  manual: boolean;
  memories_deprecated: number;
  memories_deduplicated: number;
  memories_promoted: number;
  skill_patches_applied: number;
  prompts_evaluated: number;
  prompts_applied: number;
  tournament_ran: boolean;
  tournament_target?: string;
  tournament_winner_id?: string;
  harness2_ran?: boolean;
  harness2_cycle_id?: string;
  harness2_applied?: number;
  plugins_merged?: number;
  zombies_hibernated?: number;
  reflections_promoted?: number;
  macros_mined?: number;
  canaries_graduated: number;
  canaries_rolled_back: number;
  notes?: string[];
}

export interface EvolutionPromptCanary {
  status: "observing" | "graduated" | "rolled_back";
  applied_at: string;
  baseline_failure_rate: number;
  window_runs: number;
  observed_runs: number;
  observed_tool_calls: number;
  observed_tool_failures: number;
  observed_no_yield_runs?: number;
  observed_confirmed: number;
  observed_false_positives: number;
  last_checked_at?: string;
  decision_reason?: string;
}

export interface EvolutionStatus {
  roles: EvolutionRoleInfo[];
  layer1_memory: {
    project: string;
    counts: Record<string, number>;
    avg_active_trust: number;
  };
  layer2_skill_patches: {
    total: number;
    counts: Record<string, number>;
  };
  layer3_prompt_patches: {
    total: number;
    counts: Record<string, number>;
    eligible_roles: string[];
  };
  automation?: EvolutionAutomationState;
  recent_runs_count: number;
  benchmarks_count?: number;
}

export type EvolutionMemoryStatus = "active" | "draft" | "deprecated";

export interface EvolutionMemoryEntry {
  id: string;
  time: string;
  updated_at?: string;
  project?: string;
  category: string;
  status?: EvolutionMemoryStatus;
  version?: number;
  title?: string;
  content?: string;
  lesson?: string;
  tags?: string[];
  source?: string;
  trust?: number;
  hits?: number;
  success?: number;
  failure?: number;
  last_used?: string;
  metadata?: Record<string, unknown>;
  quality?: number;
  success_rate?: number;
}

export interface EvolutionMemoryListResp {
  project: string;
  count: number;
  entries: EvolutionMemoryEntry[];
}

export interface EvolutionGovernStats {
  before: number;
  after: number;
  removed: number;
  deprecated?: number;
  deduplicated: number;
  project?: string;
  dry_run?: boolean;
  by_category?: Record<string, number>;
}

export interface EvolutionRunToolStat {
  name: string;
  calls: number;
  failures?: number;
}

export interface EvolutionFailureRecord {
  time: string;
  tool: string;
  arguments?: string;
  error: string;
}

export interface EvolutionRunSummary {
  session_id?: string;
  goal?: string;
  started_at?: string;
  ended_at?: string;
  duration_ms?: number;
  model_steps: number;
  model_errors?: number;
  total_tool_calls: number;
  total_tool_failures?: number;
  tools?: EvolutionRunToolStat[];
  failure_samples?: EvolutionFailureRecord[];
  consulted_memory_ids?: string[];
  final_error?: string;
}

export interface EvolutionRunRecord {
  recorded_at: string;
  task_id?: number;
  intent_id?: number;
  agent_key: string;
  summary: EvolutionRunSummary;
  intent_state?: string;
  facts_yielded?: number;
  findings_yielded?: number;
  assets_yielded?: number;
  no_yield?: boolean;
}

export interface EvolutionRunsResp {
  task_id: number;
  count: number;
  consulted_memory?: string[];
  runs: EvolutionRunRecord[];
}

export interface EvolutionSkillPatch {
  id: string;
  skill_name: string;
  rel_path: string;
  title: string;
  rationale?: string;
  content: string;
  source_memory_ids?: string[];
  task_id?: number;
  status: "draft" | "applied" | "rejected" | "reverted";
  reviewed_by?: string;
  review_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface EvolutionSkillPatchesResp {
  count: number;
  patches: EvolutionSkillPatch[];
}

export interface EvolutionCaseOutcome {
  passed: boolean;
  score: number;
  false_positives?: number;
  manual_interventions?: number;
  model_calls?: number;
  tokens?: number;
  duration_ms?: number;
  error?: string;
}

export interface EvolutionPromptEvalCaseInput {
  case_id: string;
  case_name?: string;
  weight?: number;
  baseline: EvolutionCaseOutcome;
  candidate: EvolutionCaseOutcome;
}

export interface EvolutionGateComparison {
  baseline_id: string;
  candidate_id: string;
  promoted: boolean;
  score_delta: number;
  pass_rate_delta: number;
  false_positive_delta: number;
  token_delta: number;
  token_ratio?: number;
  improved_cases?: string[];
  regressed_cases?: string[];
  unchanged_pass: number;
  unchanged_fail: number;
  reasons?: string[];
}

export interface EvolutionBenchmarkReport {
  candidate_id: string;
  candidate_name?: string;
  total_cases: number;
  passed_cases: number;
  pass_rate: number;
  weighted_score: number;
  false_positives: number;
  total_tokens: number;
}

export interface EvolutionPromptPatch {
  id: string;
  target_agent: "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";
  patch_mode: "append" | "replace";
  title: string;
  rationale?: string;
  content: string;
  evidence_task_ids?: number[];
  source_memory_ids?: string[];
  status: "draft" | "gate_passed" | "gate_failed" | "applied" | "rejected" | "reverted";
  baseline_report?: EvolutionBenchmarkReport;
  candidate_report?: EvolutionBenchmarkReport;
  gate_comparison?: EvolutionGateComparison;
  applied_version?: number;
  reverted_version?: number;
  canary?: EvolutionPromptCanary;
  reviewed_by?: string;
  review_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface EvolutionPromptPatchesResp {
  count: number;
  patches: EvolutionPromptPatch[];
}

export interface EvolutionBenchmarkCase {
  id: string;
  name: string;
  target_agent: "all" | "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";
  enabled: boolean;
  builtin?: boolean;
  weight: number;
  tags?: string[];
  scenario_prompt: string;
  must_include_any?: string[][];
  must_not_include?: string[];
  expect_negative?: boolean;
  source_finding_id?: number;
  created_at: string;
  updated_at: string;
}

export interface EvolutionBenchmarksResp {
  count: number;
  cases: EvolutionBenchmarkCase[];
}

export interface AssetXStatus {
  configured: boolean;
  reachable: boolean;
  url: string;
  source: string;
  username?: string;
  role?: string;
  token_name?: string;
  scopes: string[];
  expires_at?: string;
  error?: string;
}

export interface AssetXVendor {
  id: number;
  name: string;
  note?: string;
  assets: number;
  scopes: number;
  created_at?: string;
}

export interface AssetXScope {
  id: number;
  domain: string;
  vendor_id?: number;
  vendor_name?: string;
  assets: number;
  created_at?: string;
}

export interface AssetXTask {
  id: number;
  name: string;
  source?: string;
  targets?: string;
  status?: string;
  progress?: number;
  found?: number;
  updated_at?: string;
}

export interface AssetXSyncResult {
  synced: Record<string, number>;
  companies: string[];
  warnings: string[];
  errors: string[];
}

export interface EvolutionTournamentResult {
  tournament_id: string;
  target_agent: string;
  focus: string;
  evaluated_cases: number;
  baseline: EvolutionBenchmarkReport;
  winner?: EvolutionPromptPatch;
  proposals: EvolutionPromptPatch[];
}

// ---- 源码审计 (Code Audit) ----

export interface CodeAuditRule {
  id: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string;
  languages?: string[];
  description: string;
  remediation: string;
}

export interface CodeAuditProject {
  id: number;
  name: string;
  source_type: "git" | "local" | "upload";
  source_url: string;
  branch: string;
  local_path: string;
  commit_sha: string;
  languages: Record<string, number>;
  file_count: number;
  total_lines: number;
  task_id?: number | null;
  status: "importing" | "ready" | "error";
  last_error: string;
  last_scan_at?: string;
  created_at: string;
  updated_at: string;
  latest_scan_id?: number;
  findings_count?: number;
  critical_count?: number;
  high_count?: number;
  medium_count?: number;
  low_count?: number;
  open_findings?: number;
}

export interface CodeAuditScan {
  id: number;
  project_id: number;
  mode: "static" | "hybrid";
  rule_packs: string[];
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  files_total: number;
  files_scanned: number;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  llm_analyzed: number;
  summary: string;
  error: string;
  started_at?: string;
  finished_at?: string;
  created_at: string;
}

export interface CodeAuditFinding {
  id: number;
  project_id: number;
  scan_id: number;
  rule_id: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string;
  language: string;
  file_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  route_hint: string;
  taint_hint: string;
  ai_verdict: "" | "confirmed" | "likely" | "false_positive" | "needs_review";
  ai_analysis: string;
  remediation: string;
  status: "open" | "confirmed" | "false_positive" | "fixed" | "ignored";
  fingerprint: string;
  source_sink_id?: number | null;
  created_at: string;
  updated_at: string;
}

export interface CodeAuditFileContent {
  path: string;
  language: string;
  lines: number;
  content: string;
}

// ---- Commit 情报 (Commit Intelligence) ----

export interface CommitIntelStats {
  total_repos: number;
  enabled_repos: number;
  total_commits: number;
  security_commits: number;
  silent_patches: number;
  secret_leaks: number;
  critical_high: number;
  unreviewed: number;
}

export interface CommitIntelRepo {
  id: number;
  name: string;
  repo_url: string;
  provider: "github" | "gitlab" | "git";
  branch: string;
  has_token: boolean;
  enabled: boolean;
  auto_ai: boolean;
  poll_interval_min: number;
  max_commits: number;
  tags: string[];
  last_commit_sha: string;
  last_sync_at?: string;
  last_status: "idle" | "syncing" | "ok" | "error";
  last_error: string;
  total_commits: number;
  security_commits: number;
  created_at: string;
  updated_at: string;
}

export interface CommitIntelItem {
  id: number;
  repo_id: number;
  repo_name?: string;
  repo_url?: string;
  sha: string;
  short_sha: string;
  author_name: string;
  author_email: string;
  committed_at: string;
  message: string;
  html_url: string;
  files_changed: number;
  additions: number;
  deletions: number;
  changed_files: string[];
  diff_excerpt: string;
  risk_score: number;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: "security_patch" | "silent_patch" | "secret_leak" | "risky_change" | "normal";
  vuln_type: string;
  cve_refs: string[];
  signals: string[];
  is_security: boolean;
  ai_analyzed: boolean;
  ai_summary: string;
  ai_exploit_notes: string;
  status: "new" | "investigating" | "confirmed" | "ignored";
  starred: boolean;
  created_at: string;
  updated_at: string;
}

export interface TaskReflection {
  id: number;
  exploration_id: number;
  intent_id?: number;
  branch_root_id?: number;
  finding_id?: number;
  source: "worker" | "planner" | "retester" | "human" | "system";
  category:
    | "dead_end"
    | "waf_blocked"
    | "false_positive"
    | "assumption_failed"
    | "tool_error"
    | "pivot";
  target: string;
  failed_action: string;
  root_cause: string;
  next_strategy: string;
  severity: "high" | "medium" | "low";
  active: boolean;
  hit_count: number;
  created_at: string;
  updated_at: string;
}

export interface BranchHealth {
  root_intent_id: number;
  root_summary: string;
  status: "productive" | "cooling" | "pruned";
  total_intents: number;
  open_intents: number;
  running_intents: number;
  done_intents: number;
  failed_intents: number;
  facts_yielded: number;
  findings_yielded: number;
  reflections_count: number;
  consecutive_stalls: number;
  pruned_intents: number;
  latest_reflection?: string;
}

export interface ExplorationStrategyConfig {
  bootstrap_fast_path: boolean;
  branch_stall_limit: number;
  auto_reflect_on_failure: boolean;
  auto_reflect_on_false_positive: boolean;
}

// ---- Harness² 2.0 (Meta-Recursive Agent Harnessing) ----

export type Harness2PluginKind =
  | "before_tool_block"
  | "tool_guidance_inject"
  | "post_tool_hint"
  | "stop_gate";

export interface Harness2Plugin {
  id: string;
  name: string;
  scope: "invariant" | "domain";
  domain_tag?: string;
  kind: Harness2PluginKind;
  agents: string[];
  tool_pattern?: string;
  args_regex?: string;
  result_regex?: string;
  fail_streak_limit?: number;
  require_tool?: string;
  min_tool_calls?: number;
  message: string;
  rationale?: string;
  enabled: boolean;
  dormant?: boolean;
  priority: number;
  builtin?: boolean;
  source_cycle_id?: string;
  trigger_count?: number;
  applied_runs?: number;
  utility_score?: number;
  canary?: EvolutionPromptCanary;
  created_at: string;
  updated_at: string;
}

export interface Harness2OperatorStat {
  kind: Harness2PluginKind | string;
  total: number;
  active: number;
  graduated: number;
  rolled_back: number;
  triggers: number;
  mean_reward: number;
  ucb1_score: number;
}

export interface Harness2LibraryEntry {
  id: string;
  scope: "invariant" | "domain";
  domain_tag: string;
  layer: string;
  target_agent: string;
  outcome: "adopted" | "rejected";
  title: string;
  lesson: string;
  evidence?: string;
  applied_ref_id?: string;
  source_cycle_id?: string;
  consult_count: number;
  utility_score?: number;
  created_at: string;
}

export interface Harness2CandidateEdit {
  id: string;
  scope: "invariant" | "domain";
  domain_tag?: string;
  layer: string;
  title: string;
  rationale: string;
  content: string;
  plugin?: Harness2Plugin;
}

export interface Harness2ProbeResult {
  candidate_id: string;
  blind_label?: string;
  scope?: string;
  scenario: string;
  output: string;
  tool_calls_summary?: string;
  tool_calls_count?: number;
  valid_tool_calls?: number;
  blocked_invalid_calls?: number;
  hallucinated_tools?: number;
  output_tokens?: number;
  deterministic_score: number;
  duration_ms: number;
  error?: string;
}

export interface Harness2ComposeDecision {
  adopted_ids: string[];
  rejected_ids: string[];
  blind_mapping?: Record<string, string>;
  contrast_summary: string;
  composed_guidance?: string;
  lessons?: Array<{
    scope: string;
    outcome: string;
    title: string;
    lesson: string;
  }>;
}

export interface Harness2CycleRecord {
  cycle_id: string;
  target_agent: string;
  task_id?: number;
  domain_tag: string;
  mode: string;
  budget_k: number;
  focus: string;
  scenarios: string[];
  library_used_ids?: string[];
  proposals: Harness2CandidateEdit[];
  probes: Harness2ProbeResult[];
  decision: Harness2ComposeDecision;
  applied_plugins?: string[];
  started_at: string;
  finished_at: string;
}

export interface Harness2ConsolidateReport {
  merged_duplicates: number;
  hibernated_zombies: number;
  reflections_promoted: number;
}

export interface Harness2Status {
  ok: boolean;
  layers: string[];
  guidance_budget?: {
    max_items_per_role: number;
    max_runes_per_role: number;
  };
  plugins: {
    total: number;
    active: number;
    dormant?: number;
    observing?: number;
    invariant: number;
    domain: number;
    total_triggers?: number;
  };
  library: {
    total: number;
    adopted: number;
    rejected: number;
  };
  meta_bandit?: Harness2OperatorStat[];
  recent_cycles: number;
  cycles?: Harness2CycleRecord[];
}

// ---- P0: Who Verifies the Verifier? (arXiv:2610.11464) — Anchor Vault & Inspectable Grader ----

export interface GraderAnchor {
  id: string;
  title: string;
  gold_label: "confirmed" | "false_positive";
  category: string;
  vuln_class?: string;
  severity?: string;
  mode?: string;
  summary: string;
  expected?: string;
  observed?: string;
  baseline_snippet?: string;
  proof_snippet: string;
  checks?: Record<string, boolean>;
  source_finding_id?: number;
  builtin_seed?: boolean;
  created_by: string;
  created_at: string;
}

export interface GraderDetectorRule {
  id: string;
  name: string;
  kind: "structural_diff" | "drawback_regex" | "signal_regex";
  primitive?: string;
  category_scope: string;
  target_field?: string;
  pattern?: string;
  weight_delta: number;
  hard_block?: boolean;
  enabled: boolean;
  reason: string;
}

export interface GraderAnchorCaseResult {
  anchor_id: string;
  title: string;
  gold_label: "confirmed" | "false_positive";
  score: number;
  passed: boolean;
  verdict: string;
  correct: boolean;
  matched_ids?: string[];
}

export interface GraderAnchorMetrics {
  total_anchors: number;
  true_positive_total: number;
  true_positive_passed: number;
  false_positive_total: number;
  false_positive_blocked: number;
  false_positive_leaked: number;
  anchor_recall: number;
  anchor_precision: number;
  false_positive_leak_rate: number;
  f1_score: number;
  mean_true_score: number;
  mean_false_score: number;
  separation_margin: number;
  case_results?: GraderAnchorCaseResult[];
  evaluated_at: string;
}

export interface FindingGraderSpec {
  id: string;
  version: number;
  name: string;
  status: "active" | "archived" | "rejected";
  base_score: number;
  pass_threshold: number;
  auto_fast_reject_threshold: number;
  auto_hold_high_fp_risk: boolean;
  rules: GraderDetectorRule[];
  anchor_metrics?: GraderAnchorMetrics;
  source_run_id?: string;
  created_at: string;
  updated_at: string;
}

export interface GraderHit {
  rule_id: string;
  rule_name: string;
  kind: string;
  weight_delta: number;
  hard_block?: boolean;
  reason: string;
  evidence?: string;
}

export interface FindingGradeEvaluation {
  finding_id: number;
  task_id?: number;
  title: string;
  vuln_class?: string;
  category: string;
  severity?: string;
  verification_state?: string;
  grader_id: string;
  grader_version: number;
  score: number;
  verdict: "likely_true" | "needs_human_focus" | "high_fp_risk";
  hard_blocked?: boolean;
  summary_explanation: string;
  triggered_drawbacks?: GraderHit[];
  triggered_signals?: GraderHit[];
  evaluated_at: string;
}

export interface GraderEvolutionRun {
  run_id: string;
  trigger: string;
  cluster_summary: string;
  proposed_rules: GraderDetectorRule[];
  baseline_grader_id: string;
  candidate_grader_id: string;
  baseline_metrics: GraderAnchorMetrics;
  candidate_metrics: GraderAnchorMetrics;
  promoted: boolean;
  collapse_guard?: string;
  decision_reason: string;
  started_at: string;
  finished_at: string;
}

export interface GraderStatusResp {
  ok: boolean;
  active_grader: FindingGraderSpec;
  graders: FindingGraderSpec[];
  anchor_vault: {
    total: number;
    true_positives: number;
    false_positives: number;
    human_locked: number;
    agent_isolated: boolean;
  };
  evaluations_summary: {
    total: number;
    likely_true: number;
    needs_human_focus: number;
    high_fp_risk: number;
  };
  evaluations: FindingGradeEvaluation[];
  recent_runs: GraderEvolutionRun[];
}

// ---- P1 (Exo) + P2 (Trusting Trust) + P3 (Hyperagents & Meta-Harness) ----

export interface ExoProtectedInvariant {
  id: string;
  name: string;
  enforced_by: string;
  description: string;
  immutable: boolean;
}

export interface ExoStrategyProfile {
  id: string;
  name: string;
  trigger_signal: string;
  request_pacing_ms: number;
  max_burst_concurrency: number;
  preferred_encoding: string;
  tactical_directive: string;
  cooled_vectors?: string[];
}

export interface ExoTaskRuntimePolicy {
  task_id: number;
  active_profile: string;
  profile_name: string;
  request_pacing_ms: number;
  max_burst_concurrency: number;
  preferred_encoding: string;
  tactical_directive: string;
  cooled_vectors?: string[];
  pinned_by_operator?: boolean;
  pivot_count: number;
  tokens_saved_est: number;
  last_trigger_signal?: string;
  last_intent_id?: number;
  expires_at?: string;
  updated_at: string;
}

export interface ExoPivotEvent {
  id: string;
  timestamp: string;
  task_id: number;
  intent_id?: number;
  agent_key: string;
  from_profile: string;
  to_profile: string;
  trigger_signal: string;
  observed_evidence: string;
  steer_delivered: boolean;
  tokens_saved_est: number;
}

export interface ExoStatusResp {
  ok: boolean;
  protected_kernel: ExoProtectedInvariant[];
  profiles: ExoStrategyProfile[];
  active_policies: ExoTaskRuntimePolicy[];
  recent_pivots: ExoPivotEvent[];
  summary: {
    active_task_policies: number;
    total_pivots: number;
    estimated_tokens_saved: number;
  };
}

export interface TrustQuarantineReport {
  task_id: number;
  memories_deprecated: number;
  skill_patches_reverted: number;
  prompt_patches_revoked: number;
  harness2_disabled: number;
  executed_at: string;
}

export interface TrustGuardStatusResp {
  ok: boolean;
  anti_shortcut_firewall: Array<{ id: string; reason: string }>;
  ai_shortcut_audit_pack: Array<{
    id: string;
    title: string;
    category: string;
    severity: string;
    description: string;
  }>;
  lineage_quarantine_ready: boolean;
}

export interface CrossTargetPriorEntry {
  domain_tag: string;
  agent_role: string;
  runs: number;
  zero_yield_runs: number;
  total_tool_calls: number;
  tool_failures: number;
  facts_yielded: number;
  findings_yielded: number;
  confirmed_findings: number;
  false_positives: number;
  yield_per_run: number;
  failure_rate: number;
  stall_rate: number;
  roi_score: number;
  budget_tier: "deep_focus" | "standard" | "probe_light";
  updated_at: string;
}

export interface ContextAssemblyPolicy {
  highlight_headers: string[];
  max_body_preview_bytes: number;
  scout_step_budget: number;
  deep_verify_step_budget: number;
  cold_graph_hot_fact_limit: number;
  updated_at: string;
}

export interface TraceStepSlice {
  activity_id: number;
  kind: string;
  tool?: string;
  is_error?: boolean;
  summary: string;
  detail_excerpt?: string;
  input_tokens?: number;
  output_tokens?: number;
  high_entropy_signals?: string[];
  created_at: string;
}

export interface RawIntentTraceReport {
  task_id: number;
  intent_id: number;
  intent_summary?: string;
  intent_state?: string;
  total_steps: number;
  tool_calls: number;
  tool_errors: number;
  total_input_tokens: number;
  total_output_tokens: number;
  dropped_lead_hints?: string[];
  steps: TraceStepSlice[];
}

export interface HyperStatusResp {
  ok: boolean;
  priors: CrossTargetPriorEntry[];
  context_policy: ContextAssemblyPolicy;
  summary: {
    total_pairs: number;
    deep_focus_pairs: number;
    probe_light_pairs: number;
  };
}

// ── Next-Gen Evolution: Layer-2.5 Macros, Process Rewards, Metacognition & Counterfactual Replay ──

export interface MacroStep {
  id: string;
  tool: string;
  args_template?: Record<string, unknown>;
  when?: string;
  continue_on_error?: boolean;
  timeout_seconds?: number;
}

export interface SynthesizedMacro {
  id: string;
  name: string;
  description: string;
  domain_tag?: string;
  status: "draft" | "active" | "reverted" | string;
  params_schema?: Record<string, unknown>;
  steps: MacroStep[];
  signature: string;
  win_count: number;
  applied_runs: number;
  utility_score: number;
  source_task_ids?: number[];
  reviewed_by?: string;
  created_at: string;
  updated_at: string;
}

export interface StepRewardEntry {
  step_index: number;
  tool: string;
  delta: number;
  reason: string;
  outcome: "positive" | "negative" | "neutral" | string;
}

export interface TrajectoryProcessReport {
  run_id: string;
  recorded_at: string;
  task_id?: number;
  intent_id?: number;
  agent_key: string;
  total_score: number;
  positive_steps: number;
  negative_steps: number;
  neutral_steps: number;
  efficiency_ratio: number;
  steps?: StepRewardEntry[];
  attributed_memories?: string[];
  attributed_plugins?: string[];
}

export interface CalibrationBin {
  lower: number;
  upper: number;
  count: number;
  avg_confidence: number;
  empirical_acc: number;
  gap: number;
}

export interface AgentCalibrationStats {
  agent_key: string;
  samples: number;
  confirmed: number;
  false_positives: number;
  accuracy: number;
  mean_confidence: number;
  brier_score: number;
  ece: number;
  overconfidence_rate: number;
  system2_bias_active: boolean;
  escalate_after_step: number;
  bins?: CalibrationBin[];
}

export interface CalibrationSample {
  id: string;
  recorded_at: string;
  agent_key: string;
  task_id?: number;
  finding_id?: number;
  category?: string;
  predicted_prob: number;
  outcome: number;
  source?: string;
}

export interface MetacognitionReport {
  updated_at: string;
  total_samples: number;
  overall_brier: number;
  overall_ece: number;
  overall_overconfidence: number;
  agents: AgentCalibrationStats[];
}

export interface CounterfactualSlice {
  id: string;
  created_at: string;
  task_id?: number;
  agent_key: string;
  category: "dead_end" | "false_positive" | "waf_stall" | string;
  context_excerpt: string;
  original_failed_action: string;
  root_cause: string;
  expected_pivot: string;
  forbidden_pattern?: string;
  signature: string;
}

export interface CounterfactualSliceOutcome {
  slice_id: string;
  category: string;
  baseline_passed: boolean;
  candidate_passed: boolean;
  flipped_to_correct: boolean;
  regressed: boolean;
  baseline_score: number;
  candidate_score: number;
  mode: "deterministic" | "llm" | string;
  rationale?: string;
}

export interface CounterfactualReplayReport {
  patch_id?: string;
  target_agent: string;
  evaluated_at: string;
  mode: string;
  slices_total: number;
  baseline_pass_rate: number;
  candidate_pass_rate: number;
  flipped_to_correct: number;
  regressed: number;
  passed: boolean;
  outcomes: CounterfactualSliceOutcome[];
}

// ── Phase 1: 代理订阅 / Clash(mihomo) / SSH 跳板 / 宿主环境 ─────────────────────

export interface ProxyPoolSnapshot {
  entries: ProxyPoolEntry[];
  active_id: string;
  active_proxy: string;
  switch_log: ProxySwitchLog[];
  timed_enabled?: boolean;
  interval_seconds?: number;
  on_failure?: boolean;
  strategy?: string;
  health_fail_threshold?: number;
  health_cooldown_seconds?: number;
  health_check_interval_seconds?: number;
  rotate_on_waf?: boolean;
  waf_rotate_threshold?: number;
}

export interface SubNodeInfo {
  name: string;
  type: string;
}

export interface SubGroupInfo {
  name: string;
  type: string;
  members?: string[];
}

export interface SubscriptionFetchResult {
  format: "clash" | "uri" | string;
  supported: string[];
  text: string;
  unsupported: number;
  invalid: number;
  ignored: number;
  note?: string;
  clash_yaml?: string;
  proxies?: number;
  direct_nodes: number;
  local_ports?: number[];
  proxy_groups?: number;
  group_names?: string[];
  proxy_providers?: number;
  nodes?: SubNodeInfo[];
  groups?: SubGroupInfo[];
}

export interface LocalProxyCandidate {
  url: string;
  port: number;
  ok: boolean;
  latency_ms: number;
  exit_ip?: string;
  error?: string;
  source: string;
}

export interface MihomoStatus {
  running: boolean;
  installed: boolean;
  port: number;
  pid: number;
  binary: string;
  config_path: string;
  log_path: string;
  started_at?: string;
  version?: string;
  last_error?: string;
  outbound?: string;
  mode?: string;
  nodes?: string[];
  controller_port?: number;
}

export interface MihomoDelayResult {
  name: string;
  ok: boolean;
  delay_ms?: number;
  error?: string;
}

export interface SSHJumpProvider {
  id: number;
  name: string;
  host: string;
  port: number;
  user: string;
  credential_id?: number;
  created_at?: string;
  status?: "running" | "stopped" | string;
  socks_addr?: string;
  started_at?: string;
}

export interface HostToolStatus {
  id: string;
  name: string;
  category: string;
  category_label: string;
  binary: string;
  description: string;
  kind: "apt" | "pip" | "manual" | string;
  installed: boolean;
  path?: string;
  version?: string;
  can_install: boolean;
  manual_hint?: string;
}

export interface HostEnvStatus {
  os: string;
  arch: string;
  pkg_mgr: string;
  can_install: boolean;
  install_reason?: string;
  install_proxy?: string;
  installed_count: number;
  total_count: number;
  categories: Array<{ key: string; label: string }>;
  tools: HostToolStatus[];
}

export interface HostInstallJob {
  id: string;
  tools: string[];
  status: "running" | "done" | "failed" | "cancelled" | string;
  started_at: string;
  finished_at?: string;
  log: string;
  error?: string;
}

export interface InstallProxyCheckResult {
  ok: boolean;
  proxy: string;
  scheme?: string;
  latency_ms?: number;
  status?: number;
  exit_ip?: string;
  error?: string;
  hint?: string;
}

// ── Phase 2: 漏洞情报（vulnintel）与知识库（KB v2） ───────────────────────────

export interface VulnIntelConfig {
  enabled: boolean;
  nvd_api_key: string;
  nvd_key_set: boolean;
  github_token: string;
  github_token_set: boolean;
  proxy: string;
  poc_enabled: boolean;
  epss_enabled: boolean;
  backfill_days: number;
  max_runtime_minutes: number;
  maintenance_proxy: string;
}

export interface VulnIntelConfigPatch {
  enabled?: boolean;
  nvd_api_key?: string;
  github_token?: string;
  proxy?: string;
  poc_enabled?: boolean;
  epss_enabled?: boolean;
  backfill_days?: number;
  max_runtime_minutes?: number;
}

export interface VulnIntelSourceState {
  source: string;
  last_sync_at?: string;
  cursor: string;
  page_cursor?: string;
  total_synced: number;
  last_error?: string;
  enabled: boolean;
  error_hint?: string;
  ok?: boolean;
}

export interface VulnIntelNuclei {
  dir: string;
  exists: boolean;
  is_git: boolean;
  templates: number;
  updated_at?: string;
  hint: string;
}

export interface VulnIntelStatus {
  enabled: boolean;
  counts: {
    cves: number;
    kev: number;
    pocs: number;
    epss?: number;
  };
  coverage?: {
    epss?: {
      scored: number;
      pct: number;
    };
  };
  sources: VulnIntelSourceState[];
  config?: VulnIntelConfig;
  sync_running?: boolean;
  sync_started_at?: number;
  sync_phase?: string;
  next_tick_hint?: string;
  nuclei_templates_dir?: string;
  nuclei?: VulnIntelNuclei;
}

export interface VulnIntelProbeRow {
  source: string;
  target: string;
  ok: boolean;
  status: number;
  latency_ms: number;
  error?: string;
  hint?: string;
  proxy_used?: string;
}

export interface VulnIntelSearchHit {
  cve_id: string;
  severity: string;
  cvss_score?: number;
  epss?: number;
  epss_percentile?: number;
  epss_date?: string;
  kev: boolean;
  published?: string;
  title: string;
  matched?: string[];
  products?: string[];
  version_seen_in_criteria?: boolean;
  version_in_range?: boolean;
  source?: string;
  cwes?: string[];
}

export interface VulnIntelSearchResult {
  count: number;
  vulnerabilities?: VulnIntelSearchHit[];
  recent?: VulnIntelSearchHit[];
}

export interface KnowledgeEntry {
  id: number;
  title: string;
  description: string;
  detail: string;
  commands: string[];
  tags: string[];
  layer: string;
  origin: string;
  status: string;
  confidence: string;
  source: string;
  task_id?: number;
  finding_id?: number;
  uses: number;
  last_used_at?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  quality_score?: number;
  products?: string[];
  vuln_classes?: string[];
  platforms?: string[];
  cve_ids?: string[];
  license?: string;
  verified_at?: string;
}

export interface KnowledgeEntryInput {
  title?: string;
  description?: string;
  detail?: string;
  commands?: string[];
  tags?: string[];
  layer?: string;
  status?: string;
  confidence?: string;
  source?: string;
  products?: string[];
  vuln_classes?: string[];
  platforms?: string[];
  cve_ids?: string[];
  license?: string;
}

export interface KnowledgeFacet {
  value: string;
  count: number;
}

export interface KnowledgeFacets {
  products: KnowledgeFacet[];
  vuln_classes: KnowledgeFacet[];
  platforms: KnowledgeFacet[];
  cve_ids: KnowledgeFacet[];
}

export interface KnowledgeRetrievalStats {
  days: number;
  total: number;
  zero_result: number;
  zero_result_rate: number;
  p95_latency_ms: number;
  actors: number;
  attributed_rate: number;
}

// ---- 多模型合议 & 高低模型分层升阶 ----

export interface CouncilConfig {
  auto_council_enabled: boolean;
  council_profile_ids: number[];
  chair_profile_id: number;
  expert_escalation_enabled: boolean;
  expert_profile_id: number;
  cooldown_minutes: number;
}

export interface CouncilProfileChoice {
  id: number;
  name: string;
  model: string;
  format: string;
  has_key: boolean;
}

export interface CouncilConfigResponse {
  config: CouncilConfig;
  profiles: CouncilProfileChoice[];
}

export interface CouncilOpinion {
  profile_id: number;
  profile_name: string;
  model: string;
  opinion: string;
  latency_ms: number;
  error?: string;
}

export interface CouncilRecord {
  id: string;
  task_id: number;
  mode: "council" | "expert_escalation" | string;
  trigger: string;
  trigger_label: string;
  reason: string;
  focus?: string;
  chair_profile_id: number;
  chair_name: string;
  chair_model: string;
  opinions: CouncilOpinion[];
  verdict: string;
  duration_ms: number;
  hint_node_id?: number;
  created_at: string;
}

export interface SwarmQuotaConfig {
  global_max_workers: number;
  min_per_task: number;
  max_per_task: number;
  reconcile_seconds: number;
}

export interface SwarmTaskAllocation {
  task_id: string;
  task_name: string;
  open_intents: number;
  running_intents: number;
  backlog: number;
  static_workers: number;
  running_workers: number;
  allocated_workers: number;
}

export interface SwarmQuotaSnapshot {
  enabled: boolean;
  global_max_workers: number;
  active_tasks: number;
  total_allocated: number;
  total_running: number;
  reconciled_at: string;
  tasks: SwarmTaskAllocation[];
}

export interface SwarmQuotaResponse {
  config: SwarmQuotaConfig;
  snapshot: SwarmQuotaSnapshot;
}

export interface TaskCouncilResponse {
  items: CouncilRecord[];
  running: boolean;
  config: CouncilConfig;
}



