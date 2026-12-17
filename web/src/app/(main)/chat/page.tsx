"use client";

import * as React from "react";

import {
  ArrowUpIcon,
  Bot,
  ChevronDownIcon,
  FolderInputIcon,
  FolderOpenIcon,
  FolderPlusIcon,
  GitBranchIcon,
  ListChecksIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  PanelLeftIcon,
  PaperclipIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  Square,
  Trash2Icon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { MentionTextarea } from "@/components/mention-textarea";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { Transcript } from "@/components/transcript";
import { ConversationTaskContext } from "@/components/conversation-task-context";
import { ConversationFolderHeader, ConversationProjectNameDialog } from "@/components/conversation-projects";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import {AgentDelegationsPanel} from "@/components/agent-delegations-panel";
import {TaskExecutionRail} from "@/components/task-executors";
import { AuthenticationRequestsPanel } from "@/components/authentication-requests";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { type ComposerDraft, composerMessage, emptyComposerDraft, hasComposerText } from "@/lib/composer-draft";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { isBtwCommand } from "@/lib/side-questions";
import type { Activity, Agent, ChatAttachment, Conversation, ConversationProject, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

// fmtBytes renders a human file size for attachment chips (mirrors transcript.tsx).
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

// fmtDuration renders an elapsed milliseconds span compactly (90s → 1m30s).
function fmtDuration(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, "0")}m`;
}

// HISTORY_PAGE is how many steps one history page loads: the latest page on open,
// then one more page each time the user scrolls to the top. Kept modest so a long
// thread stays snappy (only ~a page of rows is in the DOM until you scroll up).
const HISTORY_PAGE = 200;
const CONVERSATION_LIST_PAGE = 100;

const FOLDER_STATE_KEY = "lansu.chat.toggled-folders";

function conversationIsPinned(conversation: Conversation): boolean {
  return conversation.pinned ?? Boolean(conversation.pinned_at);
}

// LiveBadge is the small pulsing "实时" chip reused from the task's main-agent
// console — shown while a turn is streaming.
function LiveBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
      <span className="size-1 animate-pulse rounded-full bg-blue-500" />
      实时
    </span>
  );
}

// ConversationBranchPopover lets the operator inspect the intra-session
// transcript branch tree and rewind/switch to an earlier node with an optional
// summary of the abandoned branch (without losing prior branches).
function ConversationBranchPopover({
  conversationId,
  disabled,
  onSwitched,
}: {
  conversationId: number;
  disabled?: boolean;
  onSwitched: (res: {
    leaf_id?: string;
    message_count: number;
    abandoned_count: number;
    summary?: string;
    active_messages_preview?: { role: string; preview: string }[];
    queue_clear_error?: string;
  }) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [loadErr, setLoadErr] = React.useState("");
  const [switching, setSwitching] = React.useState(false);
  const [summarize, setSummarize] = React.useState(true);
  const [leafId, setLeafId] = React.useState("");
  const [nodes, setNodes] = React.useState<
    {
      entry_id: string;
      parent_entry_id?: string;
      kind: string;
      role?: string;
      preview?: string;
      branch_label?: string;
      depth: number;
      safe?: boolean;
    }[]
  >([]);
  const [branches, setBranches] = React.useState<
    { leaf_id: string; label?: string; depth: number; preview?: string; active: boolean }[]
  >([]);

  const loadTree = React.useCallback(async () => {
    setLoading(true);
    setLoadErr("");
    try {
      const r = await api.conversationBranches(conversationId);
      setLeafId(r.leaf_id);
      setNodes(r.nodes);
      setBranches(r.branches);
    } catch (e) {
      setNodes([]);
      setBranches([]);
      setLoadErr((e as Error).message || "读取分支树失败");
    } finally {
      setLoading(false);
    }
  }, [conversationId]);

  React.useEffect(() => {
    if (open) void loadTree();
  }, [open, loadTree]);

  async function switchTo(targetEntryId: string) {
    if (switching || disabled) return;
    setSwitching(true);
    try {
      const res = await api.switchConversationBranch(conversationId, {
        target_entry_id: targetEntryId,
        summarize,
      });
      toast.success(
        res.abandoned_count > 0
          ? `已切换分支（归档 ${res.abandoned_count} 条旧路径消息，当前分支 ${res.message_count} 条有效上下文）`
          : `已切换分支（当前分支 ${res.message_count} 条有效上下文）`,
      );
      setOpen(false);
      onSwitched(res);
    } catch (e) {
      toast.error("切换分支失败：" + (e as Error).message);
    } finally {
      setSwitching(false);
    }
  }

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          size="xs"
          variant="ghost"
          className="h-6 gap-1 px-1.5 text-xs text-muted-foreground hover:text-foreground"
          title="查看或切换同会话分支树"
        >
          <GitBranchIcon className="size-3" />
          <span>分支</span>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 max-w-[calc(100vw-1rem)] p-3">
        <div className="mb-2 flex items-center justify-between gap-2">
          <div className="text-xs font-medium">会话分支树</div>
          <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground">
            <Checkbox
              checked={summarize}
              onCheckedChange={(v) => setSummarize(Boolean(v))}
            />
            切分支保留摘要
          </label>
        </div>
        {loading ? (
          <div className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
            <Loader2Icon className="size-3.5 animate-spin" />
            正在读取分支树…
          </div>
        ) : loadErr ? (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 px-2.5 py-2 text-xs text-destructive">
            {loadErr}
          </div>
        ) : nodes.length === 0 ? (
          <div className="py-3 text-xs text-muted-foreground">
            完成首轮对话后，可在此回退节点或切换历史分支。
          </div>
        ) : (
          <div className="space-y-2">
            {branches.length > 1 && (
              <div className="space-y-1">
                <div className="text-[11px] font-medium text-muted-foreground">已有分支（{branches.length}）</div>
                <div className="flex flex-wrap gap-1">
                  {branches.map((b) => (
                    <Button
                      key={b.leaf_id}
                      size="xs"
                      variant={b.active ? "secondary" : "outline"}
                      className="h-6 max-w-full px-2 text-[11px]"
                      disabled={disabled || switching || b.active}
                      onClick={() => void switchTo(b.leaf_id)}
                      title={b.preview || b.leaf_id}
                    >
                      <span className="truncate">
                        {b.label || `深度 ${b.depth}`}
                        {b.active ? " · 当前" : ""}
                      </span>
                    </Button>
                  ))}
                </div>
              </div>
            )}
            <div className="flex items-center justify-between gap-2">
              <div className="text-[11px] font-medium text-muted-foreground">
                安全分叉节点（仅展示可安全分叉的回合边界）
              </div>
              <Button
                size="xs"
                variant="ghost"
                className="h-5 px-1.5 text-[10px]"
                disabled={disabled || switching || leafId === ""}
                onClick={() => void switchTo("")}
                title="回退到空根分支重新开始"
              >
                回到根部
              </Button>
            </div>
            <ScrollArea className="max-h-56">
              <div className="space-y-1 pr-2">
                {[...nodes].reverse().slice(0, 30).map((n) => {
                  const active = n.entry_id === leafId;
                  const unsafe = n.safe === false;
                  return (
                    <button
                      key={n.entry_id}
                      type="button"
                      disabled={disabled || switching || active || unsafe}
                      onClick={() => void switchTo(n.entry_id)}
                      title={unsafe ? "该节点位于工具调用与返回之间，不可直接分叉" : undefined}
                      className={cn(
                        "flex w-full flex-col gap-0.5 rounded-md border px-2 py-1.5 text-left text-xs transition-colors",
                        active
                          ? "border-primary/40 bg-primary/5"
                          : unsafe
                            ? "border-dashed border-border/50 opacity-50"
                            : "border-border/60 hover:bg-accent/50 disabled:opacity-50",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2 text-[10px] text-muted-foreground">
                        <span>
                          #{n.depth} · {n.kind === "branch_summary" ? "分支摘要" : n.role || n.kind}
                        </span>
                        {active ? (
                          <span className="font-medium text-primary">当前叶节点</span>
                        ) : unsafe ? (
                          <span className="text-amber-600 dark:text-amber-400">工具调用中（不可分叉）</span>
                        ) : null}
                      </div>
                      <div className="line-clamp-2 break-words text-[11px] text-foreground">
                        {n.preview || n.entry_id}
                      </div>
                    </button>
                  );
                })}
              </div>
            </ScrollArea>
            <div className="text-[10px] text-muted-foreground">
              说明：下方主列表保留完整「全局活动流水」审计记录；切分支后模型仅继承「当前分支历史」。
            </div>
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}

// Composer is the shared bottom input (textarea grows to a cap, Enter sends,
// Shift+Enter newlines) — the same affordance across DraftChat and ChatView.
function Composer({
  value: controlledValue,
  initialValue = emptyComposerDraft,
  onChange: onValueChange,
  onSend,
  onSteer,
  disabled,
  placeholder,
  leftSlot,
  running,
  onStop,
  stopDisabled,
  attachments,
  onPickFiles,
  onRemoveAttachment,
  uploading,
  allowBtw,
  allowQueueWhileRunning,
  pendingSteer,
  pendingFollowUp,
}: {
  value?: ComposerDraft;
  initialValue?: ComposerDraft;
  onChange?: (v: ComposerDraft) => void;
  onSend: (value: ComposerDraft, updateValue: (value: ComposerDraft) => void) => void;
  onSteer?: (value: ComposerDraft, updateValue: (value: ComposerDraft) => void) => void;
  disabled: boolean;
  placeholder: string;
  leftSlot?: React.ReactNode;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
  // 方式1 文件上传:传了 onPickFiles 才显示回形针按钮 + 附件 chip 预览。
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  allowBtw?: boolean;
  allowQueueWhileRunning?: boolean;
  pendingSteer?: number;
  pendingFollowUp?: number;
}) {
  const [localValue, setLocalValue] = React.useState(initialValue);
  const value = controlledValue ?? localValue;
  const updateValue = onValueChange ?? setLocalValue;
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  const hasPayload = hasComposerText(value) || atts.length > 0;
  const isBtw = React.useMemo(
    () => Boolean(running && allowBtw && isBtwCommand(composerMessage(value))),
    [allowBtw, running, value],
  );
  const canTypeWhileRunning = Boolean(running && (allowBtw || allowQueueWhileRunning));
  const canQueueNow = Boolean(running && allowQueueWhileRunning && !isBtw && hasPayload);
  const pendingTotal = (pendingSteer ?? 0) + (pendingFollowUp ?? 0);
  // 发送键位由系统设置决定（localStorage），默认 Enter 发送。
  const sendMode = useChatSendMode();
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    if (!uploading) onSend(value, updateValue);
  }
  function onPaste(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    if (!onPickFiles || (disabled && !allowQueueWhileRunning)) return;
    const files = Array.from(e.clipboardData.files).filter((file) => file.type.startsWith("image/"));
    if (files.length === 0) {
      for (const item of e.clipboardData.items) {
        if (item.kind !== "file" || !item.type.startsWith("image/")) continue;
        const file = item.getAsFile();
        if (file) files.push(file);
      }
    }
    if (files.length === 0) return;
    e.preventDefault();
    if (uploading) {
      toast.info("当前附件正在上传，请稍后再粘贴");
      return;
    }
    onPickFiles(files);
  }
  return (
    <div className="shrink-0 border-t px-2.5 pt-2 pb-1.5 sm:p-3">
      {running && pendingTotal > 0 && (
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
          {(pendingSteer ?? 0) > 0 && (
            <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
              待插话 {pendingSteer}
            </Badge>
          )}
          {(pendingFollowUp ?? 0) > 0 && (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              排队续问 {pendingFollowUp}
            </Badge>
          )}
        </div>
      )}
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs"
              title={a.path}
            >
              <PaperclipIcon className="size-3 shrink-0 text-primary" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{fmtBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="ml-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => onRemoveAttachment(a.path)}
                  title="移除"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      {leftSlot ? <div className="mb-2 sm:hidden">{leftSlot}</div> : null}
      <div className="flex flex-wrap items-end gap-1.5 sm:flex-nowrap sm:items-center sm:gap-2">
        {leftSlot ? <div className="hidden sm:block">{leftSlot}</div> : null}
        {onPickFiles && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                // FileList 与 input 元素活绑定:必须先快照成数组,再清空 value,
                // 否则异步的 onPickFiles(比如草稿态要先建会话)恢复执行时会拿到空列表。
                const picked = Array.from(e.target.files ?? []);
                e.target.value = ""; // allow re-picking the same file
                if (picked.length > 0) onPickFiles(picked);
              }}
            />
            <Button
              size="icon"
              variant="ghost"
              className="shrink-0"
              onClick={() => fileInputRef.current?.click()}
              disabled={(disabled && !allowQueueWhileRunning) || uploading}
              title="上传文件"
            >
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        <MentionTextarea
          className="max-h-36 min-h-11 min-w-[10rem] flex-1 resize-none px-3 py-2.5 text-base leading-snug placeholder:truncate md:min-h-10 md:py-2 md:text-sm"
          rows={1}
          placeholder={placeholder}
          draft={value}
          disabled={disabled && !canTypeWhileRunning}
          onDraftChange={updateValue}
          onKeyDown={onKeyDown}
          onPaste={onPaste}
        />
        <div className={cn("flex shrink-0 items-center gap-1.5", canQueueNow && "max-sm:w-full max-sm:justify-end")}>
          {isBtw && (
            <Button size="icon" className="shrink-0" onClick={() => onSend(value, updateValue)} aria-label="发送旁路问题" title="发送旁路问题">
              <ArrowUpIcon />
            </Button>
          )}
          {canQueueNow && onSteer && (
            <Button
              size="sm"
              variant="secondary"
              className="shrink-0 px-2.5 text-xs"
              onClick={() => onSteer(value, updateValue)}
              disabled={uploading}
              title="在当前工具边界立即注入纠偏指令"
            >
              插话纠偏
            </Button>
          )}
          {canQueueNow && (
            <Button
              size="sm"
              className="shrink-0 px-2.5 text-xs"
              onClick={() => onSend(value, updateValue)}
              disabled={uploading}
              title="本轮结束后自动续问（默认 Enter）"
            >
              排队续问
            </Button>
          )}
          {running ? (
            // while a run is in flight the stop button aborts just this session
            // (and clears its pending steer/follow-up queues).
            <Button size="icon" variant="destructive" className="shrink-0" onClick={onStop} disabled={stopDisabled} title="停止本次运行">
              <Square className="size-3.5 fill-current" />
            </Button>
          ) : (
            <Button
              size="icon"
              className="shrink-0"
              onClick={() => onSend(value, updateValue)}
              disabled={disabled || uploading || !hasPayload}
              title="发送消息"
              aria-label="发送消息"
            >
              <ArrowUpIcon />
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

// LLMProfileRow shows the active LLM config below the composer and lets the user
// switch it via a Popover. `selected` is the profile id or null for default.
function LLMProfileRow({
  profiles,
  selected,
  onChange,
  disabled,
  rightSlot,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current ? current.name : `默认${activeDefault ? `（${activeDefault.name}）` : ""}`;

  return (
    <div className="flex min-w-0 shrink-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 px-2.5 pt-1 pb-2.5 sm:px-3 sm:pb-2">
      <div className="flex min-w-0 flex-1 items-center gap-1.5">
        <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
        <span className="min-w-0 truncate text-muted-foreground/70 text-xs" title={label}>
          {label}
        </span>
        <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
          <PopoverTrigger asChild>
            <button
              type="button"
              disabled={disabled}
              className="flex shrink-0 items-center gap-0.5 text-primary text-xs hover:underline disabled:pointer-events-none disabled:opacity-40"
            >
              更换
              <ChevronDownIcon className="size-3" />
            </button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-64 max-w-[calc(100vw-1rem)] p-1">
            <p className="text-muted-foreground px-2 py-1 text-[11px] font-medium">选择 LLM 配置</p>
            {/* default option */}
            <button
              type="button"
              onClick={() => {
                onChange(null);
                setOpen(false);
              }}
              className={cn(
                "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
                selected == null && "bg-accent",
              )}
            >
              <span className="text-sm">默认{activeDefault ? `（${activeDefault.name}）` : ""}</span>
              {activeDefault && (
                <span className="text-muted-foreground text-[11px]">
                  {activeDefault.format} · {activeDefault.model}
                </span>
              )}
            </button>
            {profiles.filter((p) => p.format !== "jev").map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  onChange(Number(p.id));
                  setOpen(false);
                }}
                className={cn(
                  "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
                  selected === Number(p.id) && "bg-accent",
                )}
              >
                <span className="text-sm">{p.name}</span>
                <span className="text-muted-foreground text-[11px]">
                  {p.format} · {p.model}
                </span>
              </button>
            ))}
          </PopoverContent>
        </Popover>
      </div>
      {rightSlot}
    </div>
  );
}

interface ConversationDraft {
  agentKey: string;
  llmProfileId: number | null;
  input: ComposerDraft;
  taskContext: string;
  conversation?: Conversation;
  saving?: "message" | "files";
}

const emptyConversationDraft: ConversationDraft = { agentKey: "", llmProfileId: null, input: emptyComposerDraft, taskContext: "" };

function DraftChat({
  agents,
  profiles,
  project,
  draft,
  onChange,
  onStarted,
}: {
  agents: Agent[];
  profiles: LLMProfile[];
  project: ConversationProject | null;
  draft: ConversationDraft;
  onChange: (patch: Partial<ConversationDraft>) => void;
  onStarted: (c: Conversation, pending?: { input?: ComposerDraft; attachments?: ChatAttachment[] }) => void;
}) {
  const { input, llmProfileId, taskContext, conversation, saving } = draft;
  const agentKey = draft.agentKey || (agents.some((item) => item.key === "auto") ? "auto" : "");
  const agent = agents.find((a) => a.key === agentKey);
  const settingsLocked = Boolean(conversation || saving);

  async function ensureConversation() {
    if (conversation) return conversation;
    const created = await api.createConversation(agentKey, "", llmProfileId, taskContext, project?.id);
    onChange({ conversation: created, agentKey });
    return created;
  }

  async function send(value: ComposerDraft) {
    const msg = composerMessage(value).trim();
    if (!msg || !agentKey || saving) return;
    onChange({ saving: "message" });
    try {
      const c = await ensureConversation();
      await api.sendConversationMessage(c.id, msg);
      onStarted(c);
    } catch (e) {
      const err = e as Error & { status?: number };
      toast.error("发送失败：" + err.message);
      onChange(err.status === 404 ? { saving: undefined, conversation: undefined } : { saving: undefined });
    }
  }

  // Attachments need a conversation to own the uploads dir (sessions/conv-<id>/),
  // and a draft has none yet — so picking a file CREATES the conversation, uploads
  // into it, then hands off to ChatView carrying the typed text + attachments (the
  // user sends from there). Mirrors the task main-agent console's upload, adapted to
  // the ChatGPT-style lazy-create flow.
  async function pickFiles(files: File[]) {
    if (files.length === 0 || !agentKey || saving) return;
    onChange({ saving: "files" });
    try {
      const c = await ensureConversation();
      const r = await api.chatUpload("session", `conv-${c.id}`, files);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      const err = e as Error & { status?: number };
      toast.error("上传失败：" + err.message);
      onChange(err.status === 404 ? { saving: undefined, conversation: undefined } : { saving: undefined });
    }
  }

  const agentPicker = (
    <Select value={agentKey} onValueChange={(agentKey) => onChange({ agentKey })} disabled={settingsLocked}>
      <SelectTrigger aria-label="选择对话 Agent" className="h-8 w-auto min-w-[7.25rem] max-w-[11rem] text-xs sm:h-9 sm:w-40 sm:text-sm">
        <SelectValue placeholder="选择 Agent…" />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key}>
              <span className="flex items-center gap-2">
                <Bot className="size-3.5" />
                {a.name}
                {!a.builtin && (
                  <Badge variant="outline" className="px-1 py-0 text-[9px]">
                    自定义
                  </Badge>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  return (
    <>
      {/* empty / landing state fills the panel */}
      <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-4 text-center">
        <div className="bg-primary/10 flex size-12 items-center justify-center rounded-full">
          <Bot className="text-primary size-6" />
        </div>
        <div className="text-sm font-medium">开始和「{agent?.name ?? "Agent"}」对话</div>
        {project && (
          <div className="text-muted-foreground flex max-w-full items-center gap-1.5 text-xs" title={project.name}>
            <FolderOpenIcon className="size-3.5 shrink-0" />
            <span className="truncate">{project.name}</span>
          </div>
        )}
        {agent?.description && <p className="text-muted-foreground max-w-md text-xs">{agent.description}</p>}
      </div>

      <Composer
        value={input}
        onChange={(input) => onChange({ input })}
        onSend={send}
        disabled={Boolean(saving) || !agentKey}
        placeholder="输入消息，@ 引用记录"
        leftSlot={<div className="flex flex-wrap items-center gap-2">{agentPicker}<ConversationTaskContext value={taskContext} onSave={(taskContext) => onChange({ taskContext })} disabled={settingsLocked} /></div>}
        onPickFiles={pickFiles}
        uploading={saving === "files"}
      />
      <LLMProfileRow
        profiles={profiles}
        selected={llmProfileId}
        onChange={(llmProfileId) => onChange({ llmProfileId })}
        disabled={settingsLocked}
      />
    </>
  );
}

// ChatView is the right pane for one conversation — mirrors the task detail's
// main-agent console: header with agent + live badge + token/duration meta, a
// scroll-stick transcript (chat mode), and the composer.
function ChatView({
  conv,
  agents,
  profiles,
  initial,
  onTitleMaybeChanged,
  onConvUpdated,
  onSelectConversation,
}: {
  conv: Conversation;
  agents: Agent[];
  profiles: LLMProfile[];
  // pending text + already-uploaded attachments handed off from a draft that
  // created this conversation via the paperclip (consumed once, on mount).
  initial?: { input?: ComposerDraft; attachments?: ChatAttachment[] };
  onTitleMaybeChanged: () => void;
  onConvUpdated: () => void;
  onSelectConversation?: (id: number) => void;
}) {
  const approvalFocus = useApprovalFocus({ conversationId: conv.id });
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [runState, setRunState] = React.useState<Conversation["run_state"]>("idle");
  const [supportsSteer, setSupportsSteer] = React.useState(false);
  const [pendingSteer, setPendingSteer] = React.useState(0);
  const [pendingFollowUp, setPendingFollowUp] = React.useState(0);
  const [activeBranchView, setActiveBranchView] = React.useState<{
    switchedLeafId: string;
    messageCount: number;
    abandonedCount: number;
    preview: { role: string; preview: string }[];
  } | null>(null);
  const switchedLeafId = activeBranchView?.switchedLeafId;
  const [thinkingLevel, setThinkingLevel] = React.useState<"" | "adaptive" | "off" | "low" | "medium" | "high">("");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const [delegatedReadonly,setDelegatedReadonly]=React.useState(false);
  // 方式1 文件上传:已上传的附件(落到 sessions/conv-<id>/uploads/),随下条消息一起发。
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>(initial?.attachments ?? []);
  const [uploading, setUploading] = React.useState(false);
  const cursorRef = React.useRef(0); // newest loaded id — incremental-tail anchor
  const earliestRef = React.useRef(0); // earliest loaded id — reverse-pagination anchor
  const hasMoreRef = React.useRef(false); // older history remains above the loaded window
  const loadingMoreRef = React.useRef(false); // guard: one scroll-up load at a time
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false); // drives the "load earlier" hint
  const agent = agents.find((a) => a.key === conv.agent_key);
  const currentProfileId = conv.llm_profile_id ?? null;
  const side = useSideQuestions(`/api/conversations/${conv.id}`);

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conv.id, id);
      onConvUpdated();
    } catch (e) {
      toast.error("切换 LLM 失败：" + (e as Error).message);
    }
  }

  // conversation-scoped detail fetcher for the reused Transcript renderer.
  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  // seq of the most-recent TodoWrite tool call (for the Todo popover); null if none.
  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const a = messages[i];
      if (a.kind === "tool_use" && a.tool === "TodoWrite") return a.seq;
    }
    return null;
  }, [messages]);

  // reset + load whenever the selected conversation changes. Load only the LATEST
  // page on open — a long thread's final answer sits at the very end, so the newest
  // page shows it immediately (issue #3: opening/refresh used to load the oldest
  // page, so the completed result was missing until another message advanced the
  // cursor). Older history streams in on scroll-up (loadEarlier below).
  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    setHasMore(false);
    setMessages([]);
    setHistoryLoaded(false);
    setRunning(false);
    setRunState("idle");
    setSupportsSteer(false);
    setPendingSteer(0);
    setPendingFollowUp(0);
    let live = true;
    api
      .conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages((current) => mergeActivities(r.items, current));
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items.length ? r.items[0].seq : 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning((current) => current || r.running);
        setRunState(r.run_state);
        setSupportsSteer(r.supports_steer);
        setPendingSteer(r.pending_steer);
        setPendingFollowUp(r.pending_follow_up);
        setHistoryLoaded(true);
      })
      .catch(() => {
        // A source link can retry history through its locator; ordinary chats
        // retain the existing usable empty state on a transient failure.
        if (live) setHistoryLoaded(true);
      });
    return () => {
      live = false;
    };
  }, [conv.id]);

  // A trigger or another tab may start a turn while this conversation is open.
  // A false list snapshot must not stop the tail before its final messages load.
  React.useEffect(() => {
    if (conv.running) {
      setRunning(true);
      setRunState(conv.run_state ?? "running");
    }
  }, [conv.running, conv.run_state]);

  // poll while a turn is running: pull new steps after the cursor.
  React.useEffect(() => {
    if (!running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keepPolling = true;
      try {
        const r = await api.conversationMessages(conv.id, cursorRef.current);
        if (!live) return;
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        keepPolling = r.running;
        setRunning(r.running);
        setRunState(r.run_state);
        setSupportsSteer(r.supports_steer);
        setPendingSteer(r.pending_steer);
        setPendingFollowUp(r.pending_follow_up);
        if (!r.running) onTitleMaybeChanged(); // first-turn auto-title landed
      } catch {
        /* transient — keep polling */
      } finally {
        // Slow responses must not overlap another poll with the same cursor.
        if (live && keepPolling) timer = setTimeout(() => void tick(), 1000);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, conv.id, onTitleMaybeChanged]);

  React.useEffect(() => {
    if (running || switchedLeafId === undefined) return;
    let live = true;
    void api
      .conversationBranches(conv.id)
      .then((r) => {
        if (!live || r.running || r.switching) return;
        setActiveBranchView((view) =>
          view?.switchedLeafId === switchedLeafId
            ? { ...view, messageCount: r.message_count, preview: r.active_messages_preview }
            : view,
        );
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [conv.id, running, switchedLeafId]);

  const loadFocusPage = React.useCallback((before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE), [conv.id]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    setMessages((prev) => mergeActivities(page.items, prev));
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
    setHasMore(page.hasMore);
  }, []);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, historyLoaded, messages, loadFocusPage, mergeFocusPage);

  // ---- transcript auto-scroll (open → bottom; stick to bottom unless scrolled up) ----
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const atBottomRef = React.useRef(true);
  const viewport = React.useCallback(
    () => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null,
    [],
  );
  // Scroll-up loads one older page and prepends it, preserving the visual position
  // so the view doesn't jump (record height/offset before, restore the delta after).
  const loadEarlier = React.useCallback(async () => {
    if (loadingMoreRef.current || !hasMoreRef.current) return;
    const vp = viewport();
    if (!vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight;
    const prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) {
        setMessages((prev) => mergeActivities(r.items, prev));
        earliestRef.current = r.items[0].seq;
      }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => {
        const v = viewport();
        if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
      });
    } catch {
      /* transient — a later scroll retries */
    } finally {
      loadingMoreRef.current = false;
    }
  }, [conv.id, viewport]);
  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      atBottomRef.current = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      if (vp.scrollTop <= 80) void loadEarlier(); // near top → pull an older page
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier, approvalFocus.state, focusHistory.ready]);
  // open/switch a conversation → jump to the latest (bottom)
  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) {
      vp.scrollTop = vp.scrollHeight;
      atBottomRef.current = true;
    }
  }, [conv.id, viewport]);
  // new activity → stick to bottom only if the user is already pinned there
  // biome-ignore lint/correctness/useExhaustiveDependencies: message and running changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    if (approvalFocus.state || !atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [messages, running, viewport, approvalFocus.state]);

  // Per-conversation token total, live — same accounting as the main-agent
  // console: completed runs' `result` sum + the in-progress run's latest `usage`.
  const tokenTotal = React.useMemo(() => {
    let i = 0,
      o = 0,
      cr = 0,
      cw = 0;
    let li = 0,
      lo = 0,
      lcr = 0,
      lcw = 0;
    let turns = 0; // agent 循环轮次 = 模型调用次数（每次一条 kind='usage'）
    let telemetry: NonNullable<Activity["metadata"]>["telemetry"];
    for (const a of messages) {
      if (a.kind === "result") {
        i += a.input_tokens ?? 0;
        o += a.output_tokens ?? 0;
        cr += a.cache_read_tokens ?? 0;
        cw += a.cache_write_tokens ?? 0;
        if (a.metadata?.telemetry) telemetry = a.metadata.telemetry;
        li = lo = lcr = lcw = 0;
      } else if (a.kind === "usage") {
        turns += 1;
        li = a.input_tokens ?? 0;
        lo = a.output_tokens ?? 0;
        lcr = a.cache_read_tokens ?? 0;
        lcw = a.cache_write_tokens ?? 0;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr,
      CW = cw + lcw;
    return { i: I, o: O, cr: CR, cw: CW, turns, telemetry, any: I + O + CR + CW > 0 };
  }, [messages]);

  // pickFiles uploads into this conversation's session dir (sessions/conv-<id>/
  // uploads/) and queues the returned metadata to send with the next message.
  async function pickFiles(files: File[]) {
    if (files.length === 0) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  async function send(value: ComposerDraft, updateValue: (value: ComposerDraft) => void, mode?: "steer") {
    const msg = composerMessage(value).trim();
    const atts = attachments;
    if (side.handleCommand(msg, () => updateValue(emptyComposerDraft))) return;
    if ((!msg && atts.length === 0) || sending || delegatedReadonly) return;
    const effectiveMode = running ? (mode ?? "follow_up") : undefined;
    setSending(true);
    updateValue(emptyComposerDraft);
    setAttachments([]);
    try {
      const resp = await api.sendConversationMessage(
        conv.id,
        msg,
        atts.length ? atts : undefined,
        effectiveMode,
        thinkingLevel || undefined,
      );
      if (typeof resp.pending_steer === "number") setPendingSteer(resp.pending_steer);
      if (typeof resp.pending_follow_up === "number") setPendingFollowUp(resp.pending_follow_up);
      if (resp.status === "steered") {
        toast.success("已插入纠偏指令，将在当前工具边界生效");
      } else if (resp.status === "queued") {
        toast.success("已加入续问队列，本轮结束后自动继续");
      }
      // The live loop pulls the persisted human turn immediately. Sharing that
      // fetch avoids racing a separate post-send request against the poller.
      setRunning(true);
    } catch (e) {
      toast.error("发送失败：" + (e as Error).message);
      updateValue(value); // restore so the user doesn't lose their text
      setAttachments(atts); // and their attachments
    } finally {
      setSending(false);
    }
  }

  // stop aborts the in-flight run for this conversation. running flips to false on
  // the next 1s poll once the backend unwinds the agent; the trigger queue is not
  // affected — the agent's next queued fire still starts.
  async function stop() {
    if (stopping) return;
    setStopping(true);
    try {
      const r = await api.stopConversation(conv.id);
      if (r.queue_clear_error) {
        toast.warning(`清除待处理消息失败：${r.queue_clear_error}`);
      }
    } catch (e) {
      toast.error("停止失败：" + (e as Error).message);
    } finally {
      setStopping(false);
    }
  }

  return (
    <SideQuestionWorkspace
      side={side}
      label={agent?.name ?? conv.agent_key}
      composerLayout="inline"
      noSnapshotHint="主 Agent 首次运行后即可提问"
      emptyDescription="根据当前 Agent 的上下文回答，主任务继续运行。"
    >
      {/* header: which agent + live + token meta */}
      <div className="flex min-w-0 shrink-0 flex-wrap items-center gap-x-2 gap-y-1 border-b px-3 py-1.5 sm:gap-2 sm:px-4 sm:py-2.5">
        <Bot className="text-muted-foreground size-4 shrink-0" />
        <span className="min-w-0 max-w-48 truncate text-sm font-medium">{agent?.name ?? conv.agent_key}</span>
        <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{conv.agent_key}</span>
        {agent && !agent.builtin && (
          <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px]">
            自定义
          </Badge>
        )}
        {agent?.description && (
          <span className="text-muted-foreground hidden min-w-0 truncate text-xs sm:inline">{agent.description}</span>
        )}
        {running && (runState === "queued" ? <Badge variant="outline">等待执行名额</Badge> : <LiveBadge />)}
        <SideQuestionButton side={side} />
        {!delegatedReadonly && (
          <ConversationBranchPopover
            conversationId={conv.id}
            disabled={running || sending}
            onSwitched={(res) => {
              setActiveBranchView({
                switchedLeafId: res.leaf_id ?? "",
                messageCount: res.message_count,
                abandonedCount: res.abandoned_count,
                preview: res.active_messages_preview ?? [],
              });
              if (res.queue_clear_error) {
                toast.warning(`分支已切换，但清除旧分支排队消息失败：${res.queue_clear_error}`);
              } else {
                setPendingSteer(0);
                setPendingFollowUp(0);
              }
              void api.conversationMessages(conv.id, cursorRef.current).then((r) => {
                if (r.items.length) {
                  setMessages((prev) => mergeActivities(prev, r.items));
                }
                setPendingSteer(r.pending_steer);
                setPendingFollowUp(r.pending_follow_up);
                cursorRef.current = Math.max(cursorRef.current, r.cursor);
              }).catch(() => {});
              onConvUpdated();
            }}
          />
        )}
        <div className="text-muted-foreground ml-auto flex min-w-0 max-w-full items-center justify-end gap-x-2.5 gap-y-0.5 text-[11px] max-sm:w-full max-sm:flex-wrap max-sm:justify-start sm:gap-x-3 sm:text-xs">
          {tokenTotal.turns > 0 && (
            <span title="agent 循环轮次（模型调用次数）" className="tabular-nums">
              {tokenTotal.turns} 轮
            </span>
          )}
          {tokenTotal.telemetry && ((tokenTotal.telemetry.model_ms ?? 0) > 0 || (tokenTotal.telemetry.tool_ms ?? 0) > 0) && (
            <span
              title={`排队 ${tokenTotal.telemetry.queue_wait_ms ?? 0}ms · 压缩 ${tokenTotal.telemetry.compaction_ms ?? 0}ms · 首字 ${tokenTotal.telemetry.first_token_ms ?? 0}ms · 模型 ${tokenTotal.telemetry.model_ms ?? 0}ms · 工具 ${tokenTotal.telemetry.tool_ms ?? 0}ms`}
              className="hidden tabular-nums md:inline"
            >
              模型 {((tokenTotal.telemetry.model_ms ?? 0) / 1000).toFixed(1)}s · 工具 {((tokenTotal.telemetry.tool_ms ?? 0) / 1000).toFixed(1)}s
            </span>
          )}
          {tokenTotal.any && (
            <span
              title={`input ${tokenTotal.i} / cache read ${tokenTotal.cr} / cache write ${tokenTotal.cw} / output ${tokenTotal.o}`}
              className="min-w-0 truncate tabular-nums"
            >
              input {fmtTokens(tokenTotal.i)} · cache {fmtTokens(tokenTotal.cr)}
              {tokenTotal.cw > 0 ? `/${fmtTokens(tokenTotal.cw)}w` : ""} · output {fmtTokens(tokenTotal.o)}
            </span>
          )}
        </div>
      </div>

      <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />
      <AgentDelegationsPanel
        conversationId={conv.id}
        running={running}
        onReadonly={setDelegatedReadonly}
        onSelectConversation={onSelectConversation}
      />
      {!delegatedReadonly ? <div className="shrink-0 border-b px-3 py-1 sm:px-4 sm:py-1.5">
        <ConversationTaskContext value={conv.task_context ?? ""} disabled={running || sending} onSave={async (value) => {
          await api.updateConversation(conv.id, { task_context: value });
          onTitleMaybeChanged();
        }} />
      </div> : null}
      <AuthenticationRequestsPanel conversationId={conv.id}/>
      {activeBranchView ? (
        <div className="border-b bg-muted/40 px-4 py-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-medium text-foreground">
              <GitBranchIcon className="size-3.5 text-primary" />
              <span>
                当前分支历史（共 {activeBranchView.messageCount} 条有效上下文
                {activeBranchView.abandonedCount > 0 ? `，已归档 ${activeBranchView.abandonedCount} 条旧分支消息` : ""}）
              </span>
            </div>
            <button
              type="button"
              className="text-[11px] text-muted-foreground hover:text-foreground"
              onClick={() => setActiveBranchView(null)}
            >
              收起预览
            </button>
          </div>
          <div className="mt-1 text-[11px] text-muted-foreground">
            下方主消息区保留完整「全局活动流水」审计记录；下一回合模型仅看到本分支的 {activeBranchView.messageCount} 条上下文。
          </div>
          {activeBranchView.preview.length > 0 ? (
            <div className="mt-1.5 max-h-28 space-y-1 overflow-auto rounded border bg-background/80 p-2 font-mono text-[11px]">
              {activeBranchView.preview.map((m, idx) => (
                <div key={idx} className="truncate">
                  <span className="mr-1.5 text-muted-foreground">[{m.role}]</span>
                  <span>{m.preview}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="mt-1 text-[11px] italic text-muted-foreground">（空根分支：下一条消息将从零开始）</div>
          )}
        </div>
      ) : null}

      {/* messages */}
      <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
        <div className="min-w-0 max-w-full px-3 py-2.5 sm:px-4 sm:py-3" ref={contentRef}>
          {messages.length === 0 && !running ? (
            <div className="text-muted-foreground py-10 text-center text-sm">
              开始和「{agent?.name ?? conv.agent_key}」对话
            </div>
          ) : (
            <>
              {hasMore && (
                <div className="text-muted-foreground/70 pb-2 text-center text-[11px]">向上滚动加载更早的消息…</div>
              )}
              <Transcript activity={messages} live={running && runState !== "queued"} chat fetchDetail={fetchDetail} focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined} />
            </>
          )}
        </div>
      </ScrollArea>

      <Composer
        initialValue={initial?.input}
        onSend={send}
        onSteer={supportsSteer ? (value, updateValue) => void send(value, updateValue, "steer") : undefined}
        disabled={sending || delegatedReadonly}
        allowBtw
        allowQueueWhileRunning={!delegatedReadonly}
        pendingSteer={pendingSteer}
        pendingFollowUp={pendingFollowUp}
        placeholder={
          running
            ? runState === "queued"
              ? "子 Agent 正在排队，等待执行名额，可输入续问…"
              : supportsSteer
                ? "运行中：回车排队续问、点「插话纠偏」立即纠偏，或输入 /btw 旁路提问…"
                : "运行中：回车排队续问，或输入 /btw 旁路提问…"
            : "输入消息，@ 引用记录"
        }
        running={running}
        onStop={stop}
        stopDisabled={stopping}
        attachments={attachments}
        onPickFiles={pickFiles}
        onRemoveAttachment={(path) => setAttachments((p) => p.filter((x) => x.path !== path))}
        uploading={uploading}
      />
      <LLMProfileRow
        profiles={profiles}
        selected={currentProfileId}
        onChange={changeProfile}
        disabled={running || sending}
        rightSlot={
          <div className="flex shrink-0 items-center gap-1">
            {!delegatedReadonly && (
              <Select
                value={thinkingLevel || "__default__"}
                disabled={running || sending}
                onValueChange={(v) =>
                  setThinkingLevel(
                    v === "__default__" ? "" : (v as "adaptive" | "off" | "low" | "medium" | "high"),
                  )
                }
              >
                <SelectTrigger
                  size="sm"
                  className="h-6 gap-1 border-none bg-transparent px-2 text-xs text-muted-foreground shadow-none hover:bg-muted/60 hover:text-foreground"
                  title="控制下一回合的思考深度与自适应升降档"
                >
                  <SelectValue placeholder="思考: 默认" />
                </SelectTrigger>
                <SelectContent align="end">
                  <SelectGroup>
                    <SelectItem value="__default__">思考: 默认</SelectItem>
                    <SelectItem value="adaptive">思考: 自适应</SelectItem>
                    <SelectItem value="off">思考: 关闭</SelectItem>
                    <SelectItem value="low">思考: 轻度</SelectItem>
                    <SelectItem value="medium">思考: 中等</SelectItem>
                    <SelectItem value="high">思考: 深度</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            )}
            <TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />
          </div>
        }
      />
    </SideQuestionWorkspace>
  );
}

const ConversationItem = React.memo(function ConversationItem({
  conv,
  agent,
  projects,
  active,
  renaming,
  renameText,
  onSelect,
  onStartRename,
  onRenameText,
  onCommitRename,
  onCancelRename,
  onTogglePinned,
  onMove,
  onDelete,
  selectionMode,
  selectedForDelete,
  onSelectedForDeleteChange,
}: {
  conv: Conversation;
  agent?: Agent;
  projects: ConversationProject[];
  active: boolean;
  renaming: boolean;
  renameText: string;
  onSelect: (id: number) => void;
  onStartRename: (conversation: Conversation) => void;
  onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void;
  onCancelRename: () => void;
  onTogglePinned: (conversation: Conversation) => void;
  onMove: (id: number, projectId: number | null) => Promise<void>;
  onDelete: (id: number) => void;
  selectionMode: boolean;
  selectedForDelete: boolean;
  onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [moving, setMoving] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);

  async function move(projectId: number | null) {
    setMoving(true);
    try {
      await onMove(conv.id, projectId);
    } finally {
      setMoving(false);
    }
  }

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div
      className={cn(
        "group flex min-w-0 items-center gap-1 rounded-md pr-1 transition-colors",
        active ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
      )}
    >
      {selectionMode && (
        <Checkbox
          checked={selectedForDelete}
          onCheckedChange={(checked) => onSelectedForDeleteChange(conv.id, checked === true)}
          aria-label={`选择对话「${conv.title || "新对话"}」`}
          className="ml-1 shrink-0"
        />
      )}
      {renaming ? (
        <input
          ref={renameInputRef}
          value={renameText}
          onChange={(e) => onRenameText(e.target.value)}
          onBlur={() => {
            if (!cancelRenameRef.current) onCommitRename(conv.id, renameText);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") onCommitRename(conv.id, renameText);
            if (e.key === "Escape") {
              e.preventDefault();
              cancelRenameRef.current = true;
              onCancelRename();
            }
          }}
          className="border-input bg-background min-w-0 flex-1 rounded-md border px-2 py-1 text-base md:text-sm"
        />
      ) : (
        <button
          type="button"
          onClick={() => onSelect(conv.id)}
          onDoubleClick={() => onStartRename(conv)}
          title="双击重命名"
          className="min-w-0 flex-1 rounded-md px-2 py-1.5 text-left"
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {pinned && <PinIcon className="text-primary size-3 shrink-0" aria-label="已置顶" />}
            <div className="truncate text-sm">{conv.title || "新对话"}</div>
            {conv.running ? (
              <Badge variant="secondary" className="shrink-0 gap-1" title={conv.run_state === "queued" ? "等待子 Agent 执行名额" : "Agent 正在运行"}>
                <Spinner className="size-3" aria-hidden="true" />
                {conv.run_state === "queued" ? "排队中" : "运行中"}
              </Badge>
            ) : null}
          </div>
          <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            <Bot className="size-3 shrink-0" />
            <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
            <span className="shrink-0">·</span>
            <span className="shrink-0">
              {new Date(conv.created_at).toLocaleDateString("zh-CN", {
                month: "numeric",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              })}
            </span>
            <span className="shrink-0 opacity-60">#{conv.id}</span>
          </div>
        </button>
      )}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground shrink-0"
            aria-label={`管理对话「${conv.title || "新对话"}」`}
          >
            <MoreHorizontalIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem onSelect={() => onStartRename(conv)}>
              <PencilIcon />
              重命名
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>
              {pinned ? <PinOffIcon /> : <PinIcon />}
              {pinned ? "取消置顶" : "置顶"}
            </DropdownMenuItem>
            {projects.length > 0 && (
              <DropdownMenuSub>
                <DropdownMenuSubTrigger disabled={moving}><FolderInputIcon />移动到项目</DropdownMenuSubTrigger>
                <DropdownMenuSubContent className="max-h-(--radix-dropdown-menu-content-available-height) max-w-56 overflow-y-auto">
                  <DropdownMenuItem disabled={conv.project_id == null} onSelect={() => void move(null)}>
                    未分类
                  </DropdownMenuItem>
                  {projects.map((project) => (
                    <DropdownMenuItem key={project.id} disabled={conv.project_id === project.id} onSelect={() => void move(project.id)}>
                      <span className="truncate">{project.name}</span>
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuSubContent>
              </DropdownMenuSub>
            )}
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}>
              <Trash2Icon />
              删除
            </DropdownMenuItem>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除对话「{conv.title || "新对话"}」？</AlertDialogTitle>
            <AlertDialogDescription>此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => onDelete(conv.id)}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
});

export default function ChatPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [projects, setProjects] = React.useState<ConversationProject[]>([]);
  const [draftProjectId, setDraftProjectId] = React.useState<number | null>(null);
  const [drafts, setDrafts] = React.useState<Record<number, ConversationDraft>>({});
  const navigation = React.useRef<{ conversationId: number | null; draftKey: number }>({ conversationId: null, draftKey: 0 });
  const [projectEditor, setProjectEditor] = React.useState<{ project?: ConversationProject; name: string } | null>(null);
  const [projectToDelete, setProjectToDelete] = React.useState<ConversationProject | null>(null);
  const [projectSaving, setProjectSaving] = React.useState(false);
  const [agentFilter, setAgentFilter] = React.useState<string | null>(null);
  const [showDelegations, setShowDelegations] = React.useState(false);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [sourceRequested, setSourceRequested] = React.useState(false);
  const [convsLoaded, setConvsLoaded] = React.useState(false);
  const [mobileListOpen, setMobileListOpen] = React.useState(false);
  const selectConversation = React.useCallback((id: number | null) => {
    if (id !== navigation.current.conversationId) {
      const url = new URL(window.location.href);
      url.searchParams.delete("approval");
      setSourceRequested(false);
      window.history.replaceState(null, "", url);
    }
    navigation.current.conversationId = id;
    setSelectedId(id);
    setMobileListOpen(false);
  }, []);

  const [renamingId, setRenamingId] = React.useState<number | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [selectedConversationIds, setSelectedConversationIds] = React.useState<Set<number>>(() => new Set());
  // selectionMode gates the multi-select UI: off by default (clean list, no
  // checkboxes); the header "多选" button turns it on, "完成" turns it off and
  // clears the selection.
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [folderLimits, setFolderLimits] = React.useState<Record<number, number>>({});
  // Projects start folded and "未分类" starts expanded. Persist deviations.
  const [toggledFolders, setToggledFolders] = React.useState<Set<number>>(() => new Set());
  // Pending text + uploaded attachments handed off from a draft that created a
  // conversation via the paperclip, keyed by the new conversation id (consumed once
  // by ChatView on mount; ids never repeat, so leftover entries are harmless).
  const [pendingByConv, setPendingByConv] = React.useState<
    Record<number, { input?: ComposerDraft; attachments?: ChatAttachment[] }>
  >({});

  const conversationListSeq = React.useRef(0);
  const conversationListSig = React.useRef("");
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const sidebar = await api.conversationSidebar();
      if (seq === conversationListSeq.current) {
        const sig = JSON.stringify(sidebar);
        if (sig !== conversationListSig.current) {
          conversationListSig.current = sig;
          setConvs(sidebar.conversations);
          setProjects(sidebar.projects);
        }
        setConvsLoaded(true);
      }
    } catch {
      // Preserve the selected transcript and list on a transient poll failure.
    }
  }, []);
  React.useEffect(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* Agent metadata is optional for rendering an existing conversation. */
      });
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {
        /* The conversation remains usable without profile labels. */
      });
  }, []);

  // One list poll supplies runtime state for all sidebar rows, including the
  // unselected ones. Await completion so slow requests do not overlap.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    function schedule() {
      if (disposed || document.hidden) return;
      clearTimeout(timer);
      timer = setTimeout(() => void poll(), 5000);
    }
    async function poll() {
      if (disposed || document.hidden) return;
      await reloadConvs();
      schedule();
    }
    const onVisibility = () => {
      if (document.hidden) clearTimeout(timer);
      else void poll();
    };
    document.addEventListener("visibilitychange", onVisibility);
    void poll();
    return () => {
      disposed = true;
      conversationListSeq.current++;
      document.removeEventListener("visibilitychange", onVisibility);
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedConversationIds((current) => {
      if (current.size === 0) return current;
      const live = new Set(convs.map((conversation) => conversation.id));
      const next = new Set([...current].filter((id) => live.has(id)));
      return next.size === current.size ? current : next;
    });
  }, [convs]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(FOLDER_STATE_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys))
        setToggledFolders(new Set(keys.filter((key): key is number => Number.isSafeInteger(key) && key >= 0)));
    } catch {
      // Use the default folder state if the saved settings are invalid.
    }
  }, []);

  const setFolderExpanded = React.useCallback((key: number, expanded: boolean) => {
    setToggledFolders((current) => {
      const toggled = expanded !== (key === 0);
      if (current.has(key) === toggled) return current;
      const next = new Set(current);
      if (toggled) next.add(key);
      else next.delete(key);
      setLocalStorageValue(FOLDER_STATE_KEY, JSON.stringify([...next]));
      return next;
    });
  }, []);

  // Restore the open conversation from the URL (?c=<id>) on mount and on browser
  // navigation (popstate), so refreshes and back/forward return to the right thread.
  React.useEffect(() => {
    const syncFromURL = () => {
      const params = new URLSearchParams(window.location.search);
      setSourceRequested(params.has("approval"));
      const c = params.get("c");
      const id = c ? Number(c) : NaN;
      if (Number.isFinite(id)) {
        navigation.current.conversationId = id;
        setSelectedId(id);
      } else {
        navigation.current.conversationId = null;
        setSelectedId(null);
      }
    };
    syncFromURL();
    window.addEventListener("popstate", syncFromURL);
    return () => window.removeEventListener("popstate", syncFromURL);
  }, []);
  // Mirror the current selection into the URL (replaceState → no history spam). A
  // selectedId with no matching conversation (e.g. a stale ?c=, or a just-created
  // one before reloadConvs lands) simply renders the draft view — harmless — so we
  // deliberately do NOT auto-clear it here (that raced new-conversation creation).
  React.useEffect(() => {
    const url = new URL(window.location.href);
    if (selectedId != null) url.searchParams.set("c", String(selectedId));
    else url.searchParams.delete("c");
    window.history.replaceState(null, "", url);
  }, [selectedId]);

  // If the folder currently hosting an unsaved draft is deleted externally (e.g.
  // from another tab), preserve the draft text by migrating it to unclassified (0)
  // before draftKey switches.
  React.useEffect(() => {
    if (!convsLoaded || draftProjectId == null) return;
    if (projects.some((project) => project.id === draftProjectId)) return;
    const removedId = draftProjectId;
    setDrafts((current) => {
      if (!(removedId in current)) return current;
      const next = { ...current };
      const removed = next[removedId];
      delete next[removedId];
      const unclassified = next[0];
      const unclassifiedEmpty =
        !unclassified || (!hasComposerText(unclassified.input) && !unclassified.taskContext.trim() && !unclassified.conversation);
      if (unclassifiedEmpty && (removed.input.text || removed.input.pastes.length || removed.taskContext || removed.conversation)) {
        next[0] = {
          ...removed,
          conversation: removed.conversation ? { ...removed.conversation, project_id: null } : undefined,
        };
      }
      return next;
    });
    if (navigation.current.draftKey === removedId) navigation.current.draftKey = 0;
    setDraftProjectId(null);
  }, [convsLoaded, draftProjectId, projects]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const agentByKey = React.useMemo(() => new Map(agents.map((agent) => [agent.key, agent])), [agents]);
  const isDelegatedConversation = React.useCallback(
    (c: Conversation) =>
      (typeof c.parent_conversation_id === "number" && c.parent_conversation_id > 0) || c.title.startsWith("委派 · "),
    [],
  );
  const delegatedCount = React.useMemo(
    () => convs.filter((c) => isDelegatedConversation(c)).length,
    [convs, isDelegatedConversation],
  );
  const sidebarConversations = React.useMemo(() => {
    if (showDelegations || agentFilter !== null) return convs;
    return convs.filter((c) => !isDelegatedConversation(c) || c.id === selectedId);
  }, [convs, showDelegations, agentFilter, selectedId, isDelegatedConversation]);
  const filteredConversations = React.useMemo(
    () =>
      agentFilter === null
        ? sidebarConversations
        : sidebarConversations.filter((conversation) => conversation.agent_key === agentFilter),
    [sidebarConversations, agentFilter],
  );
  const projectFolders = React.useMemo(() => {
    const folders = projects.map((project) => ({ project, conversations: [] as Conversation[] }));
    const byId = new Map(folders.map((folder) => [folder.project.id, folder]));
    const unclassified = { project: null, conversations: [] as Conversation[] };
    for (const conversation of sidebarConversations) {
      const folder = byId.get(conversation.project_id ?? 0) ?? unclassified;
      folder.conversations.push(conversation);
    }
    return [...folders, unclassified];
  }, [sidebarConversations, projects]);
  const draftProject = projects.find((project) => project.id === draftProjectId) ?? null;
  const draftKey = draftProject?.id ?? 0;
  // conversation agents: custom agents + conversational built-ins (role=assistant,
  // e.g. Auto / 渗透测试). The orchestration built-ins (goals/planner/mainagent/worker)
  // are task-specific and stay hidden from the chat page.
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const conversation of convs) {
      counts.set(conversation.agent_key, (counts.get(conversation.agent_key) ?? 0) + 1);
    }
    // Include historical sources even if their Agent has since been disabled or deleted.
    const keys = new Set([...chatAgents.map((agent) => agent.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys]
      .map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  }, [convs, chatAgents, agentByKey, agentFilter]);
  const conversationCountLabel =
    agentFilter === null ? `共 ${sidebarConversations.length} 个` : `${filteredConversations.length} / ${convs.length} 个`;

  function changeAgentFilter(key: string | null) {
    setAgentFilter(key);
    setFolderLimits({});
    setSelectedConversationIds(new Set());
    setBulkDeleteOpen(false);
    setRenamingId(null);
  }

  const selectedConversationCount = selectedConversationIds.size;
  const allConversationsSelected =
    filteredConversations.length > 0 && selectedConversationCount === filteredConversations.length;
  const someConversationsSelected = selectedConversationCount > 0 && !allConversationsSelected;
  let conversationHeaderChecked: boolean | "indeterminate" = false;
  if (allConversationsSelected) conversationHeaderChecked = true;
  else if (someConversationsSelected) conversationHeaderChecked = "indeterminate";

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    setSelectedConversationIds((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  function toggleAllConversations(checked: boolean) {
    setSelectedConversationIds(
      checked ? new Set(filteredConversations.map((conversation) => conversation.id)) : new Set(),
    );
  }

  function exitSelectionMode() {
    setSelectionMode(false);
    setSelectedConversationIds(new Set());
  }

  const clearDraftConversations = React.useCallback((deletedIds: ReadonlySet<number>) => {
    if (deletedIds.size === 0) return;
    setDrafts((current) => {
      let changed = false;
      const next: Record<number, ConversationDraft> = {};
      for (const [key, value] of Object.entries(current)) {
        if (value.conversation && deletedIds.has(value.conversation.id)) {
          const { conversation: _removed, ...rest } = value;
          next[Number(key)] = rest;
          changed = true;
        } else {
          next[Number(key)] = value;
        }
      }
      return changed ? next : current;
    });
  }, []);

  const del = React.useCallback(
    async (id: number) => {
      try {
        await api.deleteConversation(id);
        clearDraftConversations(new Set([id]));
        if (navigation.current.conversationId === id) selectConversation(null);
        setSelectedConversationIds((current) => {
          if (!current.has(id)) return current;
          const next = new Set(current);
          next.delete(id);
          return next;
        });
        void reloadConvs();
      } catch (e) {
        toast.error("删除失败：" + (e as Error).message);
      }
    },
    [clearDraftConversations, reloadConvs, selectConversation],
  );

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (ids.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? "对话不存在" });
        }
      }
      clearDraftConversations(deleted);
      const currentId = navigation.current.conversationId;
      if (currentId !== null && deleted.has(currentId)) selectConversation(null);
      setSelectedConversationIds((current) => {
        const next = new Set(current);
        for (const id of deleted) next.delete(id);
        return next;
      });
      if (deleted.size > 0) toast.success(`已删除 ${deleted.size} 个对话`);
      if (failed.length > 0) {
        const details = failed
          .slice(0, 3)
          .map((item) => `#${item.id}（${item.error}）`)
          .join("；");
        toast.error(`${failed.length} 个对话删除失败：${details}${failed.length > 3 ? " 等" : ""}`);
      }
      setBulkDeleteOpen(false);
      // Fully successful → return to the clean list; keep selection mode on if
      // some failed so the user can retry the remaining ones.
      if (failed.length === 0) setSelectionMode(false);
      void reloadConvs();
    } catch (error) {
      toast.error(`批量删除失败：${(error as Error).message}`);
      void reloadConvs();
    } finally {
      setBulkDeleting(false);
    }
  }

  const togglePinned = React.useCallback(
    async (conversation: Conversation) => {
      const pinned = conversationIsPinned(conversation);
      try {
        await api.pinConversation(conversation.id, !pinned);
        void reloadConvs();
      } catch (e) {
        toast.error(`${pinned ? "取消置顶" : "置顶"}失败：${(e as Error).message}`);
      }
    },
    [reloadConvs],
  );

  const startRename = React.useCallback((c: Conversation) => {
    setRenamingId(c.id);
    setRenameText(c.title || "");
  }, []);
  const commitRename = React.useCallback(
    async (id: number, value: string) => {
      const title = value.trim();
      setRenamingId(null);
      if (!title) return;
      try {
        await api.renameConversation(id, title);
        void reloadConvs();
      } catch (e) {
        toast.error("重命名失败：" + (e as Error).message);
      }
    },
    [reloadConvs],
  );
  const cancelRename = React.useCallback(() => setRenamingId(null), []);

  const refreshSidebar = React.useCallback(() => {
    conversationListSig.current = "";
    void reloadConvs();
  }, [reloadConvs]);

  function startDraft(project: ConversationProject | null) {
    navigation.current.draftKey = project?.id ?? 0;
    setDraftProjectId(project?.id ?? null);
    setFolderExpanded(project?.id ?? 0, true);
    selectConversation(null);
  }

  async function saveProject() {
    if (!projectEditor || projectSaving) return;
    const name = projectEditor.name.trim();
    if (!name) return;
    setProjectSaving(true);
    try {
      const project = projectEditor.project
        ? await api.renameConversationProject(projectEditor.project.id, name)
        : await api.createConversationProject(name);
      setProjects((current) => current.some(({ id }) => id === project.id)
        ? current.map((item) => item.id === project.id ? project : item)
        : [...current, project]);
      if (!projectEditor.project) setFolderExpanded(project.id, true);
      setProjectEditor(null);
      refreshSidebar();
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setProjectSaving(false);
    }
  }

  async function deleteProject() {
    if (!projectToDelete || projectSaving) return;
    const id = projectToDelete.id;
    setProjectSaving(true);
    try {
      await api.deleteConversationProject(id);
      setProjects((current) => current.filter((project) => project.id !== id));
      setConvs((current) => current.map((c) => c.project_id === id ? { ...c, project_id: null } : c));
      setDrafts((current) => {
        if (!(id in current)) return current;
        const next = { ...current };
        const removed = next[id];
        delete next[id];
        const unclassified = next[0];
        const unclassifiedEmpty =
          !unclassified || (!hasComposerText(unclassified.input) && !unclassified.taskContext.trim() && !unclassified.conversation);
        if (unclassifiedEmpty && (removed.input.text || removed.input.pastes.length || removed.taskContext || removed.conversation)) {
          next[0] = {
            ...removed,
            conversation: removed.conversation ? { ...removed.conversation, project_id: null } : undefined,
          };
        }
        return next;
      });
      if (navigation.current.draftKey === id) navigation.current.draftKey = 0;
      setDraftProjectId((current) => (current === id ? null : current));
      setFolderExpanded(id, false);
      setFolderExpanded(0, true);
      setProjectToDelete(null);
      refreshSidebar();
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setProjectSaving(false);
    }
  }

  const moveConversation = React.useCallback(async (id: number, projectId: number | null) => {
    try {
      const updated = await api.moveConversation(id, projectId);
      setConvs((current) => current.map((c) => c.id === id ? { ...c, project_id: updated.project_id } : c));
      setFolderExpanded(projectId ?? 0, true);
      refreshSidebar();
    } catch (error) {
      toast.error((error as Error).message);
    }
  }, [refreshSidebar, setFolderExpanded]);

  return (
    <div
      data-content-padding="false"
      className="flex h-[calc(100dvh-7.25rem-env(safe-area-inset-bottom))] max-md:[[data-mobile-keyboard=open]_&]:h-[calc(100dvh-3.5rem)] min-w-0 flex-col overflow-hidden p-2 sm:p-4 md:h-[calc(100dvh-4.5rem)] md:p-6"
    >
      {/* Mobile conversation switcher bar */}
      <div className="mb-2 flex shrink-0 items-center gap-2 md:hidden">
        <Button
          type="button"
          size="sm"
          variant={mobileListOpen ? "default" : "outline"}
          className="shrink-0"
          onClick={() => setMobileListOpen((open) => !open)}
        >
          <PanelLeftIcon className="size-3.5" />
          {mobileListOpen ? "返回对话" : `会话 (${sidebarConversations.length})`}
        </Button>
        <span className="text-muted-foreground min-w-0 flex-1 truncate text-xs font-medium">
          {selected ? (selected.title || `对话 #${selected.id}`) : "新建对话"}
        </span>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="shrink-0"
          onClick={() => startDraft(null)}
        >
          <PlusIcon className="size-3.5" />
          新建
        </Button>
      </div>

      <div className="grid min-h-0 min-w-0 flex-1 grid-cols-1 grid-rows-[minmax(0,1fr)] gap-3 md:grid-cols-[18rem_minmax(0,1fr)] md:gap-4">
        {/* left: conversation list */}
        <div
          className={cn(
            "bg-card min-h-0 flex-col overflow-hidden rounded-lg border",
            mobileListOpen ? "flex" : "hidden md:flex",
          )}
        >
          <div className="flex flex-col gap-2 border-b p-2">
            <div className="flex gap-1.5">
              <Button size="sm" className="min-w-0 flex-1" onClick={() => startDraft(null)}>
                <PlusIcon /> 新建对话
              </Button>
              <Button size="sm" variant="outline" onClick={() => setProjectEditor({ name: "" })}>
                <FolderPlusIcon /> 新建项目
              </Button>
            </div>
            <Select
              value={agentFilter === null ? "all" : `agent:${agentFilter}`}
              onValueChange={(value) => changeAgentFilter(value === "all" ? null : value.slice(6))}
              disabled={bulkDeleting}
            >
              <SelectTrigger size="sm" className="w-full min-w-0" aria-label="按 Agent 筛选对话">
                <Bot />
                <SelectValue placeholder="全部 Agent" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">全部 Agent</SelectItem>
                  {agentFilterOptions.map((agent) => (
                    <SelectItem key={agent.key} value={`agent:${agent.key}`}>
                      {agent.name}（{agent.count}）
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {convs.length > 0 &&
              (selectionMode ? (
                <div className="flex items-center gap-2 px-1">
                  <Checkbox
                    checked={conversationHeaderChecked}
                    onCheckedChange={(checked) => toggleAllConversations(checked === true)}
                    aria-label="选择当前筛选的全部对话"
                    disabled={filteredConversations.length === 0 || bulkDeleting}
                  />
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {selectedConversationCount > 0 ? `已选 ${selectedConversationCount} 个` : conversationCountLabel}
                  </span>
                  {selectedConversationCount > 0 && (
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={bulkDeleting}
                      onClick={() => setBulkDeleteOpen(true)}
                    >
                      <Trash2Icon data-icon="inline-start" />
                      删除
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={exitSelectionMode}>
                    完成
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-1 px-1">
                  <span className="text-muted-foreground min-w-0 flex-1 truncate text-xs tabular-nums">
                    {conversationCountLabel}
                  </span>
                  {delegatedCount > 0 && agentFilter === null && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-muted-foreground h-7 px-1.5 text-xs"
                      onClick={() => setShowDelegations((prev) => !prev)}
                      title={showDelegations ? "隐藏由 Auto/总控派生的子委派会话" : "显示全部子委派会话"}
                    >
                      {showDelegations ? "隐藏委派" : `委派 (${delegatedCount})`}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-muted-foreground"
                    onClick={() => setSelectionMode(true)}
                    disabled={filteredConversations.length === 0}
                  >
                    <ListChecksIcon data-icon="inline-start" />
                    多选
                  </Button>
                </div>
              ))}
          </div>
          <ScrollArea
            key={agentFilter === null ? "all" : `agent:${agentFilter}`}
            type="auto"
            className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!"
          >
            <div className="flex min-w-0 flex-col gap-0.5 p-2">
              {projectFolders.map(({ project, conversations }) => {
                const key = project?.id ?? 0;
                const expanded = toggledFolders.has(key) !== (key === 0);
                const rows = agentFilter === null ? conversations : conversations.filter((c) => c.agent_key === agentFilter);
                const limit = folderLimits[key] ?? CONVERSATION_LIST_PAGE;
                return (
                  <section key={key} className="min-w-0">
                    <ConversationFolderHeader
                      project={project}
                      count={rows.length}
                      runningCount={rows.filter((c) => c.running).length}
                      hasActive={conversations.some((c) => c.id === selectedId)}
                      expanded={expanded}
                      onToggle={() => setFolderExpanded(key, !expanded)}
                      onNew={startDraft}
                      onRename={(item) => setProjectEditor({ project: item, name: item.name })}
                      onDelete={setProjectToDelete}
                    />
                    {expanded && (
                      <div className="mb-1 ml-3 space-y-0.5 border-l pl-2">
                        <TaskExecutionRail conversations={conversations} agents={agents} agentFilter={agentFilter} onSelect={selectConversation} />
                        {rows.length === 0 && (
                          <p className="text-muted-foreground px-2 py-2 text-xs">
                            {agentFilter === null ? "暂无对话" : "该 Agent 暂无对话"}
                          </p>
                        )}
                        {rows.slice(0, limit).map((c) => (
                          <ConversationItem
                            key={c.id}
                            conv={c}
                            agent={agentByKey.get(c.agent_key)}
                            projects={projects}
                            active={selectedId === c.id}
                            renaming={renamingId === c.id}
                            renameText={renamingId === c.id ? renameText : ""}
                            onSelect={selectConversation}
                            onStartRename={startRename}
                            onRenameText={setRenameText}
                            onCommitRename={commitRename}
                            onCancelRename={cancelRename}
                            onTogglePinned={togglePinned}
                            onMove={moveConversation}
                            onDelete={del}
                            selectionMode={selectionMode}
                            selectedForDelete={selectedConversationIds.has(c.id)}
                            onSelectedForDeleteChange={toggleConversationSelected}
                          />
                        ))}
                        {limit < rows.length && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="w-full"
                            onClick={() => setFolderLimits((current) => ({ ...current, [key]: limit + CONVERSATION_LIST_PAGE }))}
                          >
                            加载更多
                          </Button>
                        )}
                      </div>
                    )}
                  </section>
                );
              })}
            </div>
          </ScrollArea>
        </div>

        {/* right: chat view */}
        <div
          className={cn(
            "bg-card min-h-0 min-w-0 flex-col overflow-hidden rounded-lg border",
            mobileListOpen ? "hidden md:flex" : "flex",
          )}
        >
          {selected ? (
            <ChatView
              key={selected.id}
              conv={selected}
              agents={agents}
              profiles={profiles}
              initial={pendingByConv[selected.id]}
              onTitleMaybeChanged={reloadConvs}
              onConvUpdated={reloadConvs}
              onSelectConversation={selectConversation}
            />
          ) : sourceRequested ? (
            <div role="status" className="p-6 text-sm text-muted-foreground">
              {convsLoaded ? "对话已被删除" : "正在加载对应对话…"}
            </div>
          ) : (
            <DraftChat
              key={draftKey}
              agents={chatAgents}
              profiles={profiles}
              project={draftProject}
              draft={drafts[draftKey] ?? emptyConversationDraft}
              onChange={(patch) => setDrafts((current) => ({
                ...current,
                [draftKey]: { ...emptyConversationDraft, ...current[draftKey], ...patch },
              }))}
              onStarted={(c, pending) => {
                setDrafts((current) => {
                  const next = { ...current };
                  delete next[draftKey];
                  return next;
                });
                // Insert the new conversation immediately so `selected` resolves to
                // it on this render (switching to ChatView right away, before the
                // async reloadConvs lands); reloadConvs then reconciles titles etc.
                if (pending) setPendingByConv((p) => ({ ...p, [c.id]: pending }));
                setConvs((prev) => {
                  if (prev.some((item) => item.id === c.id)) return prev;
                  const firstUnpinned = prev.findIndex((item) => !conversationIsPinned(item));
                  const insertAt = firstUnpinned < 0 ? prev.length : firstUnpinned;
                  return [...prev.slice(0, insertAt), c, ...prev.slice(insertAt)];
                });
                if (navigation.current.conversationId === null && navigation.current.draftKey === draftKey) {
                  if (agentFilter !== null && agentFilter !== c.agent_key) changeAgentFilter(null);
                  selectConversation(c.id);
                }
                void reloadConvs();
              }}
            />
          )}
        </div>
      </div>
      <ConversationProjectNameDialog
        editing={Boolean(projectEditor?.project)}
        name={projectEditor?.name ?? null}
        saving={projectSaving}
        onChange={(name) => setProjectEditor((current) => current && { ...current, name })}
        onClose={() => setProjectEditor(null)}
        onSubmit={() => void saveProject()}
      />
      <AlertDialog open={projectToDelete !== null} onOpenChange={(open) => { if (!open && !projectSaving) setProjectToDelete(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除项目「{projectToDelete?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>文件夹中的对话会移到「未分类」，消息和执行记录会保留。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={projectSaving}>取消</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={projectSaving} onClick={(event) => {
              event.preventDefault();
              void deleteProject();
            }}>
              {projectSaving ? "删除中" : "删除项目文件夹"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除选中的 {selectedConversationCount} 个对话？</AlertDialogTitle>
            <AlertDialogDescription>对话消息和执行记录将一并删除，此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting || selectedConversationCount === 0}
              onClick={(event) => {
                event.preventDefault();
                void deleteSelectedConversations();
              }}
            >
              {bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
              {bulkDeleting ? "删除中" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
