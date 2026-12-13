import {
  Activity,
  Ban,
  BellRing,
  BookOpen,
  Bot,
  Brain,
  Bug,
  Cable,
  CalendarClock,
  CircleHelp,
  ClipboardList,
  Code2,
  FolderOpen,
  FolderSync,
  GitBranch,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  MonitorCog,
  Network,
  Package,
  Plug,
  Radio,
  Repeat,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  TrendingUp,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon" | "local";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "工作空间",
    items: [
      { id: "dashboard", title: "工作总览", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "协作对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务空间", url: "/function/tasks", icon: Target },
      { id: "schedules", title: "计划任务", url: "/function/schedules", icon: CalendarClock },
      { id: "findings", title: "风险发现", url: "/function/findings", icon: Bug },
      { id: "code-audit", title: "源码审计", url: "/function/code-audit", icon: Code2, badge: "new" },
      { id: "commit-intel", title: "Commit 情报", url: "/function/commit-intel", icon: GitBranch, badge: "new" },
      { id: "research", title: "研究账本", url: "/function/research", icon: ClipboardList },
      { id: "identities", title: "登录身份", url: "/function/identities", icon: ShieldAlert },
      { id: "capture", title: "抓包工作台", url: "/function/capture", icon: Radio },
	  { id: "android", title: "Android 分析", url: "/function/android", icon: Terminal },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "repeater", title: "请求重发", url: "/function/repeater", icon: Repeat },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: Radio },
      { id: "assets", title: "资产目录", url: "/function/assets", icon: Network },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "编排与管理",
    items: [
      { id: "llm", title: "模型连接", url: "/system/llm", icon: Brain },
      { id: "agents", title: "智能体编排", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "外部连接", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "技能库", url: "/system/skills", icon: Sparkles },
      { id: "evolution", title: "自进化中心", url: "/system/evolution", icon: TrendingUp, badge: "new" },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "vulnintel", title: "漏洞情报", url: "/system/vulnintel", icon: ShieldCheck },
      { id: "knowledge", title: "知识库", url: "/system/knowledge", icon: BookOpen },
      { id: "help", title: "帮助", url: "/help", icon: CircleHelp },
      { id: "proxypool", title: "代理池", url: "/system/proxypool", icon: Network },
      { id: "clash-nodes", title: "Clash 节点管理", url: "/system/proxypool/clash", icon: Network, badge: "new" },
      { id: "egress", title: "SSH 跳板", url: "/system/egress", icon: Cable },
      { id: "hostenv", title: "宿主环境", url: "/system/hostenv", icon: MonitorCog },
      { id: "c2", title: "监听器 / C2", url: "/system/c2", icon: Radio },
      { id: "payload-lab", title: "载荷实验室", url: "/system/payload-lab", icon: Package, badge: "local" },
      { id: "webshells", title: "WebShell 台账", url: "/system/webshells", icon: Terminal, badge: "local" },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
