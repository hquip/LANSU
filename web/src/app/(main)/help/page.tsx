"use client";

import Link from "next/link";

import { BookOpenIcon, CircleHelpIcon, RadarIcon, ShieldCheckIcon, TerminalIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const FLOW = [
  {
    title: "1. 配模型与连接",
    body: "在「模型连接」配置主备 LLM 与轮询策略，在「外部连接」确认 APITest、AssetX 与 Playwright MCP 就绪。",
    href: "/system/llm",
    action: "去配置",
  },
  {
    title: "2. 同步资产与建任务",
    body: "从「资产同步」拉取 X 测绘平台资产并归属企业范围，随后在「任务空间」创建任务并限定授权边界。",
    href: "/function/sync",
    action: "资产同步",
  },
  {
    title: "3. 配置出口与环境",
    body: "通过「代理池」、「Clash 节点管理」与「SSH 跳板」统一管理任务出口，在「宿主环境」体检运行依赖。",
    href: "/system/proxypool",
    action: "管理出口",
  },
  {
    title: "4. 推进、复核与演化",
    body: "在任务详情查看规划与执行证据；在「风险发现」复核与导出报告，在「自进化中心」治理 L1 记忆与 L2 技能。",
    href: "/function/findings",
    action: "查看发现",
  },
];

const MAP = [
  { name: "任务与研究", desc: "多 Agent 自主推进、目标拆解、研究账本、规划纠偏", href: "/function/tasks" },
  { name: "资产与同步", desc: "X 测绘平台（AssetX）同步、企业资产目录与属性归因", href: "/function/sync" },
  { name: "源码与 Android 分析", desc: "源码审计、Commit 情报、内置 Go 原生 APK/DEX 反编译", href: "/function/android" },
  { name: "漏洞情报", desc: "NVD / CISA KEV / FIRST EPSS / GHSA 同步与资产组件指纹联动", href: "/system/vulnintel" },
  { name: "知识库", desc: "内置 151 条实战核查方法论，支持中文二元组检索与 Agent 查询", href: "/system/knowledge" },
  { name: "出口代理与 Clash", desc: "多节点代理池、定时/失效/WAF 轮换、mihomo 内核与节点测速", href: "/system/proxypool" },
  { name: "SSH 跳板", desc: "凭据走 XChaCha20-Poly1305 保险库，一键拉起回环 SOCKS5 隧道", href: "/system/egress" },
  { name: "宿主环境", desc: "运行时与诊断工具体检、装机代理检测、Linux 白名单包安装", href: "/system/hostenv" },
  { name: "外部连接 (MCP)", desc: "APITest、AssetX、Browser (Playwright) 按 Agent 授权可见", href: "/system/mcp" },
  { name: "自进化中心", desc: "L1 经验记忆治理、L2 技能补丁合成与 Harness² 评测闭环", href: "/system/evolution" },
];

export default function HelpPage() {
  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-4 p-4 md:p-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <CircleHelpIcon className="size-5" /> 快速开始与使用帮助
          </CardTitle>
          <p className="text-muted-foreground text-sm">
            LANSU AI 安全工作台：多 Agent 协作推进、全程证据与流量留痕、AssetX 测绘联动与自进化治理。
          </p>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          {FLOW.map((s) => (
            <div key={s.title} className="rounded-lg border p-3.5">
              <div className="mb-1 flex items-center justify-between gap-2">
                <span className="font-medium text-sm">{s.title}</span>
                <Button asChild size="sm" variant="ghost" className="h-7 px-2">
                  <Link href={s.href}>{s.action}</Link>
                </Button>
              </div>
              <p className="text-muted-foreground text-xs leading-relaxed">{s.body}</p>
            </div>
          ))}
        </CardContent>
      </Card>

      <Alert>
        <ShieldCheckIcon />
        <AlertTitle>安全与凭据边界</AlertTitle>
        <AlertDescription>
          请仅在明确书面授权的资产范围内开展测试；任务范围与资产拦截规则共同约束执行边界。SSH
          跳板私钥与密码默认经本地主密钥（vault.key）做 XChaCha20-Poly1305 静态加密落库并写入访问审计，不在接口中回显明文。
        </AlertDescription>
      </Alert>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <RadarIcon className="size-4" /> 功能地图
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2.5 sm:grid-cols-2">
          {MAP.map((m) => (
            <Link key={m.name} href={m.href} className="rounded-md border p-3 transition-colors hover:bg-muted/50">
              <div className="font-medium text-sm">{m.name}</div>
              <div className="mt-0.5 text-muted-foreground text-xs">{m.desc}</div>
            </Link>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BookOpenIcon className="size-4" /> 常见问题
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <Faq q="机场订阅是 Clash YAML（vmess/vless/trojan），代理池导入显示不支持怎么办？">
            到「Clash 节点管理」拉取订阅或粘贴 YAML，安装并启动内置 mihomo 内核。mihomo
            会在本机回环暴露标准 HTTP/SOCKS5 mixed-port，并自动以 <code>mihomo-local</code> 接入代理池。
          </Faq>
          <Faq q="SSH 跳板启动后，怎么让任务流量走跳板机？">
            在「SSH 跳板」点击「启动」拉起回环 <code>socks5://127.0.0.1:&lt;port&gt;</code>，再点「接入代理池」即可设为当前活跃出口；删除跳板会自动销毁隧道、移除代理池条目并删除保险库凭据。
          </Faq>
          <Faq q="宿主环境里部分工具显示不可一键安装？">
            一键安装仅对 Linux root 宿主机开放且严格限定内置白名单配方（apt/dnf/pip）；Node.js、Docker、Chrome 等建议按提示手工安装或用官方源维护。
          </Faq>
          <Faq q="AssetX 令牌过期怎么更换？">
            前往 <code>https://x.bai.edu.kg</code>「系统设置 → AI API」生成新的只读 <code>xai_</code> 令牌，在「资产同步」保存即可即时生效。
          </Faq>
        </CardContent>
      </Card>

      <p className="flex items-center gap-1.5 text-muted-foreground text-xs">
        <TerminalIcon className="size-3.5" /> LANSU Workspace · 全部配置与执行证据均可在侧栏对应页面追溯。
      </p>
    </div>
  );
}

function Faq({ q, children }: { q: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border p-3">
      <div className="mb-1 font-medium">
        <Badge variant="secondary" className="mr-2">
          Q
        </Badge>
        {q}
      </div>
      <div className="text-muted-foreground text-xs leading-relaxed">{children}</div>
    </div>
  );
}
