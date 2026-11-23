---
name: api-recon
description: 收集网站API接口时调用该skill。
---

# API Recon（前端接口侦察）

在**已授权**前提下，系统化发现目标的**后端 API**（路径、方法、参数、响应体）、**前端路由**与 **UI 功能触发点**（Tab、弹窗、表格操作等）。

---

## 核心边界与硬禁止（必读 · 违反即越界）

本 skill **仅做 API / 参数面侦察**，不是漏洞挖掘或渗透利用阶段。

- **允许**：枚举 path、method、参数、路由、UI 触发点；通过 Hook + stub/mock 绕过**客户端**登录门，让 SPA 在无凭据/401 下渲染登录后壳层并录制 outbound 请求（空白表格/占位 UI 均属预期）。
- **禁止**：SQLi/XSS/越权/爆破/fuzz/改包攻击；索要或猜测账号密码、提交真实登录/OTP/OAuth；执行删除、导出敏感数据、批量写等不可逆操作。
- **脚本门禁**：`scripts/` 仅为模板，**禁止直接跑原版**；须先复制到 `OUTDIR`（如 `recon/`）按目标修改并记 `CHANGES.md`。
- **上下文硬约束**：
  - Phase 0 后第一条 SPA 命令必须是 `python3 OUTDIR/harvest_static.py <URL> OUTDIR`（MPA 为 `spider_mpa.py`），**禁止**提前 curl/grep/Read >100KB 的主 entry `index-*.js` 或手写临时 `extract_*.py`。
  - 同一 grep/命令失败 ≥2 次即换策略；grep 输出必须加 `| head -20` 或 `-m 5`；用 `wc -l` 校验产出，勿把大 bundle 片段贴进上下文。

---

## 执行路线图

按序推进，**前一项未完成不得跳入下一 Phase**：

1. [ ] **Phase 0（分类 + OUTDIR）**：拉取入口 HTML 判定 SPA/MPA，建 `OUTDIR`
2. [ ] **门禁 A + Phase 1（静态）**：复制 `harvest_static.py`（或 `spider_mpa.py`）→ **立刻运行** → `wc -l` 校验 `api_static.txt` / `routes.txt` / `js/`
3. [ ] **Phase 1b（参数逆向）**：对 `OUTDIR/js/*.js` 做传输形态分类、锚点扩窗与表单绑定追踪 → `param_candidates.json`
4. [ ] **Phase 2（鉴权三道门）**：识别渲染门 / 拦截器门 / 内容门 → 写入 `config.json`（可选 Phase 2b `preload.js` 观察）
5. [ ] **门禁 B + Phase 3（运行时）**：调整 `runtime_harvest.js` / `preload.js`，按 `depth` / `coverage` / `both` 运行，确认进壳并完成参数触发矩阵 → `param_samples.json`
6. [ ] **Phase 4（权限树，按需）**：若模块页空白或仅出现 bootstrap API，还原权限树、patch stubs 后重跑 Phase 3
7. [ ] **Phase 5（合并交付）**：产出 `params_merged.json`、`api_merged.txt`、`site_map.json`，并调用 **`insert_assets`** 批量写入全部已发现的服务与端点资产（不得漏插）

---

## 完成定义

全部满足方可声称 recon 完成（否则明确标注局限）：

- [ ] **静态**：Phase 1 产出 `api_static.txt`、`routes.txt`、`js/`
- [ ] **运行时**：完成 `depth` 或 `coverage`（`coverage`/`both` 须 Hook 生效 + 动态枚举环）
- [ ] **进壳**：访问业务 path 时不跳回 `/login`（注意 hash 路由）
- [ ] **参数**：完成参数触发矩阵与多样本 diff（勿以单一 runtime 样本推断必填/可选）
- [ ] **深度**：若模块页空白，已完成 Phase 4 权限树还原并重跑至出现 module 级 API
- [ ] **交付**：Phase 5 产物齐全，且已通过 `insert_assets` 写入服务与端点资产

---

## 按需分段参考（不要一次全读）

按当前所在 Phase 使用 `Skill(name="api-recon", reference="...")` 读取对应章节：

| 参考文档 | 何时读取 | 包含内容 |
|---|---|---|
| [references/phases/static-and-params.md](references/phases/static-and-params.md) | **Phase 0 / 1 / 1b** | 两层模型与运行模式、门禁 A/B 与输出约束、SPA/MPA 静态采集命令、参数逆向（1b.0–1b.4） |
| [references/phases/runtime-and-report.md](references/phases/runtime-and-report.md) | **Phase 2 / 3 / 4 / 5** | 鉴权三道门、L1–L3 Hook/stub、depth/coverage 与参数触发矩阵、Phase 4 权限树还原、Phase 5 合并报告与 `site_map.json` 模板 |
| [reference.md](reference.md) | **需要具体配方或排障时** | A–J 节完整 Grep 配方、`config.json`/双 stub 模板、preload 选项、加密参数 Hook、置信度规则与 hardened 目标排障 |
