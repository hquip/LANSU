# 项目方案：capx —— 顶级多层抓包工具（Go + Rust）

> 目标：做一个超越 Burp / CE 单一能力的「四层一体」抓包与分析平台。capx 是**独立工具**（独立 Go 模块），浏览器、MCP 和其他客户端均通过 API 调用。

## 0. 定位与能力边界

| 工具 | 覆盖层 | 强项 | 缺口 |
|------|--------|------|------|
| Burp | L7 HTTP/S/WS | Web 拦截、重放、fuzz、扫描 | 看不到裸 TCP/UDP、私有协议；证书固定/自定义加密拿不到明文；无内存层 |
| Wireshark | L2–L4 | 全协议解析、流重组 | 只读、不改包、无应用语义/内存层 |
| CE (Cheat Engine) | 进程内存 | 数值/AOB/指针扫描、调试、改值 | 完全无网络 |
| **capx（本项目）** | **L2–L4 + L7 + 进程内 Hook + 内存** | 四层统一抓+改+关联，API 化 | —— |

**杀手锏**：把「某内存缓冲区 ↔ 某 socket ↔ 某条 TCP/UDP 流 ↔ 某个 HTTP 请求」关联到同一条时间线，这是上述任何单一工具都没有的。

## 1. 技术选型（Go 为主，Rust 做性能内核）

- **Go**：主引擎——API 服务（gRPC + REST + WebSocket 流）、调度、存储、L3/L4 抓包（`gopacket`）、L7 MITM 代理、Frida 编排、关联引擎、内嵌脚本。外部工具通过 HTTP/gRPC API 调用，capx 保持独立进程和模块。
- **Rust**：高性能内存扫描内核（`memscan-rs`）——全内存遍历、多轮 next-scan 差量筛选、AOB 通配扫描、指针扫描。编译为 `cdylib`（C ABI），Go 通过 cgo 调用。只把性能/安全最敏感的这一块交给 Rust。
- **Frida**：跨平台进程注入 + 函数 Hook（拿加密前明文）+ 内存读写。Go 侧用 `frida-go` 编排，Hook 逻辑用 JS。
- **平台底层库**：
  - 抓裸包：Windows 用 Npcap（gopacket 后端），Linux 用 `AF_PACKET`/eBPF(XDP)。
  - 内联改包：Windows 用 **WinDivert**，Linux 用 **NFQUEUE**。
  - 内存：Windows `ReadProcessMemory`/`VirtualQueryEx`，Linux `process_vm_readv` + `/proc/<pid>/maps`，macOS `mach_vm_read`（由 Rust 内核封装）。
- **内嵌脚本**：用户自定义 dissector / 改包规则 / 内存脚本，选 **Lua（gopher-lua）** 或 **JS（goja）**（对标 Wireshark Lua、mitmproxy Python、CE Lua）。

## 2. 目录结构

```
packet-capture/capx/
  PROJECT_PLAN.md            # 本文档
  README.md
  go.mod                     # 独立模块 lansu/captureengine
  proto/
    capture.proto            # gRPC API 定义
  cmd/
    captured/main.go         # 抓包守护进程：起 API + 各采集器
  internal/
    api/                     # gRPC/REST/WS handler
    model/                   # Packet/Flow/HttpTx/MemHit/Event 等统一模型
    sniffer/                 # L3/L4: gopacket 抓 TCP/UDP + 流重组（reassembly）
    proxy/                   # L7: HTTP/S MITM（自签 CA + 动态证书）
    hook/                    # Frida 注入与 Hook 编排
    memscan/                 # Go↔Rust FFI 桥（cgo）
    inject/                  # 内联改包：WinDivert/NFQUEUE 封装
    correlate/               # 关联引擎：mem↔socket↔flow↔http
    store/                   # 存储：PCAP/PCAPNG + SQLite 索引
    script/                  # 内嵌 Lua/JS 引擎（插件/规则）
  native/
    memscan-rs/              # Rust 内存扫描内核
      Cargo.toml
      cbindgen.toml          # 生成 C 头
      src/lib.rs             # C ABI: open/read/scan_first/scan_next/aob/pointer
```

## 3. 统一数据模型（关联的基础）

- `Event{ id, ts, source(sniffer|proxy|hook|mem), corr_id, ... }`
- `Flow{ id, l4(tcp/udp), src/dst ip:port, state, bytes, pkts }`
- `Packet{ flow_id, ts, dir, raw, decoded_layers }`
- `HttpTx{ flow_id, req, resp, decrypted(bool) }`
- `MemHit{ pid, addr, type, value, region }`
- `corr_id` 把同一会话跨层的事件串起来。

## 4. 对外 API

gRPC + REST + WebSocket：
- `StartCapture(filter, ifaces, mode)` / `StopCapture(id)`
- `StreamPackets(capture_id)` → WS 实时流
- `ListFlows / GetFlow / GetHttpTx`
- `Replay(tx_id, mutations)`（Repeater）
- `Intrude(tx_id, payload_set)`（fuzz）
- `MatchReplace(rules)`（内联改写）
- `MemAttach(pid)` / `MemScanFirst(type,value)` / `MemScanNext(op)` / `MemAOB(pattern)` / `MemPointerScan(addr)` / `MemRead/Write/Lock`
- `HookFunction(pid, module, symbol, script)`

## 5. Go ↔ Rust 集成方式

- Rust crate `memscan-rs` 编 `crate-type = ["cdylib","staticlib"]`，导出 C ABI 函数（`#[no_mangle] extern "C"`）。
- `cbindgen` 生成 `memscan.h`。
- Go `internal/memscan` 用 cgo `#include "memscan.h"` 链接静态库；提供 `Scanner` 封装。
- 备选：若 cgo 跨平台构建麻烦，Rust 内核也可独立成进程，用 gRPC 暴露，Go 远程调用（解耦但有 IPC 开销）。**默认 cgo，预留 gRPC 备选。**

## 6. 里程碑（每步可独立编译验证）

1. **M1 骨架**：`captured` + gRPC/REST/WS 框架 + 统一模型 + 存储桩。✅ 可 `go build`、起服务、健康检查。
2. **M2 L3/L4**：`gopacket` 抓 TCP/UDP + TCP 流重组 + UDP 流跟踪 + PCAP 落盘 + WS 实时流。
3. **M3 Rust 内核**：`memscan-rs` 实现进程枚举/区段枚举/读内存/数值首扫+次扫+AOB；cgo 接入；`MemScan*` API 打通。
4. **M4 L7 MITM**：自签 CA + 动态证书解密 HTTPS + HTTP/WS 解析 + History + Replay。
5. **M5 Frida Hook**：注入 + Hook `SSL_write/read` 拿加密前明文，并入会话。
6. **M6 内联改包**：WinDivert(Win)/NFQUEUE(Linux) + Match&Replace + 注入/RST。
7. **M7 关联引擎 + 脚本层 + UI**：跨层 corr_id 关联 + Lua/JS 插件 + 前端面板，开放稳定客户端 API。

## 7. 构建与依赖

- Go：在 `packet-capture/capx` 目录执行 `go build ./...`（gopacket 在 Windows 需 Npcap SDK，做 build tag 隔离，缺库时退化为只读 pcap 文件解析）。
- Rust：`rustup` 安装后 `cargo build --release` 产出 `memscan-rs` 静态库/动态库。
- Makefile 增加 `capture-build` 目标串起 cargo + go。

## 8. 合规与安全

- 内联改包、内存读写/注入、ARP/DNS 欺骗均需管理员/调试权限，**仅对获授权目标使用**。
- 默认被动只读；主动能力（改包、注入、欺骗、内存写、复测）需显式开启并二次确认。
- 限速、范围(scope)白名单、审计日志。

## 9. 本次提交范围（M1 起步）

先落地 **M1 骨架 + M2 的 L3/L4 抓包接口**与 **M3 的 Rust 内核骨架**，保证：
- `packet-capture/capx/native/memscan-rs` 能 `cargo build`；
- `capx` 的 Go 代码能 `go build`（gopacket 用 build tag，默认不强依赖 Npcap）；
- `captured` 能起 gRPC/REST、暴露占位的 Capture/MemScan 接口。
后续里程碑逐步补齐。
```
