> 仅在授权范围（`URLInScope` / `ExcludedTargets`）内使用己方测试对象，禁改他人数据或批量压测。

# 并发竞态（TOCTOU）沙箱验证

针对 Tier 0 一次性配额/账本/多步状态机（优惠券核销、余额扣减、退款与履约并发），串行被拒只证单次校验存在，**不要只做串行请求**；在沙箱（`shell_session_start`）写最小并发脚本同步撞窗：

1. **前置基线**：备己方测试账号与独立未消费对象，先做操作前独立只读读回。
2. **屏障同步起跑**：小并发 `N=6~10`（上限 15），用 Python `threading.Barrier(N)` 或 Go `sync.WaitGroup` + `chan` 起跑闸对齐临界步（多步状态机先做到临界态再放行），记录 `(thread_id, status, body_snippet, latency_ms)`，日志脱敏。
3. **写后独立读回**：禁凭多个 200/`{"code":0}` 判成立，并发后调独立只读接口核对真实持久化副作用是否越界（如单次券核销 ≥2 次、余额为负）。
4. **门禁与止损**：URL 须在 `URLInScope` 内；取最小证据即停，不做 DoS/走私；串行 + 同步并发后仍满足不变量则 `record_reflection(category="dead_end")` 止损。
