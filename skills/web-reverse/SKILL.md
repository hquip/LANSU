---
name: web-reverse
description: Web/API 加解密与防重放签名逆向适配：写极简本地转换脚本并启动宿主托管透明代理，全任务 Worker 共享明文发包与 MITM 留痕。
---

# Web 加解密与签名透明代理适配

当目标接口对请求体/响应体做了加密（AES/RSA/SM4/自定义混淆）或带防重放签名（时间戳 + Nonce + HMAC/MD5/SHA256）时，按本流程一次逆向、全任务复用，不要在每个 Worker 里重复手写发包脚本：

1. **先查复用**：先调用 `list_reverse_proxies`，同任务同一目标若已有运行中的代理，直接复用 `listen_url`。
2. **定位算法与密钥**：从前端 JS / SourceMap / 小程序包 / 已抓流量中定位加密模式、Key/IV 派生逻辑、签名拼接顺序与编码格式。
3. **写最小适配器脚本**（放当前意图工作目录，如 `adapter.py` 或 `adapter.mjs`，**禁止在脚本里自己起端口或发网络请求**）：
   - 宿主通过 `stdin` 传入 JSON：
     - 请求阶段：`{"phase":"request","method":"POST","url":"https://...","headers":{...},"body_b64":"..."}`
     - 响应阶段：`{"phase":"response","status":200,"headers":{...},"body_b64":"..."}`
   - 脚本通过 `stdout` 返回 JSON（可选 `headers`、`body` UTF-8 明文或 `body_b64`、`method`、`url`、`status`；无需改动的字段可省略）。
4. **启动宿主托管代理**：调用 `start_reverse_proxy(script_path, target_url, usage)`，获得 `http://127.0.0.1:<port>`。
5. **明文发包验证**：直接向 `http://127.0.0.1:<port><原始路径>` 发送明文请求（支持 `curl`、`http_get`、`batch_probe`、`send_http_request` 等）；宿主会自动加密加签 → 经任务 MITM 代理发往目标并留痕 → 解密响应返回明文。
6. **沉淀事实**：先做 1 条正常明文请求核对服务端返回业务正常后，调用 `record_fact` 记下 `listen_url` 与适配接口范围，供同任务 `auth_logic_tester` / `injection_tester` / `worker` 共享复用。
7. **生命周期**：任务暂停、停止或删除时宿主自动回收端口，也可用 `stop_reverse_proxy` 手动关闭。

## Python 适配器最小模板（`adapter.py`）

```python
import base64, hashlib, json, sys, time

req = json.load(sys.stdin)
raw = base64.b64decode(req.get("body_b64", ""))
headers = dict(req.get("headers") or {})

if req.get("phase") == "request":
    ts = str(int(time.time()))
    sig = hashlib.sha256(raw + ts.encode() + b"SECRET_SALT").hexdigest()
    headers["X-Timestamp"] = ts
    headers["X-Sign"] = sig
    print(json.dumps({"headers": headers, "body_b64": base64.b64encode(raw).decode()}))
else:
    # 响应阶段按需解密 raw
    print(json.dumps({"headers": headers, "body_b64": base64.b64encode(raw).decode()}))
```
