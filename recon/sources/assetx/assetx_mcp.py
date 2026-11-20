#!/usr/bin/env python3
"""AssetX read-only stdio MCP. Runtime dependencies: Python standard library only."""
from __future__ import annotations

import http.client
import json
import math
import os
from pathlib import Path
import socket
import sys
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from stdio_mcp import configure_stdio, run_server

TOOLS = json.loads((HERE / "tools.json").read_text(encoding="utf-8-sig"))
SCHEMAS = {tool["name"]: tool["inputSchema"] for tool in TOOLS}
API_PREFIX = "/api/ai/v1"
CONFIG_KEYS = ("ASSETX_BASE", "ASSETX_TOKEN", "ASSETX_TIMEOUT_MS", "ASSETX_SELFTEST")


def log(message):
    print("[assetx-mcp] " + str(message), file=sys.stderr, flush=True)


def load_environment(environ=None, dotenv_path=None):
    """Explicit, nonempty environment settings take precedence over the local .env."""
    values = dict(os.environ if environ is None else environ)
    missing = {key for key in CONFIG_KEYS if not values.get(key)}
    if os.environ.get("LANSU_MCP_ENV_FILE") and dotenv_path is None:
        return values
    if not missing:
        return values
    try:
        content = Path(dotenv_path or HERE / ".env").read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return values
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key not in missing:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
        missing.discard(key)
    return values


class Settings:
    def __init__(self, environ=None, dotenv_path=None):
        values = load_environment(environ, dotenv_path)
        self.base = (values.get("ASSETX_BASE") or "https://x.bai.edu.kg").rstrip("/")
        self.token = (values.get("ASSETX_TOKEN") or "").strip()
        try:
            timeout = float(values.get("ASSETX_TIMEOUT_MS") or "30000")
            self.timeout_ms = int(timeout) if timeout.is_integer() and 0 < timeout <= 2147483647 else 30000
        except (ValueError, TypeError, OverflowError):
            self.timeout_ms = 30000
        self.selftest = values.get("ASSETX_SELFTEST") == "1"

    @property
    def no_token_hint(self):
        return (
            f"未配置 ASSETX_TOKEN。请到 {self.base} 「系统设置 → AI API」生成 xai_ 开头的只读 token，"
            "填入 mcp-servers/assetx_MCP/.env 的 ASSETX_TOKEN=（推荐，不进 config），"
            "或写进当前客户端 MCP 配置的 assetx.env。原始 token 只显示一次。"
        )


def validate_args(name, args):
    if name not in SCHEMAS:
        return f"未知工具：{name}"
    if not isinstance(args, dict):
        return f"{name} 的 arguments 必须是对象"
    schema = SCHEMAS[name]
    for key in schema.get("required", []):
        if key not in args or args[key] is None or args[key] == "":
            return f"{name} 需要参数 {key}"
    props = schema.get("properties", {})
    for key, value in args.items():
        if key not in props:
            return f"{name} 不支持参数 {key}"
        prop = props[key]
        kind = prop.get("type")
        valid = {
            "string": isinstance(value, str),
            "integer": (isinstance(value, int) and not isinstance(value, bool))
            or (isinstance(value, float) and math.isfinite(value) and value.is_integer()),
            "boolean": isinstance(value, bool),
            "object": isinstance(value, dict),
        }.get(kind, True)
        if not valid:
            return f"参数 {key} 必须是 {kind} 类型"
        if "enum" in prop and value not in prop["enum"]:
            return f"参数 {key} 必须是以下值之一：{', '.join(map(str, prop['enum']))}"
        if "minimum" in prop and value < prop["minimum"]:
            return f"参数 {key} 不能小于 {prop['minimum']}"
        if "maximum" in prop and value > prop["maximum"]:
            return f"参数 {key} 不能大于 {prop['maximum']}"
    if name == "assetx_api" and not args["path"].strip():
        return "assetx_api 需要参数 path，如 /api/ai/v1/assets 或相对写法 assets"
    return None


def query_value(value):
    """Match URLSearchParams String() coercion, especially lowercase booleans."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, dict):
        return "[object Object]"
    if isinstance(value, list):
        return ",".join("" if item is None else query_value(item) for item in value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def query_string(args, allowed):
    pairs = [(key, query_value(args[key])) for key in allowed
             if key in args and args[key] is not None and args[key] != ""]
    return "?" + urlencode(pairs) if pairs else ""


class AssetXClient:
    def __init__(self, settings=None):
        self.settings = settings or Settings()

    def request_raw(self, full_url):
        """Enforce a wall-clock deadline, including DNS, headers and drip-fed bodies.

        The HTTP worker is a daemon so even a stuck resolver cannot hold EOF open.
        On timeout its connected socket is shut down; redirects are never followed.
        """
        try:
            parsed = urlsplit(full_url)
            if parsed.scheme not in ("http", "https"):
                return {"networkError": f"不支持的 URL 协议：{parsed.scheme}:"}
            if not parsed.hostname:
                return {"networkError": "URL 缺少主机名"}
            port = parsed.port
        except ValueError as error:
            return {"networkError": f"URL 非法：{error}"}

        timeout = self.settings.timeout_ms / 1000
        deadline = time.monotonic() + timeout
        done, cancelled = threading.Event(), threading.Event()
        output, state = {}, {}
        state_lock = threading.Lock()

        def remaining():
            seconds = deadline - time.monotonic()
            if cancelled.is_set() or seconds <= 0:
                raise TimeoutError()
            return seconds

        def worker():
            connection, response = None, None
            try:
                cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
                connection = cls(parsed.hostname, port=port, timeout=remaining())
                with state_lock:
                    state["connection"] = connection
                connection.connect()
                with state_lock:
                    state["socket"] = connection.sock
                connection.sock.settimeout(remaining())
                target = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
                if parsed.query:
                    target += "?" + quote(parsed.query, safe="%=&+/:?@!$'()*;,~-._")
                connection.request("GET", target, headers={
                    "Authorization": "Bearer " + self.settings.token,
                    "Accept": "application/json", "Connection": "close",
                })
                connection.sock.settimeout(remaining())
                response = connection.getresponse()
                chunks = []
                while True:
                    remaining()
                    if connection.sock is not None:
                        connection.sock.settimeout(remaining())
                    chunk = response.read1(65536)
                    if not chunk:
                        if response.length not in (None, 0):
                            raise http.client.IncompleteRead(b"", response.length)
                        break
                    chunks.append(chunk)
                remaining()
                output.update(status=response.status, body=b"".join(chunks).decode("utf-8", errors="replace"))
            except (TimeoutError, socket.timeout):
                output["networkError"] = f"请求超时（{self.settings.timeout_ms}ms）"
            except http.client.IncompleteRead:
                output["networkError"] = "响应中断，未收到完整正文"
            except (http.client.HTTPException, OSError, ValueError, UnicodeError) as error:
                output["networkError"] = "响应中断或请求失败：" + str(error)
            finally:
                if response is not None:
                    response.close()
                if connection is not None:
                    connection.close()
                done.set()

        threading.Thread(target=worker, daemon=True, name="assetx-http").start()
        if not done.wait(max(0, deadline - time.monotonic())):
            cancelled.set()
            with state_lock:
                active_socket = state.get("socket")
            if active_socket is not None:
                try:
                    active_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            return {"networkError": f"请求超时（{self.settings.timeout_ms}ms）"}
        return output

    def http_get(self, path):
        if not self.settings.token:
            return {"isError": True, "text": self.settings.no_token_hint}
        url = self.settings.base + path
        result = self.request_raw(url)
        if result.get("networkError"):
            return {"isError": True, "text": f"请求失败 {url}\n{result['networkError']}"}
        body = result["body"]
        try:
            parsed_body = json.loads(body)
            body = parsed_body if isinstance(parsed_body, str) else json.dumps(parsed_body, ensure_ascii=False, indent=2)
        except (ValueError, TypeError):
            pass
        status = result["status"]
        if not 200 <= status < 300:
            extra = {
                401: "\n（token 无效 / 已停用 / 过期，或未配置——见上文提示）",
                403: "\n（token 缺少该端点所需 scope；include_raw 需 assets:raw 权限）",
                429: "\n（触发限速 300/min，稍后重试或降低频率）",
            }.get(status, "")
            return {"isError": True, "text": f"HTTP {status} {url}\n{body}{extra}"}
        return {"isError": False, "text": body}

    def call_tool(self, name, args):
        args = {} if args is None else args
        error = validate_args(name, args)
        if error:
            return {"isError": True, "text": error}
        if name == "assetx_asset":
            path = f"{API_PREFIX}/assets/{quote(query_value(args['id']), safe='')}" + query_string(args, ["include_raw"])
        elif name == "assetx_api":
            path = args["path"].strip()
            if not path.startswith("/"):
                path = API_PREFIX + "/" + path
            query = args.get("query", {})
            suffix = query_string(query, query)
            if suffix:
                suffix = ("&" if "?" in path else "?") + suffix[1:]
            path += suffix
        else:
            endpoint = name.removeprefix("assetx_")
            path = API_PREFIX + "/" + endpoint + query_string(args, SCHEMAS[name]["properties"])
        return self.http_get(path)


def main():
    configure_stdio()
    settings = Settings()
    client = AssetXClient(settings)
    if settings.selftest:
        log(f"base={settings.base} token={'已配置' if settings.token else '缺失'} timeout={settings.timeout_ms}ms 工具数={len(TOOLS)}")
        if not settings.token:
            log("未配置 token，跳过 /me 实测。" + settings.no_token_hint)
            return 0
        result = client.call_tool("assetx_me", {})
        log("SELFTEST /me: " + ("失败" if result["isError"] else "成功"))
        log(result["text"].replace(settings.token, "[已隐藏]")[:1200])
        return 1 if result["isError"] else 0
    log(f"已就绪：base={settings.base} token={'已配置' if settings.token else '未配置(见 .env)'}（等待 MCP 请求）")
    run_server("assetx", TOOLS, client.call_tool)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
