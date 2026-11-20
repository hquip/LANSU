"""Small standard-library stdio transport for the local assetx/ascgo adapters."""
from concurrent.futures import ThreadPoolExecutor
import json
import sys
import threading


def configure_stdio():
    """MCP uses UTF-8 regardless of the Windows console code page."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="strict")


def run_server(name, tools, call_tool, version="1.0.0"):
    """Serve newline JSON-RPC; tool results retain their original request IDs.

    A closed input drains calls already submitted before exiting. Adapters must
    bound their own HTTP/child-process operations. This module starts no Node
    process, makes no network requests, and writes diagnostics only to stderr.
    """
    configure_stdio()
    write_lock = threading.Lock()
    output_closed = threading.Event()
    tool_names = {tool["name"] for tool in tools}
    calls_lock = threading.RLock()
    calls = {}

    def send(message):
        # Escape unpaired surrogates as JSON does, rather than failing UTF-8
        # encoding and dropping every later response on Windows or POSIX.
        encoded = json.dumps(message, ensure_ascii=True, allow_nan=False)
        with write_lock:
            if output_closed.is_set():
                return
            try:
                sys.stdout.write(encoded + "\n")
                sys.stdout.flush()
            except (BrokenPipeError, OSError):
                output_closed.set()

    def reply(request_id, result):
        send({"jsonrpc": "2.0", "id": request_id, "result": result})

    def error(request_id, code, message):
        send({"jsonrpc": "2.0", "id": request_id,
              "error": {"code": code, "message": message}})

    def invalid_number(value):
        raise ValueError(f"Invalid JSON number: {value}")

    def execute(request_id, tool_name, arguments):
        try:
            result = call_tool(tool_name, arguments)
            if not isinstance(result, dict) or not isinstance(result.get("text"), str):
                raise TypeError("tool must return a text result")
            reply(request_id, {"content": [{"type": "text", "text": result["text"]}],
                               "isError": bool(result.get("isError", False))})
        except Exception as exc:
            reply(request_id, {"content": [{"type": "text", "text": f"工具执行异常：{exc}"}],
                               "isError": True})

    def complete(request_id, future):
        with calls_lock:
            if calls.get(request_id) is future:
                del calls[request_id]
        if future.cancelled():
            error(request_id, -32800, "Queued call cancelled; tool was not executed")

    # Calls may complete out of order; each response uses its own input ID.
    # The context manager drains submitted work, including when stdin ends.
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix=name) as workers:
        for line in sys.stdin:
            if output_closed.is_set():
                break
            if not line.strip():
                continue
            try:
                message = json.loads(line, parse_constant=invalid_number)
            except (json.JSONDecodeError, ValueError):
                error(None, -32700, "Parse error")
                continue
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                error(None, -32600, "Invalid Request")
                continue
            method = message.get("method")
            if "method" not in message and "id" in message:
                # These adapters do not issue client requests; ignore responses.
                continue
            if not isinstance(method, str):
                error(None, -32600, "Invalid Request")
                continue
            if "id" not in message:
                # Notifications have no replies and cannot invoke local tools.
                if method == "notifications/cancelled":
                    params = message.get("params")
                    cancelled_id = params.get("requestId") if isinstance(params, dict) else None
                    if not isinstance(cancelled_id, bool) and isinstance(cancelled_id, (str, int)):
                        with calls_lock:
                            future = calls.get(cancelled_id)
                            if future is not None:
                                # cancel() succeeds only while queued. A running
                                # thread retains its ID and sends its real result;
                                # cancellation does not prove side effects stopped.
                                future.cancel()
                continue
            request_id = message["id"]
            if isinstance(request_id, bool) or not isinstance(request_id, (str, int, type(None))):
                error(None, -32600, "Invalid request ID")
                continue
            params = message.get("params", {})
            if not isinstance(params, dict):
                error(request_id, -32602, "params must be an object")
                continue
            if method == "initialize":
                # Retain the version supported by both original adapters.
                reply(request_id, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                                   "serverInfo": {"name": name, "version": version}})
            elif method == "ping":
                reply(request_id, {})
            elif method == "tools/list":
                reply(request_id, {"tools": tools})
            elif method == "tools/call":
                tool_name = params.get("name")
                arguments = params.get("arguments", {})
                if not isinstance(tool_name, str) or tool_name not in tool_names:
                    error(request_id, -32602, "Unknown tool")
                elif not isinstance(arguments, dict):
                    error(request_id, -32602, "arguments must be an object")
                else:
                    with calls_lock:
                        if request_id in calls:
                            # Do not overwrite another call's cancellation record.
                            error(request_id, -32600, "Duplicate active request ID")
                        else:
                            future = workers.submit(execute, request_id, tool_name, arguments)
                            calls[request_id] = future
                            future.add_done_callback(lambda done, rid=request_id: complete(rid, done))
            else:
                error(request_id, -32601, f"method not found: {method}")
