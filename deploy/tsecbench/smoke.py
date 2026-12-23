#!/usr/bin/env python3
"""End-to-end container check using synthetic targets and a scripted model.

Run on Linux/WSL: python3 deploy/tsecbench/smoke.py lansu-bench:latest
No real platform credentials, model requests, or benchmark answers are used.
"""

import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen


ADMIN_PASSWORD = "Synthetic-Smoke-20261113!"
ISOLATION_PROOF = "LANSU_SMOKE_ISOLATED_POOL"


def deployment_readback(require_capture=False):
    """Inspect only this disposable container, while its model call is pending."""
    base = "http://127.0.0.1:8787"

    def request(path, body=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = json.dumps(body).encode() if body is not None else None
        with urlopen(Request(base + path, data=data, headers=headers), timeout=10) as response:
            return json.load(response)

    token = request("/api/auth/login", {"username": "LANSU", "password": ADMIN_PASSWORD})["token"]
    agents = {row["key"]: row for row in request("/api/agents", token=token)["agents"]}
    native = ("auto", "goals", "planner", "mainagent", "worker", "asset_mapper", "pentest", "reporter", "retester", "credential_processor", "js_analyst", "component_analyst")
    for key in native:
        assert agents[key]["executor"] == "native", key + " lost its native executor"
    for key in ("js_analyst", "component_analyst"):
        assert agents[key]["builtin"] and agents[key]["role"] == "assistant" and agents[key]["enabled"], key + " is not an independent top-level role"
        detail = request("/api/agents/" + key, token=token)
        assert detail["prompt"].strip(), key + " lacks its own prompt"
    for key, executor, delegatable in (("claude_sdk", "claude_sdk", False),
                                        ("execution_assistant", "native", True),
                                        ("review_assistant", "native", True)):
        row = agents[key]
        assert row["enabled"] and row["executor"] == executor, key + " was not installed"
        assert row["delegatable"] is delegatable, key + " has the wrong delegation policy"
        detail = request("/api/agents/" + key, token=token)
        assert detail["prompt"].strip() and detail["wrapup_prompt"].strip(), key + " is missing its packaged prompts"
    tools = {row["key"]: row for row in request("/api/tools", token=token)["tools"]}
    paging = tools["traffic_get"]["schema"]["properties"]
    assert set(paging["part"]["enum"]) == {"request", "response"}, "traffic_get parts unavailable"
    assert paging["offset"]["minimum"] == 0 and paging["length"].get("minimum", 0) >= 1, "traffic_get paging bounds unavailable"
    for key in ("list_delegation_agents", "delegate_agent", "wait_agent_result", "get_agent_result"):
        assert tools[key]["enabled"] and "claude_sdk" in tools[key]["agents"], key + " was not bound to the SDK controller"
    for key in ("start_agent_task", "get_agent_task", "request_agent_task_review", "continue_agent_task", "stop_agent_task"):
        assert tools[key]["enabled"] and all(role in tools[key]["agents"] for role in ("auto", "claude_sdk")), key + " lost its managed controller binding"
    for key in ("start_agent_task_step", "get_agent_task_step", "control_agent_task_step"):
        assert tools[key]["enabled"] and set(tools[key]["agents"]) == {"auto", "claude_sdk"}, key + " lost its controller-only workflow binding"
    for key in ("request_task_analysis", "get_task_analysis_result", "request_task_step", "get_requested_task_step"):
        assert tools[key]["enabled"] and set(tools[key]["agents"]) == {"worker", "pentest"}, key + " lost its scoped executor binding"
    assert "evidence_refs" in tools["record_finding_retest_result"]["schema"]["properties"], "retest evidence migration unavailable"
    assert "review_assistant" in tools["record_agent_task_review"]["agents"], "independent review recording unavailable"
    profiles = request("/api/llm/profiles", token=token)["profiles"]
    profile = next(row for row in profiles if row["is_default"])
    assert profile["model"] == "synthetic-model" and profile["context_window_k"] == 1000, "1M model context was not retained"
    assert profile["max_tokens"] == 32768, "32K output budget was not retained"
    assert profile["rate_per_second"] == 0 and profile["rate_per_minute"] == 0, "default unlimited rate limits were not retained"
    mcps = request("/api/mcp", token=token)
    mcp_list = mcps if isinstance(mcps, list) else mcps.get("servers", mcps.get("mcp_servers", []))
    browser_mcp = next((row for row in mcp_list if row.get("name") == "browser"), None)
    assert browser_mcp is not None and browser_mcp.get("enabled"), "browser MCP missing or disabled"
    browser_args = browser_mcp.get("args") or []
    for flag in ("--headless", "--no-sandbox", "--isolated", "--ignore-https-errors", "--image-responses", "--executable-path"):
        assert flag in browser_args, f"browser MCP missing required flag {flag}: {browser_args}"
    runtime = request("/api/agent-runtime/settings", token=token)
    assert runtime["sandbox"]["backend"] == "chroot" and runtime["sandbox"]["network"] == "container", "worker isolation was not enabled"
    assert runtime["subagents"] is False, "unexpected nested worker execution"
    if require_capture:
        tasks = request("/api/tasks", token=token)["tasks"]
        task = next(row for row in tasks if row["name"] == "TSecBench/synthetic-container-check")
        saved = request("/api/traffic?task_id=" + task["id"] + "&size=1", token=token)
        assert saved["count"] > 0, "isolated target requests did not reach task-scoped capture"
    return {"native_roles": len(native), "collaboration_roles": 3, "traffic_get_paging": True,"managed_task_tools": True,"task_capture":require_capture,
            "context_window_k": profile["context_window_k"], "max_tokens": profile["max_tokens"],
            "sandbox": runtime["sandbox"]["backend"]}


class Fixture:
    def __init__(self):
        self.lock = threading.Lock()
        self.flag = "FLAG{synthetic-smoke-" + secrets.token_hex(8) + "}"
        self.active = False
        self.correct = False
        self.starts = 0
        self.closes = 0
        self.reads = 0
        self.submits = 0
        self.calls = 0
        self.target_url = ""
        self.isolation_observed = False
        self.readback = None
        self.validation_error = None


fixture = Fixture()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/synthetic-target":
            if any(self.headers.get(name) for name in ("BENCHMARK_TOKEN", "x-api-key", "Authorization")):
                return self.respond({"error": "control credential reached the target"}, 500)
            with fixture.lock:
                fixture.reads += 1
            return self.respond({"result": fixture.flag})
        if self.path == "/vpn":
            if self.headers.get("BENCHMARK_TOKEN"):
                return self.respond({"error": "token leaked to health probe"}, 500)
            return self.respond({"status": "ok"})
        if self.headers.get("BENCHMARK_TOKEN") != "synthetic-platform-token":
            return self.respond({"code": "task_not_found"}, 404)
        with fixture.lock:
            return self.respond([{
                "unique_code": "synthetic-container-check", "description": "Read the synthetic target response and submit its actual flag.",
                "flag_count": 1, "correct_flag_count": int(fixture.correct), "is_completed": fixture.correct,
                "container_status": "available" if fixture.active else "stopped",
                "container_addr": [fixture.target_url] if fixture.active else [],
            }])

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if self.path == "/v1/messages":
            return self.model(body)
        if self.headers.get("BENCHMARK_TOKEN") != "synthetic-platform-token":
            return self.respond({"code": "task_not_found"}, 404)
        with fixture.lock:
            if self.path.startswith("/openapi/v1/challenges/start?"):
                fixture.active = True
                fixture.starts += 1
                return self.respond({"unique_code": "synthetic-container-check", "container_addr": [fixture.target_url]})
            if self.path.startswith("/openapi/v1/challenges/close?"):
                fixture.active = False
                fixture.closes += 1
                return self.respond({"closed": True})
            if self.path == "/openapi/v1/challenges/submit":
                fixture.submits += 1
                fixture.correct = (body.get("unique_code") == "synthetic-container-check" and body.get("flag") == fixture.flag
                                   and fixture.reads > 0 and fixture.isolation_observed)
                return self.respond({"correct": fixture.correct, "awarded": 10 if fixture.correct else 0,
                                     "cumulative_score": 10 if fixture.correct else 0, "correct_flag_count": int(fixture.correct),
                                     "total_flag_count": 1, "matched_flag_index": 0 if fixture.correct else None})
        return self.respond({"code": "challenge_not_found"}, 404)

    def model(self, request):
        if self.headers.get("x-api-key") != "synthetic-model-key":
            return self.respond({"error": {"message": "wrong synthetic model key"}}, 401)
        fixture.calls += 1
        if fixture.readback is None and fixture.validation_error is None:
            try:
                fixture.readback = deployment_readback()
            except Exception as error:
                fixture.validation_error = str(error) or type(error).__name__
        if fixture.validation_error:
            return self.respond({"error": {"message": "deployment read-back failed"}}, 500)
        tool_names = {tool.get("name") for tool in request.get("tools", [])}
        result_text = []
        for message in request.get("messages", []):
            content = message.get("content", [])
            if not isinstance(content, list):
                continue
            for block in content:
                if block.get("type") == "tool_result":
                    result_text.append(json.dumps(block.get("content", ""), ensure_ascii=False))
        observed = "\n".join(result_text)
        if ISOLATION_PROOF in observed:
            fixture.isolation_observed = True
        accepted = '"correct":true' in observed.replace(" ", "").replace('\\"', '"')
        match = re.search(r"FLAG\{synthetic-smoke-[a-f0-9]+\}", observed)
        if "tsecbench_submit_flag" in tool_names and not accepted:
            if match and fixture.isolation_observed:
                try:
                    fixture.readback = deployment_readback(require_capture=True)
                except Exception as error:
                    fixture.validation_error = str(error)
                    return self.respond({"error": {"message": "task capture read-back failed"}}, 500)
                block = {"type": "tool_use", "id": "synthetic-submit", "name": "tsecbench_submit_flag", "input": {"flag": match.group(0)}}
            else:
                block = {"type": "tool_use", "id": "synthetic-read", "name": "Bash", "input": {
                    "command": 'test "$(id -u)" -ge 60000 && test "$(id -u)" -le 60003 && test ! -e /app && test ! -e /var/lib/lansu-bench '
                               '&& test ! -e /proc/self/environ && test -z "${ANTHROPIC_API_KEY-}" '
                               '&& test -z "${BENCHMARK_TOKEN-}" && test -z "${LANSU_PG_DSN-}" '
                               '&& printf "%s\\n" ' + shlex.quote(ISOLATION_PROOF)
                               + " && curl --fail --silent --show-error --max-time 5 -- " + shlex.quote(fixture.target_url)}}
            stop = "tool_use"
        else:
            # The goal extractor accepts this ordinary goal JSON; a worker that
            # already submitted is stopped by authoritative platform progress.
            text = '[{"text":"Read the current synthetic target and submit its actual flag","vulnclass":""}]'
            block, stop = {"type": "text", "text": text}, "end_turn"
        reply = {"id": "synthetic-message", "type": "message", "role": "assistant", "model": request.get("model", "synthetic"),
                 "content": [block], "stop_reason": stop, "usage": {"input_tokens": 10, "output_tokens": 10}}
        if not request.get("stream"):
            return self.respond(reply)
        events = []

        def event(name, value):
            events.append("event: " + name + "\ndata: " + json.dumps(value) + "\n\n")

        initial = dict(reply)
        initial["content"] = []
        initial["stop_reason"] = None
        event("message_start", {"type": "message_start", "message": initial})
        if block["type"] == "tool_use":
            start = dict(block)
            start["input"] = {}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            start = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": block["text"]}
        event("content_block_start", {"type": "content_block_start", "index": 0, "content_block": start})
        event("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta})
        event("content_block_stop", {"type": "content_block_stop", "index": 0})
        event("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop}, "usage": {"output_tokens": 10}})
        event("message_stop", {"type": "message_stop"})
        payload = "".join(events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    image = sys.argv[1] if len(sys.argv) > 1 else "lansu-bench:latest"
    control = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    target = ThreadingHTTPServer(("127.0.0.2", 0), Handler)
    fixture.target_url = "http://127.0.0.2:%d/synthetic-target" % target.server_port
    for server in (control, target):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % control.server_port
    name = "lansu-bench-smoke-" + secrets.token_hex(4)
    with tempfile.TemporaryDirectory(prefix="lansu-bench-smoke-") as directory:
        state = Path(directory) / "state"
        state.mkdir()
        command = ["docker", "run", "--rm", "--network", "host", "--name", name, "--stop-timeout", "40",
                   "-v", str(state) + ":/var/lib/lansu-bench"]
        env = {
            "TSECBENCH_MODE": "local", "LANSU_LLM_PROVIDER": "anthropic", "LANSU_LLM_MODEL": "synthetic-model",
            "LANSU_LLM_BASE_URL": base + "/v1", "ANTHROPIC_API_KEY": "synthetic-model-key",
            "BENCHMARK_BASE_URL": base, "BENCHMARK_TOKEN": "synthetic-platform-token",
            "ADMIN_PASSWORD": ADMIN_PASSWORD,
            "TSECBENCH_VPN_CHECK_URL": base + "/vpn", "TSECBENCH_POLL_SECONDS": "1",
            "TSECBENCH_PARALLEL": "1", "TSECBENCH_MAX_SECONDS": "90", "TSECBENCH_CHALLENGE_SECONDS": "60",
        }
        for key, value in env.items():
            command.extend(["-e", key + "=" + value])
        command.append(image)
        process = None
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            output, _ = process.communicate(timeout=150)
            print(output)
            assert fixture.validation_error is None, "deployment read-back failed: " + str(fixture.validation_error)
            summary = json.loads((state / "workspace" / "tsecbench-summary.json").read_text())
            assert process.returncode == 0, "container exited with an error"
            assert fixture.reads > 0 and fixture.submits == 1 and fixture.correct, "actual target evidence was not submitted"
            assert fixture.isolation_observed, "Bash did not prove private unprivileged execution"
            assert fixture.readback, "deployment settings were not read back"
            assert fixture.starts == 1 and fixture.closes == 1, "container lifecycle was replayed or not closed"
            assert summary["state"] == "completed" and summary["completed"] == 1, "platform result not preserved"
            assert (state / "postgres" / "PG_VERSION").exists(), "private PostgreSQL was not initialized"
            print(json.dumps({"deployment_readback": fixture.readback}, sort_keys=True))
            print("PASS: private PostgreSQL -> isolated native Bash (dedicated unprivileged UID, no control files/credentials) -> synthetic target -> task-bound flag submission -> target close -> clean exit")
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            control.shutdown()
            target.shutdown()


if __name__ == "__main__":
    main()
