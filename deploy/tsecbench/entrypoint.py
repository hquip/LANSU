#!/usr/bin/env python3
"""Start a private PostgreSQL cluster and the native LANSU benchmark runner.

All downloads happen during image construction. No evaluation credentials or
answers are present in the image. This module is also importable for self-tests.
"""

import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # pragma: no cover - allows importing self-tests on Windows
    pwd = None
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlsplit, urlunsplit


DEFAULT_MODEL = "deepseek-4.1-flash[1m]"
DEFAULT_BASE = "https://gw.lunaroute.com/v1"


def model_environment(original):
    env = dict(original)
    mode = env.get("TSECBENCH_MODE", "hosted")
    if mode not in ("local", "hosted"):
        raise ValueError("TSECBENCH_MODE must be local or hosted")
    env["LANSU_LLM_PROVIDER"] = env.get("LANSU_LLM_PROVIDER") or "anthropic"
    if env["LANSU_LLM_PROVIDER"] not in ("anthropic", "openai", "openai-responses"):
        raise ValueError("hosted model protocol must be anthropic, openai or openai-responses")
    env["LANSU_LLM_MODEL"] = (
        env.get("LANSU_LLM_MODEL")
        or env.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
        or DEFAULT_MODEL
    )
    base = env.get("LANSU_LLM_BASE_URL") or env.get("ANTHROPIC_BASE_URL") or DEFAULT_BASE
    try:
        url = urlsplit(base)
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError()
        port = url.port
    except ValueError:
        raise ValueError("model base URL must be an http(s) address without credentials, query or fragment") from None
    if mode == "hosted":
        if port not in (None, 80, 443):
            raise ValueError("hosted model gateways require a standard HTTP(S) port")
        host = url.hostname
        if not host.endswith(".tsecbench.gw"):
            host += ".tsecbench.gw"
        base = urlunsplit(("http", host, url.path, "", ""))
    env["LANSU_LLM_BASE_URL"] = base.rstrip("/")
    key_name = "ANTHROPIC_API_KEY" if env["LANSU_LLM_PROVIDER"] == "anthropic" else "OPENAI_API_KEY"
    if not env.get(key_name, "").strip():
        raise ValueError(f"{key_name} is required as a runtime environment variable")
    if not env.get("BENCHMARK_BASE_URL", "").strip() or not env.get("BENCHMARK_TOKEN", "").strip():
        raise ValueError("BENCHMARK_BASE_URL and BENCHMARK_TOKEN are required")
    # Never inherit a host's preloads/proxies into the private control plane.
    env.pop("NODE_OPTIONS", None)
    return env


def browser_environment(
    original,
    browsers_dir="/opt/lansu-browsers",
    chromium_bin="/usr/bin/chromium",
    mcp_bin="/opt/lansu-browser/node_modules/.bin/playwright-mcp",
):
    env = dict(original)
    env.setdefault("TSECBENCH_BROWSER_COMMAND", str(mcp_bin))
    chromium_path = Path(chromium_bin)
    if chromium_path.is_file():
        env.setdefault("CHROME_BIN", str(chromium_path))
        env.setdefault("CHROMIUM_PATH", str(chromium_path))
        env.setdefault("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", str(chromium_path))
    browsers_path = Path(browsers_dir)
    if browsers_path.is_dir():
        env["PLAYWRIGHT_BROWSERS_PATH"] = str(browsers_path)
    elif env.get("PLAYWRIGHT_BROWSERS_PATH") == str(browsers_path):
        env.pop("PLAYWRIGHT_BROWSERS_PATH", None)
    return env


def write_private(path, content, owner=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)
    if owner is not None:
        os.chown(path, owner.pw_uid, owner.pw_gid)


def prepare_apitest(workspace):
    root = Path(workspace) / "runtime" / "apitest"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    source = Path("/opt/lansu-apitest")
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(source / name, root / name)
    modules = root / "node_modules"
    if not modules.exists():
        modules.symlink_to(source / "node_modules", target_is_directory=True)
    write_private(root / "config.json", json.dumps({
        "Node": "/usr/local/bin/node", "Python": sys.executable, "Enabled": True
    }))


def prepare_claude_sdk(workspace):
    entry = Path("/opt/lansu-claude-sdk/node_modules/@anthropic-ai/claude-agent-sdk/sdk.mjs")
    if not entry.is_file():
        raise RuntimeError("preinstalled Claude Agent SDK is unavailable")
    write_private(Path(workspace) / "runtime/claude-sdk/config.json", json.dumps({
        "node": "/usr/local/bin/node", "sdk_entry": str(entry)
    }))


def stop_process(process, timeout=20):
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
    except ProcessLookupError:
        pass


def run():
    try:
        env = model_environment(os.environ)
    except ValueError as error:
        print(f"[tsecbench] {error}", file=sys.stderr, flush=True)
        return 2

    root = Path(env.get("TSECBENCH_STATE_DIR", "/var/lib/lansu-bench")).resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Postgres must be able to traverse its parent, while private files and the
    # cluster itself retain restrictive permissions.
    root.chmod(0o711)
    cluster = root / "postgres"
    cluster.mkdir(exist_ok=True, mode=0o700)
    owner = pwd.getpwnam("postgres")
    os.chown(cluster, owner.pw_uid, owner.pw_gid)
    password_path = root / "postgres-password"
    if password_path.exists():
        password = password_path.read_text(encoding="utf-8").strip()
    else:
        password = secrets.token_urlsafe(32)
        write_private(password_path, password + "\n", owner)
    os.chown(password_path, owner.pw_uid, owner.pw_gid)
    if not password:
        raise ValueError("private database password file is empty")
    pg_bin = Path(env.get("TSECBENCH_PG_BIN", "/usr/lib/postgresql/15/bin"))
    as_pg = ["runuser", "-u", "postgres", "--"]
    if not (cluster / "PG_VERSION").exists():
        subprocess.run(as_pg + [str(pg_bin / "initdb"), "-D", str(cluster),
                       "--username=lansu", "--auth-local=trust", "--auth-host=scram-sha-256",
                       "--pwfile=" + str(password_path), "--encoding=UTF8", "--no-locale"], check=True)
    port = int(env.get("TSECBENCH_PG_PORT", "15432"))
    if not 1 <= port <= 65535:
        raise ValueError("invalid private PostgreSQL port")
    workspace = root / "workspace"
    workspace.mkdir(exist_ok=True, mode=0o700)
    prepare_apitest(workspace)
    prepare_claude_sdk(workspace)
    if not env.get("ADMIN_PASSWORD"):
        admin_path = root / "admin-password"
        if not admin_path.exists():
            write_private(admin_path, secrets.token_urlsafe(24) + "\n")
        env["ADMIN_PASSWORD"] = admin_path.read_text(encoding="utf-8").strip()
        print("[tsecbench] UI password is stored in /var/lib/lansu-bench/admin-password", flush=True)
    env["LANSU_PG_DSN"] = f"postgres://lansu:{quote(password, safe='')}@127.0.0.1:{port}/lansu?sslmode=disable"
    env["LANSU_CONFIG"] = str(root / "no-external-config.json")
    env["LANSU_SKILL_DIR"] = "/app/skills"
    env = browser_environment(env)
    env["TSECBENCH_SANDBOX_BACKEND"] = "chroot"
    stopping = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopping.set())
    database = None
    application = None
    try:
        database = subprocess.Popen(as_pg + [str(pg_bin / "postgres"), "-D", str(cluster),
            "-c", "listen_addresses=127.0.0.1", "-c", f"port={port}", "-c", "max_connections=64"], start_new_session=True)
        deadline = time.monotonic() + 40
        while not stopping.is_set():
            if database.poll() is not None:
                raise RuntimeError("private PostgreSQL exited during startup")
            ready = subprocess.run([str(pg_bin / "pg_isready"), "-h", "127.0.0.1", "-p", str(port), "-U", "lansu"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            if ready.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("private PostgreSQL startup timed out")
            stopping.wait(0.25)
        if stopping.is_set():
            return 0
        print(f"[tsecbench] starting native runner: provider={env['LANSU_LLM_PROVIDER']} model={env['LANSU_LLM_MODEL']} mode={env.get('TSECBENCH_MODE', 'hosted')}", flush=True)
        application = subprocess.Popen(["/app/lansu", "-tsecbench", "-agent-preset", "/app/deploy/agent-modes/collaboration-stable.json", "-addr", ":8787", "-proxy=", "-data", str(workspace)],
                                       env=env, cwd="/app", start_new_session=True)
        while not stopping.wait(0.25):
            code = application.poll()
            if code is not None:
                return code
            if database.poll() is not None:
                raise RuntimeError("private PostgreSQL exited while the benchmark was active")
        return 0
    finally:
        stop_process(application, timeout=28)
        if database is not None and database.poll() is None:
            try:
                subprocess.run(as_pg + [str(pg_bin / "pg_ctl"), "-D", str(cluster), "-m", "fast", "-w", "-t", "15", "stop"],
                               check=True, timeout=20)
            except (subprocess.SubprocessError, OSError):
                stop_process(database)
        if database is not None:
            database.wait(timeout=5)


if __name__ == "__main__":
    try:
        sys.exit(run())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # External process output is inherited, while errors here never include
        # the environment, PostgreSQL DSN, model key or benchmark token.
        print(f"[tsecbench] startup/shutdown failed ({type(error).__name__})", file=sys.stderr, flush=True)
        sys.exit(1)
