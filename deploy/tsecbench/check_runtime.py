"""Read-only dependency checks, supplied on stdin to an already-built image.

docker run --rm -i --entrypoint python3 lansu-bench:latest - < deploy/tsecbench/check_runtime.py
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


os.environ["TERM"] = "xterm"
for name in ("requests", "httpx", "Crypto", "bs4", "pwn", "z3"):
    __import__(name)
spec = importlib.util.spec_from_file_location("benchmark_entrypoint", "/opt/lansu-bench/entrypoint.py")
entrypoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entrypoint)
with tempfile.TemporaryDirectory(prefix="lansu-runtime-check-") as directory:
    entrypoint.prepare_apitest(directory)
    entrypoint.prepare_claude_sdk(directory)
    sdk_config_path = Path(directory) / "runtime/claude-sdk/config.json"
    sdk_config = json.loads(sdk_config_path.read_text())
    assert sdk_config_path.stat().st_mode & 0o777 == 0o600, "SDK runtime config is not private"
    sdk_entry = Path(sdk_config["sdk_entry"])
    sdk_package = json.loads((sdk_entry.parent / "package.json").read_text())
    assert sdk_package["name"] == "@anthropic-ai/claude-agent-sdk" and sdk_package["version"] == "0.3.322", "official SDK version differs from the lockfile"
    sdk_check = """const {pathToFileURL}=require('node:url');
import(pathToFileURL(process.argv[1]).href).then(sdk=>{
  if(typeof sdk.query!=='function'||typeof sdk.createSdkMcpServer!=='function')throw Error('SDK exports unavailable');
}).catch(error=>{console.error(error.message);process.exitCode=1;});
"""
    subprocess.run([sdk_config["node"], "-e", sdk_check, str(sdk_entry)], check=True, timeout=15)
    native_package = sdk_entry.parent.parent / "claude-agent-sdk-linux-x64"
    assert native_package.is_dir(), "SDK native Linux CLI optional dependency was omitted"
    native_clis = []
    for candidate in native_package.rglob("*"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            with candidate.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    native_clis.append(candidate)
    assert len(native_clis) == 1, "SDK native Linux CLI is missing or ambiguous"
    cli_env = {"PATH": os.environ["PATH"], "HOME": directory, "TERM": "xterm",
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    native_cli = subprocess.run([str(native_clis[0]), "--version"], env=cli_env, check=True,
                                timeout=20, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert re.search(r"\d+\.\d+\.\d+", native_cli.stdout), "SDK native CLI did not report a version"
    isolated = subprocess.run(["lansu-isolate", "--worker", "/app/xbai-worker-linux", "--workspace", directory, "--probe"],
                              check=True, timeout=120, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert isolated.stdout.strip() == "xbai-worker-v1", "isolated native worker probe failed"
    probe = subprocess.run(["/app/lansu", "-probe-apitest", "-data", directory],
                           check=True, timeout=60, stdout=subprocess.PIPE, text=True)
    tools = json.loads(probe.stdout)
    names = {tool.get("name", "") for tool in tools}
    assert any(name.endswith("httpRaw") for name in names), "HTTP tool unavailable"
    assert any(name.endswith("executeWorkflow") for name in names), "Python workflow tool unavailable"
    driver_check = """const {createRequire}=require('node:module'); const r=createRequire(process.argv[1]);
for(const n of ['pg','mysql2','mongodb','redis','mssql','mqtt','amqplib','kafkajs','@grpc/grpc-js','@aws-sdk/client-cloudtrail'])r.resolve(n);
"""
    subprocess.run(["/usr/local/bin/node", "-e", driver_check, str(Path(directory) / "runtime/apitest/package.json")], check=True, timeout=15)
    page = subprocess.run(["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--disable-background-networking",
                           "--no-first-run", "--no-default-browser-check", "--dump-dom", "data:text/html,<h1>LANSU offline runtime</h1>"],
                          check=True, timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "LANSU offline runtime" in page.stdout, "Chromium could not render a local page"
    print(json.dumps({"python_modules": 6, "apitest_tools": len(tools), "node_drivers": 10,
                      "claude_agent_sdk": sdk_package["version"], "claude_native_cli": native_cli.stdout.strip(),
                      "isolated_worker": isolated.stdout.strip(), "chromium": "local_page_rendered"}))
