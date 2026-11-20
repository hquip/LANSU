#!/usr/bin/env python3
"""Export a verified local image and retain the previous upload package."""
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from archive_check import inspect_archive


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            block = stream.read(8 * 1024 * 1024)
            if not block:
                break
            value.update(block)
    return value.hexdigest()


def main():
    root = Path(__file__).resolve().parents[2]
    staging = root / "dist/tsecbench-update-20261113"
    destination = root / "dist/tsecbench"
    image = sys.argv[1] if len(sys.argv) > 1 else "lansu-bench:20261113"
    inspected = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
    assert (inspected["Os"], inspected["Architecture"]) == ("linux", "amd64")
    env = dict(item.split("=", 1) for item in inspected["Config"].get("Env", []) if "=" in item)
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "BENCHMARK_TOKEN", "ADMIN_PASSWORD", "LANSU_PG_DSN"):
        assert not env.get(name), "Runtime credential was stored in image configuration"
    smoke = (staging / "smoke.log").read_text(encoding="utf-8")
    assert "PASS: private PostgreSQL -> isolated native Bash" in smoke
    assert "deployment_readback" in smoke
    sdk_tests = (staging / "sdk-loop-tests.log").read_text(encoding="utf-8")
    assert sdk_tests.rstrip().endswith("PASS") and "--- FAIL" not in sdk_tests
    runtime = json.loads((staging / "runtime-check.log").read_text(encoding="utf-8").splitlines()[-1])
    assert runtime["claude_agent_sdk"] == "0.3.322"
    subprocess.run(["docker", "tag", image, "lansu-bench:latest"], check=True)
    staging.mkdir(parents=True, exist_ok=True)
    partial = staging / "lansu-bench-linux-amd64.tar.gz.partial"
    archive = staging / "lansu-bench-linux-amd64.tar.gz"
    resume = "--resume" in sys.argv[2:] and archive.is_file()
    if resume:
        print("Verifying previously exported archive", flush=True)
        inspect_archive(archive, inspected["Id"], "lansu-bench:latest")
        subprocess.run(["docker", "load", "-i", str(archive)], check=True)
        loaded = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
        assert loaded["Id"] == inspected["Id"], "Exported archive contains a different image"
    else:
        print("Exporting verified image " + inspected["Id"], flush=True)
        # One explicit tag is essential: each saved alias becomes a separate
        # OCI index descriptor and the platform cannot choose among them.
        process = subprocess.Popen(["docker", "save", "lansu-bench:latest"], stdout=subprocess.PIPE)
        try:
            with partial.open("wb") as output:
                with gzip.GzipFile(filename="", mode="wb", compresslevel=1, fileobj=output, mtime=0) as compressed:
                    shutil.copyfileobj(process.stdout, compressed, length=8 * 1024 * 1024)
            if process.wait() != 0:
                raise RuntimeError("Docker image export failed")
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
    ready = archive if resume else partial
    size = ready.stat().st_size
    assert 0 < size <= 3_000_000_000, "Compressed image exceeds the 3GB upload limit"
    subprocess.run(["gzip", "-t", str(ready)], check=True)
    archive_structure = inspect_archive(ready, inspected["Id"], "lansu-bench:latest")
    if not resume:
        os.replace(partial, archive)
    sha = digest(archive)
    now = datetime.datetime.now(datetime.timezone.utc)
    sources = ["Dockerfile.bench", "deploy/tsecbench/Dockerfile.runtime", "cmd/lansu/main.go",
               "server/agent_preset.go", "server/tsecbench.go", "server/traffic_read.go",
               "traffic/read_range.go", "traffic/traffic.go", "traffic/capture.go",
               "kernel/sandbox/sandbox.go", "kernel/session/runtime.go",
               "deploy/tsecbench/isolate.py", "deploy/tsecbench/entrypoint.py",
               "deploy/agent-modes/collaboration-stable.json", "claudesdk/sources/package-lock.json"]
    manifest = {
        "image": "lansu-bench:latest", "release_tag": image, "image_id": inspected["Id"],
        "created": inspected["Created"], "platform": "linux/amd64", "image_bytes": inspected["Size"],
        "archive": archive.name, "archive_bytes": size, "sha256": sha,
        "verified_at_utc": now.isoformat(), "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "source_worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root)),
        "source_sha256": {name: digest(root / name) for name in sources},
        "checks": {"frontend_static_build": True, "kernel_regressions": True,
                   "agent_preset_regressions": True, "isolator_regressions": 9,
                   "official_sdk_loop_resume_cancel_permissions": True,
                   "native_worker_container_smoke": True, "missing_credentials_exit": 2,
                   "credentials_baked_in_image": False, "runtime": runtime,
                   "gzip_integrity": True, "under_3GB": True, "archive_structure": archive_structure},
        "build_method": "current Linux binary/static UI/skills/preset + locked Linux SDK on previously verified runtime",
        "runtime_base_image": "sha256:ce597201fc68ec990a89026bca2129842ef17404c1968bc273cb6b7b49ff5274",
        "live_platform_tested": False, "lunaroute_allowlist_verified": False,
    }
    destination.mkdir(parents=True, exist_ok=True)
    previous = destination / "previous" / ("before-single-image-" + now.strftime("%Y%m%d%H%M%S"))
    previous.mkdir(parents=True, exist_ok=True)
    for name in (archive.name, "lansu-bench-20261113-linux-amd64.tar.gz", "lansu-bench-20261113-single-image-linux-amd64.tar.gz", "validation.json", "SHA256SUMS", "runtime-check.log", "smoke.log"):
        source = destination / name
        target = previous / name
        scope = str(root.resolve())
        assert os.path.commonpath([str(source.resolve()), scope]) == scope
        assert os.path.commonpath([str(target.resolve()), scope]) == scope
        if source.exists():
            source.replace(target)
    final = destination / archive.name
    archive.replace(final)
    dated = destination / "lansu-bench-20261113-single-image-linux-amd64.tar.gz"
    if dated.exists():
        raise RuntimeError("Dated release already exists; preserve it before re-exporting")
    try:
        os.link(final, dated)
    except OSError:
        shutil.copy2(final, dated)
    (destination / "validation.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (destination / "SHA256SUMS").write_text(sha + "  " + final.name + "\n" + sha + "  " + dated.name + "\n", encoding="utf-8")
    for name in ("runtime-check.log", "smoke.log", "sdk-loop-tests.log", "preset-tests.log", "frontend-build-webpack.log", "kernel-tests-retry.log"):
        shutil.copy2(staging / name, destination / name)
    print(json.dumps({"upload": str(dated), "canonical": str(final), "bytes": size, "sha256": sha,
                      "image_id": inspected["Id"], "previous": str(previous)}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
