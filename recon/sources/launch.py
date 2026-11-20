"""Load a local secret reference, then run the selected source-backed stdio MCP."""
from __future__ import annotations
import os
from pathlib import Path
import runpy
import sys

ASSETX_KEYS = {"ASSETX_BASE", "ASSETX_TOKEN", "ASSETX_TIMEOUT_MS"}
CEHUI_KEYS = {
    "CEHUI_PROXY", "FOFA_EMAIL", "FOFA_KEY", "FOFA_API_KEY",
    "FOFA_EMAIL_BACKUP", "FOFA_KEY_BACKUP", "FOFA_API_KEY_BACKUP",
    "FOFA_EMAIL_BACKUP2", "FOFA_KEY_BACKUP2", "FOFA_API_KEY_BACKUP2",
    "FOFA_KEYS", "QUAKE_KEYS", "HUNTER_KEYS", "ZOOMEYE_KEY", "SHODAN_KEY",
    "ZEROZONE_KEYS", "CENSYS_API_ID", "CENSYS_API_SECRET", "DAYDAYMAP_KEY",
    "BDZIYI_COOKIE",
}


def load_secret_file(path: str, allowed: set[str]) -> None:
    if not path:
        return
    source = Path(path)
    if not source.is_absolute() or not source.is_file():
        raise ValueError("MCP environment file must be an existing absolute file")
    if source.stat().st_size > 1024 * 1024:
        raise ValueError("MCP environment file is oversized")
    for raw in source.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not separator or key not in allowed:
            continue
        # Empty CEHUI_PROXY explicitly selects direct access.
        if key in os.environ and (os.environ[key] or key == "CEHUI_PROXY"):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ[key] = value


def main() -> int:
    service = sys.argv[1] if len(sys.argv) == 2 else ""
    if service not in ("assetx", "cehui"):
        print("Choose assetx or cehui.", file=sys.stderr)
        return 2
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    load_secret_file(os.environ.get("LANSU_MCP_ENV_FILE", ""),
                     ASSETX_KEYS if service == "assetx" else CEHUI_KEYS)
    # Self-tests are never inherited into a normal MCP subprocess.
    os.environ.pop("ASSETX_SELFTEST", None)
    here = Path(__file__).resolve().parent
    entry = here / service / ("assetx_mcp.py" if service == "assetx" else "cehui.py")
    sys.argv = [str(entry)]
    runpy.run_path(str(entry), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
