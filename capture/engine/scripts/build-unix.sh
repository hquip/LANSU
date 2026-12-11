#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ ${1:-} == --wmpf-runtime ]]; then
  [[ $# == 2 ]] || { echo "Usage: $0 --wmpf-runtime WeChat.dmg|/path/to/WeChat.app" >&2; exit 2; }
  exec "$ROOT/scripts/build-wxshim-sandbox.sh" "$ROOT/dist/wmpf-macos/CapxAppletHost.app" --bundle-runtime "$2"
fi
cd "$ROOT"
mkdir -p dist
for command in captured capx-desktop capx-mcp; do
  go build -mod=readonly -trimpath -ldflags="-s -w" -tags "${TAGS:-}" -o "dist/$command" "./cmd/$command"
done
echo "Built captured, capx-desktop and capx-mcp in $ROOT/dist"
# Optional Frida, Npcap and native engines are installed by the operator.
