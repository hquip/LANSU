#!/usr/bin/env bash
set -euo pipefail

# Extract ONLY RadiumWMPF/ (~345 MB) from official Linux WeChat .deb
# Usage:
#   ./extract-runtime.sh [--force] [path/to/WeChatLinux_x86_64.deb] [output_dir]

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
  shift
fi

DEB_PATH="${1:-}"
OUT_DIR="${2:-./RadiumWMPF}"
WECHAT_DEB_URL="https://dldir1v6.qq.com/weixin/Universal/Linux/WeChatLinux_x86_64.deb"

if [[ -e "$OUT_DIR" ]]; then
  if [[ ! -d "$OUT_DIR" ]]; then
    echo "Error: destination $OUT_DIR exists and is not a directory" >&2
    exit 1
  fi
  if [[ -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]]; then
    if [[ "$FORCE" -ne 1 ]]; then
      echo "Error: destination $OUT_DIR already exists and is not empty (pass --force to replace an existing RadiumWMPF directory)" >&2
      exit 1
    fi
    if [[ ! -f "$OUT_DIR/host/libwmpf_host_export.so" ]]; then
      echo "Error: refusing to replace $OUT_DIR with --force because it does not look like an existing RadiumWMPF directory" >&2
      exit 1
    fi
    if [[ -n "$DEB_PATH" && -e "$DEB_PATH" ]]; then
      ABS_OUT="$(realpath -m "$OUT_DIR")"
      ABS_DEB="$(realpath -m "$DEB_PATH")"
      if [[ "$ABS_DEB" == "$ABS_OUT"/* ]]; then
        echo "Error: refusing to replace $OUT_DIR because source .deb ($DEB_PATH) is inside it" >&2
        exit 1
      fi
    fi
  fi
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -z "$DEB_PATH" ]]; then
  DEB_PATH="$TMP_DIR/WeChatLinux_x86_64.deb"
  echo "Downloading official Linux WeChat deb..."
  curl -fL -o "$DEB_PATH" "$WECHAT_DEB_URL"
fi

echo "Extracting RadiumWMPF from $DEB_PATH..."
dpkg-deb -x "$DEB_PATH" "$TMP_DIR/root"

SRC="$TMP_DIR/root/opt/wechat/RadiumWMPF"
if [[ ! -f "$SRC/host/libwmpf_host_export.so" ]]; then
  echo "Error: RadiumWMPF/host/libwmpf_host_export.so not found in $DEB_PATH" >&2
  exit 1
fi

if [[ -d "$OUT_DIR" ]]; then
  rm -rf "$OUT_DIR"
fi
mkdir -p "$(dirname "$OUT_DIR")"
mv "$SRC" "$OUT_DIR"
echo "Done: $OUT_DIR ($(du -sh "$OUT_DIR" | cut -f1))"
