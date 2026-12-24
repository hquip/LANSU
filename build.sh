#!/usr/bin/env bash
# LANSU cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   LANSU_TARGET_OS=linux             One target OS in single-target mode.
#   LANSU_TARGET_ARCH=amd64           One target arch in single-target mode.
#   LANSU_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   LANSU_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   LANSU_OUTPUT=/path/to/lansu       Explicit binary path in single-target mode.
#   LANSU_OUTPUT_DIR=dist             Directory for default binary paths.
#   LANSU_PACKAGE=1                   Create a zip archive for each target.
#   LANSU_PACKAGE_DIR=dist            Directory for release archives.
#   LANSU_COMPRESS=off                UPX mode: off, auto, or required.
#   LANSU_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   LANSU_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   LANSU_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   LANSU_WINDIVERT_DIR=dist/runtime/windivert  Optional WinDivert dir bundled into Windows zip.
#   LANSU_WMPF_BUNDLE_DIR=            Optional clean RadiumWMPF dir bundled into Windows/Linux zip.
#   LANSU_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法：
  ./build.sh                         编译当前系统当前架构
  ./build.sh --target linux/amd64   编译一个指定目标
  ./build.sh --release               编译并打包全部支持的目标

选项：
  --release              构建 Linux、macOS、Windows 的 amd64/arm64 目标并生成 zip
  --target OS/ARCH       设置单个目标，例如 windows/amd64
  --upx                  强制使用 UPX 压缩二进制（可能影响部分 Linux 环境兼容性）
  --no-compress          不使用 UPX，仅使用 Go linker 裁剪并压缩 zip
  --help                 显示帮助

多目标列表可通过 LANSU_TARGETS 覆盖，例如：
  LANSU_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
LANSU_RELEASE="${LANSU_RELEASE:-0}"
LANSU_COMPRESS="${LANSU_COMPRESS:-off}"
LANSU_PACKAGE="${LANSU_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      LANSU_RELEASE=1
      LANSU_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target 需要 OS/ARCH 参数"
      target_arg="$2"
      case "$target_arg" in
        */*)
          LANSU_TARGET_OS="${target_arg%%/*}"
          LANSU_TARGET_ARCH="${target_arg##*/}"
          LANSU_TARGETS="$target_arg"
          ;;
        *) die "目标必须是 OS/ARCH，例如 linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      LANSU_COMPRESS=0
      shift
      ;;
    --upx)
      LANSU_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "未检测到 Go（项目需要 Go 1.26 或更高版本）"

LANSU_GOSUMDB="${LANSU_GOSUMDB:-sum.golang.org}"
if [ -z "${LANSU_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    LANSU_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    LANSU_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
LANSU_BUILD_VERSION="${LANSU_BUILD_VERSION#v}"
LANSU_OUTPUT_DIR="${LANSU_OUTPUT_DIR:-dist}"
LANSU_PACKAGE_DIR="${LANSU_PACKAGE_DIR:-$LANSU_OUTPUT_DIR}"
LANSU_UPX_ARGS="${LANSU_UPX_ARGS:---best --lzma}"

if [ "${LANSU_RELEASE}" = "1" ]; then
  LANSU_TARGETS="${LANSU_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  LANSU_TARGET_OS="${LANSU_TARGET_OS:-$(GOSUMDB="$LANSU_GOSUMDB" go env GOOS)}"
  LANSU_TARGET_ARCH="${LANSU_TARGET_ARCH:-$(GOSUMDB="$LANSU_GOSUMDB" go env GOARCH)}"
  LANSU_TARGETS="${LANSU_TARGETS:-${LANSU_TARGET_OS}/${LANSU_TARGET_ARCH}}"
fi

if [ "${LANSU_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "LANSU_SKIP_FRONTEND=1 但 server/webui/dist 不存在"
else
  command -v npm >/dev/null 2>&1 || die "未检测到 npm（前端静态构建需要 Node.js/npm）"
  command -v rsync >/dev/null 2>&1 || die "未检测到 rsync"
  info "构建前端静态资源"
  if [ "${LANSU_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "同步前端资源到 server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$LANSU_COMPRESS" in
    0|off|false|none)
      info "跳过 UPX：$binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "LANSU_COMPRESS 必须是 off、auto 或 required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$LANSU_COMPRESS" = "required" ]; then
      die "LANSU_COMPRESS=required 但未检测到 upx"
    fi
    warn "未检测到 upx，保留 linker 压缩结果：$binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$LANSU_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$LANSU_COMPRESS" = "required" ]; then
      die "UPX 压缩失败：$binary"
    fi
    warn "UPX 不支持该目标格式，保留未压缩二进制：$binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX 压缩完成：$binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="lansu-${LANSU_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${LANSU_PACKAGE_DIR}/${package_name}"
  archive="${LANSU_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "打包需要 zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  cp "$(dirname "$binary")/xbai-worker-linux" "$package_root/"
  # 守护启动脚本是正式入口：页面上的一键更新要靠它在进程退出后重新拉起，
  # 直接跑 lansu 本体的话更新完就再也起不来了。按目标系统只带对应的那一份。
  if [ "$goos" = "windows" ]; then
    if [ -f "$(dirname "$binary")/capx-wxshim.exe" ]; then
      cp "$(dirname "$binary")/capx-wxshim.exe" "$package_root/"
    fi
    windivert_dir="${LANSU_WINDIVERT_DIR:-dist/runtime/windivert}"
    if [ -f "$windivert_dir/WinDivert.dll" ]; then
      mkdir -p "$package_root/runtime/windivert"
      cp -R "$windivert_dir/." "$package_root/runtime/windivert/"
    fi
    if [ -n "${LANSU_WMPF_BUNDLE_DIR:-}" ] && [ -f "$LANSU_WMPF_BUNDLE_DIR/WeChatAppEx.exe" ] && [ -f "$LANSU_WMPF_BUNDLE_DIR/runtime/flue.dll" ]; then
      mkdir -p "$package_root/RadiumWMPF"
      cp "$LANSU_WMPF_BUNDLE_DIR/WeChatAppEx.exe" "$package_root/RadiumWMPF/"
      [ -f "$LANSU_WMPF_BUNDLE_DIR/xweb_elf.dll" ] && cp "$LANSU_WMPF_BUNDLE_DIR/xweb_elf.dll" "$package_root/RadiumWMPF/"
      [ -d "$LANSU_WMPF_BUNDLE_DIR/host" ] && cp -R "$LANSU_WMPF_BUNDLE_DIR/host" "$package_root/RadiumWMPF/"
      cp -R "$LANSU_WMPF_BUNDLE_DIR/runtime" "$package_root/RadiumWMPF/"
    fi
    cp start.bat "$package_root/"
    cp start-local.ps1 "$package_root/"
    mkdir -p "$package_root/scripts"
    cp scripts/local_postgres.py "$package_root/scripts/"
  else
    if [ "$goos" = "darwin" ] && [ -f "$(dirname "$binary")/capx-wxshim" ]; then
      cp "$(dirname "$binary")/capx-wxshim" "$package_root/"
      chmod +x "$package_root/capx-wxshim"
    fi
    if [ "$goos" = "linux" ] && [ -f "$(dirname "$binary")/capx-wxhost-linux" ]; then
      cp "$(dirname "$binary")/capx-wxhost-linux" "$package_root/"
      chmod +x "$package_root/capx-wxhost-linux"
    fi
    if [ "$goos" = "linux" ] && [ "$goarch" = "amd64" ]; then
      wmpf_host_bin=""
      for cand in "$(dirname "$binary")/wmpf-linux-host" "dist/linux-amd64/wmpf-linux-host" "capture/engine/native/wmpf-linux-host/wmpf-linux-host"; do
        if [ -f "$cand" ]; then wmpf_host_bin="$cand"; break; fi
      done
      if [ -n "$wmpf_host_bin" ]; then
        cp "$wmpf_host_bin" "$package_root/wmpf-linux-host"
        chmod +x "$package_root/wmpf-linux-host"
      fi
    fi
    linux_wmpf_dir="${LANSU_WMPF_BUNDLE_DIR:-}"
    if [ "$goos" = "linux" ] && [ "$goarch" = "amd64" ] && [ -z "$linux_wmpf_dir" ]; then
      for cand in "$(dirname "$binary")/RadiumWMPF" "dist/linux-amd64/RadiumWMPF"; do
        if [ -f "$cand/host/libwmpf_host_export.so" ] && [ -f "$cand/runtime/WeChatAppEx" ]; then
          linux_wmpf_dir="$cand"
          break
        fi
      done
    fi
    if [ "$goos" = "linux" ] && [ -n "$linux_wmpf_dir" ] && [ -f "$linux_wmpf_dir/host/libwmpf_host_export.so" ] && [ -f "$linux_wmpf_dir/runtime/WeChatAppEx" ]; then
      mkdir -p "$package_root/RadiumWMPF"
      cp -R "$linux_wmpf_dir/host" "$package_root/RadiumWMPF/"
      cp -R "$linux_wmpf_dir/runtime" "$package_root/RadiumWMPF/"
    fi
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  cp LICENSE THIRD_PARTY_NOTICES.md UPSTREAM_NOTICES.md BRAND_MIGRATION.md EMBEDDED_KERNEL.md NATIVE_MIGRATION.md CAPTURE_INTEGRATION.md Dockerfile.sandbox "$package_root/"
  mkdir -p "$package_root/kernel"
  cp kernel/THIRD_PARTY_NOTICES.md "$package_root/kernel/"
  cp -R kernel/licenses "$package_root/kernel/"
  mkdir -p "$package_root/capture"
  cp capture/UPSTREAM_NOTICES.md "$package_root/capture/"
  cp -R capture/engine/licenses "$package_root/capture/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$LANSU_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release 压缩包：$archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "无效目标：$target（必须是 OS/ARCH）" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "不支持的系统：$goos（支持 linux、darwin、windows）" ;;
  esac

  binary_name="lansu"
  [ "$goos" = "windows" ] && binary_name="lansu.exe"
  if [ -n "${LANSU_OUTPUT:-}" ] && [ "$LANSU_RELEASE" != "1" ]; then
    output="$LANSU_OUTPUT"
  else
    output="${LANSU_OUTPUT_DIR}/lansu-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "编译 ${goos}/${goarch}，版本 ${LANSU_BUILD_VERSION}"
  build_tags="embedui"
  if [ "$goos" = "windows" ]; then build_tags="embedui,pcap,windivert"; fi
  GOSUMDB="$LANSU_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags "$build_tags" \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${LANSU_BUILD_VERSION} -X lansu/selfupdate.Repo=${LANSU_UPDATE_REPO:-}" \
    -o "$output" \
    ./cmd/lansu

  # The isolation worker always targets the Linux container architecture.
  out_dir="$(cd "$(dirname "$output")" && pwd)"
  worker_output="${out_dir}/xbai-worker-linux"
  (cd kernel && CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags "-s -w" -o "$worker_output" ./cmd/xbai-worker)
  # Companion WMPF self-hosted mini-program helper binary for the target OS.
  case "$goos" in
    windows)
      (cd capture/engine && GOSUMDB="$LANSU_GOSUMDB" CGO_ENABLED=0 GOOS=windows GOARCH="$goarch" go build -trimpath -ldflags "-s -w -buildid=" -o "${out_dir}/capx-wxshim.exe" ./cmd/capx-wxshim)
      ;;
    darwin)
      (cd capture/engine && GOSUMDB="$LANSU_GOSUMDB" CGO_ENABLED=0 GOOS=darwin GOARCH="$goarch" go build -trimpath -ldflags "-s -w -buildid=" -o "${out_dir}/capx-wxshim" ./cmd/capx-wxshim)
      ;;
    linux)
      (cd capture/engine && GOSUMDB="$LANSU_GOSUMDB" CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags "-s -w -buildid=" -o "${out_dir}/capx-wxhost-linux" ./cmd/capx-wxhost-linux)
      if [ "$goarch" = "amd64" ]; then
        if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ] && command -v g++ >/dev/null 2>&1; then
          g++ -O2 -rdynamic capture/engine/native/wmpf-linux-host/wmpf_linux_host.cpp -ldl -o "${out_dir}/wmpf-linux-host"
          chmod +x "${out_dir}/wmpf-linux-host"
        elif [ -f "dist/linux-amd64/wmpf-linux-host" ] && [ "$(cd "$(dirname "dist/linux-amd64/wmpf-linux-host")" && pwd)/wmpf-linux-host" != "${out_dir}/wmpf-linux-host" ]; then
          cp "dist/linux-amd64/wmpf-linux-host" "${out_dir}/wmpf-linux-host"
          chmod +x "${out_dir}/wmpf-linux-host"
        elif [ -f "capture/engine/native/wmpf-linux-host/wmpf-linux-host" ]; then
          cp "capture/engine/native/wmpf-linux-host/wmpf-linux-host" "${out_dir}/wmpf-linux-host"
          chmod +x "${out_dir}/wmpf-linux-host"
        fi
      fi
      ;;
  esac
  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$LANSU_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "编译完成：$output"
}

write_checksums() {
  [ "$LANSU_PACKAGE" = "1" ] || return 0
  checksum_file="$LANSU_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$LANSU_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$LANSU_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "未检测到 sha256sum 或 shasum，跳过 SHA256SUMS"
    return 0
  fi
  ok "校验文件：$checksum_file"
}

mkdir -p "$LANSU_OUTPUT_DIR"
if [ "$LANSU_PACKAGE" = "1" ]; then mkdir -p "$LANSU_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$LANSU_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "LANSU_TARGETS 不能为空"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$LANSU_PACKAGE" = "1" ]; then
  write_checksums
  info "Release 包已生成于：$LANSU_PACKAGE_DIR"
fi
