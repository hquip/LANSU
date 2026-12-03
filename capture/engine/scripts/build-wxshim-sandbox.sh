#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 OUTPUT.app [--wechat-group] [--allow-runtime /absolute/path/WeChat.app] [--host | --bundle-runtime SOURCE]" >&2
  exit 2
}

[[ $# -ge 1 && $1 == *.app ]] || usage
app=$1
shift
wechat_group=false
runtime=
source_runtime=
host=false
while (( $# )); do
  case $1 in
    --wechat-group) wechat_group=true; shift ;;
    --allow-runtime)
      [[ $# -ge 2 && $2 == /*/WeChat.app && -d $2 ]] || usage
      runtime=$2
      shift 2
      ;;
    --host)
      host=true
      shift
      ;;
    --bundle-runtime)
      [[ $# -ge 2 && -n $2 && -z $source_runtime ]] || usage
      source_runtime=$2
      host=true
      shift 2
      ;;
    *) usage ;;
  esac
done

[[ $(uname -s) == Darwin ]] || { echo "Building the sandboxed shim requires macOS." >&2; exit 1; }
script_dir=$(cd "$(dirname "$0")" && pwd)
publisher='anchor apple generic and certificate leaf[subject.OU] = "5A4RE8SF68"'
mount_dir=
mounted=false
entitlements=
cleanup() {
  if [[ -n $entitlements ]]; then rm -f "$entitlements"; fi
  if $mounted; then /usr/bin/hdiutil detach "$mount_dir" >/dev/null || return; fi
  if [[ -n $mount_dir ]]; then rmdir "$mount_dir"; fi
}
trap cleanup EXIT
if [[ -n $source_runtime ]]; then
  target=$(cd "$script_dir/.." && go env GOOS GOARCH)
  [[ $target == $'darwin\narm64' ]] || {
    echo "Building the bundled WMPF host requires GOOS=darwin and GOARCH=arm64." >&2
    exit 1
  }
  case $source_runtime in
    *.dmg)
      [[ -f $source_runtime ]] || usage
      source_runtime="$(cd "$(dirname "$source_runtime")" && pwd)/$(basename "$source_runtime")"
      mount_dir=$(mktemp -d)
      /usr/bin/hdiutil attach -readonly -nobrowse -mountpoint "$mount_dir" "$source_runtime" >/dev/null
      mounted=true
      source_runtime="$mount_dir/WeChat.app"
      ;;
    */WeChat.app|WeChat.app) ;;
    *) usage ;;
  esac
fi
if $host; then
  runtime_app=${source_runtime:-$runtime}
  [[ -n $runtime_app && -d "$runtime_app/Contents/MacOS/WeChatAppEx.app" ]] || usage
  app_ex="$runtime_app/Contents/MacOS/WeChatAppEx.app"
  /usr/bin/codesign --verify --deep --strict -R="$publisher" "$app_ex"
  if [[ -n $source_runtime ]]; then
    mojo="$runtime_app/Contents/Frameworks/libmmmojo.dylib"
    /usr/bin/codesign --verify --strict -R="$publisher" "$mojo"
    version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$runtime_app/Contents/Info.plist")
    [[ -n $version ]] || { echo "Missing WeChat runtime version" >&2; exit 1; }
  fi
fi
app_parent=$(dirname "$app")
mkdir -p -- "$app_parent"
app_dir=$(cd "$app_parent" && pwd)
app="$app_dir/$(basename "$app")"
[[ ! -e $app && ! -L $app ]] || { echo "Output already exists: $app" >&2; exit 1; }

entitlements=$(mktemp)
cp "$script_dir/wxshim-sandbox.entitlements.plist" "$entitlements"
if $host; then
  /usr/bin/plutil -insert 'com\.apple\.security\.personal-information\.location' -bool YES "$entitlements"
fi
if $wechat_group; then
  /usr/bin/plutil -insert 'com\.apple\.security\.application-groups' -json '["5A4RE8SF68.com.tencent.xinWeChat"]' "$entitlements"
fi
if [[ -n $runtime ]]; then
  /usr/bin/plutil -insert 'com\.apple\.security\.temporary-exception\.files\.absolute-path\.read-only' -array "$entitlements"
  /usr/bin/plutil -insert 'com\.apple\.security\.temporary-exception\.files\.absolute-path\.read-only.0' -string "$runtime/" "$entitlements"
fi
mkdir -p "$app/Contents/MacOS"
/usr/bin/plutil -create xml1 "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleIdentifier -string com.capx.wxshim "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleExecutable -string capx-wxshim "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundlePackageType -string APPL "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleVersion -string 1 "$app/Contents/Info.plist"
if $host; then
  /usr/bin/plutil -insert NSLocationUsageDescription -string 'Allow capx mini programs to use your location when you request a location-based feature.' "$app/Contents/Info.plist"
fi
(
  cd "$script_dir/.."
  CGO_ENABLED=1 go build -mod=readonly -trimpath -o "$app/Contents/MacOS/capx-wxshim" ./cmd/capx-wxshim
)
if $host; then
  /usr/bin/ditto "$app_ex" "$app/Contents/MacOS/WeChatAppEx.app"
fi
if [[ -n $source_runtime ]]; then
  mkdir -p "$app/Contents/Frameworks"
  /usr/bin/ditto "$mojo" "$app/Contents/Frameworks/libmmmojo.dylib"
  /usr/bin/codesign --verify --deep --strict -R="$publisher" "$app/Contents/MacOS/WeChatAppEx.app"
  /usr/bin/codesign --verify --strict -R="$publisher" "$app/Contents/Frameworks/libmmmojo.dylib"
  /usr/bin/plutil -insert CapxWMPFRuntimeVersion -string "$version" "$app/Contents/Info.plist"
fi
/usr/bin/codesign -s - --force --entitlements "$entitlements" "$app"
/usr/bin/codesign --verify --strict "$app"
printf '%s\n' "$app"
