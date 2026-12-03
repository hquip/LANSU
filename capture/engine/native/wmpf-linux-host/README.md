# wmpf-linux-host

Standalone Linux x86_64 host CLI for WeChat Mini Programs using official Linux WeChat's native `RadiumWMPF` runtime (`host/libwmpf_host_export.so` + `runtime/WeChatAppEx`), without installing or running the WeChat desktop client.

To use the LANSU console, point `CAPX_WMPF_ROOT` at `RadiumWMPF` and
`CAPX_WMPF_LINUX_HOST` at the locally built executable before starting LANSU.
Sign in through the console's QR dialog, then open an applet by AppID. Embedded
mode starts a private, authenticated Xvfb server per instance and shows a
read-only CDP preview. Install Xvfb or configure its executable with
`CAPX_WMPF_XVFB`; `CAPX_WMPF_XVFB_SCREEN` defaults to `1280x800x24`.
External mode uses the operator's `DISPLAY` (override: `CAPX_WMPF_DISPLAY`)
and X11 authorization. Switching a live instance restarts it and does not
preserve transient page state. The default per-instance profile is kept under
`$XDG_CACHE_HOME/lansu/wmpf-linux` (typically `~/.cache/lansu/wmpf-linux`).
Only one unambiguous loopback CDP page owned by
the current host process group can be previewed.
CDP itself is not authenticated; use embedded preview only on a trusted
single-user workstation. The CLI QR login listener accepts loopback only.

## 1. Extract `RadiumWMPF/` (~345 MB)

```bash
# Downloads official WeChatLinux_x86_64.deb (or pass a local .deb path as $1)
./extract-runtime.sh [WeChatLinux_x86_64.deb] ./RadiumWMPF
```

## 2. Build

```bash
make
# -> ./wmpf-linux-host
```

## 3. Usage

```bash
# Probe runtime, Mojo interfaces (IAppletManagerV3 / IILinkAuthManager / IWePlayableApi), and GetUserInfo
./wmpf-linux-host --runtime ./RadiumWMPF --probe --json

# Launch a mini program with your QR login_buffer + encrypted f27 launch config
./wmpf-linux-host \
  --runtime ./RadiumWMPF \
  --root ~/.wmpf-linux-profile \
  --appid wx1234567890abcdef \
  --login-buf /path/to/login.txt \
  --launch-cfg /path/to/launch.bin \
  --cdp 9421 \
  --json

# Or run end-to-end via capx-wxhost-linux (persisted wxauth QR login + f27 minting)
go run ./cmd/capx-wxhost-linux launch \
  --login \
  --runtime ./RadiumWMPF \
  --appid wx2c348cf579062e56
```

See `./wmpf-linux-host --help` for all flags (`--login-buf-raw`, `--launch-cfg-b64`, `--gpu`/`--no-gpu`, `--force-login`, `--close-file`, `--timeout`) and exit codes (`0`-`5`).

For local deployment, keep `RadiumWMPF/` and the compiled executable outside
version control. A sibling `RadiumWMPF/` directory is discovered automatically.
