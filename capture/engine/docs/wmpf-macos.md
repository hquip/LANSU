# macOS mini-program console

Use an Apple Silicon Mac, the Go toolchain with CGO enabled, and a logged-in
graphical desktop session. Build the host shim using a locally installed, signed
WeChat runtime:

```sh
scripts/build-wxshim-sandbox.sh "$HOME/Applications/LANSUWMPF.app" \
  --bundle-runtime /Applications/WeChat.app
export CAPX_WMPF_MAC_SHIM="$HOME/Applications/LANSUWMPF.app/Contents/MacOS/capx-wxshim"
```

The shim bundle resolves its bundled runtime first. For a separately permitted
runtime, set `CAPX_WMPF_MAC_APP` to its WeChat.app path; a verified
`WeChatAppEx.app` must still be beside the shim. Keep the locally generated
bundle, Tencent runtime, and QR login data out of version control.

Start LANSU in the graphical session, then sign in with the console QR dialog
and open your authorized test applet by AppID. LANSU runs a separate, persistent
shim process group per instance. Embedded mode hides the owned AppEx application
via AppKit and serves a read-only CDP preview from its verified loopback
listener. It may take a moment for macOS to register the new application and
hide its window; the preview is not available before then. External mode
unhides the same instance instead of restarting it. Stop the instance from the
console to close the shim and its process group.

Each managed instance stores its profile in a separate `instances` entry
under the shim's sandbox Documents directory. A configured data root must
be within those Documents; the browser console cannot grant the shim
permission to use arbitrary filesystem directories. CDP itself is not authenticated; use this host only on a trusted
single-user workstation.

The arm64 CGO and GUI path requires real-device verification. If the runtime
does not expose a single owned CDP page or macOS cannot identify and hide the
owned AppEx application, LANSU does not return a preview.
