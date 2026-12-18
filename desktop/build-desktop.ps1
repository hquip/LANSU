param(
    [switch]$SkipWeb,
    [string]$RustBin = "C:\Users\baisha\.rustup\toolchains\1.95.0-x86_64-pc-windows-gnu\bin"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$WebDir = Join-Path $RepoRoot "web"
$TauriDir = Join-Path $RepoRoot "desktop\src-tauri"
$OutDir = Join-Path $RepoRoot "dist\desktop"

if (-not $SkipWeb) {
    Write-Host "[1/3] Building Next.js static frontend (web/out)..."
    Push-Location $WebDir
    try {
        npm run build:static
        if ($LASTEXITCODE -ne 0) { throw "npm run build:static failed with code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

Write-Host "[2/3] Compiling Tauri v2 desktop client (windows-gnu self-contained)..."
if (Test-Path $RustBin) {
    $env:PATH = "$RustBin;$env:PATH"
}

# Avoid stale proxy variables breaking crates.io / rsproxy fetches
Remove-Item Env:HTTP_PROXY,Env:HTTPS_PROXY,Env:ALL_PROXY,Env:http_proxy,Env:https_proxy,Env:all_proxy -ErrorAction SilentlyContinue
$env:NO_PROXY = "*"
$env:no_proxy = "*"

Push-Location $TauriDir
try {
    cargo build --release --config "http.proxy=''"
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "[3/3] Publishing dist/desktop/lansu-desktop.exe..."
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$BuiltExe = Join-Path $TauriDir "target\release\lansu-desktop.exe"
if (-not (Test-Path $BuiltExe)) {
    throw "Expected binary not found: $BuiltExe"
}
$DestExe = Join-Path $OutDir "lansu-desktop.exe"
Copy-Item -Force $BuiltExe $DestExe
$LoaderDll = Join-Path $TauriDir "target\release\WebView2Loader.dll"
if (Test-Path $LoaderDll) {
    Copy-Item -Force $LoaderDll (Join-Path $OutDir "WebView2Loader.dll")
}
$hash = (Get-FileHash -Algorithm SHA256 $DestExe).Hash
$sizeMB = [math]::Round((Get-Item $DestExe).Length / 1MB, 2)
Write-Host "Done: $DestExe ($sizeMB MB, SHA256=$hash)"
