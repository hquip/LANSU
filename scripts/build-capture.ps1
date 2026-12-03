[CmdletBinding()]
param(
    [string]$Output = "",
    [string]$WmpfSource = "",
    [switch]$BundleWMPF,
    [switch]$RebuildFrontend,
    [switch]$PackageZip
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Invoke-Checked {
    param([string]$Title, [scriptblock]$Action)
    Write-Output "[*] $Title"
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "$Title failed with exit code $LASTEXITCODE"
    }
}

function Resolve-WmpfLayout {
    param([string]$Root)
    if (-not $Root -or -not (Test-Path -LiteralPath $Root -PathType Container)) { return $null }
    $abs = (Resolve-Path -LiteralPath $Root).Path
    # Flat portable layout: <root>\WeChatAppEx.exe + <root>\runtime\flue.dll
    if ((Test-Path -LiteralPath (Join-Path $abs "WeChatAppEx.exe")) -and
        (Test-Path -LiteralPath (Join-Path $abs "runtime\flue.dll"))) {
        return @{
            Loader     = (Join-Path $abs "WeChatAppEx.exe")
            XwebElf    = (Join-Path $abs "xweb_elf.dll")
            RuntimeDir = (Join-Path $abs "runtime")
            HostDir    = (Join-Path $abs "host")
        }
    }
    # Official WeChat versioned RadiumWMPF directory: pick highest numeric build
    $builds = Get-ChildItem -LiteralPath $abs -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^\d+$' } |
        Sort-Object { [int64]$_.Name } -Descending
    foreach ($b in $builds) {
        $rt = Join-Path $b.FullName "extracted\runtime"
        if (-not (Test-Path -LiteralPath (Join-Path $rt "flue.dll"))) {
            $rt = Join-Path $b.FullName "runtime"
        }
        if (Test-Path -LiteralPath (Join-Path $rt "flue.dll")) {
            $loader = Join-Path $abs "WeChatAppEx.exe"
            if (-not (Test-Path -LiteralPath $loader)) {
                $loader = Join-Path $b.FullName "WeChatAppEx.exe"
            }
            $hostDir = Join-Path (Split-Path -Parent $rt) "host"
            $xweb = Join-Path (Split-Path -Parent $loader) "xweb_elf.dll"
            if (Test-Path -LiteralPath $loader) {
                return @{
                    Loader     = $loader
                    XwebElf    = $xweb
                    RuntimeDir = $rt
                    HostDir    = $hostDir
                }
            }
        }
    }
    return $null
}

function Copy-CleanWmpfBundle {
    param([string]$SourceRoot, [string]$DestDir)
    $layout = Resolve-WmpfLayout -Root $SourceRoot
    if (-not $layout) {
        throw "Invalid Windows WMPF runtime directory (expected WeChatAppEx.exe + runtime\flue.dll): $SourceRoot"
    }
    if (Test-Path -LiteralPath $DestDir) {
        Remove-Item -LiteralPath $DestDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
    Copy-Item -LiteralPath $layout.Loader -Destination (Join-Path $DestDir "WeChatAppEx.exe") -Force
    if (Test-Path -LiteralPath $layout.XwebElf) {
        Copy-Item -LiteralPath $layout.XwebElf -Destination (Join-Path $DestDir "xweb_elf.dll") -Force
    }
    if (Test-Path -LiteralPath $layout.HostDir -PathType Container) {
        Copy-Item -LiteralPath $layout.HostDir -Destination (Join-Path $DestDir "host") -Recurse -Force
    }
    Copy-Item -LiteralPath $layout.RuntimeDir -Destination (Join-Path $DestDir "runtime") -Recurse -Force
    $stats = Get-ChildItem -LiteralPath $DestDir -Recurse -File | Measure-Object -Property Length -Sum
    Write-Output ("[+] Bundled RadiumWMPF -> {0} ({1} files, {2:N2} MB)" -f $DestDir, $stats.Count, ($stats.Sum / 1MB))
}

# Resolve output paths
$lansuOut = if ($Output) {
    if (Test-Path -LiteralPath $Output -PathType Container) {
        Join-Path ([IO.Path]::GetFullPath($Output)) "lansu.exe"
    } else {
        [IO.Path]::GetFullPath($Output)
    }
} else {
    Join-Path $projectRoot "dist\lansu.exe"
}
$outDir = Split-Path -Parent $lansuOut
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$shimOut = Join-Path $outDir "capx-wxshim.exe"

# Ensure embedded frontend assets exist (or rebuild if requested)
$webuiDist = Join-Path $projectRoot "server\webui\dist"
if ($RebuildFrontend -or -not (Test-Path -LiteralPath (Join-Path $webuiDist "index.html"))) {
    Push-Location (Join-Path $projectRoot "web")
    try {
        Invoke-Checked "Build static web frontend" { npm run build:static }
    } finally {
        Pop-Location
    }
    $webOut = Join-Path $projectRoot "web\out"
    if (Test-Path -LiteralPath $webuiDist) {
        Remove-Item -LiteralPath $webuiDist -Recurse -Force
    }
    New-Item -ItemType Directory -Path $webuiDist -Force | Out-Null
    Copy-Item -Path (Join-Path $webOut "*") -Destination $webuiDist -Recurse -Force
    Write-Output "[+] Synced web/out -> server/webui/dist"
}

$version = "dev"
try {
    $gitDesc = (git -C $projectRoot describe --tags --always --dirty 2>$null)
    if ($LASTEXITCODE -eq 0 -and $gitDesc) {
        $version = $gitDesc.Trim().TrimStart("v")
    }
} catch {}

$prevCgo = $env:CGO_ENABLED
$prevOS = $env:GOOS
$prevArch = $env:GOARCH
try {
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"

    Push-Location $projectRoot
    try {
        Invoke-Checked "Build lansu.exe ($version, embedui,pcap,windivert)" {
            go build -tags "embedui,pcap,windivert" -trimpath -ldflags "-s -w -buildid= -X main.version=$version" -o $lansuOut ./cmd/lansu
        }
    } finally {
        Pop-Location
    }

    Push-Location (Join-Path $projectRoot "capture\engine")
    try {
        Invoke-Checked "Build capx-wxshim.exe" {
            go build -trimpath -ldflags "-s -w -buildid=" -o $shimOut ./cmd/capx-wxshim
        }
    } finally {
        Pop-Location
    }
} finally {
    $env:CGO_ENABLED = $prevCgo
    $env:GOOS = $prevOS
    $env:GOARCH = $prevArch
}

if ($WmpfSource -or $BundleWMPF) {
    $src = $WmpfSource
    if (-not $src) {
        $candidates = @(
            $env:CAPX_WMPF_ROOT,
            "D:\wmpf_portable",
            "C:\wmpf_portable",
            (Join-Path $env:APPDATA "Tencent\xwechat\xplugin\plugins\RadiumWMPF"),
            (Join-Path $env:LOCALAPPDATA "Tencent\xwechat\xplugin\plugins\RadiumWMPF")
        )
        foreach ($c in $candidates) {
            if ($c -and (Resolve-WmpfLayout -Root $c)) {
                $src = $c
                break
            }
        }
    }
    if (-not $src) {
        throw "Could not find a Windows WMPF runtime to bundle. Pass -WmpfSource <dir>."
    }
    Copy-CleanWmpfBundle -SourceRoot $src -DestDir (Join-Path $outDir "RadiumWMPF")
}

if ($PackageZip) {
    $pkgName = "lansu-$version-windows-amd64"
    $stage = Join-Path $outDir $pkgName
    $zipPath = Join-Path $outDir "$pkgName.zip"
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    Copy-Item -LiteralPath $lansuOut, $shimOut -Destination $stage -Force
    foreach ($f in @("start.bat", "start-local.ps1", "config.example.json", "LICENSE", "THIRD_PARTY_NOTICES.md", "UPSTREAM_NOTICES.md", "BRAND_MIGRATION.md", "EMBEDDED_KERNEL.md", "NATIVE_MIGRATION.md", "CAPTURE_INTEGRATION.md", "Dockerfile.sandbox", "README.md")) {
        $p = Join-Path $projectRoot $f
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $stage -Force }
    }
    New-Item -ItemType Directory -Path (Join-Path $stage "scripts") -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $projectRoot "scripts\local_postgres.py") -Destination (Join-Path $stage "scripts") -Force
    Copy-Item -LiteralPath (Join-Path $projectRoot "skills") -Destination $stage -Recurse -Force

    New-Item -ItemType Directory -Path (Join-Path $stage "kernel"), (Join-Path $stage "capture") -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $projectRoot "kernel\THIRD_PARTY_NOTICES.md"), (Join-Path $projectRoot "kernel\licenses") -Destination (Join-Path $stage "kernel") -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $projectRoot "capture\UPSTREAM_NOTICES.md"), (Join-Path $projectRoot "capture\engine\licenses") -Destination (Join-Path $stage "capture") -Recurse -Force

    $windivert = Join-Path $outDir "runtime\windivert"
    if (-not (Test-Path -LiteralPath $windivert)) {
        $windivert = Join-Path $projectRoot "dist\runtime\windivert"
    }
    if (Test-Path -LiteralPath $windivert) {
        New-Item -ItemType Directory -Path (Join-Path $stage "runtime") -Force | Out-Null
        Copy-Item -LiteralPath $windivert -Destination (Join-Path $stage "runtime\windivert") -Recurse -Force
    }
    $bundledWmpf = Join-Path $outDir "RadiumWMPF"
    if (Test-Path -LiteralPath $bundledWmpf) {
        Copy-Item -LiteralPath $bundledWmpf -Destination (Join-Path $stage "RadiumWMPF") -Recurse -Force
    }
    $workerLinux = Join-Path $outDir "xbai-worker-linux"
    if (Test-Path -LiteralPath $workerLinux) {
        Copy-Item -LiteralPath $workerLinux -Destination $stage -Force
    }

    Compress-Archive -Path $stage -DestinationPath $zipPath -CompressionLevel Optimal
    Remove-Item -LiteralPath $stage -Recurse -Force
    $z = Get-Item -LiteralPath $zipPath
    Write-Output ("[+] Portable package -> {0} ({1:N2} MB)" -f $z.FullName, ($z.Length / 1MB))
}

Get-Item -LiteralPath $lansuOut, $shimOut | Select-Object FullName, Length, LastWriteTime
