[CmdletBinding()]
param(
  [string]$Tags = '',
  [string]$Output = '',
  # Bundle the official Tencent WMPF runtime into dist\RadiumWMPF. Accepts the
  # WeChat for Windows installer (WeChatWin_*.exe), its install.7z, the
  # RadiumWMPF.bin/.zip inside it, or an already extracted RadiumWMPF directory
  # (host\wmpf_host_export_x64.dll + runtime\WeChatAppEx.exe). The runtime is
  # release-package content only and is never committed to git.
  [string]$WmpfRuntime = ''
)
$ErrorActionPreference = 'Stop'
$moduleRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$buildDir = Join-Path $moduleRoot 'dist'
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'Install Go 1.26.9 or newer.' }

function Find-SevenZip {
  $command = Get-Command 7z -ErrorAction SilentlyContinue
  if ($command) { return $command.Source }
  foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if (-not $base) { continue }
    $candidate = Join-Path $base '7-Zip\7z.exe'
    if (Test-Path -LiteralPath $candidate) { return $candidate }
  }
  throw 'Install 7-Zip to unpack the WeChat installer (or pass an extracted RadiumWMPF directory).'
}

function Expand-With7z([string]$Archive, [string]$Destination) {
  $sevenZip = Find-SevenZip
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  & $sevenZip x -y "-o$Destination" $Archive | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "7-Zip failed on $Archive ($LASTEXITCODE)" }
}

function Test-WmpfLayout([string]$Dir) {
  return (Test-Path -LiteralPath (Join-Path $Dir 'host\wmpf_host_export_x64.dll')) -and
    (Test-Path -LiteralPath (Join-Path $Dir 'runtime\WeChatAppEx.exe')) -and
    (Test-Path -LiteralPath (Join-Path $Dir 'runtime\flue.dll'))
}

# Returns @{ Dir = <RadiumWMPF dir>; Version = <plugin version or ''> }.
function Resolve-WmpfSource([string]$Source, [string]$Scratch) {
  $item = Get-Item -LiteralPath $Source
  if ($item.PSIsContainer) {
    if (-not (Test-WmpfLayout $item.FullName)) { throw "$Source is not a RadiumWMPF directory" }
    return @{ Dir = $item.FullName; Version = '' }
  }
  $archive = $item.FullName
  $version = ''
  if ($item.Extension -ieq '.exe') {
    Expand-With7z $archive (Join-Path $Scratch 'installer')
    $archive = Join-Path $Scratch 'installer\install.7z'
    if (-not (Test-Path -LiteralPath $archive)) { throw "$Source does not contain install.7z" }
  }
  if ([IO.Path]::GetExtension($archive) -ieq '.7z') {
    Expand-With7z $archive (Join-Path $Scratch 'install')
    $bin = Get-ChildItem -LiteralPath (Join-Path $Scratch 'install') -Recurse -Filter 'RadiumWMPF.bin' | Select-Object -First 1
    if (-not $bin) { throw "$Source does not contain RadiumWMPF.bin" }
    $ini = Get-ChildItem -LiteralPath (Join-Path $Scratch 'install') -Recurse -Filter 'plugin_info.ini' | Select-Object -First 1
    if ($ini) {
      $line = Select-String -LiteralPath $ini.FullName -Pattern '^\s*RadiumWMPF\s*=\s*(\S+)' | Select-Object -First 1
      if ($line) { $version = $line.Matches[0].Groups[1].Value }
    }
    $archive = $bin.FullName
  }
  $dir = Join-Path $Scratch 'RadiumWMPF'
  Expand-With7z $archive $dir
  if (-not (Test-WmpfLayout $dir)) { throw "$Source did not unpack to a RadiumWMPF layout" }
  return @{ Dir = $dir; Version = $version }
}

function Assert-TencentSignature([string]$Path) {
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Tencent') {
    throw "Unexpected signature on ${Path}: $($signature.Status) $($signature.SignerCertificate.Subject)"
  }
}

# The bundled WMPF host DLL is x64 only, so a bundled release must be amd64.
# $env: changes outlive the script in the caller's session, so restore GOARCH.
$savedGoArch = $env:GOARCH
if ($WmpfRuntime) {
  if (-not $env:GOARCH) { $env:GOARCH = 'amd64' }
  $goTarget = (& go env GOOS) + '/' + (& go env GOARCH)
  if ($goTarget -ne 'windows/amd64') {
    $env:GOARCH = $savedGoArch
    throw "WMPF bundling needs a windows/amd64 build, not $goTarget"
  }
}

# Native tags require separately installed SDK/static libraries. This script
# never mutates go.mod or downloads executables.
Push-Location $moduleRoot
try {
  foreach ($command in @('captured', 'capx-desktop', 'capx-mcp', 'capx-wxshim')) {
    $destination = Join-Path $buildDir ($command + '.exe')
    if ($command -eq 'captured' -and $Output) { $destination = $Output }
    $taskBuildArgs = @('build', '-mod=readonly', '-trimpath', '-ldflags=-s -w')
    if ($Tags) { $taskBuildArgs += @('-tags', $Tags) }
    $taskBuildArgs += @('-o', $destination, "./cmd/$command")
    & go @taskBuildArgs
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $command ($LASTEXITCODE)" }
  }
} finally {
  Pop-Location
  $env:GOARCH = $savedGoArch
}
Write-Host "Built captured, capx-desktop, capx-mcp and capx-wxshim in $buildDir"

if ($WmpfRuntime) {
  $scratch = Join-Path ([IO.Path]::GetTempPath()) ('capx-wmpf-' + [guid]::NewGuid().ToString('N'))
  try {
    $source = Resolve-WmpfSource $WmpfRuntime $scratch
    # Stage, verify and hash inside scratch; dist is only touched once all of
    # that passes, so a rejected runtime never replaces the previous bundle and
    # a source that is dist\RadiumWMPF itself is copied before it is replaced.
    $staged = Join-Path $scratch 'stage\RadiumWMPF'
    New-Item -ItemType Directory -Force -Path (Split-Path $staged) | Out-Null
    Copy-Item -LiteralPath $source.Dir -Destination $staged -Recurse
    Assert-TencentSignature (Join-Path $staged 'runtime\WeChatAppEx.exe')
    Assert-TencentSignature (Join-Path $staged 'host\wmpf_host_export_x64.dll')

    $files = Get-ChildItem -LiteralPath $staged -Recurse -File | Sort-Object FullName | ForEach-Object {
      [pscustomobject][ordered]@{
        path = $_.FullName.Substring($staged.Length + 1).Replace('\', '/')
        size = $_.Length
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
      }
    }
    $manifest = [ordered]@{
      runtime = 'RadiumWMPF'
      platform = 'windows-x64'
      plugin_version = $source.Version
      source = [IO.Path]::GetFileName($WmpfRuntime.TrimEnd('\', '/'))
      file_count = @($files).Count
      total_bytes = ($files | Measure-Object -Property size -Sum).Sum
      files = @($files)
    }
    $stagedManifest = Join-Path $scratch 'stage\RadiumWMPF.manifest.json'
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $stagedManifest -Encoding UTF8

    $bundle = Join-Path $buildDir 'RadiumWMPF'
    $manifestPath = Join-Path $buildDir 'RadiumWMPF.manifest.json'
    if (Test-Path -LiteralPath $bundle) { Remove-Item -LiteralPath $bundle -Recurse -Force }
    if (Test-Path -LiteralPath $manifestPath) { Remove-Item -LiteralPath $manifestPath -Force }
    Move-Item -LiteralPath $staged -Destination $bundle
    Move-Item -LiteralPath $stagedManifest -Destination $manifestPath
    $sizeMB = [math]::Round($manifest.total_bytes / 1MB, 1)
    Write-Host "Bundled RadiumWMPF $($source.Version) ($($manifest.file_count) files, $sizeMB MB) in $bundle"
  } finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
  }
}
