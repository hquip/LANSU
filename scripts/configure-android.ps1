[CmdletBinding()]
param([string]$Binary = '')
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $Binary) { $Binary = Join-Path $projectRoot 'dist/lansu.exe' }
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { throw 'Build the updated LANSU executable first.' }
$previousConfig = $env:LANSU_CONFIG
Push-Location $projectRoot
try {
    $env:LANSU_CONFIG = Join-Path $projectRoot 'config.json'
    & $Binary -configure-android
    if ($LASTEXITCODE -ne 0) { throw 'Android tool registration failed; no tasks were started.' }
} finally {
    $env:LANSU_CONFIG = $previousConfig
    Pop-Location
}
