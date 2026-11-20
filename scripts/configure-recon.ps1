[CmdletBinding()]
param(
    [string]$AssetxEnv = 'E:\src-6k-skill\claude\mcp-servers\assetx_MCP\.env',
    [string]$CehuiEnv = 'E:\src-6k-skill\claude\mcp-servers\cehui_MCP\.env',
    [string]$DataDirectory = '',
    [string]$Python = '',
    [string]$Binary = '',
    [switch]$SkipInstall,
    [switch]$Apply
)
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $DataDirectory) {$DataDirectory=Join-Path $projectRoot 'data'}
$DataDirectory=[IO.Path]::GetFullPath($DataDirectory)
foreach ($source in @($AssetxEnv,$CehuiEnv)) {
    if (-not [IO.Path]::IsPathRooted($source) -or -not (Test-Path -LiteralPath $source -PathType Leaf)) {throw 'The selected MCP environment reference is unavailable.'}
}
$runtimeRoot=Join-Path $DataDirectory 'runtime/recon'
$venv=Join-Path $runtimeRoot 'venv'
$managedPython=Join-Path $venv 'Scripts/python.exe'
if (-not $SkipInstall) {
    if (-not (Get-Command uv.exe -ErrorAction SilentlyContinue)) {throw 'uv is required to prepare the isolated recon environment.'}
    if (-not (Test-Path -LiteralPath $managedPython)) {
        if (-not $Python) {$Python=(Get-Command python.exe -ErrorAction Stop).Source}
        & uv.exe venv --python $Python $venv
        if ($LASTEXITCODE -ne 0) {throw 'Recon virtual environment setup failed.'}
    }
    & uv.exe pip install --python $managedPython --require-hashes -r (Join-Path $projectRoot 'recon/requirements.lock')
    if ($LASTEXITCODE -ne 0) {throw 'Recon dependency installation failed.'}
}
if (-not (Test-Path -LiteralPath $managedPython -PathType Leaf)) {throw 'Recon Python runtime has not been prepared.'}
$configuration=@{
    AssetX=@{Python=$managedPython;EnvFile=[IO.Path]::GetFullPath($AssetxEnv);Enabled=$true}
    Cehui=@{Python=$managedPython;EnvFile=[IO.Path]::GetFullPath($CehuiEnv);Enabled=$true}
}
New-Item -ItemType Directory -Force -Path $runtimeRoot | Out-Null
[IO.File]::WriteAllText((Join-Path $runtimeRoot 'config.json'),($configuration|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
Write-Output 'Recon source references saved; credential values were not copied.'
if ($Apply) {
    if (-not $Binary) {$Binary=Join-Path $projectRoot 'dist/lansu.exe'}
    if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {throw 'Build the updated LANSU executable first.'}
    Push-Location $projectRoot
    try {
        $env:LANSU_CONFIG=Join-Path $projectRoot 'config.json'
        & $Binary -configure-recon -probe-recon "-data=$DataDirectory"
        if ($LASTEXITCODE -ne 0) {throw 'MCP registration or read-only verification needs attention; no tasks were started.'}
    } finally {Pop-Location}
}
