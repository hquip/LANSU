param(
    [Alias("addr")][string]$ListenAddress = "127.0.0.1:18790",
    [Alias("data")][string]$DataDirectory = "",
    [Alias("proxy")][string]$ProxyAddress = "",
    [string]$ExecutablePath = "",
    [string]$PostgresSeed = "",
    [switch]$PrepareOnly
)
$ErrorActionPreference = "Stop"
$projectRoot = $PSScriptRoot
Set-Location -LiteralPath $projectRoot
$binary = if ($ExecutablePath) { [IO.Path]::GetFullPath($ExecutablePath) } else { Join-Path $projectRoot "lansu.exe" }
if (-not $ExecutablePath -and -not (Test-Path -LiteralPath $binary)) { $binary = Join-Path $projectRoot "dist/lansu.exe" }
if (-not (Test-Path -LiteralPath $binary)) { throw "Build dist/lansu.exe first." }
if (-not $DataDirectory) { $DataDirectory = Join-Path $projectRoot "data" }
$DataDirectory = [IO.Path]::GetFullPath($DataDirectory)
$runtimeDirectory = Join-Path $DataDirectory "runtime"
New-Item -ItemType Directory -Path $runtimeDirectory -Force | Out-Null

function Test-LocalPort([int]$Port) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $pending = $client.ConnectAsync("127.0.0.1", $Port)
        if (-not $pending.Wait(400)) { return $false }
        return $client.Connected
    } catch { return $false } finally { $client.Dispose() }
}
function Test-WindowsExcludedPort([int]$Port) {
    try {
        $lines = & netsh interface ipv4 show excludedportrange protocol=tcp 2>$null
        foreach ($line in $lines) {
            if ($line -match '^\s*(\d+)\s+(\d+)') {
                $start = [int]$Matches[1]
                $end = [int]$Matches[2]
                if ($Port -ge $start -and $Port -le $end) { return $true }
            }
        }
    } catch {}
    return $false
}
function Find-UsableLocalPort([int[]]$Candidates) {
    foreach ($candidate in $Candidates) {
        if (-not (Test-WindowsExcludedPort $candidate) -and -not (Test-LocalPort $candidate)) {
            return $candidate
        }
    }
    for ($p = 25432; $p -le 25999; $p++) {
        if (-not (Test-WindowsExcludedPort $p) -and -not (Test-LocalPort $p)) {
            return $p
        }
    }
    throw "No unblocked local TCP port available for local PostgreSQL."
}
function Convert-ToWSLPath([string]$Path) {
    $absolute = [IO.Path]::GetFullPath($Path)
    if ($absolute -notmatch "^([A-Za-z]):\\") { throw "Expected a local drive path: $absolute" }
    return "/mnt/" + $Matches[1].ToLower() + "/" + $absolute.Substring(3).Replace("\", "/")
}
function Test-LocalPostgresReady([string]$Root, [int]$Port, [string]$User) {
    $savedPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & wsl.exe --exec ($Root.TrimEnd('/') + '/postgres/bin/pg_isready') -h 127.0.0.1 -p $Port -U $User -d postgres *> $null
        return $LASTEXITCODE -eq 0
    } finally { $ErrorActionPreference = $savedPreference }
}
function Write-LocalJSON([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
}
function Rotate-RuntimeLog([string]$Path, [long]$MaxBytes = 10485760) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.Length -le $MaxBytes) { return }
        Move-Item -LiteralPath $Path -Destination ($Path + ".1") -Force -ErrorAction Stop
    } catch {}
}

$configPath = $env:LANSU_CONFIG
if (-not $configPath) { $configPath = Join-Path $projectRoot "config.json" }
$configPath = [IO.Path]::GetFullPath($configPath)
$markerPath = Join-Path $runtimeDirectory "local-postgres.json"
if (-not (Test-Path -LiteralPath $configPath) -and -not $env:LANSU_PG_DSN -and -not $env:ARTEX_PG_DSN) {
    $random = New-Object byte[] 32
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($random) } finally { $generator.Dispose() }
    $password = [Convert]::ToBase64String($random)
    $configuration = @{
        database = @{ host="127.0.0.1"; port=55432; user="lansu"; password=$password; dbname="lansu"; sslmode="disable" }
        skill_dir = (Join-Path $projectRoot "skills")
    }
    Write-LocalJSON $configPath $configuration
    Write-LocalJSON $markerPath @{ config=$configPath; root="/home/lansu-local" }
}
$configuration = $null
if (Test-Path -LiteralPath $configPath) { $configuration = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json }
$env:LANSU_CONFIG = $configPath
$env:LANSU_SKILL_DIR = Join-Path $projectRoot "skills"
$postgresProcess = $null
if ($configuration -and -not $env:LANSU_PG_DSN -and -not $env:ARTEX_PG_DSN -and (Test-Path -LiteralPath $markerPath)) {
    $marker = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
    if ($marker.config -eq $configPath -and $configuration.database.host -eq "127.0.0.1" -and $configuration.database.dbname -eq "lansu") {
        $databasePort = [int]$configuration.database.port
        if (-not (Test-LocalPort $databasePort) -and (Test-WindowsExcludedPort $databasePort)) {
            $newPort = Find-UsableLocalPort @(25432, 35432, 45432, 25433, 25434)
            Write-Output ("[lansu] Port $databasePort is reserved by Windows Hyper-V/WinNAT; switching local PostgreSQL to port $newPort ...")
            & wsl.exe --user root --exec bash -lc ("su -s /bin/bash nobody -c '" + $marker.root.TrimEnd('/') + "/postgres/bin/pg_ctl -D " + $marker.root.TrimEnd('/') + "/pg-data -m fast -w stop' >/dev/null 2>&1 || true")
            $configuration.database.port = $newPort
            Write-LocalJSON $configPath $configuration
            $databasePort = $newPort
        }
        if (-not (Test-LocalPort $databasePort) -or -not (Test-LocalPostgresReady $marker.root $databasePort $configuration.database.user)) {
            $helper = Convert-ToWSLPath (Join-Path $projectRoot "scripts/local_postgres.py")
            $wslConfig = Convert-ToWSLPath $configPath
            # The helper creates a nobody-owned cluster with chown/runuser.
            $arguments = @("--user", "root", "--exec", "python3", $helper, "--config", $wslConfig, "--root", $marker.root)
            if ($PostgresSeed) { $arguments += @("--seed", $PostgresSeed) }
            $quoted = ($arguments | ForEach-Object {
                if ($_ -match '[\s"]') { '"' + $_.Replace('"', '\"') + '"' } else { $_ }
            }) -join " "
            Rotate-RuntimeLog (Join-Path $runtimeDirectory "postgres.stdout.log")
            Rotate-RuntimeLog (Join-Path $runtimeDirectory "postgres.stderr.log")
            $postgresProcess = Start-Process -FilePath "wsl.exe" -ArgumentList $quoted -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtimeDirectory "postgres.stdout.log") -RedirectStandardError (Join-Path $runtimeDirectory "postgres.stderr.log")
            for ($attempt=0; $attempt -lt 60; $attempt++) {
                if (Test-LocalPort $databasePort) { break }
                $postgresProcess.Refresh()
                if ($postgresProcess.HasExited) { throw "Local database failed. See data/runtime/postgres.stderr.log." }
                Start-Sleep -Milliseconds 500
            }
            if (-not (Test-LocalPort $databasePort)) { throw "Local database did not become ready. See data/runtime/postgres.stderr.log." }
        }
        # PostgreSQL opens its TCP listener before crash recovery is complete.
        # Wait for the protocol readiness probe before launching the application.
        $databaseReady = $false
        for ($attempt=0; $attempt -lt 60; $attempt++) {
            if (Test-LocalPostgresReady $marker.root $databasePort $configuration.database.user) { $databaseReady = $true; break }
            if ($postgresProcess) {
                $postgresProcess.Refresh()
                if ($postgresProcess.HasExited) { throw "Local database failed. See data/runtime/postgres.stderr.log." }
            }
            Start-Sleep -Milliseconds 500
        }
        if (-not $databaseReady) { throw "Local database is not accepting connections. See data/runtime/postgres.stderr.log." }
    }
}
$urlAddress = $ListenAddress
if ($urlAddress.StartsWith(":")) { $urlAddress = "127.0.0.1" + $urlAddress }
if ($urlAddress.StartsWith("0.0.0.0:")) { $urlAddress = $urlAddress.Replace("0.0.0.0:", "127.0.0.1:") }
$baseURL = "http://" + $urlAddress
try {
    $response = Invoke-WebRequest -Uri ($baseURL + "/api/health") -UseBasicParsing -TimeoutSec 2
    if ($response.StatusCode -eq 200) {
        Write-Output ("LANSU is already running: " + $baseURL)
        if ($PrepareOnly) { exit 10 }
        exit 0
    }
} catch {}
if ($PrepareOnly) { Write-Output ("Local runtime prepared: " + $baseURL); exit 0 }
Rotate-RuntimeLog (Join-Path $runtimeDirectory "lansu.stdout.log")
Rotate-RuntimeLog (Join-Path $runtimeDirectory "lansu.stderr.log")
$appArguments = @("-addr=$ListenAddress", ('-data="' + $DataDirectory + '"'), ('-proxy="' + $ProxyAddress + '"')) -join " "
$application = Start-Process -FilePath $binary -ArgumentList $appArguments -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtimeDirectory "lansu.stdout.log") -RedirectStandardError (Join-Path $runtimeDirectory "lansu.stderr.log")
$processMetadata = @{ app_pid=$application.Id; postgres_launcher_pid=if ($postgresProcess) {$postgresProcess.Id} else {$null}; url=$baseURL }
$buildManifestPath = $binary + '.build.json'
if (Test-Path -LiteralPath $buildManifestPath) {
    try {
        $buildManifest = Get-Content -LiteralPath $buildManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $binaryHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($buildManifest.sha256 -eq $binaryHash) {
            $processMetadata.version = $buildManifest.version
            if ($buildManifest.rollback) { $processMetadata.rollback = $buildManifest.rollback }
        }
    } catch {
        Write-Verbose 'Build manifest could not be verified.'
    }
}
Write-LocalJSON (Join-Path $runtimeDirectory "processes.json") $processMetadata
for ($attempt=0; $attempt -lt 60; $attempt++) {
    $application.Refresh()
    if ($application.HasExited) { throw "LANSU exited. See data/runtime/lansu.stderr.log." }
    try {
        $response = Invoke-WebRequest -Uri ($baseURL + "/api/health") -UseBasicParsing -TimeoutSec 2
        if ($response.StatusCode -eq 200) { Write-Output ("LANSU started: " + $baseURL); exit 0 }
    } catch {}
    Start-Sleep -Milliseconds 500
}
throw "LANSU did not become ready. See data/runtime/lansu.stderr.log."
