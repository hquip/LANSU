[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Push-Location $projectRoot
try {
    if (Get-Command docker.exe -ErrorAction SilentlyContinue) {
        $buildArguments = @('build', '--platform', 'linux/amd64', '-f', 'Dockerfile.bench', '-t', 'lansu-bench:latest')
        if ($env:TSECBENCH_REGISTRY_MIRROR) {
            $mirror = $env:TSECBENCH_REGISTRY_MIRROR.TrimEnd('/')
            $buildArguments += @('--build-arg', "NODE_IMAGE=$mirror/library/node:22-bookworm-slim", '--build-arg', "GO_IMAGE=$mirror/library/golang:1.26.10-bookworm", '--build-arg', "PYTHON_IMAGE=$mirror/library/python:3.12-slim-bookworm")
        }
        & docker.exe @buildArguments .
        if ($LASTEXITCODE -ne 0) { throw 'Benchmark image build failed.' }
        New-Item -ItemType Directory -Force -Path dist/tsecbench | Out-Null
        $savedPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & docker.exe run --rm lansu-bench:latest 2>&1 | Out-File -Encoding utf8 dist/tsecbench/missing-env-check.log
            $probeExit = $LASTEXITCODE
        } finally { $ErrorActionPreference = $savedPreference }
        if ($probeExit -ne 2) { throw 'Image did not reject missing runtime credentials.' }
        & docker.exe run --rm --entrypoint /app/lansu lansu-bench:latest -h
        if ($LASTEXITCODE -ne 0) { throw 'Benchmark executable smoke check failed.' }
        # -o preserves binary bytes on Windows PowerShell 5.1.
        & docker.exe save -o dist/tsecbench/lansu-bench-linux-amd64.tar lansu-bench:latest
        if ($LASTEXITCODE -ne 0) { throw 'Benchmark image export failed.' }
        $path = Join-Path $projectRoot 'dist/tsecbench/lansu-bench-linux-amd64.tar'
        $compressed = $path + '.gz'
        $inputStream = [IO.File]::OpenRead($path)
        $outputStream = [IO.File]::Create($compressed)
        $gzipStream = [IO.Compression.GZipStream]::new($outputStream, [IO.Compression.CompressionLevel]::Fastest)
        try { $inputStream.CopyTo($gzipStream) }
        finally { $gzipStream.Dispose(); $outputStream.Dispose(); $inputStream.Dispose() }
        if ((Get-Item -LiteralPath $compressed).Length -gt 3GB) { throw 'Compressed image exceeds the 3 GiB upload limit.' }
        Get-FileHash -LiteralPath $compressed -Algorithm SHA256 | Format-List
        Write-Output "Upload: $compressed"
    } else {
        $drive = $projectRoot.Substring(0, 1).ToLowerInvariant()
        $wslRoot = '/mnt/' + $drive + $projectRoot.Substring(2).Replace('\', '/')
        if ($env:TSECBENCH_REGISTRY_MIRROR) {
            & wsl.exe -- env ('TSECBENCH_REGISTRY_MIRROR=' + $env:TSECBENCH_REGISTRY_MIRROR) sh ($wslRoot + '/deploy/tsecbench/build.sh')
        } else {
            & wsl.exe -- sh ($wslRoot + '/deploy/tsecbench/build.sh')
        }
        if ($LASTEXITCODE -ne 0) { throw 'WSL benchmark image build/export failed.' }
    }
} finally { Pop-Location }
