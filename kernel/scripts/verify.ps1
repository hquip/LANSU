param([switch]$Race, [switch]$Namespace, [string]$Worker, [string]$DockerImage)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
    if ($Race) {
        go test -race ./dispatch ./acceptance ./harness ./llm ./mcp ./operation ./taskqueue ./workspaces ./subagent ./agentcore ./audit ./internal/cli
        if ($LASTEXITCODE -ne 0) { throw 'race checks failed' }
    }
    if ($Namespace -or $DockerImage) {
        if (-not $Worker) { throw 'Specify a trusted Linux -Worker outside the writable source workspace' }
        $previousWorker = $env:XBAI_SANDBOX_TEST_WORKER
        $previousImage = $env:XBAI_SANDBOX_TEST_IMAGE
        try {
            $env:XBAI_SANDBOX_TEST_WORKER = $Worker
            $env:XBAI_SANDBOX_TEST_IMAGE = $DockerImage
            if ($Namespace) { go test ./sandbox -run TestNamespaceIntegration -v; if ($LASTEXITCODE -ne 0) { throw 'namespace checks failed' } }
            if ($DockerImage) { go test ./sandbox -run TestDockerWorkerIsolation -v; if ($LASTEXITCODE -ne 0) { throw 'Docker checks failed' } }
        } finally {
            $env:XBAI_SANDBOX_TEST_WORKER = $previousWorker
            $env:XBAI_SANDBOX_TEST_IMAGE = $previousImage
        }
    }
} finally { Pop-Location }
