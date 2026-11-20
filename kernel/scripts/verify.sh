#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
go test ./...
go vet ./...
if [ "${XBAI_VERIFY_RACE:-0}" = 1 ]; then
    go test -race ./dispatch ./acceptance ./harness ./llm ./mcp ./operation ./taskqueue ./workspaces ./subagent ./agentcore ./audit ./internal/cli
fi
if [ -n "${XBAI_SANDBOX_TEST_WORKER:-}" ]; then
    go test ./sandbox -run TestNamespaceIntegration -v
fi
if [ -n "${XBAI_SANDBOX_TEST_IMAGE:-}" ]; then
    go test ./sandbox -run TestDockerWorkerIsolation -v
fi
