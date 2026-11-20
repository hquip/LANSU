#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."

image="${TSECBENCH_IMAGE:-lansu-bench:latest}"
output="${TSECBENCH_OUTPUT_DIR:-dist/tsecbench}"
mkdir -p "$output"

set --
if [ -n "${TSECBENCH_REGISTRY_MIRROR:-}" ]; then
    mirror="${TSECBENCH_REGISTRY_MIRROR%/}"
    set -- --build-arg "NODE_IMAGE=$mirror/library/node:22-bookworm-slim" \
        --build-arg "GO_IMAGE=$mirror/library/golang:1.26.10-bookworm" \
        --build-arg "PYTHON_IMAGE=$mirror/library/python:3.12-slim-bookworm"
fi
docker build --platform linux/amd64 -f Dockerfile.bench -t "$image" "$@" .
# Startup must fail clearly without evaluation credentials; it must not hang
# forever with only the dashboard running.
set +e
docker run --rm "$image" > "$output/missing-env-check.log" 2>&1
status=$?
set -e
if [ "$status" -ne 2 ]; then
    cat "$output/missing-env-check.log"
    echo "Image did not reject missing runtime credentials (exit=$status)." >&2
    exit 1
fi
docker run --rm --entrypoint /app/lansu "$image" -h > "$output/cli-help.log" 2>&1
docker save -o "$output/lansu-bench-linux-amd64.tar" "$image"
gzip -1 -c "$output/lansu-bench-linux-amd64.tar" > "$output/lansu-bench-linux-amd64.tar.gz"
bytes=$(wc -c < "$output/lansu-bench-linux-amd64.tar.gz")
if [ "$bytes" -gt 3221225472 ]; then
    echo "Compressed image exceeds the platform's 3 GiB upload limit." >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$output" && sha256sum lansu-bench-linux-amd64.tar.gz > SHA256SUMS)
fi
echo "Upload: $output/lansu-bench-linux-amd64.tar.gz ($bytes bytes)"
