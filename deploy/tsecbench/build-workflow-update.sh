#!/bin/sh
# Reuse the already provisioned standalone runtime, replacing app/worker,
# embedded UI and packaged role/skill definitions with the verified release.
set -eu
cd "$(dirname "$0")/../.."
release=${1:?release directory required}
version=${2:?release version required}
base=${TSECBENCH_UPDATE_BASE:-lansu-bench:latest}
image="lansu-bench:$version"
test -f "$release/lansu-linux-amd64"
test -f "$release/xbai-worker-linux"
parent=$(docker image inspect --format '{{.Id}}' "$base")
context=$(mktemp -d /tmp/lansu-workflow-image-XXXXXXXX)
trap 'case "$context" in /tmp/lansu-workflow-image-*) rm -rf -- "$context";; esac' EXIT
cp "$release/lansu-linux-amd64" "$context/lansu"
cp "$release/xbai-worker-linux" "$context/xbai-worker-linux"
cp -R skills "$context/skills"
mkdir -p "$context/deploy"
cp -R deploy/agent-modes "$context/deploy/agent-modes"
cp deploy/tsecbench/entrypoint.py deploy/tsecbench/isolate.py "$context/"
cat > "$context/Dockerfile" <<'DOCKERFILE'
ARG BASE
FROM ${BASE}
ARG VERSION
LABEL org.opencontainers.image.version=${VERSION}
COPY lansu xbai-worker-linux /app/
COPY skills/ /app/skills/
COPY deploy/agent-modes/ /app/deploy/agent-modes/
COPY entrypoint.py isolate.py /opt/lansu-bench/
RUN chmod +x /app/lansu /app/xbai-worker-linux /opt/lansu-bench/isolate.py \
    && test -d /opt/lansu-isolate-pool
DOCKERFILE
docker build --platform linux/amd64 --build-arg "BASE=$parent" --build-arg "VERSION=$version" -t "$image" "$context"
printf '%s\n' "$parent" > "$release/image-parent.txt"
docker image inspect --format '{{.Id}}' "$image" > "$release/image-id.txt"
# Synthetic local test: private PG, native sandbox/capture, role/tool bindings,
# SDK dependency import, local-only fixture completion and persistence.
python3 deploy/tsecbench/smoke.py "$image" > "$release/image-smoke.log" 2>&1
docker run --rm --entrypoint node "$image" --input-type=module -e "await import('/opt/lansu-claude-sdk/node_modules/@anthropic-ai/claude-agent-sdk/sdk.mjs'); console.log('SDK import OK')" > "$release/image-sdk.log" 2>&1
docker run --rm --entrypoint chromium "$image" --version > "$release/image-browser.log" 2>&1
# Stream the archive and propagate errors from both export and compression.
bash -o pipefail -c 'docker save "$1" | gzip -1 > "$2"' _ "$image" "$release/lansu-bench-linux-amd64.tar.gz"
bytes=$(wc -c < "$release/lansu-bench-linux-amd64.tar.gz")
if [ "$bytes" -gt 3221225472 ]; then echo 'Compressed image exceeds upload limit.' >&2; exit 1; fi
(cd "$release" && sha256sum lansu-bench-linux-amd64.tar.gz > SHA256SUMS)
printf 'Verified image: %s; archive: %s (%s bytes)\n' "$image" "$release/lansu-bench-linux-amd64.tar.gz" "$bytes"
