# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/lansu。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/lansu ./cmd/lansu
#   (cd kernel && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../dist/amd64/xbai-worker-linux ./cmd/xbai-worker)
#   docker build -t lansu:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 22.x，与前端构建使用的主版本一致。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      tzdata \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd -r lansu && useradd -r -g lansu -m -d /home/lansu -s /bin/sh lansu
WORKDIR /app
ENV TZ=Asia/Shanghai
ENV LANSU_KEY_DIR=/app/keys
# 预编译好的对应架构二进制（dist/amd64/lansu 或 dist/arm64/lansu）
COPY dist/${TARGETARCH}/lansu /app/lansu
COPY dist/${TARGETARCH}/xbai-worker-linux /app/xbai-worker-linux
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 lansu —— docker stop 只把信号发给 PID 1，
# 不转发的话 lansu 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
COPY deploy/docker/entrypoint.py /app/docker-entrypoint.py
RUN chmod +x /app/lansu /app/xbai-worker-linux /app/start.sh \
    && mkdir -p /app/data /app/keys
COPY skills/ /app/skills/
COPY LICENSE THIRD_PARTY_NOTICES.md UPSTREAM_NOTICES.md EMBEDDED_KERNEL.md NATIVE_MIGRATION.md CAPTURE_INTEGRATION.md /app/
COPY kernel/THIRD_PARTY_NOTICES.md /app/kernel/
COPY kernel/licenses/ /app/kernel/licenses/
COPY capture/UPSTREAM_NOTICES.md /app/capture/
COPY capture/engine/licenses /app/capture/licenses
COPY MOBILE_ANALYSIS_INTEGRATION.md /app/
COPY FINDING_VERIFICATION.md /app/
COPY RESEARCH_WORKFLOW_INTEGRATION.md /app/
COPY apitest/SOURCE_MANIFEST.json /app/apitest/
COPY research/SOURCE_MANIFEST.json /app/research/
COPY mobile/engine/NOTICE.md mobile/engine/SOURCE_MANIFEST.json mobile/engine/UPSTREAM_README.md /app/mobile/engine/
RUN chown -R lansu:lansu /app /app/data /app/keys
# data/（工作区/流量/归档）与 keys/（jwt.key，隔离在可浏览工作区之外）持久化点
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
USER lansu
ENTRYPOINT ["python3", "/app/docker-entrypoint.py"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
