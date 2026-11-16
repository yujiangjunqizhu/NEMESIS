# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/nemesis。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/nemesis ./cmd/nemesis
#   docker build -t nemesis:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 22.x：bookworm 自带的 apt nodejs 是 18，Playwright 要求 >=20，
# 内置的 REA 要求 ^22.23.4 || ^24.22.1 || >=26.12.1，故取 22 系列的下限之上。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip p7zip-full gdb bubblewrap \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# PE 模拟执行（scripts/pe_emu.py）是可选能力：缺依赖时接口返回 unavailable，
# 静态分析不受影响；装好依赖后 Windows 样本也能有动态答案。
RUN pip install --no-cache-dir unicorn pefile capstone
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# 内置的 REA（逆向工程 MCP）：源码随仓库分发（其 dist/ 不入库），这里就地编译。
# 编译后裁掉 devDependencies 只留运行时依赖，之后由 `node /app/rea/scripts/rea.mjs mcp`
# 直接拉起 stdio MCP——不联网、不装 npm 包。REA 的 ~100 个工具由
# skills/reverse-engineer-anything（frontmatter `mcps: rea`）解锁。
COPY rea/ /app/rea/
RUN cd /app/rea && npm ci && npm run compile && npm prune --omit=dev \
    && rm -rf /tmp/* /root/.npm
# 预编译好的对应架构二进制（dist/amd64/nemesis 或 dist/arm64/nemesis）
COPY dist/${TARGETARCH}/nemesis /app/nemesis
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 nemesis —— docker stop 只把信号发给 PID 1，
# 不转发的话 nemesis 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod +x /app/nemesis /app/start.sh
COPY skills/ /app/skills/
# 平台自带的 PE 模拟脚本（<BaseDir>/scripts/pe_emu.py）。
COPY scripts/pe_emu.py /app/scripts/pe_emu.py
COPY scripts/gdb_observe.py /app/scripts/gdb_observe.py
COPY scripts/elf_emu.py /app/scripts/elf_emu.py
# data/（SQLite + jwt.key）持久化点
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
