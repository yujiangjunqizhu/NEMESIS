# 逆向动态分析执行器镜像
#
# 基础：Debian slim（与 NEMESIS 主容器同为 Debian 系，pwntools 等分析依赖的假设一致）。
# 装什么由「REA 的调试会话与崩溃分析需要什么」决定：
#   gdb                —— start_gdb_session / gdb_console（REA 的 GDB 会话要求 Linux）
#   rizin              —— start_rizin_debug_session / execute_rizin_command
#   python3 + pip      —— REA 本体运行；pwntools 供 inspect_binary_layout
#   socat / lsof / procps —— REA 经 /proc 校验 inferior 描述符，需要这些排查工具
#   openssh-server     —— 平台经 stdio-over-ssh 把 MCP 会话路由进来
#   locales            —— REA 的分析进程显式要求 en_US.UTF-8
#
# 刻意不装：反编译引擎（Ghidra/Hopper/IDA）。容器只负责「跑起来、调得动」，
# 静态引擎仍在宿主机侧由 REA 环境变量指定。样本文件系统只读挂载。

FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8

# 分析工具 + ssh + REA 运行时
# 基础镜像用 Debian 13（trixie）：gdb 16.x / clang 19 / AFL++ 4.21c，比 bookworm
# 的 gdb 13 / clang 14 / AFL++ 4.04c 新一档。rizin 仍不在 Debian 仓库里，见下方
# 官方 release 安装（仅 x86_64）。
# clang + libfuzzer：fuzzing 闭环的编译与执行引擎（AFL++ 由 apt 提供）
RUN apt-get update && apt-get install -y --no-install-recommends \
      gdb \
      clang llvm libclang-rt-dev \
      afl++ \
      python3 python3-pip python3-venv \
      socat lsof procps file xxd curl xz-utils \
      openssh-server \
      locales ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Node 22：REA 的 engines 是 ^22.23.4 || ^24.22.1 || >=26.12.1。bookworm 自带的 apt
# nodejs 是 18，REA 起不来；与主镜像保持一致，从 NodeSource 装 22.x。
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*

# rizin 静态包：解到 /opt/rizin，bin 里带 rizin/rz-* 全套。
# 官方只发布 x86_64 的 Linux 静态包；arm64 上跳过（不装一个跑不起来的二进制）。
RUN set -e; \
    if [ "$(uname -m)" = "x86_64" ]; then \
      curl -fsSL https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz \
        -o /tmp/rizin.tar.xz \
      && mkdir -p /opt/rizin \
      && tar -xJf /tmp/rizin.tar.xz -C /opt/rizin --strip-components=1 \
      && for b in /opt/rizin/bin/*; do ln -s "$b" /usr/local/bin/"$(basename "$b")"; done \
      && rm /tmp/rizin.tar.xz; \
    else \
      echo "rizin: 官方无 $(uname -m) 静态包，跳过（需要时从源码构建）"; \
    fi

# REA 的分析进程要求这个 locale；bookworm-slim 默认只有 C
RUN sed -i 's/^# *en_US.UTF-8/en_US.UTF-8/' /etc/locale.gen \
 && locale-gen

# pwntools：inspect_binary_layout 的真实实现依赖它
RUN python3 -m pip install --no-cache-dir --break-system-packages pwntools

# sshd 目录 + 非 root 无法写 22 端口的常规配置
RUN mkdir -p /var/run/sshd /root/.ssh /var/crash \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?UsePAM.*/UsePAM no/' /etc/ssh/sshd_config

# REA 本体：与主仓库同源的 vendored 副本（构建时拷入，运行时只读）。
# node_modules 被 .dockerignore 排除，必须在这里装依赖并编译，否则运行时
# 会因缺 zod 等包直接 ERR_MODULE_NOT_FOUND。
COPY rea/ /opt/rea/
RUN cd /opt/rea && npm ci && npm run compile && npm prune --omit=dev \
 && rm -rf /root/.npm

# gdb 附加非子进程需要 ptrace 范围放宽；core dump 统一落 /var/crash
RUN echo "kernel.core_pattern=/var/crash/core.%e.%p" > /etc/sysctl.d/99-core.conf || true

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
