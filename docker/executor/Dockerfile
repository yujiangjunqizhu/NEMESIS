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

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8

# 分析工具 + ssh + REA 运行时
# （rizin 不在 bookworm 仓库里，Debian 13 才收录；从官方 release 装 x86_64 静态包）
# clang + libfuzzer：fuzzing 闭环的编译与执行引擎（AFL++ 由 apt 提供）
RUN apt-get update && apt-get install -y --no-install-recommends \
      gdb \
      clang llvm libclang-rt-14-dev \
      afl++ \
      python3 python3-pip python3-venv \
      nodejs npm \
      socat lsof procps file xxd curl xz-utils \
      openssh-server \
      locales ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# rizin 静态包：解到 /opt/rizin，bin 里带 rizin/rz-* 全套。
# 不在构建期跑 rizin -v 冒烟：静态包在构建层里可能因缺 libtinfo 之类起不来，
# 交给容器入口的 selfcheck 兜底。
RUN curl -fsSL https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz \
      -o /tmp/rizin.tar.xz \
 && mkdir -p /opt/rizin \
 && tar -xJf /tmp/rizin.tar.xz -C /opt/rizin --strip-components=1 \
 && for b in /opt/rizin/bin/*; do ln -s "$b" /usr/local/bin/"$(basename "$b")"; done \
 && rm /tmp/rizin.tar.xz

# REA 的分析进程要求这个 locale；bookworm-slim 默认只有 C
RUN sed -i 's/^# *en_US.UTF-8/en_US.UTF-8/' /etc/locale.gen \
 && locale-gen

# pwntools：inspect_binary_layout 的真实实现依赖它
RUN python3 -m pip install --no-cache-dir --break-system-packages pwntools

# sshd 目录 + 非 root 无法写 22 端口的常规配置
RUN mkdir -p /var/run/sshd /root/.ssh /var/crash \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?UsePAM.*/UsePAM no/' /etc/ssh/sshd_config

# REA 本体：与主仓库同源的 vendored 副本（构建时拷入，运行时只读）
COPY rea/ /opt/rea/

# gdb 附加非子进程需要 ptrace 范围放宽；core dump 统一落 /var/crash
RUN echo "kernel.core_pattern=/var/crash/core.%e.%p" > /etc/sysctl.d/99-core.conf || true

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
