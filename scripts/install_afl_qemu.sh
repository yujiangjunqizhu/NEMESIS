#!/usr/bin/env bash
# Install AFL++ with qemu_mode into the running Linux executor.
#
# Why this is not in the Dockerfile: building QEMU adds roughly ten minutes and
# several hundred MB to every image build, and most users only need libFuzzer.
# Binary-only fuzzing still works without this script, using AFL++ dumb mode
# (-n), but it has no coverage feedback. Run this once per executor container
# when you want coverage-guided binary fuzzing (-Q).
#
# The build is installed under /opt/afl-qemu inside the container. That path
# survives normal container restarts but not `docker compose down -v`/recreate;
# re-run the script after recreating the container.
set -euo pipefail

CONTAINER="${NEMESIS_EXECUTOR:-nemesis-executor}"

if ! docker inspect "$CONTAINER" >/dev/null 2>&1; then
  echo "executor 容器不存在：$CONTAINER（见 docker-compose.executor.yml）" >&2
  exit 1
fi

docker exec "$CONTAINER" sh -c '
set -e
if [ -x /opt/afl-qemu/afl-qemu-trace ] && [ -x /opt/afl-qemu/afl-fuzz ]; then
  echo "AFL++ QEMU 已安装：/opt/afl-qemu"
  /opt/afl-qemu/afl-fuzz -h 2>&1 | head -1 || true
  exit 0
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  git build-essential libtool-bin libpixman-1-dev zlib1g-dev \
  ninja-build python3-dev libglib2.0-dev python3-setuptools

rm -rf /tmp/AFLplusplus
# 版本与执行器镜像里 Debian 13 自带的 afl++（4.21c）对齐，避免 fuzz/覆盖率两条
# 路径版本不一致；QEMU 模式仍需从源码构建（apt 包不含 afl-qemu-trace）。
git clone --depth 1 --branch v4.21c https://github.com/AFLplusplus/AFLplusplus.git /tmp/AFLplusplus
cd /tmp/AFLplusplus
make -j"$(nproc)" >/tmp/afl-make.log 2>&1
cd qemu_mode
./build_qemu_support.sh >/tmp/afl-qemu-build.log 2>&1

# 4.21c 把 afl-qemu-trace / libqasan.so / libcompcov.so 放在仓库根目录，
# 不是 qemu_mode/；拷错目录会被下面的 `|| true` 吞掉，必须显式校验。
cd /tmp/AFLplusplus
mkdir -p /opt/afl-qemu
cp afl-fuzz afl-qemu-trace afl-showmap afl-cmin afl-tmin afl-whatsup \
   libcompcov.so libqasan.so /opt/afl-qemu/
cp qemu_mode/unsigaction/unsigaction.so /opt/afl-qemu/ 2>/dev/null || true
chmod +x /opt/afl-qemu/afl-*
[ -x /opt/afl-qemu/afl-qemu-trace ] || {
  echo "AFL QEMU 安装失败：afl-qemu-trace 未生成，见 /tmp/afl-qemu-build.log" >&2
  exit 1
}
echo "AFL++ QEMU 安装完成：/opt/afl-qemu"
/opt/afl-qemu/afl-fuzz -h 2>&1 | head -1 || true
'

echo "提示：能力卡会在 45 秒缓存过期后显示「覆盖率引导（-Q QEMU）」。"