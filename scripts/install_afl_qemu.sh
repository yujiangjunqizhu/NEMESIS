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
  ninja-build python3-dev libglib2.0-dev

rm -rf /tmp/AFLplusplus
git clone --depth 1 --branch 4.04c https://github.com/AFLplusplus/AFLplusplus.git /tmp/AFLplusplus
cd /tmp/AFLplusplus
make -j"$(nproc)" >/tmp/afl-make.log 2>&1
cd qemu_mode
./build_qemu_support.sh >/tmp/afl-qemu-build.log 2>&1

mkdir -p /opt/afl-qemu
cp afl-fuzz afl-qemu-trace afl-showmap afl-cmin afl-tmin afl-whatsup /opt/afl-qemu/ 2>/dev/null || true
cp libcompcov.so libqasan.so unsigaction unsigaction64 /opt/afl-qemu/ 2>/dev/null || true
chmod +x /opt/afl-qemu/afl-* /opt/afl-qemu/unsigaction* 2>/dev/null || true
echo "AFL++ QEMU 安装完成：/opt/afl-qemu"
/opt/afl-qemu/afl-fuzz -h 2>&1 | head -1 || true
'

echo "提示：能力卡会在 45 秒缓存过期后显示「覆盖率引导（-Q QEMU）」。"