#!/usr/bin/env bash
# Create and boot an Android arm64 emulator, then run a matching frida-server.
#
# This is the no-device path: macOS arm64 can run the Android Emulator (AVD)
# natively. The script is idempotent: existing packages/AVD are reused, and an
# already-running emulator is left alone.
#
# Prerequisites (one-time):
#   brew install --cask android-commandlinetools
#   brew install openjdk@21          # or any JDK 17+
#   pip3 install --user frida-tools
#
# Usage:
#   ./scripts/setup_android_emulator.sh
#   AVD_NAME=nemesis FRIDA_VERSION=17.24.3 ./scripts/setup_android_emulator.sh
#
# After it finishes, `adb devices` shows the emulator and `frida-ps -U` lists
# processes. The platform's capability card turns green within its 45s cache.
set -euo pipefail

AVD_NAME="${AVD_NAME:-nemesis}"
SYSTEM_IMAGE="${SYSTEM_IMAGE:-system-images;android-35;google_apis;arm64-v8a}"
FRIDA_VERSION="${FRIDA_VERSION:-$(frida --version 2>/dev/null || true)}"
BOOT_TIMEOUT="${BOOT_TIMEOUT:-240}"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "此脚本面向 macOS arm64 的 AVD；其他平台请用对应的 Android 模拟器/真机。" >&2
  exit 1
fi

if [ -z "${JAVA_HOME:-}" ] && [ -x /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home/bin/java ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
fi
if [ -z "${JAVA_HOME:-}" ]; then
  echo "需要 JDK 17+：brew install openjdk@21 并设置 JAVA_HOME。" >&2
  exit 1
fi
export PATH="$JAVA_HOME/bin:$PATH"

if [ -z "${ANDROID_SDK_ROOT:-}" ]; then
  if [ -d /opt/homebrew/share/android-commandlinetools ]; then
    ANDROID_SDK_ROOT=/opt/homebrew/share/android-commandlinetools
  else
    ANDROID_SDK_ROOT="$HOME/Library/Android/sdk"
  fi
fi
export ANDROID_SDK_ROOT

SDKMANAGER="${SDKMANAGER:-$(command -v sdkmanager || true)}"
AVDMANAGER="${AVDMANAGER:-$(command -v avdmanager || echo "$ANDROID_SDK_ROOT/cmdline-tools/latest/bin/avdmanager")}"
EMULATOR="${EMULATOR:-$ANDROID_SDK_ROOT/emulator/emulator}"
ADB="${ADB:-$ANDROID_SDK_ROOT/platform-tools/adb}"

for tool in "$SDKMANAGER" "$AVDMANAGER" "$EMULATOR"; do
  if [ ! -x "$tool" ] && ! command -v "$tool" >/dev/null 2>&1; then
    echo "缺少 $tool；先执行：brew install --cask android-commandlinetools" >&2
    exit 1
  fi
done

if [ ! -x "$ADB" ]; then
  echo "platform-tools 未安装，正在通过 sdkmanager 安装……"
  "$SDKMANAGER" --sdk_root="$ANDROID_SDK_ROOT" --install "platform-tools" >/dev/null
fi
ADB="$(command -v adb || echo "$ADB")"

if ! "$EMULATOR" -list-avds 2>/dev/null | grep -qx "$AVD_NAME"; then
  echo "创建 AVD $AVD_NAME（$SYSTEM_IMAGE）……"
  yes | "$SDKMANAGER" --sdk_root="$ANDROID_SDK_ROOT" --licenses >/dev/null
  yes | "$SDKMANAGER" --sdk_root="$ANDROID_SDK_ROOT" --install "$SYSTEM_IMAGE" >/dev/null
  echo no | "$AVDMANAGER" --silent create avd -n "$AVD_NAME" -k "$SYSTEM_IMAGE" --device pixel_6 --force
fi

if ! "$ADB" devices | awk '$2 == "device" { found = 1 } END { exit !found }'; then
  echo "启动模拟器 $AVD_NAME（无窗口）……"
  nohup "$EMULATOR" -avd "$AVD_NAME" -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect >/tmp/nemesis-avd.log 2>&1 &
  "$ADB" wait-for-device
fi

echo "等待系统启动完成……"
deadline=$((SECONDS + BOOT_TIMEOUT))
while [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" != "1" ]; do
  if [ $SECONDS -ge $deadline ]; then
    echo "启动超时；查看 /tmp/nemesis-avd.log" >&2
    exit 1
  fi
  sleep 3
done
"$ADB" shell input keyevent 82 >/dev/null 2>&1 || true

if [ -z "$FRIDA_VERSION" ]; then
  echo "找不到 frida CLI；先 pip3 install --user frida-tools，并设置 FRIDA_VERSION。" >&2
  exit 1
fi

if ! "$ADB" shell "ls /data/local/tmp/frida-server" >/dev/null 2>&1; then
  echo "下载 frida-server $FRIDA_VERSION（android-arm64）……"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  url="https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/frida-server-${FRIDA_VERSION}-android-arm64.xz"
  curl -fsSL --max-time 300 "$url" -o "$tmp/frida-server.xz"
  xz -d "$tmp/frida-server.xz"
  "$ADB" root >/dev/null 2>&1 || true
  "$ADB" wait-for-device
  "$ADB" push "$tmp/frida-server" /data/local/tmp/frida-server >/dev/null
  "$ADB" shell chmod 755 /data/local/tmp/frida-server
fi

if ! "$ADB" shell "pidof frida-server" >/dev/null 2>&1; then
  echo "启动 frida-server……"
  "$ADB" shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &" || true
  sleep 2
fi

echo "检查 frida 握手……"
for _ in $(seq 1 10); do
  if frida-ps -U >/tmp/nemesis-frida-ps.txt 2>/dev/null; then
    echo "Android 运行时就绪：$(head -n 1 /tmp/nemesis-frida-ps.txt | tr -d '\r')"
    echo "frida-ps -U 进程数：$(wc -l </tmp/nemesis-frida-ps.txt | tr -d ' ')"
    exit 0
  fi
  sleep 2
done

echo "模拟器已启动，但 frida 握手失败；检查 frida-server 版本与 /tmp/nemesis-avd.log。" >&2
exit 1