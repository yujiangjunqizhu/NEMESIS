package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// =====================================================================
// 逆向工作台：本机能力探测
// =====================================================================
//
// 同一个二进制在不同机器上的可用能力差别很大：macOS 有 LLDB，Linux 有 GDB，
// Unicorn/IDA/Ghidra 都是可选依赖。把这些检查集中到一个只读接口，前端就能在
// 动手前告诉用户"这台机器实际能做什么"，而不是等某个按钮点下去才报错。

type reverseCapability struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Available bool   `json:"available"`
	Detail    string `json:"detail,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

type reverseCapabilitiesReply struct {
	Platform string              `json:"platform"`
	Items    []reverseCapability `json:"items"`
}

var (
	capCacheMu sync.Mutex
	capCache   *reverseCapabilitiesReply
	capCacheAt time.Time
)

const capCacheTTL = 45 * time.Second

func (s *Server) reverseCapabilities(w http.ResponseWriter, r *http.Request) {
	capCacheMu.Lock()
	if capCache != nil && time.Since(capCacheAt) < capCacheTTL {
		cached := *capCache
		capCacheMu.Unlock()
		writeJSON(w, 200, cached)
		return
	}
	capCacheMu.Unlock()

	reply := reverseCapabilitiesReply{Platform: runtime.GOOS + "/" + runtime.GOARCH, Items: []reverseCapability{}}
	reply.Items = append(reply.Items, observeCapability(), emulateCapability(), sandboxCapability())
	reply.Items = append(reply.Items, s.fuzzCapability(), androidCapability(), windowsObserveCapability())
	reply.Items = append(reply.Items, s.engineCapabilities()...)

	capCacheMu.Lock()
	capCache = &reply
	capCacheAt = time.Now()
	capCacheMu.Unlock()
	writeJSON(w, 200, reply)
}

func observeCapability() reverseCapability {
	if runtime.GOOS == "darwin" {
		if path, err := exec.LookPath("lldb"); err == nil {
			return reverseCapability{Key: "observe", Label: "运行观察（LLDB）", Available: true, Detail: path}
		}
		return reverseCapability{Key: "observe", Label: "运行观察（LLDB）", Hint: "安装 Xcode 或 Command Line Tools，并执行 DevToolsSecurity -enable"}
	}
	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("gdb"); err == nil {
			return reverseCapability{Key: "observe", Label: "运行观察（GDB）", Available: true, Detail: path}
		}
		return reverseCapability{Key: "observe", Label: "运行观察（GDB）", Hint: "apt-get install gdb（或对应发行版的包）"}
	}
	return reverseCapability{Key: "observe", Label: "运行观察", Hint: "目前支持 macOS（LLDB）与 Linux（GDB）"}
}

func emulateCapability() reverseCapability {
	item := reverseCapability{Key: "emulate", Label: "模拟执行（Unicorn）"}
	python, err := exec.LookPath("python3")
	if err != nil {
		item.Hint = "需要 python3 与 unicorn/pefile"
		return item
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	script := `import importlib.util as u, json
mods = {}
for name in ("unicorn", "pefile", "capstone"):
    spec = u.find_spec(name)
    mods[name] = bool(spec)
print(json.dumps(mods))`
	out, err := exec.CommandContext(ctx, python, "-E", "-c", script).Output()
	if err != nil {
		item.Hint = "无法加载 Python 模块：" + firstLine(err.Error(), 120)
		return item
	}
	var mods map[string]bool
	if err := json.Unmarshal(out, &mods); err != nil {
		item.Hint = "Python 探测输出无法解析"
		return item
	}
	if !mods["unicorn"] {
		item.Hint = "pip install --user unicorn pefile capstone"
		return item
	}
	item.Available = true
	parts := []string{python, "unicorn"}
	if mods["pefile"] {
		parts = append(parts, "pefile")
	}
	if mods["capstone"] {
		parts = append(parts, "capstone")
	}
	item.Detail = strings.Join(parts, " · ")
	return item
}

func sandboxCapability() reverseCapability {
	if runtime.GOOS == "darwin" {
		if path, err := exec.LookPath("sandbox-exec"); err == nil {
			return reverseCapability{Key: "sandbox", Label: "受控运行（sandbox-exec）", Available: true, Detail: path}
		}
		return reverseCapability{Key: "sandbox", Label: "受控运行", Hint: "系统缺少 sandbox-exec"}
	}
	if runtime.GOOS == "linux" {
		bwrap, err := exec.LookPath("bwrap")
		if err != nil {
			return reverseCapability{Key: "sandbox", Label: "受控运行（bubblewrap）", Hint: "apt-get install bubblewrap"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, bwrap, "--unshare-net", "--", "/bin/true").Run(); err != nil {
			return reverseCapability{Key: "sandbox", Label: "受控运行（bubblewrap）", Detail: bwrap,
				Hint: "用户命名空间不可用：容器需 seccomp=unconfined 或 privileged"}
		}
		return reverseCapability{Key: "sandbox", Label: "受控运行（bubblewrap）", Available: true, Detail: bwrap}
	}
	return reverseCapability{Key: "sandbox", Label: "受控运行", Hint: "目前支持 macOS 与 Linux"}
}

// fuzzCapability reports whether the Linux executor can actually fuzz. 源码靶子
// 依赖 clang/libFuzzer，闭源样本依赖 AFL++ 的 dumb mode；两者都在同一镜像里。
func (s *Server) fuzzCapability() reverseCapability {
	item := reverseCapability{Key: "fuzz", Label: "有界 fuzzing（AFL++ / libFuzzer）"}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		item.Hint = "目前通过 Linux 执行器容器运行"
		return item
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if !s.executorReachable(ctx) {
		item.Hint = "启动 Linux 执行器：docker compose -f docker-compose.executor.yml up -d --build executor"
		return item
	}
	out, err := exec.CommandContext(ctx, "docker", "exec", "nemesis-executor", "sh", "-c",
		"command -v afl-fuzz; command -v clang").Output()
	if err != nil {
		item.Hint = "执行器里查不到 AFL++/clang：" + firstLine(err.Error(), 120)
		return item
	}
	text := string(out)
	hasAFL := strings.Contains(text, "afl-fuzz")
	hasClang := strings.Contains(text, "clang")
	tc := s.detectFuzzToolchain(ctx)
	qemu := "无覆盖率（-n）"
	if tc.QEMU {
		qemu = "覆盖率引导（-Q QEMU）"
	}
	switch {
	case hasAFL && hasClang:
		item.Available = true
		item.Detail = "Linux 执行器 · AFL++ " + qemu + " · libFuzzer（源码模式）"
		if !tc.QEMU {
			item.Hint = "可选：在执行器里装 AFL++ qemu_mode 以获得二进制覆盖率，见 scripts/install_afl_qemu.sh"
		}
	case hasAFL:
		item.Available = true
		item.Detail = "Linux 执行器 · AFL++ " + qemu + "；源码模式需要 clang"
		item.Hint = "镜像缺少 clang，source 模式不可用"
	default:
		item.Hint = "执行器镜像需要安装 afl++ 与 clang"
	}
	return item
}

// androidCapability 只回答"这台机器现在能不能连上设备并跑 Frida"。真正的
// Frida 工具由 REA 暴露（frida_*）；这里不重复实现一套设备协议。
func androidCapability() reverseCapability {
	item := reverseCapability{Key: "android", Label: "Android 真机/模拟器（ADB + Frida）"}
	adb, err := exec.LookPath("adb")
	if err != nil {
		item.Hint = "安装 android-platform-tools，并连接设备或启动模拟器"
		return item
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, adb, "devices", "-l").Output()
	if err != nil {
		item.Hint = "adb 存在但无法列出设备：" + firstLine(err.Error(), 120)
		return item
	}
	devices := 0
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "device" {
			devices++
		}
	}
	item.Detail = adb
	if devices == 0 {
		item.Hint = "ADB 已安装，但没有已授权设备（adb devices 里没有 device 状态）"
		return item
	}
	item.Detail = fmt.Sprintf("%s · %d 台已授权设备", adb, devices)
	if frida, ferr := exec.LookPath("frida"); ferr == nil {
		item.Available = true
		item.Detail += " · " + frida
		return item
	}
	item.Hint = "设备已连接，但缺少 frida-tools：pip install frida-tools，并在设备上运行匹配版本的 frida-server"
	return item
}

// engineCapabilities reports optional REA engines from the same env the MCP
// process receives. Presence of a path does not prove the engine works; `rea
// doctor` is the authoritative check, and this card only answers "configured?".
func (s *Server) engineCapabilities() []reverseCapability {
	env := map[string]string{}
	for _, kv := range s.reaProcessEnv() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			env[kv[:i]] = kv[i+1:]
		}
	}
	check := func(key, label, varName string, hint string) reverseCapability {
		value := strings.TrimSpace(env[varName])
		item := reverseCapability{Key: key, Label: label}
		if value == "" {
			item.Hint = hint
			return item
		}
		item.Detail = value
		if !filepath.IsAbs(value) {
			item.Hint = "路径必须是绝对路径"
			return item
		}
		if _, err := os.Stat(value); err != nil {
			item.Hint = "配置的路径不存在"
			return item
		}
		item.Available = true
		return item
	}
	return []reverseCapability{
		check("ghidra", "Ghidra 反编译", "GHIDRA_INSTALL_DIR", "设置 GHIDRA_INSTALL_DIR 指向 headless Ghidra"),
		check("ida", "IDA（可选）", "REA_IDA_MCP_CONFIG", "有 IDA 时设置 REA_IDA_MCP_CONFIG 指向 IDA MCP 注册 JSON"),
		check("jadx", "JADX（Android）", "REA_JADX_MCP_JAR", "设置 REA_JADX_MCP_JAR 指向 headless JADX MCP JAR"),
	}
}
