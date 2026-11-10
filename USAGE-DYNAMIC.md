# 动态能力使用说明（运行观察 / 模拟执行 / 受控运行 / fuzzing）

本文覆盖逆向工作台里会**真正执行样本**的路径。它们解决的问题不同，不要混用：

| 能力 | 什么时候用 | 在哪 | 依赖 |
|---|---|---|---|
| 运行观察 | 要知道某个函数被调用时参数/返回/调用栈是什么（真机） | 右栏「运行」→「开始观察」 | macOS: LLDB；Linux ELF: GDB（macOS 上自动路由进 Linux 执行器） |
| 模拟执行 | 只要一个纯函数的结果（校验/解密/解析），不想跑整程序 | 右栏「模拟执行（Unicorn）」 | `python3` + `unicorn`（PE 还需 `pefile`） |
| 受控运行 | 想看样本启动后做了什么，但要求断网/只读 | 右栏「受控运行（沙箱）」 | macOS: `sandbox-exec`；Linux: `bubblewrap` + 用户命名空间 |
| Fuzzing | 要确认畸形输入能不能把样本打崩（实验性） | 右栏「Fuzz」 | Linux 执行器（AFL++） |

## 0. 先看「本机能力」

工作台左栏的能力卡会探测：运行观察（LLDB/GDB）、模拟执行（Python + Unicorn，PE 还需
pefile）、受控运行（sandbox-exec / bubblewrap + 用户命名空间）、有界 fuzzing（Linux
执行器 + AFL++/clang）、Android 设备（adb + frida）、Ghidra/IDA/JADX 配置。
红点会附一条可执行的补救提示；IDA 是可选 provider，需要 `REA_IDA_MCP_CONFIG` 指向
已有的 IDA MCP 注册文件。

## 1. 运行观察（macOS LLDB / Linux GDB）

路径：`/reverse` → 选中产物 → 右栏「运行」→ 填写断点 →「开始观察」。

1. **加断点**：函数名（Mach-O 可带 `_` 前缀，平台会归一化）或 Objective-C 选择器。
   Linux 只支持函数断点，也接受 `0x401000` 形式的地址。
2. **程序参数**：很多函数只有解析 argv 后才会执行；不带参数时断点可能显示“未解析”。
   空格分隔，不支持引号。
3. **时长/事件数**：默认 10 秒、最多 1000 次命中；到点或到量会自行收口。运行中会显示
   「停止观察」，点它立即中断并杀掉观察进程组；受控运行同样有「停止」。
4. **看结果**：每次命中给出静态地址（file）、运行时地址（load）、参数寄存器、调用栈；
   差值就是 slide。结果会落库，刷新后在「运行」页签回看。

边界：

- 样本是**真实子进程**，网络访问与文件写入都会发生。需要强制约束时改用受控运行。
- macOS 需要 `DevToolsSecurity -enable`；Linux 需要 `gdb`（官方镜像已内置）。
- **macOS 上观察 Linux ELF**：本机没有 GDB/proc，平台会把样本和 `scripts/gdb_observe.py`
  送进 `nemesis-executor` 容器跑 GDB，再把同形 JSON 取回。需要先启动执行器
  （见 `docker-compose.executor.yml`）；执行器不可用时接口明确返回 `executor_unavailable`，
  不会假装本机观察成功。Mach-O 仍走 LLDB。
- 观察本身不套沙箱：LLDB 的进程归属跟踪依赖 setuid `ps`，沙箱里无法 exec。

## 2. 有界 fuzzing（仅二进制 · 实验性）

路径：`/reverse` → 选中产物 → 右栏「Fuzz」。

**binary**：AFL++ 直接跑 ELF 本体。不需要源码，闭源样本也能用。执行器里有
`afl-qemu-trace` 时自动用 `-Q`（QEMU 覆盖率引导）；没有时退回 `-n`（dumb mode，
无覆盖率反馈，变异是“盲”的，能走到哪里取决于种子和字典）。非 ELF（PE/Mach-O）
会被拒绝，并提示需要对应平台执行器；执行器架构与目标不一致（例如 aarch64 执行器
上跑 x86_64 样本）会直接报错，而不是给出误导性的 clean。装 QEMU 模式：

```bash
./scripts/install_afl_qemu.sh
```

它只在执行器容器里构建一次（约十分钟），装到 `/opt/afl-qemu`；容器重建后需重跑。

> source 模式与「从符号生成 harness」已移除：它们只编译一段独立的 libFuzzer 靶子，
> **不链接也不运行产物本身**，证明的是重写代码而不是样本，容易把 harness 的崩溃
> 误当成样本漏洞。需要函数级回答时用「模拟执行」或「运行观察」。

参数：

- `argv`：命令行，`@@` 是输入文件占位符（默认 `@@`）；勾选 stdin 后不能含 `@@`。
- 种子：每行一个。强依赖种子；没有合法文件头时很难打进解析路径。
- 字典：每行一个 token（`GET `、`../` 等），喂给 AFL++。
- 单次超时、总时长：上限分别 30s / 600s；平台最多每轮归因 5 个崩溃。

结果：

- `ok`：AFL 保存了崩溃；平台用 gdb 复现，按“信号 + 崩溃点”去重后展示，
  并把输入复制到执行器 `/var/crash/fuzz/...`（宿主机 `data/executor/...` 可见）。
- `clean`：到时间没观察到崩溃——不是“没有漏洞”，只说明这组种子/字典没打到。
- 这是崩溃分诊，不是漏洞证明：大量重复崩溃样本会被去重，栈被踩坏时不同位置也会分开列。

API 也可以直接调；`seed_inputs_base64` 用来携带任意字节：

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"binary","seconds":60,"seed_inputs":["RIFF....WEBP"],"args":["@@"]}' \
  http://127.0.0.1:8787/api/reverse/artifacts/<artifact-id>/fuzz
```

## 3. 模拟执行（PE / ELF）

路径：`/reverse` → 选中产物 → 右栏「模拟执行（Unicorn）」。

1. **函数**：导出名、`0x401000` 形式的地址，或 `entry`（入口点）。
2. **参数**：按调用约定依次传入。
   - PE x64：`rcx, rdx, r8, r9`，更多参数走影子空间；
   - PE x86：cdecl 压栈；
   - ELF AArch64：`x0`–`x7`；
   - ELF x86_64：`rdi, rsi, rdx, rcx, r8, r9`。
3. **高级选项**：
   - **加载基址（仅 PE）**：把镜像加载到指定基址并应用 `.reloc`。不给就用首选基址。
   - **导入返回值（JSON）**：覆盖任意导入的返回，例如
     `{"GetTickCount":"0x1234","strlen":"5"}`；键可以是 `dll!Func` 或 `Func`。
4. **看结果**：返回值、停止原因、寄存器、导入调用列表（含每次调用的参数与返回值）。
   `stop_reason=exit_process` 时看 `exit_code`。

内置桩（不覆盖时）：内存分配、`memcpy/memmove/memset/memcmp`、`strlen/strcmp/strcpy`、
`GetModuleHandle`、`LoadLibrary`、`GetTickCount`、`IsDebuggerPresent`、`ExitProcess` 等。
其余导入返回 0。

边界：

- 单函数级，不是整程序：不建 TLS、不跑构造器（`init_array`）、不做 JNIEnv、不支持 SEH/线程。
- PE 默认按首选基址；ELF 使用文件 vaddr，不做基址重定位。
- 导入函数不执行真实实现；结果依赖桩。报告里要写清哪些调用被桩替换。

### API 示例

```bash
# 列产物，拿 id
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/reverse/artifacts

# PE：跑 add(2,3)，并覆盖 GetTickCount
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"function":"0x140001000","args":["2","3"],"stubs":{"GetTickCount":"0x1234"}}' \
  http://127.0.0.1:8787/api/reverse/artifacts/<artifact-id>/emulate

# ELF/.so：跑导出的 msg_len，strlen 返回 5
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"function":"msg_len","stubs":{"strlen":"5"}}' \
  http://127.0.0.1:8787/api/reverse/artifacts/<artifact-id>/emulate
```

## 4. 受控运行（沙箱）

路径：`/reverse` → 选中产物 → 右栏「受控运行（沙箱）」→ 选策略 →「受控运行」。

| 策略 | 网络 | 写入 | 适用 |
|---|---|---|---|
| `read-only`（默认） | 禁止 | 只允许临时目录与本次工作目录 | 只想看行为，不想让样本留痕 |
| `network-off` | 禁止 | 允许 | 需要样本正常写文件，但不能外联 |
| `off` | 允许 | 允许 | 你已确认副作用可接受 |

结果包含退出码、是否超时、stdout/stderr（各自 256 KiB 上限）、是否疑似被沙箱拦截。
运行中可点「停止」中断。

前提：

- macOS：系统自带 `sandbox-exec`。
- Linux：`bubblewrap`（`apt-get install bubblewrap`），且允许用户命名空间。Docker 默认
  seccomp 会拦下 `unshare`，需要 `security_opt: ["seccomp=unconfined"]` 或 privileged 容器。
  没有 bwrap 时接口明确报错，不会降级成“直接运行”。

## 5. 已知 CVE 基准集

`benchmarks/` 用**真实上游发布版本**评估平台链路，而不是只看合成样本。每个 case 记录
源码 URL、构建步骤、漏洞所在函数和一个可选的动态检查；二进制不入库，按需在执行器里
构建。

```bash
export NEMESIS_TOKEN="..."   # 与 Web 登录同一个 JWT
python3 -I benchmarks/run.py --build          # 缺的产物先编，再登记并检查
python3 -I benchmarks/run.py --json           # 机器可读
```

`--root` 必须是平台的 `reverse.root_dir`（开发环境默认 `~/Downloads`）。构建产物落在
`<root>/nemesis-bench/`，按 SHA-256 登记，重复运行不会产生重复产物。

当前 14 个 case 中已实测构建 12 个（bash / sudo ×2 / pkexec / dwebp / openssl ×3 /
nginx / OpenSSH ×3），静态符号 12/12 通过；动态 8 个通过：bash、dwebp、nginx、
openssl 1.0.1f、OpenSSH ×3 的执行器内 GDB 命中，以及 sudo 1.9.5p1 的
**SIGABRT 真崩溃**。剩下两个 glibc case 的 recipe 保留：2.17/2.26 在当前
aarch64 工具链上构建失败，运行时会输出编译器尾部而不是记为通过。
详见 `benchmarks/README.md`。

## 6. 外部执行器：Windows 与 Android

这两类目标无法只靠 macOS 本机完成，能力卡会明确显示“未就绪”，不会在按钮点下去之后
才报一个含糊的错误。

**Android（ADB + Frida）**：REA 已提供 `list_frida_devices` /
`start_frida_session` / `load_frida_script` 等工具，前提是宿主机有 `adb`、有已授权设备、
设备上运行匹配版本的 `frida-server`。能力卡会探测 Android SDK 的常见安装路径以及
`~/Library/Python/*/bin/frida`，并用 `frida-ps -U` 做一次只读握手——只有握手成功才算
可用。没有设备时可以先起模拟器：

```bash
./scripts/setup_android_emulator.sh
```

脚本会安装 `platform-tools`/`emulator`/arm64 系统镜像、创建 AVD、启动无窗口模拟器，
并推送与主机同版本的 `frida-server`。它面向 macOS arm64；真机走 USB 授权即可。
设备就绪前，静态 JADX / `.so` 模拟仍可用，但结论必须标注“未经设备验证”。

JADX 静态侧是独立配置：`REA_JADX_MCP_JAR` 指向 `jadx-headless-mcp 0.7.1` 的
all-in-one JAR。本机已放在 `~/tools/jadx-headless-mcp-0.7.1-all.jar` 并写进
`mcp_servers.rea.env`；能力卡显示 `JADX（Android）` 可用后，`inspect_android_package`
会返回类/资源清单与 manifest 声明（不执行 APK）。该 JAR 是 caller-supplied，
REA 不负责下载；换机器时把路径配到同一环境变量即可。

平台里注册 `.apk` 产物会自动选中 `inspect-android-package`（不再把 zip 丢给 objdump），
所以工作台里可以直接对话式分析。一个最小闭环：

1. 静态：`search_android_classes` 找类 → `inspect_android_class` 看方法 →
   `inspect_android_method --overload-index N` 反编译。
2. 动态：`instrument_with_frida spawn <包名>` + `load_frida_script` 注入 Java hook；
   Frida 17 的 Java bridge 不在核心里，脚本需用 `frida-compile` 打包
   `frida-java-bridge`，否则会报 `Java is not defined`。
3. 证据：每次调用返回 `evidence_id`，把静态类/方法与运行时命中写进同一份报告。

**Windows（外部 CDB/wrapper）**：平台提供外部观察协议，操作者用
`NEMESIS_WIN_OBSERVE_CMD` 指向一个本机可执行 wrapper。平台把请求 JSON 写入临时文件并
调用 wrapper，wrapper 负责把样本送到 Windows 主机、用 CDB/WinDbg 跑一次观察，并按
`server/reversewin.go` 注释里的同形 JSON 返回（`process` / `breakpoints` / `events`）。
请求包含 `artifact_path`、`artifact_sha256`、`arguments`、`environment`、
`breakpoints`、`duration_ms`、`max_events`。没有 wrapper 时，PE 的运行观察返回
`windows_debugger_unconfigured`，并提示如何配置；不要把它当成“已验证”。

本机现成的 Windows 11 ARM64 VM 在 **`tools/winvm/`**（gitignored，含 `win11.qcow2`、
启动脚本与 CDB wrapper）。启动：

```bash
tools/winvm/run-win11-boot2.sh       # headless QEMU，SSH 转发 127.0.0.1:2224
export NEMESIS_WIN_OBSERVE_CMD="$PWD/tools/winvm/win-observe-wrapper.sh"
export NEMESIS_WIN_HOST=re-win
tools/winvm/verify-win-observe.sh    # notepad.exe → ntdll!RtlUserThreadStart
```

`scripts/windows/cdb_observe.ps1` 是 Windows 侧适配器，已在 Windows 11 ARM64（QEMU VM，
CDB 10.0.26100.1）上验证：它同时解析 x64（`rax=`、`# Child-SP`）和 ARM64
（`x0=`、`RetAddr : Args to Child`）的 CDB 输出，返回断点命中地址、符号、寄存器与调用栈。
在有 Windows 主机的机器上：

```bash
export NEMESIS_WIN_HOST=user@windows-host   # 或 ~/.ssh/config 里的别名
scripts/windows/verify.sh                   # notepad.exe → ntdll!RtlUserThreadStart
```

`verify.sh` 会把样本 `scp` 到 Windows、通过 wrapper 跑一遍并打印观察 JSON。先把
`scripts/windows/cdb_observe.ps1` 放到 Windows 的 `C:\nemesis\`（或用 `NEMESIS_WIN_PS1`
指向实际路径），主机还需要 Win32-OpenSSH 与 CDB。服务端侧的全链路可以再跑一次
opt-in 测试：

```bash
NEMESIS_WIN_OBSERVE_CMD="$PWD/scripts/windows/remote_observe.sh" \
NEMESIS_WIN_HOST=user@windows-host \
NEMESIS_WIN_LIVE_PE=/path/to/notepad.exe \
go test ./server -run TestWindowsObserveLive -v -count=1
```

它走 `runWindowsObservation` → wrapper → `cdb_observe.ps1` → CDB，并断言能力卡显示
Windows 可用、事件里有符号与寄存器。没有 Windows 机器时，CI 的 `windows-debugger`
作业会在 `windows-latest` 上找到/安装 CDB，先直接用脚本观察 `notepad.exe`，再跑
`TestWindowsObserveCDB` 走完整的 Go 路径——这验证的是平台适配器与 CDB 协议，
不是你的目标样本；完整 NEMESIS Windows 部署仍需自测。

本地用 QEMU/UTM 起 Windows 11 ARM64 时有两个坑（都已在上面的验证中处理）：virtio-net
需要 NetKVM 驱动，DISM 离线注入后若设备仍是「未安装」，用
`pnputil /add-driver C:\Windows\INF\oem*.inf /install` 重新绑定；管理员密钥要写到
`C:\ProgramData\ssh\administrators_authorized_keys`（`Match Group administrators` 分支），
而不是用户目录下的 `.ssh/authorized_keys`。

## 7. 对话转任务与报告

- 逆向对话顶栏「转为任务」：保留会话、新建挂同一产物的任务，后续走 planner/worker 与
  reporter 自动报告。对话历史不会自动导入任务，但产物和已有发现都还在。
- 对话里登记的漏洞没有 reporter：`report_finding` 没带 `report` 时，平台会按摘要、证据、
  产物身份自动整理一份 Markdown；详情页「生成报告 / 重新生成」可同步重做。
- `list_findings` 在对话里按当前产物列出已登记漏洞；传 `artifact_id` 可看其它产物。

## 8. 按产物看漏洞

- 对话里登记的漏洞会自动绑定当前产物；`report_finding` 也接受显式 `artifact_ids`。
- 漏洞详情「涉及产物」可跳回工作台。
- 工作台顶栏「相关发现 N」直接进入 `发现 → ?artifact=<id>`。
- 发现列表按产物筛选时，左下角会出现可清除的「产物 #id」标记。

## 9. 常见问题

**观察结果显示 0 次命中**
断点未解析或进程没跑到。检查函数名、程序参数、二进制是否 PIE；Linux 用 `0x` 地址时确认是文件 vaddr。

**模拟执行返回 `unavailable`**
按返回里的 `remediation` 安装依赖；`emulator_missing` 只影响模拟执行，不影响静态分析。

**模拟执行 `unmapped_fetch` / `instruction_limit`**
函数调用了没有映射的地址（未解析的导入、动态加载、JNIEnv）或跑得太久。加大指令上限通常没用，
改用静态反编译或 `stubs` 覆盖关键导入。

**受控运行报 bwrap/沙箱不可用**
按上文安装 bwrap 并放开用户命名空间。`off` 策略不依赖任何沙箱，仍可用。

**发现列表看不到产物筛选**
确认漏洞详情里已有「涉及产物」；没有绑定时可重新上报或人工补录。