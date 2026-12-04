<div align="center">

# NEMESIS

**逆向工程驱动的漏洞挖掘平台**（Go 后端 + Next.js 前端）

内置 [REA](https://github.com/morluto/rea) 逆向工程能力：同一个 agent 既能自主渗透，
也能对着**交付产物**（二进制 / 安装包 / 固件 / 脚本 / Electron 应用）做静态与运行期
逆向，把攻击面与可利用性写成**可复现的发现**。

</div>

---

## 界面

界面截图待补：品牌与主题在本仓库已整体调整（名称、标志、默认配色都换过），而原先那批截图来自
上游 ARTEX，界面与当前版本已不一致——留着会误导，所以先移除。

---

## 审批记录详情

全局「审批记录」、任务内「拦截审批」及对话中的审批卡片均支持展开查看详情。展示结构参考
[AegisHook 的审批详情组件](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue)，沿用本仓库的组件和主题。


## 资产同步（ScopeSentry）

支持从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 直接同步资产数据，免去重复收集：

- 在「**资产同步**」页填 ScopeSentry 的地址与 API Key，接入数据源；
- 按**项目**或**任务**维度选择要同步的目标与资产类型（域名 / 子域 / IP / 端口 / 站点 / 端点…）；
- 一键导入并按公司资产范围归并，直接进入 NEMESIS 的资产图供 agent 探索使用。

---

## 内置逆向工程（REA）

NEMESIS 内置 [REA](https://github.com/morluto/rea) 的逆向工程能力，把「对着交付产物挖漏洞」
做成了平台的一等能力，而不是外挂一个 CLI：

- **源码内置、离线可用**：REA v7.0.0 的源码收录于 [`rea/`](rea/)，平台以 stdio MCP 直接拉起
  （`node rea/scripts/rea.mjs mcp`），全程不联网、不装 npm 包；实测暴露 **274 个**逆向分析工具。
- **按需取说明，不污染工具表**：274 个工具连同说明合计约 0.39 MB ≈ 11 万 token，常驻每个
  agent 的上下文并不划算。
  平台只把 8 个最常用工具（`open_binary` / `search_procedures` / `xrefs` / `read_bytes` …）
  直接放进工具表，其余走按需路径：用 `SearchExtraTools` 查工具说明（中位数约 3k token），
  再用 `ExecuteExtraTool` 调用——**用到哪个才取哪个**。
  [`skills/reverse-engineer-anything`](skills/reverse-engineer-anything) 是这套工具的**使用说明**，
  不门控任何工具（不声明 `mcps:`）：工具由 agent 的 MCP 可见性直接授予，随时可调。
- **专用 agent**：内置的「**逆向漏洞挖掘**」（key `reverse`）面向二进制 / 安装包 / 固件 / 脚本 /
  Electron 应用，自己做规划、执行与对抗式验证，并把确认的漏洞与资产回写进知识图谱。
- **分析引擎全部可选**：核心静态分析只依赖 Node 即可运行。反编译与调试引擎（Ghidra / IDA /
  Hopper / JADX / JEB / Frida / **GDB / Rizin / Cutter**）、解析与提取工具（Binwalk / Unblob /
  **objdump** / apktool / WABT / sqlite）、抓包与信号（tshark / sigrok）、以及 adb / pwntools 等
  按需接入；未提供时对应工具如实报告不可用并给出补救建议（`/reverse` 工作台与 MCP 页的「环境自检」
  都能看到同一份结论）。

> 运行时依赖 **Node ≥ 22.23.4 或 ≥ 24.22.1**（REA 要求 `^22.23.4 || ^24.22.1 || >=26.12.1`）。Docker 镜像已内置；裸机安装
> 由 `install.sh` 负责编译，缺失 Node 会给出提示。

### 让分析引擎可用

REA 不内置反编译器，也**不会替你安装引擎**——它只负责"指挥"：把活派给宿主上已有的引擎，引擎不在就如实报
不可用。所以接引擎是**配路径**，不是装 REA 的一部分。

**在哪配**：「系统 → MCP」→ 点 `rea` → 编辑 → **环境变量**（JSON），例如：

```json
{ "GHIDRA_INSTALL_DIR": "/opt/ghidra_12.2_PUBLIC", "REA_GDB_COMMAND": "/usr/local/bin/gdb" }
```

> **Ghidra 版本要求**：REA v7.0.0 要求 **Ghidra 12.x 且 ≥ 12.2**（JDK 需落在所用 Ghidra 版本
> 自己声明的范围内）。仍指向 12.1 或更早目录时，Ghidra 会显示为未配置，依赖反编译的操作返回
> `provider_unavailable`。只做静态检查（加固、布局、字符串、脚本与应用分析）不需要 Ghidra。

这些变量会注入 REA 子进程的环境（`NewStdioClient` 把该行的 env 叠加到父进程环境上），**下一次调用起
新进程即生效**，不必重启、不必重装、不必重建镜像。

| 能力 | 变量 | 备注 |
|---|---|---|
| Ghidra 反编译 | `GHIDRA_INSTALL_DIR` | 指向解压后的 Ghidra 目录（headless），需 **≥ 12.2** |
| IDA | `REA_IDA_MCP_CONFIG` | 指向既有 IDA MCP 的注册 JSON |
| Hopper | `HOPPER_LAUNCHER_PATH` | **需要 Hopper GUI 在运行** |
| JADX | `REA_JADX_MCP_JAR` | |
| JEB | `REA_JEB_MCP_URL` | **需要 JEB 客户端在运行** |
| GDB 调试会话 | `REA_GDB_COMMAND` | v42 新增的调试器族 |
| Rizin / Cutter | `REA_CUTTER_BRIDGE_DIR` | v42 新增 |
| objdump 分节/符号 | `REA_OBJDUMP_COMMAND` | 不配则用 `$PATH` 里的 objdump |
| Binwalk / Unblob | `REA_BINWALK_COMMAND` / `REA_UNBLOB_COMMAND` | 固件提取 |
| apktool | `REA_APKTOOL_COMMAND` | |
| .NET 反编译 | `REA_ILSPY_CMD_PATH` | 注意是 `_CMD_PATH` |
| WABT（WASM） | `REA_WABT_BIN_DIRECTORY` | |
| adb（设备） | `REA_ADB_PATH` | |
| tshark / sigrok | `REA_TSHARK_COMMAND` / `REA_SIGROK_COMMAND` | 抓包 / 信号 |

PE/ELF 模拟执行与受控运行是**平台自身**的能力（Unicorn / sandbox-exec / bubblewrap），
不通过 REA 环境变量配置，见「逆向工作台」与 [USAGE-DYNAMIC.md](USAGE-DYNAMIC.md)。

**怎么确认配对了**：改完点该卡片的「**环境自检**」——它直接跑 REA 的 `doctor`，逐项给出"缺哪个引擎 /
怎么补"；工具调不通时返回的也是同一份结构化结论（不是一句"失败"）。`/reverse` 工作台的探测结果同源。

> 刻意**不**把这些引擎预装进镜像：镜像已经带 Node + Playwright + chromium，再塞 Ghidra/JDK/IDA 体积会失控，
> 且多数用户的授权与许可不覆盖这些商用工具。按需在宿主上接，用完即走。

### 执行器拓扑（本地 / 远程）

动态逆向（Frida 附加、进程/浏览器抓取、adb 读写）的硬约束是**执行环境必须与目标同构**。
NEMESIS 不试图把 Windows / macOS / Android 塞进同一个容器，而是把"在哪执行"做成可插拔的**执行器**。

**① 容器内执行器 `rea`（开箱即用）**：静态分析全部可用；同架构 Linux 目标的动态分析另需
`SYS_PTRACE`（`docker-compose.yml` 已加 `cap_add: [SYS_PTRACE]`）。样本放宿主机 `./samples`，
容器内以只读方式访问 `/samples`。

执行器镜像基于 **Debian 13（trixie）**，随镜像装好 gdb 16 / clang 19 / AFL++ 4.21c / openssh，
构建期用 Node 22 装好内置 REA 的依赖并编译（见 `docker/executor/Dockerfile`）。注意
**rizin 只提供 x86_64 静态包，官方没有 Linux arm64 资产**——在 arm64 执行器上，
`start_rizin_debug_session` 一类的 rizin 工具会如实报不可用（GDB 调试不受影响），需要时
得从源码构建。

**② 远程执行器（针对异构目标，零代码）**：REA 的 MCP 是 stdio，而平台的 stdio 通道就是
`exec.Command`，所以 **`command` 可以直接是 `ssh`**。在「系统 → MCP」新增一个 `stdio` 行即可：

| 字段 | 值（示例：Windows 分析机） |
|---|---|
| name | `rea_win` |
| transport | `stdio` |
| command | `ssh` |
| args | `["-T","-o","BatchMode=yes","-o","LogLevel=ERROR","re-win","node","/opt/rea/scripts/rea.mjs","mcp"]` |

于是它的工具以 `mcp__rea_win__*` 出现，与本容器的 `mcp__rea__*` 并列。同理可再挂
`rea_android`（那台机器上要有模拟器 + adb + Frida）。**注意**：

- SSH 必须免交互：`BatchMode=yes` + 预置密钥；远端**不能往 stdout 打横幅/MOTD**（会污染
  JSON-RPC 帧），`-T` 与 `LogLevel=ERROR` 就是为此。
- 远端也要有自己的 REA 与引擎（`rea doctor` 可查），版本不必与主容器一致——**别假定工具集相同**。
- 不需要改技能或 `mcps:`：工具通过 MCP 可见性直接授予，新执行器的工具会以
  `mcp__rea_win__*` 出现；如果给 agent 配了工具白名单，记得把这个前缀加进去。
- **同一次分析不要跨执行器混用**：会话、句柄、证据 ID 各自独立，不通用。

**③ 平台原生动态能力的执行后端（fuzz / GDB 观察 / 能力探测）**：这三类能力不走 REA MCP，
由平台直接执行，位置由 `NEMESIS_EXECUTOR_MODE` 决定（也可写在 `config.json` 的 `executor` 段）：

| 模式 | 行为 | 适用 |
|---|---|---|
| `auto`（默认） | 探到本地 `nemesis-executor` 容器就用 docker，否则在本机执行 | 大多数场景 |
| `docker` | 本地 `docker exec <container>`；容器名由 `NEMESIS_EXECUTOR_CONTAINER` 指定（默认 `nemesis-executor`） | macOS/Windows 宿主 + 执行器容器 |
| `ssh` | `ssh <host> sh -c ...`，样本用 `scp` 投送；`NEMESIS_EXECUTOR_SSH=user@host`，远端临时目录 `NEMESIS_EXECUTOR_SSH_DIR`（默认 `/tmp`） | 平台在容器里、执行器在另一台机器 |
| `local` | 直接在平台进程所在机器执行 | 平台本身就在 Linux 执行器镜像里 |

> 纯 `docker-compose.yml` 部署（平台容器内没有 docker CLI/socket）请用 `ssh` 指向执行器，
> 或改用 `local` 并确保平台镜像内有 `gdb`/AFL++。每次 fuzz 会话使用独立的
> `/tmp/nemesis-fuzz-<run>` 目录，结束后自动清理。

**④ 仿真不在 REA 职责内**：QEMU / 固件自启动这类全系统仿真请在执行器宿主机上自行完成，
再**把提取出的二进制交给 REA 分析**。固件走"静态提取 + 静态分析"这条线。

> 安全闸门：REA 的 ~274 个工具没有 `tools` 表行，因此**绕过按 agent 的启停**，只受「系统 → 命令拦截」
> 的规则约束。平台已默认播种四条 `ask` 规则，覆盖**附加/执行目标进程、运行时抓取、读取真实设备、
> 落盘写入**；只读的 `inspect_*` / `list_*` / `trace_*` **不设闸**，避免把逆向变成"255 次点头"。

---

## 逆向工作台（`/reverse`）

把"对着一个交付产物问问题"做成主流程：选一个产物 → 用自然语言说你想知道什么 →
智能体自己挑 REA 工具去查 → 右侧面板实时显示它查到了什么。三栏布局，**栏宽可拖动**
（宽度按产物分别记住），窄屏自动退回上下堆叠。

**左栏 · 产物**
登记（跑一遍指纹与结构分析）、概览（身份 / 二进制 / 代码签名 / 探测失败原因）、版本对比
（两个产物的分节表 diff——"同一软件两个版本之间哪变了"是逆向挖洞最常见的入口）。

**中栏 · 对话**
一个产物可以有多条会话（不同智能体各一条），按 tab 排列。空态给出**按产物格式**的一键任务
（Mach-O / PE / ELF / APK 该问的东西不一样），点一下直接开工，不需要先想清楚该问什么。

**右栏 · 实时面板**，五个页签：

| 页签 | 内容 |
|---|---|
| **运行** | 「运行观察」落库后的**运行时会话**（进程 / 参数 / 地址映射）与每次命中的参数寄存器、调用栈；静态地址与运行时地址并排给出，差值即 slide。也可以自己跑：观察点按用途分组（文件 / 动态加载 / 内存 / 进程 / 外联 / 反调试 / 环境），点选即可，不必先知道函数名 |
| **结构** | 段表（加载视图）、节表（objdump）、符号、反汇编 |
| **内存** | 按地址读原始字节，标准 hex dump（偏移 / 十六进制 / ASCII） |
| **调试** | 仿 x64dbg 的同屏视图：反汇编 + 寄存器 + 转储，点反汇编的地址即跳转转储 |
| **Fuzz** | 有界 fuzzing（实验性）：AFL++ 直接跑 ELF 本体（闭源可用；有 QEMU 时覆盖率引导，否则无覆盖率）；崩溃自动复现、去重并留取证副本。**是崩溃分诊，不是漏洞证明** |

**本机能力一眼可见**：左栏「本机能力」列出运行观察、模拟执行、受控运行、有界 fuzzing、
Android 设备（ADB + Frida）、Windows 外部 CDB 以及 Ghidra/IDA/JADX 的实际可用性；
不可用项直接给出补救命令，不用等某个按钮报错才发现缺依赖。

**逆向对话可以升级为任务**：工作台顶栏的「转为任务」会保留当前会话作为分析记录，另建一个
挂同一产物的任务，从而获得 planner/worker、探索图和 reporter 自动报告；适合从"边聊边看"
转入"系统化多路线挖掘"。

**发现可以直接按产物看**：对话或任务里报出的漏洞会自动绑到当前产物（`report_finding` 也接受显式的
`artifact_ids`）；漏洞详情的「涉及产物」可直接跳回逆向工作台，工作台的「相关发现」反过来只列该产物的
漏洞，发现列表也支持 `?artifact=<id>` 筛选。

**Linux 也有真机动态**：在 Linux 主机上运行时，ELF 的「运行观察」走平台内置的 GDB
（`scripts/gdb_observe.py`）；**在 macOS 上分析 Linux ELF 时，平台会把样本和观察脚本送进
`nemesis-executor` 容器跑 GDB**，再把同形 JSON 取回。事件结构与 macOS 的 LLDB 完全同形——
静态/运行时地址、slide、参数寄存器（SysV：rdi/rsi/rdx/rcx/r8/r9 或 ARM64 的 x0–x7）、
调用栈都照常落库。需要主机装有 `gdb` 或执行器在运行；不可用时面板会返回明确的
`debugger_missing` / `executor_unavailable` 并给出补救命令，而不是空白。

**PE 与 ELF 也有动态答案**：面板提供**模拟执行（Unicorn）**——PE 按微软调用约定、ELF（包括
Android `.so`，AArch64/x86_64）按平台调用约定跑一个导出函数或指定地址，返回寄存器与返回值。
常用导入有内置桩（分配、内存/字符串函数、`GetTickCount`、`ExitProcess` 等），也可以用
`stubs` 覆盖任意导入的返回值；PE 还支持指定加载基址并应用 `.reloc`。它不是真机执行（不建 TLS、
不跑构造器、不做 JNIEnv），但足以回答"这个校验函数返回什么 / 这段解析代码怎么处理输入"。
详细边界见 [mobile-native](skills/reverse-engineer-anything/references/mobile-native.md)。

**Fuzzing 回答「到底能不能打崩」（实验性）**：AFL++ 直接跑 ELF 本体，不需要源码；
执行器装了 QEMU 模式时自动走 `-Q`（覆盖率引导；QEMU 模式由 `scripts/install_afl_qemu.sh`
按 AFL++ 4.21c 源码构建），否则退回 `-n`（无覆盖率，种子与字典决定能走到哪）。只在
Linux 执行器里跑，有硬上限（时长/内存），崩溃输入会用 gdb 复现并按“信号 + 崩溃点”
去重，取证副本留在 `data/executor/`。执行器架构必须与目标一致（aarch64 执行器跑不了
x86_64 ELF），不一致会直接报错。**这是崩溃分诊，不是漏洞证明**；需要函数级回答时用
「模拟执行」或「运行观察」。

> source 模式与「从符号生成 harness」已移除：它们只编译一段独立的 libFuzzer 靶子，
> 不链接也不运行产物本身，证明的是重写代码而非样本，容易把 harness 的崩溃误报成样本漏洞。

**有已知 CVE 基准集**：`benchmarks/` 用真实上游发布版本（bash 4.3、sudo 1.9.5p1/1.8.30、
pkexec 0.105、libwebp 1.3.1、OpenSSL 1.1.1k/1.1.1m、nginx 1.20.0、OpenSSH ×3 等
14 个 case）评估“构建 → 静态符号 → 执行器内动态命中”这条链路。二进制不入库，按
manifest 现编；当前 12/14 已实测构建、12/12 静态通过，8 个动态通过（bash、dwebp、
nginx、OpenSSL 1.0.1f、OpenSSH ×3 命中 + sudo 真崩溃）。用法见 `benchmarks/README.md`。

**跨任务经验库**：任务进入 done/failed/timeout 后，平台会把状态为 confirmed/fixed/resolved
的漏洞提炼成结构化经验（目标格式、漏洞类型、观察/验证手法、证据片段），按 fingerprint
去重；同类模式再次出现时强化而不是重复堆积。规划者和执行者在新任务开始时按格式与关键词
召回 top-5，作为**假设**注入（明确要求用当前证据复验，不能直接当 finding）。人工可在
`系统 → 经验库` 里确认/误报/标记使用，置信度随之升降；pending 的猜测不会进库。
这不是自动改 prompt 或技能：经验只作用于上下文检索，技能文档仍由人工维护。

**受控自我进化**：同一模式在至少 2 个任务中被确认（或失败路径被 2 个以上任务重复撞到）
后，平台自动生成改进提案；通过内容安全扫描（禁止绕过证据/护栏等指令）就**自动应用**为
planner/worker 的运行时提示覆盖，不需要逐条人工审批。来源经验被标成误报时，相关提示自动
回滚；`系统 → 自我进化` 可查看、手动回滚或关闭自动模式。仍然不自动改代码/skill 文件。
完整的提炼规则、安全闸门、API 与排查方式见 [USAGE-LEARNING.md](USAGE-LEARNING.md)。

**Windows 与 Android 走外部执行器**：PE 的「运行观察」需要操作者提供
`NEMESIS_WIN_OBSERVE_CMD` wrapper（协议与 PowerShell/CDB 骨架在 `scripts/windows/`），
没配置时明确报 `windows_debugger_unconfigured`；Android 运行时走 REA 的 Frida 工具族，
能力卡会在 `adb` / 设备 / `frida-server` 不满足时直接说明，而不是把静态结论冒充成运行时证据。

**静态符号 → 运行观察**：在函数详情里点「运行观察」，就把该函数送进观察表单；命中结果
（静态地址、运行时地址、参数寄存器、调用栈）落库后可在「运行」页签回看，刷新不丢。
地址换算由平台完成（REA 同时给出 `file_address` 与 `load_address`），不需要自己解 PIE。

**Windows 运行时无法在本机的 macOS/Linux Docker 里跑**（macOS 上的 Docker 只能跑 Linux
容器，仓库也没有内置 Windows VM）：把 `NEMESIS_WIN_OBSERVE_CMD` 指向一台真实/远程 Windows
主机（OpenSSH + CDB，见 `scripts/windows/remote_observe.sh`），或用 CI 的
`windows-debugger` 作业做自检；Windows 的 `nemesis.exe` 本身仍由 CI 交叉编译发布。

本仓库已在本地 QEMU/UTM 的 Windows 11 ARM64 上验证过这条链路（Win32-OpenSSH + CDB
arm64）：启动后端时带上 wrapper 与主机参数即可，

```bash
NEMESIS_WIN_OBSERVE_CMD="$PWD/scripts/windows/remote_observe.sh" \
NEMESIS_WIN_HOST=re-win ./dev.sh
```

`re-win` 是 `~/.ssh/config` 里的别名，指向本机 `127.0.0.1:2224` 的 VM。验证脚本是
`scripts/windows/verify.sh`（拉取 `notepad.exe` → 断在 `ntdll!RtlUserThreadStart`）；
有 wrapper 的机器也可以直接跑

```bash
NEMESIS_WIN_OBSERVE_CMD="$PWD/scripts/windows/remote_observe.sh" \
NEMESIS_WIN_HOST=re-win \
NEMESIS_WIN_LIVE_PE=/path/to/notepad.exe \
go test ./server -run TestWindowsObserveLive -v -count=1
```

该测试走服务端的 `runWindowsObservation` → wrapper → `cdb_observe.ps1` → CDB，
并断言能力卡显示可用、事件里有真实符号与寄存器。VM 自身要注意：virtio-net 需要
NetKVM 驱动（`pnputil /add-driver C:\Windows\INF\oem*.inf /install` 重新绑定），
管理员的公钥要放进 `C:\ProgramData\ssh\administrators_authorized_keys`。

关于**运行观察**的边界，界面上也写明了：

- 它会把样本**作为子进程真正启动**（LLDB），样本自身的网络访问与文件写入都会真实发生——
  只对你能接受其副作用的样本使用。
- 同一张卡里还提供**受控运行（沙箱）**：不挂调试器，按 `read-only`（默认，断网 + 只读，写只放行
  临时目录）/ `network-off` / `off` 三种策略真实跑一次，输出与退出码照常回传。macOS 由
  `sandbox-exec` 强制，Linux 由 `bubblewrap` 强制（需要用户命名空间）；LLDB/GDB 观察本身不套同一
  沙箱，因此断网/只读请用受控运行，两者面向不同问题，并排提供。
- macOS 需要开发者工具权限，否则 LLDB 无法附加（`DevToolsSecurity -enable`，或用
  `DevToolsSecurity -status` 查看当前状态）。缺权限时面板会如实报出原因，而不是显示成空白。

完整的操作步骤、API 示例与故障排查见
[USAGE-DYNAMIC.md](USAGE-DYNAMIC.md)。

关于**内存**页签：读的是**分析引擎里已初始化的内存镜像**（含 loader 重定位后的值），
**不是**进程跑起来之后的栈与堆——后者要 Linux 的 `/proc` 回读，macOS 上拿不到。断点处的
寄存器与调用栈在「运行」页签，那个不需要分析引擎。

### 发现怎么进「发现」列表

逆向结论同样是漏洞发现，走与渗透任务相同的回写路径：

- **智能体自动上报**：`report_finding` 在对话（无探索图）场景下**直接写独立 findings 表**，
  不再要求任务上下文——否则智能体报出来的漏洞会全部丢失。没交 Markdown 报告时，平台会按
  摘要/证据/产物自动整理一份；详情页「生成报告」也可随时重做。
- **人工补录**：右栏产物详情旁有「存为发现」，把人工确认的结论写成一条发现，产物信息
  （名称 / id / SHA-256）自动附在证据开头。

> 产物关联落在 `findings.artifact_ids`（JSONB + GIN 索引），不是只写在证据文本里：
> 漏洞详情会显示「涉及产物」，发现列表支持 `?artifact=<id>` 筛选，工作台的「相关发现」
> 也直接走这份关联。原来的历史漏洞可以在详情页重新绑定或人工补录。
>
> **任务侧也能用产物**：新建任务时可以勾选已登记的交付产物（写入 `task_artifacts`），
> 任务里的 planner / worker 用 `list_artifacts` 拿到真实路径后直接用 REA 打开，
> 不必再把路径手写进目标描述。
>
> **详细报告**：任务里由 reporter 智能体按触发器自动写；对话里登记的漏洞由
> `report_finding` 随报告一并提交。历史漏洞可在发现详情页点「重新生成」补写。

**CVSS 评估**：发现详情页可填写 CVSS 3.x 分值与向量（0–10，向量形如 `CVSS:3.1/AV:N/...`），
与严重等级并存、独立存储；列表接口不返回该字段，详情接口返回。

---

## 安装

> 完整的部署、配置、安全边界与常见问题见 **[DEPLOY.md](DEPLOY.md)**。

> 依赖数据库 **PostgreSQL**；探索需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配）。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/yujiangjunqizhu/NEMESIS.git
cd NEMESIS
./install.sh
```

脚本会：检测 / 自动安装 Docker → 让你选 **① 全部 Docker** 或 **② 本地编译运行**：

- **① 全部 Docker**：填一个 Postgres 密码（可回车随机）→ 自动写 `.env` → `docker compose up -d`。
- **② 本地运行**：选数据库（连已有 / 用 Docker 起一个）→ 生成 `config.json` → `go` 编译内嵌单二进制 → 启动。

装好后打开 **http://localhost:8787**（首次进入 `/setup` 设置管理员密码）。

### 方式二：Docker Compose（手动）

```bash
git clone https://github.com/yujiangjunqizhu/NEMESIS.git
cd NEMESIS
cp .env.example .env          # 填 POSTGRES_PASSWORD、可选 ANTHROPIC_API_KEY
docker compose up -d          # 拉取 ghcr.io/yujiangjunqizhu/nemesis 镜像 + postgres
# → http://localhost:8787
```

> 镜像发布在 **GitHub Container Registry**（`ghcr.io/<仓库所有者>/nemesis`），由打 `v*` 标签时的
> CI 推送——用内置的 `GITHUB_TOKEN`，**不需要配置任何 secret**。想让别人免登录拉取，把这个包的
> 可见性改成 public（GitHub → 你的 profile → Packages → nemesis → Package settings；仓库本身可以
> 继续私有）；私有包则需先 `docker login ghcr.io`（PAT 勾 `read:packages`）。
> 拉不到镜像时也可以本地构建：`docker compose build nemesis` 后 `docker compose up -d`
> （构建期会装 Node 22 并编译内置的 `rea/`，比拉镜像慢几分钟）。

镜像已含常用工具（ripgrep/curl/vim/npm/nmap…），且**内置的逆向能力已编译好**（无需再跑
`npm ci`）；`./skills`、`./data` 与样本目录 `./samples` 以绑定挂载持久化。

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。
旧版 SSE 服务通常使用 `GET /sse` 建立事件流，再通过服务返回的
`/message?sessionId=...` 接收 JSON-RPC 请求；配置时将 URL 填为 `/sse`，请求头按
`Authorization=Bearer <token>` 填写。

### 方式三：下载预编译二进制（Releases）

到 [Releases](https://github.com/yujiangjunqizhu/NEMESIS/releases) 下载对应平台的 zip，解压后得到 `nemesis` + `start.sh`（Windows 为 `start.bat`）+ `skills/` + `scripts/`（GDB/PE/ELF 辅助脚本）+ `rea/`（源码）+ `config.example.json`：

```bash
cd rea && npm ci && npm run compile && cd ..   # 一次性：编译内置的逆向能力（需 Node ≥ 22.23.4 或 ≥ 24.22.1）
cp config.example.json config.json             # 填好 database 连接
./start.sh                                     # → http://localhost:8787
```

> ⚠️ **那条 `npm ci && npm run compile` 不能省**。发布包里只带 `rea/` 的**源码**（`dist/` 与
> `node_modules/` 是构建产物、且含平台相关二进制，不能跨平台打包），不编译的话平台本身能跑，
> 但内置的 `rea` MCP 起不来、**逆向工具列表会是空的**。走 Docker 镜像则不需要这一步（镜像里已编译）。

> 请用 `start.sh` / `start.bat` 启动，而不是直接跑 `./nemesis`。它是个守护脚本：程序退出后按退出码决定是否重新拉起，**页面上的[一键更新](#方式一页面一键更新推荐)靠它完成换装**。直接运行 `./nemesis` 时更新完就不会被拉起了。
> 后台常驻：`nohup ./start.sh >nemesis.log 2>&1 &`。

### 方式四：从源码编译单二进制

```bash
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -o nemesis ./cmd/nemesis
./start.sh
```

### 方式五：构建跨平台 Release 压缩包

`build.sh` 会先构建并嵌入前端，再使用 Go linker 去除调试信息，并将发布文件压缩为 zip。Release 模式默认生成 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 zip 包：

```bash
./build.sh --release
# 产物：dist/nemesis-<版本>-*.zip
```

UPX 自解压二进制可能与部分 Linux 内核、虚拟化环境或安全策略不兼容，因此默认不启用。可用 `NEMESIS_TARGETS` 自定义目标；确认目标运行环境兼容时，可显式传入 `--upx` 进一步缩小二进制：

```bash
NEMESIS_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## 更新升级

> 升级只换程序、不动数据：Postgres 数据卷 `pgdata`、`./data`（jwt.key / SQLite 等）、`./skills` 都会保留。**数据库迁移无需手动执行**——`nemesis` 每次启动会幂等重跑 `schema.sql`（含 `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`），即“重启即迁移”。升级前仍建议先备份 `./data` 与数据库。

### 方式一：页面一键更新（推荐）

在 **系统配置** 页（侧边栏「系统配置」→ `/system/settings`）的**版本与更新**卡片里，可以直接检查并安装新版本，无需登录服务器。

点「更新」后：下载当前平台的发布包 → 比对 Release 的 `SHA256SUMS` → 用 `-h` 冒烟测试新二进制 → 暂存为 `nemesis.new` → 程序退出，由 `start.sh` / `start.bat` 重新拉起并完成换装。页面会自动等到新版本上线后刷新。

- **失败不会留下坏程序**：校验或冒烟不通过就丢弃暂存件、继续跑当前版本；换装后的新版若连续 3 次启动失败，会自动回滚到 `nemesis.old`（失败的那个留作 `nemesis.failed` 供排查）。
- **随时可回退**：上一版本保留为 `nemesis.old`，卡片上有「回滚到上一版本」。注意数据库结构不会回退。
- **更新会中断正在运行的任务**——更新即重启，请在空闲时进行。
- **开发构建不给更新**：版本号是 `dev` 或 `git describe` 带后缀时禁用，避免正式版覆盖掉本地调试的二进制。
- **Docker 下只换程序、不换镜像**：镜像里的 playwright / nmap 等工具链不会跟着升级，且 `docker compose up -d` 重建容器后会退回镜像自带的版本。要连镜像一起升级仍请用 `docker compose pull nemesis && docker compose up -d nemesis`。
- 访问 GitHub 需要代理时，在同一页面配置**全局代理**即可，更新链路会走它。更新只从 GitHub 域名下载并强制 HTTPS。

### 方式二：一键更新脚本

```bash
cd NEMESIS
./update.sh
```

脚本先可选 `git pull` 拉取最新代码，再让你选 **① Docker 更新** 或 **② 本地编译更新**（与 `install.sh` 对应）：

- **① Docker**：可指定目标镜像 tag（回车沿用 `.env` 的 `NEMESIS_TAG`，缺省 `latest`）→ `docker compose pull` → `docker compose up -d`（换新镜像重启即自动迁移）。
- **② 本地**：重建前端静态产物 → 重新编译 `./nemesis`（完成后重启进程生效）。

### 方式三：Docker Compose（手动）

```bash
cd NEMESIS
git pull                       # 更新 compose / 脚本（可选）
# 指定版本：在 .env 设 NEMESIS_TAG=v0.2.0；不设则用 latest
docker compose pull nemesis
docker compose up -d nemesis     # 换新镜像重启 → 自动迁移 schema
docker image prune -f          # 清理旧镜像（可选）
```

### 方式四：预编译二进制（Releases）

到 [Releases](https://github.com/yujiangjunqizhu/NEMESIS/releases) 下载新版本 zip，停掉旧进程后覆盖 `nemesis` 与 `skills/`（保留你的 `config.json` 与 `data/`），重启即可：

```bash
cp -r <解压目录>/skills ./ && cp <解压目录>/nemesis ./
./start.sh
```

### 方式五：从源码编译

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o nemesis ./cmd/nemesis
# 重启 ./start.sh
```

---

## 配置

**数据库**（`config.json`，或用环境变量 `NEMESIS_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "nemesis", "password": "yourpass",
    "dbname": "nemesis", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。
可选：`NEMESIS_LLM_PROVIDER` / `NEMESIS_LLM_MODEL` / `NEMESIS_LLM_BASE_URL` / `NEMESIS_LLM_PROXY`。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端+API，`-proxy` 流量录制代理）。启动脚本会把参数原样透传给 `nemesis`。

### 运维与可观测性

| 环境变量 | 作用 | 默认 |
|---|---|---|
| `NEMESIS_LOG_LEVEL` | 日志级别：`debug` / `info` / `warn` / `error` | `info` |
| `NEMESIS_METRICS` | 设为 `0` 关闭 `/metrics` | 开启 |
| `NEMESIS_METRICS_TOKEN` | 允许非本机抓取 `/metrics` 的共享令牌（`X-Metrics-Token` 头或 `?token=`） | 空（仅本机可读） |
| `NEMESIS_PPROF` | 设为 `1` 在 `/debug/pprof/` 暴露性能剖析（仅本机） | 关闭 |
| `NEMESIS_CORS_ORIGINS` | 允许跨域的前端源，逗号分隔；`*` 表示任意源 | 空（同源） |
| `NEMESIS_TRUST_PROXY` | 设为 `1` 时信任 `X-Forwarded-For` / `X-Real-IP`（用于反代后的登录限速） | 关闭 |
| `NEMESIS_SECRET_KEY` | 32 字节原始值 / 64 位十六进制 / base64；启用后 LLM API Key 以 AES-256-GCM 加密落库 | 空（明文，启动日志会提示） |

- **日志**：启动日志、请求错误与慢请求（> 5s）走结构化字段，并汇入「系统 → 日志」的实时流；级别由 `NEMESIS_LOG_LEVEL` 控制。
- **指标**：`GET /metrics` 输出 Prometheus 文本格式：HTTP 请求数/延迟、goroutine、堆占用、运行时长，以及应用级指标（`nemesis_tasks_active`、`nemesis_tasks{label=状态}`、`nemesis_intercept_pending`、`nemesis_tool_calls_total{tool,action}`、`nemesis_llm_calls_total{outcome}`、`nemesis_llm_tokens_total{direction}`、`nemesis_db_connections{state}`、`nemesis_db_wait_total`）。本机可直接抓取；跨机抓取需配 `NEMESIS_METRICS_TOKEN`，或使用登录 token。
- **探针**：`GET /api/health` 是存活探针（只证明进程在跑）；`GET /api/ready` 是就绪探针，数据库不可达时返回 503，适合给容器编排使用。
- **语言**：默认中文。侧栏底部的布局偏好（齿轮）里可切换 English；翻译按中文原文查表，
  未翻译的字符串回退中文，因此可以逐条增量补译。词典在 [`web/src/lib/i18n-en.json`](web/src/lib/i18n-en.json)。
- **请求 ID**：每个响应都带 `X-Request-ID`（沿用调用方提供的值），5xx 与慢请求日志会带上它，便于把用户报错对应到后端日志行。
- **成本估算**：LLM 配置页的「成本估算」标签按 profile 配置 USD / 百万 token 价格（输入、输出、缓存读、缓存写），仪表盘的 Token 用量卡会显示预计成本。只是估算，不参与计费；价格也可通过 `GET/PUT /api/tokens/pricing` 读写。
- **安全响应头**：所有响应带 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`、`Cross-Origin-Opener-Policy` 与 CSP（禁止外部脚本源；SSE/代理所需的连接源保持放开）；`/api/*` 响应不允许缓存。
- **请求体上限**：JSON 接口单请求上限 16 MiB；`/api/workspace/upload`、`/api/chat/upload`、`/api/skills/upload` 保持各自的流式上限。
- **性能剖析**：`NEMESIS_PPROF=1` 后 `go tool pprof http://127.0.0.1:8787/debug/pprof/heap`。只接受本机请求。
- **审计**：每次经护栏放行/拦截的工具调用除内存环形缓冲外，还会落 `tool_audit` 表（重启不丢）。任务详情用 `GET /api/audit?task=<id>`，全量历史用 `GET /api/audit/history?task=&limit=`。命令原文会一并保存（可能包含凭据），请按敏感数据保护该表。
- **登录限速与令牌吊销**：同一来源 15 分钟内失败 5 次后返回 429；修改密码会推进令牌世代，所有旧 token 立即失效（当前页面自动换用新 token）。
- **schema 迁移**：启动时按 `schema_migrations` 记录的版本号判断是否需要重放 `schema.sql`；版本未变则跳过 DDL，只做内置数据播种。
- **API 描述**：`GET /api/openapi.json` 在启动时根据实际注册的路由表生成 OpenAPI 3.1 文档（方法、路径、鉴权要求）；请求/响应体是自由 JSON，文档不臆造 schema，字段以 handler 与本文档为准。
- **密钥加密**：设置 `NEMESIS_SECRET_KEY` 后，LLM profile 的 `api_key` 以 `enc:v1:` 前缀的 AES-256-GCM 密文落库；未加密的历史明文行可照常读取，下次保存时自动转为密文。密钥丢失则只能重新填写 API Key / 通知凭据。通知渠道的凭据字段（Webhook 地址、签名密钥、bot token、SMTP 密码、自定义请求头）使用同一把密钥加密。

### 反向代理部署（HTTPS / 只开放 443）

前端和 API/SSE 都由同一个后端端口（默认 `:8787`）提供，实时活动流默认走**同源**地址，因此**无需配置 `NEXT_PUBLIC_SSE_BASE`**，公网只开放 443、把 8787 留在内网即可。

SSE 是长连接 + 持续推送，反代**必须关闭缓冲**，否则浏览器能连上却收不到事件（表现为活动流一直转圈）。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE 关键项：关缓冲、长超时、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 仅当 SSE 需要走与页面不同的来源（如独立子域）时，才在**构建期**设置 `NEXT_PUBLIC_SSE_BASE`（该变量在 `next build` 时固化进静态包，容器运行时再设无效）。

---



## 开发

### 手动漏洞复测

任务详情的「复测」页签可分页选择本任务的漏洞、查看历次结论和证据，并手动发起复测。启动后保留当前页签，显示转圈图标和「复测中」；确认修复后同步更新漏洞状态。

在漏洞列表每行操作区点击「复测」，或在漏洞详情的「漏洞复测」区域点击「发起复测」，填写可选的修复版本、测试条件或限制，系统会创建独立的复测 Agent 会话，启动后保留当前页面。列表的平铺、按任务分组和资产视图均支持该入口；复测运行时显示转圈图标和「复测中」，需要查看时点击进入对应会话，结束后恢复「复测」。复测无需重新启动原扫描任务，结论分为「仍可复现」「已修复」「无法确认」，每次的结论、证据和会话链接保存在漏洞详情中。

新版后端首次启动会预置可编辑的「漏洞复测」（`retester`）Agent，可在 Agent 管理中配置提示词、LLM、运行预算和工具。默认使用其绑定的 LLM，未绑定则使用全局激活配置。复测会话成功完成且结论为「已修复」时，系统自动将漏洞处置状态改为「已修复」；执行中、失败、停止或其他结论保留原状态。原始证据和报告始终保留。也可在状态下拉菜单中手动选择「已修复」。同一漏洞正在复测时复用已有会话，停止、失败或服务重启后可重新发起。

历史记录除在漏洞详情与对应会话中查看外：**已纳入漏洞报告导出**（Markdown 汇总与「一漏洞一文件」打包都会带一节「复测历史」，含每次的结论、状态、摘要、复测条件与证据）；**已随任务归档包归档与还原**（会话不在归档范围内，因此还原时复测的会话链接会被置空并给出降级提示，结论与证据完整保留）；复测会话**可核实并绑定流量证据**——用与登记漏洞时同一套办法：先筛候选、再逐条核实请求/响应确实支持本次结论，然后按复现顺序绑定（域名与时间只用于筛选、不证明归属）。演示模式只生成明确标注的模拟记录，不请求真实目标。

### 本地运行与测试

```bash
./dev.sh    # 后端(:8787) + 流量代理(:8788) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/nemesis`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：`NEMESIS_PG_PASSWORD=... ./scripts/test.sh [包路径…]`

  **用这个脚本，不要直接 `go test ./...`**：测试打的是真实 PostgreSQL，包与包之间会互相污染，
  而 `go test ./...` 默认还并行跑不同包。脚本给**每个测试包一个独立的空库**（与 CI 一致），
  并显式把「因连不上数据库而跳过」判为失败——那种跳过在 Go 里会显示成 `ok`，是假绿。
  密码默认 `nemesis`，本仓库的 docker-compose 用的是 `nemesisdev`，用环境变量覆盖。

- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`
- 端到端冒烟：`cd web && npm ci && npx playwright install chromium`，然后
  `NEMESIS_PG_DSN=... ./scripts/e2e.sh`（自动构建内嵌前端、启动后端并跑 Playwright：
  setup/login、仪表盘渲染、OpenAPI、安全响应头）。CI 的 `e2e` 作业跑同一套用例。
- 技能自检：`node scripts/skillcheck.mjs`（frontmatter、相对链接、体积预算、本机路径）

#### PostgreSQL 容器的重启策略

PG 跑在 Docker 里时，容器必须带 `restart: unless-stopped`，否则 **Docker Desktop 重启后
PG 不会自己回来**，后端会以「数据库不可达」启动失败——表现为"环境莫名其妙坏了"，而
Docker 日志里没有任何错误。

`docker-compose.yml` 里已经写了这条策略，但**手工 `docker run` 起的容器不会继承它**。检查与修复：

```bash
docker inspect <容器名> --format '{{.HostConfig.RestartPolicy.Name}}'   # 期望 unless-stopped
docker update --restart unless-stopped <容器名>
```

实测：改完后重启 Docker Desktop，PG 会随守护进程一起起来（无需手工 `docker start`）。

---

## 系统技术架构

NEMESIS 是一套 **LLM 多 agent 驱动的自主漏洞挖掘系统**（含渗透测试与逆向工程两条主线）：Go 单体后端（内嵌 Next.js 前端）+ PostgreSQL，agent 能力由 [`norma`](https://github.com/Autumn-27/norma) SDK 提供（`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`）。核心是**双图架构**，以及围绕它的两条自主性机制：**worker 间过程级信息交换**与 **planner 多轮共享 todolist 稳定攻击链路**。

### 总体分层

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 资产 · 覆盖图 · 流量 · 工作空间 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务/引擎/store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标分解 + 提取范围"]
    PL["planner　规划者（唯一意图生成者）"]
    WK["worker　执行者 ×N"]
    MA["mainagent　人在环路"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    PROXY["流量记录代理　MITM + CA 留痕"]
    GUARD["guard / intercept　工具审批门"]
    ENR["enrich　DNS / HTTP 异步补全"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP 全程留痕"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务/资产/探索链路/覆盖图，人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、超时/暂停/drain |
| **agent** | goals / planner / worker / mainagent，`ToolSet` 把双图暴露成 LLM 工具 |
| **db** | 双图的 Postgres 落地（pgx）；schema 随 `go:embed` 每次启动幂等建表 |
| **支撑** | 记录型 MITM 代理、审批门、异步补全、MCP/技能/记忆/报告 |

### 双图架构：探索图 + 资产图

系统把「**目标是什么**」和「**测到了什么程度**」拆成两张相互独立、又通过锚点相连的图：

- **资产图（Asset Graph，全局共享）**：跨任务同一份的资产真值库。节点为 `root_domain / subdomain / ip / service / app / endpoint`，归属公司；域名→子域→服务→端点的父子关系与去重 key 全部由程序计算，agent 只提交原始信息。
- **探索图（Exploration Graph，每任务独立）**：一次任务的“思考与推进”过程。节点为 `goal（目标）/ intent（意图）/ fact（事实）/ finding（漏洞）/ hint（提示）`，靠 `spawns / derived_from / yields / proves` 等边连成**血缘链**，回答“哪个方向派生自哪些事实、产出了什么”。
- **两图靠锚点相连**：`exploration_anchors(node_id, asset_id)` 把意图/事实/漏洞锚定到具体资产上——于是既能从“探索方向”看它打的是哪些资产，也能从“某个资产”反查它在本任务被哪些意图测过、得出过哪些事实。这也支撑了**资产测试覆盖度**与**资产覆盖图**（范围内资产 + 已测高亮）。

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实"]
    I2["intent 意图 B"]
    FD["finding 漏洞"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> 分工：**planner** 读探索图态势、判目标、只在有未覆盖的新方向时派**意图**进 frontier；**worker** 领**一条意图**、用真实工具执行、把新资产/事实/漏洞写回两图后即停。资产图是共享事实，探索图是每任务的推进链。

### 引擎与意图生命周期（一次探索的闭环）

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 记录代理
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读态势(graph_overview 预取 + coverage/scope)
  P->>FR: 派 0..N 个意图(带 asset_ids)
  Note over P,FR: 大多数唤醒派 0 个——无新方向即结束
  W->>FR: claimNext 领一条意图
  W->>DB: 取意图 asset_ids 的原始资产作为初始信息
  W->>PX: 真实工具执行(Kali / Bash / HTTP)
  PX-->>W: 响应(全程留痕 + CA 验证)
  W->>DB: 写回 fact / asset / finding + 每步 activity
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```

### worker 间的过程级信息交换

一次深入的探索里，很多有价值的观察（某个报错、某段响应、某个隐藏参数）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动、让链路上的 worker 能站在彼此的肩膀上，worker 具备**跨 work 检索过程**的能力：

- `search_all_worker_traces(q)`：在**本任务其他 work 的执行过程**里按关键字检索（自动排除自己这条意图的步骤），命中项带 `intent_id`；
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：先看有哪些 work 跑过，再取某个 work 具体几步的完整内容做细节交换。

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息在 worker 之间以“执行过程”为粒度流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

### planner 多轮共享 todolist → 稳定的攻击链路

真实攻击链往往是**有前后依赖的多步序列**（如：发现注入点 → 拿到凭据 → 横向 → 提权），一次性把这些并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办（todolist）**：

- planner 是事件驱动的——图一变就被唤醒，但**每次唤醒是全新会话**；共享的 todolist 让它把一条串行利用链**记录一次**、然后在后续多轮里**按依赖逐步派意图**，而不是把整条链在一轮里全部前置展开；
- 每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单（把已被 fact 满足的步骤标完成）。

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 注入点　[已完成]"]
    T2["2 取凭据　[进行中]"]
    T3["3 横向　[待前置]"]
    T4["4 提权　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

于是攻击链在“事件驱动 + 无状态会话”的环境下依然**稳定推进、不重复、不错序**——这是 NEMESIS 能自主走完多步利用链的关键。

---

## 文档索引

| 位置 | 放什么 | 命名约定 |
| --- | --- | --- |
| `README.md` / `CHANGELOG.md` | 项目门面与版本记录 | 固定名 |
| `USAGE-*.md` | 面向使用者的操作说明（随代码发布） | 大写主题（如 `USAGE-DYNAMIC.md`） |
| `docs/` | 本地功能草稿（已 gitignore，不随代码发布） | 英文 kebab-case（如 `traffic-evidence.md`） |
| `design/` | 设计文档（写代码之前的那份） | 主题 kebab-case（如 `re-dynamic-analysis.md`） |
| `findings/` | 对具体第三方软件的逆向发现（按漏洞报告对待，勿公开） | `<厂商>-<产品>-<版本>.md` |
| `tools/` | 独立的分析辅助工具 | 与用途一致的小写名（如 `asar.py`） |

逆向产物（解包树、提取的二进制）一律放 `data/` 下——该目录已被 git 忽略，敏感样本不进仓库。

---

## 来源与致谢

本项目的实现参考了以下开源项目，在此一并致谢（逆向技能的方法来源与许可见
[`skills/THIRD_PARTY.md`](skills/THIRD_PARTY.md)）：

- **[ARTEX](https://github.com/Autumn-27/ARTEX)**（AGPL-3.0）——自主渗透测试平台底座。该项目上游
  仓库现已不可访问，本项目在其基础上重写品牌与文案、调整默认主题与信息架构，并新增了逆向分析能力。
- **[REA](https://github.com/morluto/rea)**（MIT，Copyright (c) 2026 morluto）——逆向工程 CLI 与
  MCP 服务器，源码收录于 [`rea/`](rea/)。

版权归属、两个项目的完整许可声明与本项目所做的修改，见 [`NOTICE`](NOTICE)。本项目以 AGPL-3.0 发布。

## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

这意味着任何人都可以自由使用、修改和分发本项目，但**衍生作品必须同样以 AGPL-3.0 开源**；特别地，**若你修改本项目并通过网络（如部署为在线服务）向用户提供，也必须向这些用户公开对应的完整源码**。

> ⚠️ **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**NEMESIS 仅供个人学习、代码研究与本地技术验证使用，不得用于对任何线上系统或网站发起实际测试。**

### 允许使用范围

- 仅可用于**阅读、学习与研究本项目源码**，以及在**本地隔离环境**中进行技术原理验证；
- 适用于个人学习、学术研究、代码审阅等非攻击性用途。

### 禁止事项

- **严禁使用本工具对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击**（无论是否获得授权、是否为自有资产）；
- 严禁将本工具用于任何实际的渗透测试、逆向分析、攻防对抗或生产环境；
- 严禁将本工具用于非法入侵、数据窃取、勒索、拒绝服务或任何破坏性、犯罪性活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
