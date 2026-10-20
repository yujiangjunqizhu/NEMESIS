# NEMESIS · 逆向动态分析能力与执行器拓扑

> 状态：**设计说明**。方案与取舍为主；阶段 0–2 已按本文实现，实施状态见 §8。
> 适用对象：NEMESIS（ARTEX 底座 + 内置 REA）的逆向能力边界与扩展路径。

---

## 1. 背景与问题

NEMESIS 已把 REA（v6.7.0，MIT）作为**内置能力**接入：源码在 `rea/`，平台以 stdio MCP 拉起
（`node rea/scripts/rea.mjs mcp`），实测暴露 **207 个**工具。工具的 `schema` 按需获取
（`SearchExtraTools` 查说明 → `ExecuteExtraTool` 调用），8 个最常用的直接进工具表；
`skills/reverse-engineer-anything` 只作使用说明、不门控工具。

但 REA 的能力分两类，落进容器后命运完全不同：

- **静态分析**（`inspect_native_*` / `decompile` / `binary_session` / `open_binary` / `inspect_binary_layout` …）
  只依赖 Node 与目标文件本身 → **今天就能用**。
- **动态分析**（`start_frida_session` / `capture_process_scenario` / `capture_browser_scenario` /
  `capture_adb_screen` / `observe_web_execution` …）要**真的把目标跑起来**，于是撞上环境问题。

问题一句话：**REA 不是仿真器，它是"指挥家"——它指挥宿主机上的真实引擎去干活。指挥家住在哪个宿主里，
决定了它能不能指挥得动。** 因此"用到虚拟机/模拟器就出问题"是必然的，除非我们不再试图把一切塞进
同一个容器。

---

## 2. 事实基线（已核实，供方案引用）

### 2.1 REA 侧

| 事实 | 说明 |
|---|---|
| MCP 传输 | **仅 stdio**（`serveStdio`）。无 HTTP/SSE。 |
| 动态能力依赖 | Frida（可选 npm 依赖）、宿主进程访问、adb（`REA_ADB_PATH`）、浏览器/Electron 运行时 |
| **持久调试会话（v42 新增）** | GDB 与 Rizin/Cutter 会话**仅 Linux**——REA 用 `/proc` 校验 inferior 的描述符与输出路由。macOS 上实测返回 `capability_unavailable`，非配置问题。引擎自备：`REA_GDB_COMMAND`、`REA_CUTTER_BRIDGE_DIR` |
| 需要 GUI 宿主 | **Hopper**（app + Python bridge）、**JEB**（`REA_JEB_MCP_URL`，客户端须运行） |
| 需要特定宿主能力 | tshark/pcap 需 Linux + `prlimit`；pwntools/pwndbg 需 Python；`REA_TSHARK_COMMAND`、`REA_BINWALK_COMMAND`、`REA_UNBLOB_COMMAND`、`REA_WABT_BIN_DIRECTORY` 等均为**外部路径注入** |
| 能力自检 | `rea doctor` / `rea mcp doctor`：逐项产出 `classification ∈ {healthy, missing_analysis_engine, config_drift, …}` + `remediation` |
| 仿真 | **不做**全系统仿真（QEMU 等）。固件只做静态提取/分析（`inspect_firmware_regions`、`extract_firmware`） |

`rea doctor` 实测（本机）样例：`node` → `healthy`（24.20.0）；`hopper`/`ghidra`/`ida-registration`
→ `missing_analysis_engine` 且各带 remediation。**"缺什么、怎么补"是可编程探测的**，不是玄学。

### 2.2 NEMESIS 侧

| 事实 | 位置 | 对方案的意义 |
|---|---|---|
| stdio MCP 通道就是 `exec.Command` | `server/mcpdiscover.go:24-45`（`mcp.NewStdioClient(ctx, name, command, env, args...)`），子进程继承父环境并叠加该行 `env` | **只要 `command` 可执行、能用 stdio 说 JSON-RPC，任何东西都能当执行器** |
| MCP 工具表 | `db/schema.sql:833-855`：`transport CHECK IN ('stdio','http','sse')`、`command`/`args`/`env`/`url`/`insecure` | 执行器只是若干 MCP 行，UI 可增删 |
| 已有 stdio 先例 | `db/db.go` seed `browser` = `npx @playwright/mcp --headless`；本仓库新增 seed `rea` = `node <BaseDir>/rea/scripts/rea.mjs mcp` | 模式已确立，扩展执行器=再加行 |
| MCP 工具**绕过** `tools` 表 | `server/assembly.go:262`：无 `tools` 行的工具 `continue` 原样放行（不做按 agent 的启停/绑定，也不吃 DB 的描述覆盖） | 207 个 REA 工具**不受 tools 表管控** |
| 但**全部**过 `guard` | `guard/guard.go:3`「Every tool call passes through the PreToolUse hook」；`applyIntercept` `guard/guard.go:83` | **拦截规则是管住 REA 工具的唯一闸门** |
| 拦截规则能力 | `db/schema.sql:1033-1048`：`match_target IN ('tool_name','tool_input')`、`match_type IN ('string','regex')`、`action IN ('allow','deny','ask')`、`timeout_*`（超时可 fail-closed） | 可按工具名正则精确设闸 |
| 容器现状 | `docker-compose.yml` **无** `cap_add` / `security_opt` / `devices` / `pid` | 默认 seccomp、无 `SYS_PTRACE` → ptrace 类动态分析被挡 |
| 镜像内已是 Node 22 | `Dockerfile:16-22`；REA 编译见 `Dockerfile:33-40` | 同架构 Linux 目标静态可用 |
| `/docs/` 被 gitignore | 根 `.gitignore` 有 `/docs/` | 设计/交付文档放 `design/` 等**未被忽略**的路径 |

### 2.3 现状对照：目标类型 × 今天能不能动态分析

| 目标 | 静态 | 动态 | 卡在哪 |
|---|---|---|---|
| Linux ELF（与容器同架构） | ✅ | ⚠️ 受限 | 无 `SYS_PTRACE`、seccomp 挡 ptrace |
| Linux ELF（异构架构） | ✅ | ❌ | 架构不匹配，需 qemu-user |
| Windows PE | ✅ | ❌ | 容器里跑不起来，需 Windows/Wine |
| macOS Mach-O | ✅ | ❌ | 需 macOS 宿主 |
| Android APK | ✅ | ❌ | 无 adb 设备/模拟器 |
| 固件 / 未知架构 | ✅（提取+分析） | ❌ | REA 不做全系统仿真 |
| 浏览器 / Electron 应用 | ✅ | ⚠️ 受限 | 需运行时 + 显示/抓包能力 |
| Hopper / JEB 相关 | ⚠️ | ❌ | 需 GUI 宿主 |

---

## 3. 目标与非目标

**目标**

1. 让动态分析在**它能成立的地方**真正可用（同架构 Linux 目标优先）。
2. 给出"需要异构宿主/虚拟机/模拟器"时的**通用解法**，且**不新增平台核心代码**。
3. 把"哪些工具能用、为什么不能用"变成**可探测、可解释**的。
4. 让自主 agent 用上这 207 个工具时**不会静默执行目标或覆盖证据**。

**非目标**

1. 不让 NEMESIS/REA 承担全系统仿真（QEMU、固件自启动）职责。
2. 不把 Windows/macOS/Android 的运行时塞进主容器镜像（体积与许可都不划算）。
3. 不改造 REA 源码（保持 `rea/` 与上游一致，便于日后升级）。

---

## 4. 方案：三层能力阶梯

### L1 · 容器权限补齐（同架构 Linux 目标）

在 `docker-compose.yml` 给主服务加：

- `cap_add: ["SYS_PTRACE"]` —— Frida 附加、gdb/pwndbg/lldb、core 分析的前提。
- `security_opt: ["seccomp=unconfined"]`（或一份放宽 ptrace 的自定义 profile）。
- 目标产物目录以 volume 挂入（只读优先：`:ro`），避免 agent 误改被分析样本。
- 可选 `devices` / `group_add`（涉及 USB 调试设备时）。

**收益**：Frida 会话、进程抓取、`inspect_binary_layout`(pwntools)、`inspect_recorded_crash` 等直接可用。

**新增约束（上游 v42 带来 GDB / Rizin 后实测）**：REA 的**持久调试会话是 Linux 专属**——
它用 `/proc` 校验 inferior 的描述符与输出路由。实测在 macOS 上调 `start_gdb_session` 与
`start_rizin_debug_session` 都返回结构化拒绝：

```
capability_unavailable — Persistent GDB sessions are available only on Linux because
REA verifies live inferior output descriptors through /proc.
capability_unavailable — Persistent Rizin debugger sessions require Linux /proc
descriptor readback to verify inferior detachment and output routing.
```

这意味着"动态分析落在 Linux 执行器上"不再是我们的偏好，而是**上游的硬限制**：本机
macOS 开发环境下这六个工具（`start_/close_/status` × GDB、Rizin）结构性不可用，换配置也
没用。好消息是主容器本身就是 Debian Linux，L1 这条线天然满足；坏消息是引擎仍需自备
（`REA_GDB_COMMAND` / `REA_CUTTER_BRIDGE_DIR`，见 README「让分析引擎可用」）——且我们
**刻意不预装**它们。

**代价**：容器权限放宽，须配合 §7 的闸门与最小挂载。

### L2 · 远程执行器（核心解法，也是"虚拟机/模拟器"的正解）

**关键洞察**：REA 的 MCP 是 stdio，而 NEMESIS 的 stdio 通道就是 `exec.Command(command, args...)`
（`server/mcpdiscover.go:26-30`）。所以 **`command` 本身可以不是 `node`，而是 `ssh`**：

```
name=rea_win      transport=stdio  command=ssh
args=["-T","-o","BatchMode=yes","-o","LogLevel=ERROR",
      "re-win","node","/opt/rea/scripts/rea.mjs","mcp"]

name=rea_android  transport=stdio  command=ssh
args=[..., "re-android","node","/opt/rea/scripts/rea.mjs","mcp"]

name=rea          transport=stdio  command=node
args=["<BaseDir>/rea/scripts/rea.mjs","mcp"]        # 本容器内（已实现）
```

于是每个执行器变成一组独立工具命名空间：`mcp__rea__*`、`mcp__rea_win__*`、`mcp__rea_android__*`。
**虚拟机/模拟器不必住进 NEMESIS**——平台只需要一根到"住在合适宿主里的 REA"的 stdio 管道，SSH 白送这根管道。

备选（当 SSH 不便时）：在远端起一个 stdio→Streamable HTTP 的桥，用现成的 `transport=http` 行接
（`server/mcpdiscover.go:36`，`env` 兼作 header）。两条路都不动平台代码。

**运维要点（务必写进文档/预检）**

- SSH 必须非交互：`BatchMode=yes`；密钥/agent 经该行 `env` 注入。
- 远端**不能往 stdout 打横幅/MOTD**（会污染 JSON-RPC 帧）：`-T`、`LogLevel=ERROR`，必要时在远端 shell 里禁 MOTD。
- 执行器主机上的 REA 版本要记下来（`rea --version`），与主容器可能不同——**别假设工具集一致**。
- 执行器上仍需各自具备动态能力（Frida/adb/引擎），即 §L1 的同类功课在那边也要做。

**为什么这样切**：动态分析的本质约束是"**执行环境必须与目标同构**"。把"同构"这件事交给一台专门的宿主，
比在主容器里做多平台兼容要稳得多，且天然隔离（危险执行不落在编排平面上）。

### L3 · 仿真边界（明确不承诺）

QEMU/`qemu-user`/firmware-analysis-toolkit 这类**全系统仿真**不在 REA 职责内，NEMESIS 也不接管。

推荐姿态：仿真在 L2 的执行器宿主上自行完成，**把提取出的二进制/文件系统交给 REA 分析**。
固件路径保持"静态提取 + 静态分析"（`extract_firmware` → `inspect_firmware_regions` → 按文件类型分流）。
这条边界要写在文档里，避免使用者以为"接上 REA 就能跑固件"。

---

## 5. 执行器拓扑与路由

### 5.1 命名与工具命名空间

- 主容器执行器：`rea`（已有）。
- 远程执行器：`rea_<宿主>`（`rea_win` / `rea_android` / `rea_mac` / `rea_gpu`…）。

工具名形如 `mcp__rea_win__open_binary`。**注意**：各执行器的工具名高度重叠（都是同一套 ~207 个名字），
这带来两个必须处理的问题：**上下文膨胀** 与 **选错执行器**。

### 5.2 路由策略

按"由谁决定用哪个执行器"分三档，建议渐进采用：

1. **不门控（当前做法）**：不声明 `mcps:`，执行器由 agent 的 MCP 可见性直接授予，随时可调；
   技能正文写明**按目标挑执行器**的规则（PE→`rea_win`；APK→`rea_android`；本地 ELF→`rea`）。
   （曾用技能门控，但会造成"没加载技能就被拒"的硬失败，已弃用；上下文靠 schema 按需取控制。）
2. **按 agent 绑定（中期）**：用 `agent_visibility` 把具体执行器只给相关 agent，
   避免所有 agent 都背着三套工具表。
3. **平台侧路由（远期，需代码）**：在"注册/刷新 MCP"时按目标类型自动建议/预选执行器。

**纪律**：同一工具在多执行器上都存在时，**不要混用同一次分析**——证据 ID、会话、句柄各自独立。
技能正文与执行器描述里都要明说这一点。

### 5.3 上下文膨胀的对策

- 不用的执行器**不启用**（默认只留 `rea`）。
- 靠**schema 按需取**（`SearchExtraTools`）而不是门控来控制上下文：单个工具说明中位数约 11 KB
  （≈3k token），用到才取；只有最常用的一小批常驻工具表。
- 优先"一次会话只对一个执行器取证"，而不是并行撒网。
- 若某执行器只有个别能力需要（例如只要 IDA），可在 UI 里只勾选少数工具（MCP 工具无 `tools` 行、
  不吃按工具的启停——**这条限制要么接受，要么另立机制**，见 §10 未决问题）。

---

## 6. 能力预检（doctor）设计

**目标**：把"这个工具为什么不可用"从猜谜变成一条可读结论。

- **数据来源**：执行器的 `rea doctor` / `rea mcp doctor`（`classification` + `remediation`）。
- **时机**：MCP 注册/刷新时跑一次（与现有 `discoverAndCacheMCP`、`discoverEmptyMCPsOnStartup`
  同一生命周期），把结果与 `mcp_tools_cache` 并列缓存。
- **呈现**：MCP 管理页每个执行器显示一行状态：`healthy / 缺少引擎（列出缺谁）/ 配置漂移`，并给出 remediation。
- **给 agent 看**：在技能正文里指引——工具报不可用时，读该执行器的 doctor 结论，按 remediation 处理，
  **不要为满足一个工具去安装无关软件**（这条已在技能正文里）。
- **代价**：`doctor` 是子进程调用，需超时与缓存，避免每次刷新都跑。

---

## 7. 安全设计：给这 207 个工具装闸门

### 7.1 为什么必须做

MCP 工具**绕过** `tools` 表（`server/assembly.go:262`），所以不存在"按 agent 关掉某个危险工具"的常规手段；
唯一闸门是 `guard` 的拦截规则（`db/schema.sql:1033-1048`）。而 REA 引入了一类此前平台没有的动作：
**真的执行目标、真的读取设备上的数据、真的写盘**。自主 agent + 这类动作 = 必须设闸。

### 7.2 需要设闸的动作族（按工具名归纳）

| 族 | 代表工具 | 风险 | 建议 |
|---|---|---|---|
| 附加/执行目标进程 | `start_frida_session`、`load_frida_script`、`resume_frida_session` | 目标被真实执行；可能改其状态 | `ask` |
| 运行时抓取 | `capture_process_scenario`、`capture_browser_scenario`、`capture_electron_scenario`、`capture_native_ui_scenario`、`observe_web_execution`、`observe_javascript_runtime` | 拉起真实运行时 | `ask` |
| 设备交互 | `list_adb_devices`、`inspect_adb_device`、`pull_adb_package`、`pull_adb_file`、`capture_adb_screen`、`read_adb_logcat` | 会读**真实设备**上的数据 | `ask`（`pull_adb_*` 尤其） |
| 落盘写入 | `extract_firmware`、`export_evidence_bundle`、`export_web_scripts` | 写文件系统、可能覆盖证据 | `ask`（指定输出目录时放行） |
| 只读分析 | `inspect_*`、`list_*`、`trace_*`、`decompile`、`binary_session`、`open_binary` | 低 | **不设闸**（否则 207 个工具会变成 207 次点头，REA 直接不可用） |

### 7.3 规则形态（示意，非最终文案）

- `match_target=tool_name` + `match_type=regex` + `pattern=^mcp__rea(_\w+)?__(start_frida_session|resume_frida_session|load_frida_script)$` → `action=ask`
- 对 `capture_.*|observe_.*|pull_adb_.*|read_adb_logcat` 同理分组设 `ask`。
- 对 `extract_firmware|export_evidence_bundle|export_web_scripts` 设 `ask`。
- 用 `^mcp__rea(_\w+)?__` 作为前缀锚，**让后加的执行器自动被覆盖**。

### 7.4 失败与超时策略

`intercept_rules` 支持 `timeout_enabled/timeout_seconds/timeout_action`（`db/schema.sql:1043-1045`），
且默认 `timeout_action='deny'`。**保持 fail-closed**：审批通道卡住时宁可拒绝，也不要默默放行动态执行。

---

## 8. 落地清单（分阶段）

**阶段 0（文档）** ✅
- 本说明 + README 增补「执行器拓扑」小节（因 `/docs/` 被 gitignore，实际放在 README）。

**阶段 1（配置与安全，无需平台代码）** ✅
- `docker-compose.yml`：已加 `cap_add: [SYS_PTRACE]` 与样本目录只读挂载 `./samples:/samples:ro`。
  `security_opt: [seccomp=unconfined]` **有意留作注释**——现代 Docker 的默认 seccomp 在授予
  `SYS_PTRACE` 后即放行 ptrace，先不放弃整张 seccomp 白名单；确认仍被拦再放开。
- `db/db.go`：已加 `seedREInterceptRules()`（`ask`，priority 70，超时 fail-closed），规则表抽成
  `reInterceptRules()` 以便单测。
- `db/re_intercept_rules_test.go`：钉住"该拦的拦、只读的不拦、远程执行器同被覆盖、锚定 rea 命名空间"。
- README：已补 ssh 执行器配置样例与 `-T`/`BatchMode`/`LogLevel=ERROR` 注意事项。

**阶段 2（多执行器体验）** ⚠️ 部分
- `skills/reverse-engineer-anything/SKILL.md`：已补「Executors (local / remote)」一节（按目标挑执行器、
  不跨执行器混用证据链、不可用时先看 doctor）。`mcps:` **仍只列 `rea`**：把尚不存在的
  `rea_win`/`rea_android` 写进去是空指涉，故改为在 frontmatter 内用注释给出扩展写法。
- 按 `agent_visibility` 绑定执行器到特定 agent：**未做**（等真有第二个执行器时再定）。

**阶段 3（可选，需代码）** ⬜ 未开始
- doctor 预检缓存 + MCP 页状态展示（§6）。
- 平台侧按目标类型路由执行器（§5.2-3）。

---

## 9. 验证方法

| 层 | 验证 |
|---|---|
| L1 | 容器内 `start_frida_session` 能附加一个自带的 Linux 测试进程；`ptrace` 不再被 seccomp 拒 |
| L2 | `node rea/scripts/rea.mjs mcp` 走 SSH 冒烟：initialize + `tools/list` 能返回 207 个工具（与本地一致的握手） |
| 多执行器 | 不同执行器的工具分别以 `mcp__rea_win__*` 等出现；同一会话内不混用句柄 |
| 安全 | 触发 `start_frida_session` 时命中 `ask` 并进入审批；`inspect_*` 不触发审批；审批超时按 deny 收场 |
| 预检 | 故意不装 Ghidra，doctor 应报 `missing_analysis_engine` 且给出 remediation |
| 回归 | `go build ./...` / `go vet` / `go test ./agent/` 全绿；`go test ./...` 中依赖 PG 的用例仍按既有方式跳过/失败 |

---

## 10. 风险与未决问题

**风险**

1. **权限放宽的代价**：`SYS_PTRACE` + `seccomp=unconfined` 显著放宽容器；必须与最小挂载、只读样本、§7 闸门同时落地。
2. **自主执行的破坏性**：动态逆向天然有破坏性（改目标状态、拉取真实设备数据）。默认 **`ask`** 而非 `allow`，
   并保留"收尾优先"的既有纪律。
3. **多执行器的证据割裂**：会话/证据 ID 不跨执行器通用，混用会得出错误结论——靠技能正文与命名纪律约束。

**未决问题（需拍板）**

1. **MCP 工具没有按工具的启停开关**（`server/assembly.go:262`）。只有"整个执行器开/关"这一档粒度。
   若需要"某执行器只开 3 个工具"，要么扩展平台（给 MCP 工具也建 `tools` 行/可见性），要么接受粗粒度。
2. **执行器凭证管理**：SSH 私钥放哪（该行 `env`？宿主 ssh-agent？），是否需要平台侧托管。
3. **执行器版本漂移**：主容器 REA 与远端 REA 版本可能不同，是否需要在预检里显式比对并告警。
4. **`/docs/` 被 gitignore**：设计文档的长期归宿（继续放 `design/`，还是改 `.gitignore` 放开 `docs/`）。
5. **动态分析的授权边界**：哪些执行器允许"真的执行目标"，是否需要与任务的授权范围字段联动拦截。
