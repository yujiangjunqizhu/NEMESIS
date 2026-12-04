# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

> **来源说明**：`0.3.15` 及更早版本的记录来自上游项目
> [ARTEX](https://github.com/Autumn-27/ARTEX)（AGPL-3.0，上游仓库现已不可访问），按原样保留。**它们属于上游的版本线，与本仓库的
> 版本号不是一回事**——本仓库自 `0.1.0` 从头计数（0.1.0 排在 0.3.15 上方是因为按时间倒序，不代表版本高低）。

## [Unreleased]

## [0.1.2] - 2026-12-04

### 变更

- **内置 REA 升级到 7.0.0**（自 6.9.0）：源码按上游源码树整体替换，`npm ci` 后重建 `dist/`。
  实测工具面：MCP **255 → 274**、CLI **196 → 217**；`db/testdata/rea-mcp-tools.txt` 已按真实
  `tools/list` 刷新（新增 19 个、移除 0 个），安全闸门的漂移测试在新清单上通过——新增的
  `extract_uefi_firmware` 由现有的落盘动词族覆盖，无需新增迁移。新增能力包括 UEFI 固件检查
  与提取、Debian / Maven / Gradle / NuGet / VSIX / OCI 镜像布局的静态检查、ELF 调试链接与
  依赖、YARA 规则匹配、PE overlay 与 unwind 范围，以及官方 Hex-Rays IDA MCP 的无头接入。
  - **不兼容变更一：大结果默认返回摘要**。带 `detail` 选择器的工具在省略该参数、且完整结果
    超过下发预算时，改为返回紧凑摘要并保留完整 Evidence（含原生清单、交叉引用、归档提取、
    UEFI 视图与浏览器抓取）。需要完整结果时传 `detail: "complete"`，或按返回的分页引用继续读。
    平台版技能说明已补充这一规则。
  - **不兼容变更二：失败信息字段改名**。目标失败由 `details.format_failure` 改为
    `details.failure_kind`，并新增顶层 `retry` 提示；平台代码未直接读取旧字段，技能说明已同步。
  - **修复：Evidence 格式 2 下的样本身份读取**。REA 6.10 起（含于 7.0.0）把文件的哈希 / 格式 /
    架构从 `subject` 平铺字段挪到 `subject.identity`。平台的 REA 结果信封按旧形状解析，升级后会把
    这三项读成空值且不报错——格式会回落到魔数判断，但**架构会存成空**。信封现在两种形状都能读，
    并补了以 7.0.0 真实输出为样本的回归测试。
  - **修复：环境自检结果为空**。REA 7 把 `doctor --json` 的 `scope_checks` 改名为 `checks`（逐项结构
    不变）。平台只读旧字段，升级后「环境自检」面板会显示为空，缺哪个引擎都看不出来。现在优先读
    `checks`、兼容旧字段，端到端测试已在 7.0.0 上通过。
  - **工具表开销大幅下降**：7.0.0 只下发紧凑 inputSchema（完整输入 schema 模式已移除，服务端
    仍做完整校验）。274 个工具连同说明实测约 0.39 MB ≈ 11 万 token，旧版为约 4.7 MB；
    「8 个常用工具直通、其余按需取说明」的设计保留，理由按实测数据更新。
  - **Ghidra 门槛提高到 12.2**：REA 现在要求 Ghidra 12.x 且 ≥ 12.2。仍指向 12.1 或更早目录时，
    Ghidra 显示为未配置，依赖反编译的操作返回 `provider_unavailable`（可重试）；不依赖 Ghidra
    的静态检查不受影响。README 与部署文档已注明。
  - 技能侧同步上游 6 篇有变化的 references；平台版 `SKILL.md` 保留 NEMESIS 改造，只补了上述两条
    规则。单篇 references 行数预算由 1000 调到 1400（`native-and-artifacts.md` 上游已到 1328 行）。
- **可观测性**：新增 `obs` 包。日志改为结构化 `slog`（仍汇入「系统 → 日志」实时流，级别由
  `NEMESIS_LOG_LEVEL` 控制），HTTP 链路记录请求数/状态/延迟并对 5xx 与慢请求（> 5s）打点；
  新增 `GET /metrics`（Prometheus 文本，本机免鉴权、跨机需 `NEMESIS_METRICS_TOKEN` 或登录 token）
  与 `NEMESIS_PPROF=1` 下的本机 `/debug/pprof/`。
- **审计持久化**：护栏审计不再只留在进程内（上限 2000 条、重启即失），改为异步写入 `tool_audit`
  表；新增 `GET /api/audit/history`，`GET /api/audit` 同时返回持久化历史。写入走带缓冲通道，
  缓冲满时丢弃历史而不是阻塞 agent 工具调用；`Manager.Close` 会先排空再关连接池。
- **认证加固**：登录失败限速（同源 15 分钟 5 次 → 429，反代后可用 `NEMESIS_TRUST_PROXY=1`
  信任 `X-Forwarded-For`）；JWT 增加 `epoch` 声明并持久化到 `settings.auth.token_epoch`，
  修改密码即提升世代、所有旧 token 立即失效（改密接口随响应下发新 token，前端自动换用）；
  新增 `POST /api/auth/logout` 清理 cookie。
- **CORS 收紧**：API 不再无条件返回 `Access-Control-Allow-Origin: *`。默认同源；需要跨域时用
  `NEMESIS_CORS_ORIGINS` 显式列出来源（`*` 可恢复旧行为），预检头补上 `Authorization`。
- **密钥落盘加密（可选）**：设置 `NEMESIS_SECRET_KEY`（32 字节 / 64 位 hex / base64）后，
  LLM profile 的 `api_key` 以 AES-256-GCM 加密为 `enc:v1:` 密文；历史明文行透明兼容，
  下次保存自动迁移。密钥配置非法时启动直接报错而不是静默退回明文；未配置时启动日志提示一次。
  通知渠道按各渠道声明的 `SecretKeys` 加密对应字段（含 webhook 自定义请求头里的值），
  读取与投递前透明解密。
- **schema 迁移快路径**：新增 `schema_migrations` 表，启动时按 `schema.sql` 的 SHA-256 版本
  判断是否需要重放 DDL；版本未变只做内置数据播种，不再每次启动重放 1600+ 行建表语句。
- **前端依赖与 CI**：移除 6 个零引用依赖（`@antv/graphin`、`@tanstack/react-table`、
  `d3-geo`、`topojson-client`、`react-hook-form`、`@hookform/resolvers`）及其类型包；
  CI 前端作业新增 `npm test`（此前 `src/lib/*.test.mjs` 从未被执行），Biome 以 advisory 方式先跑起来。
- **英文界面**：新增语言切换（侧栏布局偏好里，默认中文）。翻译按中文原文查表
  （`src/lib/i18n-en.json`，1892 条），缺失回退原文；切换语言会重挂子树，普通 `t()` 调用即可刷新。
  已覆盖导航、状态徽章、登录/条款、设置与各业务页的主要文案。由 AST 迁移脚本
  （`web/scripts/i18n-codemod.mjs`）批量包裹 JSX 文本与函数体内的展示字符串；模块级常量保持
  原样，避免翻译在导入时被冻结。
- **端到端冒烟**：新增 Playwright 用例（`web/e2e/smoke.spec.ts`）覆盖 health、首次初始化/
  登录与未授权拒绝、登录后仪表盘渲染、OpenAPI 文档与安全响应头；`scripts/e2e.sh` 可本地
  一键构建内嵌前端 + 启动后端 + 跑用例，CI 新增独立 `e2e` 作业（PostgreSQL service）。
- **就绪探针与连接池指标**：新增 `GET /api/ready`（数据库不可达返回 503；`/api/health` 仍是纯进程
  存活检查，避免数据库抖动导致容器反复重启）；`/metrics` 增加 `nemesis_db_connections{state}` 与
  `nemesis_db_wait_total`。
- **成本估算**：LLM 配置页新增「成本估算」标签，可按 profile 配置 USD / 百万 token 的四类价格
  （输入/输出/缓存读/缓存写），保存后仪表盘 Token 用量卡显示预计成本。价格只用于展示，
  数据源仍是常开的 `llm_usage` 账本；新接口 `GET/PUT /api/tokens/pricing`。
- **漏洞 CVSS 评估**：发现详情新增可选 CVSS 3.x 分值（0–10）与向量编辑，走独立的
  `finding_cvss` 表（随发现级联删除），不改变列表查询的扫描列；`PATCH /api/exploration/findings/{id}`
  接受 `cvss_score` + `cvss_vector`（必须同时提供，向量需以 `CVSS:3.0/` 或 `CVSS:3.1/` 开头）。
- **服务端安全基线**：所有响应补 `X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、
  `Permissions-Policy`、`Cross-Origin-Opener-Policy` 与 CSP（禁外部脚本源，保留 hydration 所需的
  inline 脚本/样式与 SSE/代理连接）；`/api/*` 响应改为 `Cache-Control: no-store`。JSON 请求体
  统一限制 16 MiB，三个上传接口保持原有流式上限。
- **API 描述**：新增 `GET /api/openapi.json`。路由在注册时同步记录，文档由实际路由表生成
  （OpenAPI 3.1，含方法、路径与鉴权要求；`/api/auth/*` 与 `/api/health` 标记为免鉴权），
  因此不会与 mux 漂移。请求/响应体为自由 JSON，文档不臆造 schema。
- **应用级指标与路由拆分**：`/metrics` 增加 `nemesis_tasks_active`、`nemesis_tasks{label=状态}`
  （含 `queued` 桶）、`nemesis_intercept_pending`、`nemesis_tool_calls_total{tool,action}`、
  `nemesis_llm_calls_total{outcome}` 与 `nemesis_llm_tokens_total{direction}`；这些指标在抓取时
  从权威状态计算，不做生命周期记账。每个响应新增 `X-Request-ID`（沿用调用方值），5xx 与慢请求
  日志会带上它。283 条 `/api` 路由从 `server.go` 拆到 `server/routes.go`。
- **前端静态检查清理**：修复了条件调用 Hook（调试视图的 `useIsLg`）、`forEach` 回调返回值、
  浮动 Promise、空 `catch` 块等 error 级 lint 问题；补齐了表单 label 与控件的 `htmlFor`/`id`
  关联，并为可点击的产物行、Skill 树节点补上 `role="button"`、`tabIndex` 与 Enter/Space
  键盘处理（原本只有鼠标用户可用）。`exploration-graph.tsx` 中的 NUL 分隔符改为 `\u0000`
  转义（文件此前被工具当成二进制，导致依赖扫描漏判）。error 级 lint 现为 0，CI 由
  advisory 改为阻塞门禁；仅 `useSemanticElements` 因“容器内含按钮、不能嵌套 button”
  降为 warning。
- **登记产物的对话框**：此前在文件列表里点一下文件名就立即开始分析，而「备注」栏排在文件列表
  上方——还没选文件就先被要求写备注，也容易误点。现在改为先选中文件、再写备注、最后点
  「登记并分析」（没选中文件时按钮不可用，在备注栏按回车等同点击）；对话框里新增搜索，以及
  默认开启的「只显示可分析的文件」过滤（按扩展名判断，没有扩展名的文件视为可分析）。
- **产物列表标出文件已丢失的产物**：`GET /api/reverse/artifacts` 的响应新增 `missing` 字段，
  列出样本文件已不在磁盘上的产物 id；它是磁盘上的现状，不写入产物记录。对这类产物调用
  `POST /api/reverse/artifacts/{id}/probe` 现在返回 `409` 并保留已有的分析结果。
  `POST /api/reverse/artifacts/{id}/memory` 在文件丢失时返回 `reason: "file_missing"`。
- **内置 REA 升级到 6.9.0**（自 6.7.0）：源码按上游源码树整体替换，`npm ci` 后重建
  `dist/`。工具面明显扩大——MCP **207 → 255**、CLI **153 → 196** 个命令；`db/testdata/rea-mcp-tools.txt`
  已按真实 `tools/list` 刷新（新增 48 个、移除 0 个）。6.9.0 带来 AgentEnv 环境与桌面构建机
  （`start_build_computer` / `act_on_build_computer`）、Android JNI 绑定与 R8 mapping、更多
  交付产物静态检查（PE 证书/导入/load-config、ELF notes/unwind、IL2CPP、Python pyc、V8 code cache、
  NTFS journal 等）、以及 `retained-evidence` 引用与分页视图。
  **Node 门槛提高到 `^22.23.4 || ^24.22.1 || >=26.12.1`**（22.19/24.11 不再被入口接受）；
  Dockerfile 与部署文档同步。技能侧同步了上游 5 篇 references，并新增 `environments.md` /
  `desktop-build.md` 两篇；平台版 `SKILL.md` 保留 NEMESIS 改造，只补了新能力的目标路由。
  技能自检的单篇 references 行数预算由 800 调到 1000，按上游原文保留而不是删知识。
  安全闸门把构建机动作并入「附加/执行」族（`act_on_build_*` / `stop_build_*`），并新增
  v4 迁移：只更新仍是 v2 模式的行，用户改过的规则不动。
- **并发与资源占用再优化**：MCP 建连由全局锁改为按 server 的锁，某个 server 的 90 秒
  握手不再阻塞其它 MCP 的会话创建；控制台/审计共用同一连接时会话级信号量与
  `tools/list` 缓存继续复用；冷图压缩在压缩前和写回前都确认 exploration 仍存在，
  任务被删除时不再白跑一次 LLM 或写回一个会撞 FK 的 digest。
- **收尾/关停/REA 会话三处并发收紧**：超时收尾的终局 planner 轮现在可被删除/关停取消
  （pause 仍刻意不打断），删除不再被数分钟的 LLM 调用卡到 drain 超时；`StopAll` 设置
  关停屏障阻止并发 `Run` 注册新循环，并等待 `inflight` 里的直达意图/目标分解退出后再关库；
  REA 控制台会话由 `sync.Mutex` 改为 ctx-aware 信号量（等待方可在请求超时后放弃，而不是
  被 25 分钟预热永久阻塞），并缓存 `tools/list`，审计不再逐符号重复枚举。
- **修复一批生命周期/通信缺陷**：REA 的 Ghidra 20 分钟超时现在也注入 stdio MCP 路径
  （此前 agent/审计仍用 REA 默认 330 秒）；MCP 建连握手加 90 秒上限，避免持有全局锁
  无限等待；后端退出时显式关闭缓存的 MCP 会话（norma 用 `exec.Command`，ctx 取消杀不到
  node）；agent 回合结束回收 Ghidra 孤儿进程；`Manager.Close` 关闭 enrich worker，
  不再在 `pg.Close` 之后继续写库；任务循环、直达意图、会话回合、目标分解、侧问 flush、
  冷图压缩等后台 goroutine 加 panic 兜底；`steer_work` 的存在性检查与入队改为原子；
  终态/暂停任务先做内存态判断再查库，去掉每秒一次的 `GetAgentByKey`。
- **移除 fuzz 的 source 模式与 harness 生成**：source 模式只把一段
  `LLVMFuzzerTestOneInput` 靶子编译后 fuzz，**不链接也不运行产物本身**，证明的是重写
  代码而非样本，容易把 harness 的崩溃误报成样本漏洞。`POST /api/reverse/artifacts/{id}/harness`
  与工作台的模式选择/source 输入/「从符号生成 harness」一并移除；binary 模式（AFL++ 直接跑
  ELF 本体）保留，并在 UI/文档中标注为「实验性 · 崩溃分诊，不是漏洞证明」。
- **有界 fuzzing 的执行后端可配置**：fuzz / GDB 观察 / 能力探测不再硬编码
  `docker exec nemesis-executor`，改为 `NEMESIS_EXECUTOR_MODE=auto|docker|ssh|local`
  （容器名 `NEMESIS_EXECUTOR_CONTAINER`、远程 `NEMESIS_EXECUTOR_SSH`/`_SSH_DIR`）。
  每次 fuzz 使用独立目录并自动清理；崩溃复现修正 env 赋值与 `timeout` 的顺序（此前
  带 `env` 时复现命令会 exit 127，导致假 clean）；加 GDB 内层超时与架构一致性检查。
- **执行器镜像可重建**：`docker/executor/Dockerfile` 补上构建期 `npm ci` 与编译（此前
  `node_modules` 被 `.dockerignore` 排除，运行时缺 `zod` 直接起不来）；Node 升到 22
  （REA 要求 `>=22.19`）；基础镜像升到 Debian 13（gdb 16 / clang 19 / AFL++ 4.21c）；
  rizin 仅在 x86_64 安装（官方无 Linux arm64 静态包）。`scripts/install_afl_qemu.sh`
  同步对齐到 AFL++ 4.21c，并补装 `python3-setuptools`（Debian 13 的 Python 3.13 没有
  `pkg_resources`，QEMU 的 meson 会以此失败）。

- **补丁对比增加函数级差异**：`/api/reverse/compare` 在段/节表之外，按 `objdump` 的符号块
  对指令序列做规范化后哈希，返回新增/删除/修改的函数，把 1-day 的审查范围从整段代码缩到
  几个函数；地址整体平移不会被误判为修改。
- **Fuzzing 支持纯二进制与源码两种模式**：新增 `mode=binary`（AFL++ 直接跑 ELF；执行器
  有 qemu_mode 时自动走 `-Q` 覆盖率引导，否则退回 `-n`，种子/字典/argv 模板/stdin）与
  工作台「Fuzz」页签；source 模式接入种子与字典。新增 `scripts/install_afl_qemu.sh`
  可在执行器内构建 QEMU 模式。崩溃用 gdb 复现，按“信号 + 崩溃点”去重并把取证副本写入
  `/var/crash/fuzz/`。source 模式新增 `POST /api/reverse/artifacts/{id}/harness` 与
  「从符号生成 harness」：按 bytes/cstring/file/none 生成可编译骨架（模板，不猜类型）。
- **macOS 上可观察 Linux ELF**：ELF 的 GDB 观察不再要求平台跑在 Linux；样本与
  `gdb_observe.py` 会送进 `nemesis-executor`，结果按原 payload 形状落库；暂存时保留
  文件名，确保 sudo/sudoedit 这类依赖 argv[0] 的程序行为不变。PE 观察改走
  外部 CDB wrapper（`NEMESIS_WIN_OBSERVE_CMD`，协议与 PowerShell 骨架见 `scripts/windows/`），
  未配置时返回 `windows_debugger_unconfigured`。没有 Windows 机器时可用 CI 的
  `windows-latest` 作业做 CDB 真机自检。
- **Windows 外部观察链路已真机验证**：在 Windows 11 ARM64（QEMU VM）+ CDB 10.0.26100.1
  上跑通 `notepad.exe` 断在 `ntdll!RtlUserThreadStart`（命中地址、34 个寄存器）。
  `scripts/windows/cdb_observe.ps1` 现在同时解析 x64 与 ARM64 的寄存器/栈格式（此前只认
  `rax=` 与 `# Child-SP`，ARM64 会退化成空事件）；`remote_observe.sh` 修掉 `-File '...'`
  的单引号被 cmd 原样传给 PowerShell 导致路径解析失败的问题；新增
  `scripts/windows/verify.sh` 与 opt-in 的 `TestWindowsObserveLive`，后者走服务端
  `runWindowsObservation` 全链路并断言能力卡可用。
- **新增已知 CVE 基准集**：`benchmarks/` 收录 14 个真实上游版本（bash/sudo/pkexec/libwebp/
  OpenSSL/nginx/OpenSSH 等），提供构建 recipe、静态符号检查与执行器内动态检查；当前
  12 个已实测构建、12/12 静态通过，动态 8 个通过（bash、dwebp、nginx、openssl 1.0.1f、
  OpenSSH ×3 命中 + sudo 1.9.5p1 **SIGABRT 真崩溃**）。二进制不入库。

- **内置 REA 升级到 6.7.0**（自 6.4.0）：源码按上游源码树整体替换并重建 `dist/`。
  工具面未变（MCP 207 个、CLI 153 个命令），因此拦截规则的 `mcp__rea_*` 前缀通配无需调整。
  6.6/6.7 带来的能力包括：新增可选的 Kuna 静态分析 provider、JavaScript 事实与 APK 多语言表的
  保留式查询、Ghidra 对 Windows ARM PE 与原始 m68k 的准入、`REA_JADX_OPERATION_TIMEOUT_MS`、
  Electron `BrowserWindow` 选项的静态解析，以及一批取消/清理与 MCP schema 契约的修复。
  技能侧只跟进上游 `references/` 的三篇文档（android / javascript / native-and-artifacts）。
- **REA 工具改为"常驻最热 + 按需取说明"**：207 个工具的 schema 合计约 3.4 MB（≈98 万 token），
  全量放进工具表不现实（去掉 description 只省 8%，按格式筛完仍有 48.6 万 token）。因此
  只把 8 个最常用的直接进工具表，其余走 `SearchExtraTools` 查说明（单工具中位数约 3k token）
  → `ExecuteExtraTool` 调用，用到才付。
- **技能不再门控工具**：`skills/reverse-engineer-anything/SKILL.md` 去掉 `mcps: rea`，
  退回成纯使用说明。此前声明它会让 REA 整族变成"必须先加载技能才可调"，智能体没加载时
  直接被拒（`not unlocked in this session`）——被拒的是调用，而说明本应按需查。
- **新增 [DEPLOY.md](DEPLOY.md)**：部署、首次配置、反向代理、数据备份、两条主流程的使用与安全边界。

### 新增

- **自我进化提案可看到具体改动**：卡片新增可展开的「具体改动」，显示这条提案注入到哪个
  角色的系统提示、应用后实际追加的完整文本（含平台包装语）、当前是否生效、注入次数与
  最近使用时间。此前卡片只展示提案正文，容易让人误以为它只是一个看板。
- **容器条目探测**：登记产物时枚举安装包 / ASAR / zip 的内层文件——ASAR 直接解析头部，
  zip 走标准库，MSI/NSIS/7z 等交给宿主上的 7-Zip；右侧「结构」页签新增「容器条目」。
  此前 REA 的 artifact graph 不建模 NSIS（实测返回 “Artifact has no child container
  entries”），安装包必须先手工解压、再逐个登记才能分析；现在登记后即可看到
  `$PLUGINSDIR/app-64.7z` 这类内层文件。确定是容器但宿主没有 7-Zip 时，探测如实返回
  `sevenzip_missing` 与安装提示；普通 PE 不会挂这条噪声。
- **Docker 镜像内置 `p7zip-full`**：安装包/固件的容器枚举与解包不再依赖操作者自行安装
  7-Zip；其余解包器（Binwalk/Unblob）仍按需接入。
- **跨任务经验库（MVP）**：新增 `task_learnings` 表与 `db.DistillTaskLearnings`。任务进入
  done/failed/timeout 后自动从 confirmed/fixed/resolved 漏洞提炼“目标格式 + 漏洞类型 +
  观察/验证手法 + 证据片段”，按 fingerprint 去重、同类模式强化；pending 猜测不进库。
  planner/worker 在新任务开始时按格式与关键词召回 top-5，作为假设注入并要求复验；
  同时提供 `search_learnings` 工具、`GET /api/learnings`、反馈接口与「系统 → 经验库」页面。
  经验只影响检索上下文，不自动改 prompt/skill。
- **受控自我进化**：`evolution_proposals` + `prompt_overlays`。同一模式在 ≥2 个任务中被
  确认（或失败路径被 ≥2 个任务重复撞到）后自动生成改进提案；通过内容安全扫描即自动应用
  为 planner/worker 运行时提示（无需逐条审批）。来源经验被标误报时相关 overlay 自动回滚；
  `系统 → 自我进化` 可查看/手动回滚/关闭自动模式。仍不改代码或 `skills/` 文件。
  完整说明见 [USAGE-LEARNING.md](USAGE-LEARNING.md)。
- **负经验**：blocked/exhausted 的意图自动提炼为“避开”经验，避免跨任务重复死路。
- **能力卡扩展**：新增有界 fuzzing（执行器 + AFL++/clang）、Android 设备（adb + frida）、
  Windows 外部 CDB 三项探测；不可用时给出具体安装/配置提示。
- **Android 运行时可用**：新增 `scripts/setup_android_emulator.sh`，在 macOS arm64 上
  安装 SDK/emulator/arm64 系统镜像、创建 AVD、启动无窗口模拟器并推送匹配版本的
  `frida-server`；能力卡改为搜索 Android SDK 常见路径与 `~/Library/Python/*/bin`，
  并用 `frida-ps -U` 做真实握手后才显示可用。JADX 静态侧接入
  `jadx-headless-mcp 0.7.1`（校验 audited SHA-256 后写入 `REA_JADX_MCP_JAR`），
  `inspect_android_package` 实测加载 9556 个类 / 3463 个资源。注册 `.apk` 产物时
  探测计划自动选择 `inspect-android-package`，不再把 APK 丢给 objdump。
  `references/mobile-native.md` 补充设备路径、版本匹配、授权边界与清理步骤；
  JADX 静态结论不再被当作运行时证据。
- **本机能力卡**：`GET /api/reverse/capabilities` 汇总运行观察（LLDB/GDB）、模拟执行
  （Python/Unicorn/pefile/capstone）、受控运行（sandbox-exec/bwrap + 用户命名空间）以及
  Ghidra/IDA/JADX 的配置状态；工作台左栏直接显示可用/不可用与补救提示，避免点下去才发现缺依赖。
- **IDA/IDAPython 可选工作流**：新增 `references/ida-workflows.md`，覆盖
  `REA_IDA_MCP_CONFIG` 接入、批量重命名/结构标注、Appcall 的边界、IDALib 与跨引擎交叉验证；
  IDA 仍是自带授权的可选 provider，不随包分发。
- **逆向对话可转为任务**：`POST /api/conversations/{id}/promote` 与工作台顶栏「转为任务」。
  会话保留为分析记录，新建一个挂同一产物的任务，后续获得 planner/worker、探索图与
  reporter 自动报告链；已在运行的任务会立即启动。
- **独立漏洞报告自动整理**：没有任务上下文的漏洞（逆向对话登记）不再永远停在「暂无详细
  报告」。`report_finding` 未交 `report` 时，平台按已落库的摘要、证据、产物身份与通用修复
  方向生成 Markdown；发现详情页的「生成报告/重新生成」对这类漏洞同步生成并保存。
- **`list_findings` 在逆向对话可用**：无探索图时按当前绑定产物读独立 findings 表，支持
  `artifact_id` 与 `limit`，不再直接返回「需要任务上下文」。
- **使用说明**：新增 [USAGE-DYNAMIC.md](USAGE-DYNAMIC.md)，覆盖运行观察（LLDB/GDB）、
  PE/ELF 模拟执行、受控运行沙箱与「按产物看漏洞」的 UI 步骤、API 示例、前置依赖和排错；
  README/DEPLOY 同步修正了「产物不能筛选」「沙箱仅 macOS」等过期描述。
- **非 macOS 沙箱**：受控运行在 Linux 上改用 `bubblewrap`（`bwrap`）：`read-only` 以只读根目录 +
  单独可写工作目录落地，`network-off` 以可写根目录 + 独立网络命名空间落地；缺少 `bwrap` 时
  返回可执行的补救说明，不会静默降级成直接运行。macOS 仍走 `sandbox-exec`。
- **ELF / Android `.so` 模拟执行**：新增 `scripts/elf_emu.py`，支持 AArch64/x86_64 ELF 的单个
  函数离线执行（`PT_LOAD` 映射、平台调用约定、`.rela.plt` 导入陷阱页与 `stubs` 覆盖、寄存器/
  返回值/导入调用回传）；与 PE 共用 `/emulate` 端点与前端卡片。吸收 MobileRE-Skill 的
  Android/native 审计与离线仿真思路，配套新增 `references/mobile-native.md`。
- **Linux 真机动态观察（GDB）**：Linux 主机上的 ELF 复用现有「运行观察」入口，由
  `scripts/gdb_observe.py` 在 GDB 批处理模式下采集断点命中、参数寄存器（SysV/ARM64）、
  调用栈与静态/运行时地址，输出与 REA/LLDB 同形 payload，因此落库、slide 计算、静态符号
  对齐与前端面板全部复用。缺少 gdb 时返回 `unavailable` 与安装建议。
- **漏洞 ↔ 产物绑定**：`findings.artifact_ids`（GIN 索引）记录每条发现来自哪些交付产物，
  `report_finding` 接受 `artifact_ids`，对话绑定的产物会自动挂上。漏洞详情显示「涉及产物」并
  可跳回工作台；`GET /api/reverse/artifacts/{id}/findings` 与发现列表的 `?artifact=` 筛选
  支持「按产物看漏洞」。任务视图也按 finding id 批量回查同一份关联。
- **受控运行（沙箱）**：`POST /api/reverse/artifacts/{id}/run` 按 `read-only`（默认）/`network-off`/`off`
  策略真实执行样本，断网与只读由 macOS `sandbox-exec` 强制，输出、退出码、超时与「疑似被拦截」
  一并回传并落一条探测。只读策略只放行临时目录，运行工作目录也在其中。
- **PE 函数模拟执行**：`POST /api/reverse/artifacts/{id}/emulate` 用 Unicorn 在用户态运行
  PE 的 x86/x86_64 函数（微软调用约定、导入返回 0、指令/超时上限），返回寄存器与返回值；
  可选依赖缺失时返回 `unavailable` 与安装建议，不影响静态分析。
- **任务可以挂交付产物**：新增 `task_artifacts` 关联表，建任务时可选已登记的产物；
  planner / worker / main 都能用 `list_artifacts` 拿到真实路径并直接交给 REA。
  此前产物的探测结果只活在逆向工作台，任务完全看不到它。
- **漏洞详情「重新生成」报告**：`POST /api/exploration/findings/{id}/report` 手动排队一次
  reporter 回合；详情页触发后每 5 秒轮询直到报告更新。用于补写历史漏洞、或在证据变化后重写。
- **对话路径的漏洞可自带报告**：`report_finding` 新增可选 `report` 参数（Markdown）。
  逆向工作台跑在对话里、没有 reporter 触发链，此前这类漏洞的「详细报告」永远为空。
- **worker 收口提醒**：连续 12 次工具调用没有任何写回（`record_fact` / `report_finding` /
  `insert_assets` / `update_finding_report`）时拦下一次调用并提醒收口，避免在同一个小问题
  （同一个断点、同一份脚本）上把预算耗光。实测同一任务从 238 条活动 / 17.5 分钟降到
  134 条 / 约 4 分钟，结论与报告不受影响。
- **任务产物可中途增删**：`POST/DELETE /api/tasks/{id}/artifacts`，任务详情「测试资产」
  里的产物卡片可直接添加或移除。样本常常是任务跑起来之后才拿到，创建时的选择不该是终局；
  `list_artifacts` 每次调用都读关联表，智能体下一轮就能看到。
- **大文件自动提高 PE 读入预算**：`inspect-pe-resources` 默认只读 64 MiB，超过就整条拒绝。
  现在探测前按文件大小把 `--max-file-bytes` 抬到刚好覆盖文件（上限 512 MiB），并相应放宽超时。
  实测 285 MB 的 PE 从「不可用」变成可用。
- **内置提示词支持升级**：此前只在空表时播种，改代码后已有部署永远拿不到新提示词。
  现在启动时同步：系统播种且未被编辑的提示词升级为新版本，UI 改过的一律不动。
- **动静结合：运行观察结构化落库**：新增 `artifact_runtime_sessions` / `artifact_observations`
  两张表。REA 一次观察里的**静态地址（file_address）与运行时地址（load_address）**、slide、
  参数寄存器、调用栈都落库，刷新不丢、可按函数查询。「结构」页签的符号表会标出每个函数的
  运行时命中次数，并可直接点「观察」把函数名送进观察表单——静态符号与动态命中终于对得上号。
- **观察表单支持程序参数**：解析 argv 之后的代码不带参数根本不会执行，断点会显示为未解析。
  之前表单没有参数输入，这类函数永远观察不到。
- **逆向技能补三篇参考**：地址空间换算（文件偏移 / RVA / VA / slide）、结构体恢复、
  反分析迹象与它对运行时证据的影响。方法参考了三个开源技能库并做了改写，
  来源与许可见 [`skills/THIRD_PARTY.md`](skills/THIRD_PARTY.md)。
- **技能自检进 CI**：`node scripts/skillcheck.mjs` 校验 frontmatter 名称与描述、相对链接
  可解析、单文件体积预算、不写死本机路径；只做静态检查，不执行技能内容。

### 修复

- **逆向工作台的三栏布局**：左右两栏此前只给 `defaultSize`，分栏库会把它换算成像素后按比例
  重新分配，窗口越窄两栏被压得越窄（写的是 17rem / 26rem，实际显示不到这个宽度），而中间的
  对话区一直很宽。现在按容器宽度计算初始布局，窗口够宽时左右两栏拿到各自的设计宽度
  （272 / 416px），余量归中间。窗口从窄拉宽后左栏被撑到 450px 以上的问题一并修复
  （分栏组改为量到容器宽度后再挂载）。
- **窄窗口下右侧面板展不开**：三个面板的最小宽度加起来是 896px，容器放不下时分栏库会放弃
  每一次布局调整——「展开面板」点了没有反应，按钮却显示「收起面板」。现在容器窄于这个下限时
  改用上下堆叠，和更窄的窗口一致（侧边栏展开时，对应窗口宽度不到约 1216px）。
- **打开历史会话时停在中间**：对话里的正文是滚动到附近才加载的，加载后内容变高，而页面只按
  消息条数判断是否贴底，于是最新一轮对话被挤出视野。现在跟随内容高度变化。
- **样本文件被移走或删除后只剩一句英文报错**：REA 在这种情况下只回一句「No app is open」，
  界面上看不出真正的原因。现在产物列表会标出「文件已丢失」，页头说明原因和登记时的路径，
  读内存、看结构列表时给出中文说明。「重新探测」改为直接拒绝并保留已有的分析结果——此前它
  会用一批失败记录覆盖登记时采集的节表与符号表。
- **REA 的失败回复被当成成功**：REA 把工具调用失败包装成正常回复（HTTP 200，带 `error` 对象）
  返回，后端此前只检查传输错误，于是打开样本失败后仍继续调用后续工具。现在会识别这种回复
  并直接报出原因。
- **调试页签的反汇编被挤没**：面板较窄时寄存器有最小宽度保底，反汇编只剩几十像素。现在按
  页签自身的宽度决定两者并排还是上下排列；读取失败时不再同时显示「已到未映射边界」。
- **空的右侧面板占着宽度**：从有会话的产物切到没有会话的产物时，右栏里只有一句提示，却仍占着
  原来的宽度。现在这种情况下自动收起；用户自己点过展开/收起或拖过分隔条之后就不再自动调整。
- **回滚后的进化提案无法重新启用**：`rolled_back` 此前是终态——前端只给 draft 显示「应用」，
  后端也拒绝应用该状态，同一 fingerprint 又不会再生成新提案，人工误回滚后只能改库。现在回滚
  卡片提供「重新启用」，重新插入 active overlay 并把状态改回 `applied`（手动启用不标记
  `auto_applied`），回滚原因与时间保留作审计；`rejected` 仍是终态。新增 DB 测试覆盖。
- **右侧「实时面板」部分页签空白**：宽屏下卡片缺 `flex-1`，窄屏堆叠时右栏没有固定高度，
  内部依赖 `h-full` 的「调试」页签高度算成 0，看起来像面板坏了；两处都补上高度来源。
- **新建任务表单精简**：主表单只留描述、目标、名称与上传；模板、分类、关联任务、企业范围、
  交付产物、任务级拦截规则与 LLM 链收进「高级选项」，并去掉逐字段的长说明。
- **拦截规则库读取失败时 fail-open**：`IsToolEnabled` 把 DB 错误当成"该工具不进闸门"，
  `Match` 把错误当成"没有规则命中"，于是数据库抖动或连接池耗尽恰好撞上规则缓存失效时，
  deny/ask 规则（含四条 REA 危险动作默认规则）整体失效、工具照常执行；同一文件的
  `HandleAsk` 在 DB 错误时却是 fail-closed。现在两处都把错误交回 guard，由 guard 阻止本次
  调用并记一条 block 审计；`intercept_enabled_tools` 的值损坏（非法 JSON）回退到默认名单
  而不是空集合。新增单测覆盖读失败、值损坏、正常匹配三条路径。
- **工作区文件管理可被符号链接逃逸**：`wsResolve` 只做词法检查，而 `wsRead` / `wsWrite` /
  `wsDownload` 都会跟随符号链接——agent 的 Bash 或解包产物在 `data/` 里留下一个指向根外的
  链接，就能经文件管理接口读写宿主任意文件。现在在词法检查之后再用 `canonicalPath`
  校验解析后的真实路径（新建路径也会检查最深的已存在祖先），根目录自身是符号链接时先解析
  再比较。新增单测覆盖目录链接、文件链接、根内链接、链接根与写入接口。
- **fuzz 崩溃归因处的 shell 注入**：崩溃复现命令用 Go 的 `%q` 拼接后交给 `sh -c`，而 `%q`
  不是 shell 引用，双引号内的 `$(...)` / 反引号仍会执行；崩溃文件名由被测样本自己创建
  （只校验了 `/tmp/fz_art/crash-` 前缀），等于让样本在执行器容器里执行任意命令。改用
  `shellQuote`，与其余 `executorRun` 调用点一致。
- **主 agent 后台 goroutine 无 recover**：编排 goroutine 不在 HTTP handler 的 `recoverPanic`
  覆盖范围内，一次 panic 会带走整个后端进程和所有在跑的任务。现在 recover 后记录栈、
  向活动流写一条错误并照常结束本回合；在途 LLM 调用计数改为 `defer` 归还，panic 时也不会
  让任务删除屏障一直等待。
- **逆向工作台交互**：调试页签的反汇编/寄存器/转储改为可拖动分隔；内存页切走再切回会恢复
  上次成功读取的地址与字节（按产物存 sessionStorage）；运行观察与受控运行增加「停止」，
  中断请求会取消服务端 context 并杀掉进程组。
- **内置工具的新参数不生效（升级库）**：`SeedTool` 首次插入后不再更新 schema，代码里后加的
  `report_finding.report` / `artifact_ids` 在既有数据库中对模型不可见——实测逆向对话里
  agent 明确说"这个工具版本没有 report 参数"，于是漏洞报告一直为空、产物也只能靠上下文绑定。
  启动时现在会把代码 schema 中缺失的顶层属性合并进 system 工具行，保留用户改过的描述与
  默认值；新增单测覆盖"只补缺失、不覆盖、幂等"。
- **数据库恢复后触发器永久静默**：调度器的水位线是绝对 id，从 dump 恢复后表内 id 回退，
  每行都被判成"已处理"，`on_tool_call` / `on_finding` 触发器再也不触发且不报错。
  实测 `last_toolcall_id=2995` 而 `activity` 最大 id 约 700，导致 reporter 一次都没跑、
  所有漏洞的详细报告都是空的。现在启动时把水位线钳到各表当前最大 id（只降不升）。
- **报告页运行中不刷新**：任务详情「报告」此前只在挂载时取一次，跑到一半停在「暂无报告」。
  现在运行中每 5 秒刷新，任务进入终态后停止。
- **PE 概览缺字段**：没有分析引擎视角时，退回解析 `inspect-with-objdump file_headers`，
  显示容器格式、架构、入口点（285 MB 的 PE 此前连"其实是 32 位"都看不出来）。
- **内存页签的默认基址**：改为从分节表的最小 VMA 向下对齐推导，不再按格式写死
  （同名 `win-x64.exe` 可能是 32 位 NSIS 存根，写死 `0x140000000` 会读到未映射地址）。
- **发现详情的重复 React key**：复测面板与流量面板在同一个父节点下都用 `key={id}`，
  控制台一直报 `Encountered two children with the same key`。改为带前缀的 key。
- **LLDB 断点符号名**：符号表/objdump 显示 `_main`，而 LLDB 只认 `main`（`b _main`
  得到 pending）。从符号表复制过来的名字现在由服务端归一化，双下划线与 C++ 修饰名保持原样。

## [0.1.1] - 2026-10-14

### 修复

- **修掉两个上游遗留的坏测试**——它们让整个测试套件长期处于红的状态，也就没人愿意给它加门禁：
  - `agent`：`TestGraphOverviewExpandsAssociatedCompanyScope` 断言 `graph_overview` 载荷里
    内嵌的 `coverage.scope` / `company_scope` / `company_keywords`，而生产端早已把这些从载荷里
    去掉（每轮重复携带大量字符串、对规划决策价值有限，见 `agent/tools.go` 的 coverage 段注释）。
    改为直接读回公司的范围规则——"范围确实配进去了"这个意图不变，不再依赖已删的键。该测试在
    未改动的上游副本上同样失败，确属上游遗留。
  - `llmrec`：`TestSideUsageRecordedOnceOnConsumerCancellation` 直接读写 `llm_usage`，而这张表
    由 Go 侧 `EnsureLLMUsageTable()` 创建（`schema.sql` 里没有，生产由 `server/manager.go` 启动时
    调用），测试却默认"表已存在"——于是只在被别的进程初始化过的库上通过。已显式确保建表。

### 修复

- **MCP 工具控制台复用同一条连接**：第一版每次调用都新起 MCP 进程，于是 REA 这类**会话式**
  服务器用不了——`open_binary` 的状态活在进程里，调用一返回子进程就被 `exec.CommandContext`
  杀掉。实测现象：`open_binary` 对 asar 成功，紧接着 `inspect_artifact` 报 "No app is open"。
  现在按 server 保活一条连接（挂在服务端长生命周期 ctx 上），同 server 的调用串行复用；
  命令/参数/环境/传输变更时自动重建，连接出错时丢弃重连。

### 新增

- **CI 门禁**（`.github/workflows/ci.yml`）：`go build` + `go vet` + 逐包测试 + 前端 `tsc --noEmit`。
  原仓库只有发版 workflow、没有测试门禁，坏测试因此能一直躺着。
  测试步骤**每个包用独立的空库**：这些测试会互相污染（同一个库里残留的任务/公司/资产会让别的包的
  断言失败），实测共用一库时全量跑是红的、逐包跑才全绿。

- **复测历史纳入报告导出**：一条漏洞"修了没有"此前只活在线界面上，报告一导出就丢。现在
  Markdown 汇总与「一漏洞一文件」打包都会带一节「复测历史」（按时间正序，含每次的结论、状态、
  摘要、复测条件与证据）。做法沿用既有的导出模式：在 `DBFinding` 上挂导出用字段（与
  `TrafficBindings` 同理），由导出处理器用一次批量查询填入，载入失败不阻断导出但记日志。
  任务归档包仍未包含复测、也未自动关联流量包（README 已如实更新）。

- **复测历史随任务归档/还原**：归档清单新增 `finding_retests`（连同还原白名单），任务归档一圈
  回来不再是"这个洞修了没有"一无所知。会话不在归档范围内，所以还原时复测的 `conversation_id`
  会被置空并给出降级提示（结论与证据完整保留）；旧归档没有该表时原样跳过。
- **复测可关联流量证据**：`retester` 原本一个流量工具都没有。现给它与 reporter 同款的
  读/写入口（`traffic_search` / `traffic_get` / `traffic_blob` / `get_finding_traffic` /
  `bind_finding_traffic`），并在其提示词里写明纪律：**域名与时间只用于筛选、不证明归属**，
  核实后再按复现顺序绑定，没有确切匹配就如实说明未绑定。
  刻意**不做**"按时间窗自动绑定"——流量快照表没有会话/任务列，按时间归属会把并发运行的无关
  流量当成证据，违反平台既有的证据纪律。
  - 踩坑记录：这个绑定必须放在 `seedFindingWorkflowTools` **之后**独立执行。第一版塞进了那段
    迁移内部，结果 `AddAgentToToolBinding` 先把 retester 追加进 `traffic_search` 的 agents，
    破坏了紧随其后那段迁移"agents 仍等于旧默认值时才升级"的守卫，**reporter 从此拿不到
    traffic_search**——由 `TestFindingWorkflowReporterBindsBeforeWritingReport` 当场抓出。

### 变更

- **镜像发布改用 GitHub Container Registry（ghcr.io）**：原先推 Docker Hub 需要仓库配置
  `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`，没配时 v0.1.0 那条发布还被判成红。现在用内置的
  `GITHUB_TOKEN`（job 级 `permissions: packages: write`），**不需要任何 secret**；镜像名跟随
  仓库所有者（`ghcr.io/${{ github.repository_owner }}/nemesis`），fork 或改名都不会对不上。
  compose 侧改为 `image: ${NEMESIS_IMAGE:-ghcr.io/yujiangjunqizhu/nemesis}:${NEMESIS_TAG:-latest}`，
  `.env.example` 增加 `NEMESIS_IMAGE`，换命名空间只改一处。
  注意：GHCR 上的包默认继承仓库可见性（私有仓库 → 私有包），要让别人免登录拉取，需在
  Packages → Package settings 里把可见性改为 public（仓库本身可继续私有）；私有包则要
  `docker login ghcr.io`（PAT 勾 `read:packages`）。

### 移除

- **下线 `POST /api/gc` 空接口**：它恒返回 `{"removed": 0}`，代码注释写着 "GC not yet implemented"，
  前端 `api.gc()` 也从未被调用。与其保留一个假装在干活的接口，不如删掉——真做资产回收需要先有一套
  明确的"什么是垃圾"策略（当前资产模型里没有 TTL/孤儿的概念），静默删用户资产是更坏的选择。
  后端路由与桩函数、前端客户端函数、mock 路由三处一并删除。

### 文档

- 新增 [`NOTICE`](NOTICE)：列明本项目版权、对外部两个参考项目的致谢（含各自许可），以及本项目所做的修改。
- README「来源与致谢」压缩为一句话提及 + 致谢（原先逐条罗列上游改动，读起来像上游的文档）；
  同时注明 ARTEX 上游仓库现已不可访问。

## [0.1.0] - 2026-10-14

### 逆向工程

#### 新增的功能

- **内置 REA 逆向工程能力**：[REA](https://github.com/morluto/rea)（MIT，Copyright (c) 2026 morluto）v6.4.0 的源码收录于 `rea/`，由平台以 stdio MCP 方式内置启动（`node rea/scripts/rea.mjs mcp`），实测暴露 207 个逆向分析工具，覆盖二进制 / 安装包 / 固件 / 脚本 / Electron 等交付产物。工具经 `skills/reverse-engineer-anything`（frontmatter `mcps: rea`）门控解锁，不默认铺满每个 agent 的工具表。
- **新增内置 agent「逆向漏洞挖掘」**（key `reverse`）：面向交付产物的独立逆向 agent，自己规划、自己执行、自己对抗式验证；默认绑定资产与漏洞回写工具，并默认可见逆向技能。

### 修复

- **逆向拦截闸门覆盖不全**：原先 4 条规则是**逐个枚举工具名**的，实测漏掉了 14 个"真执行/真抓取/真落盘"的工具（`start_adb_app`、`capture_web_screenshot`、`observe_native_*`、`extract_artifact` 等在旧版就已存在）。改为**按动词族**设闸（`start|resume|load|install|push`、`*_console`/`*_command`、`capture_*`/`observe_*`、`pull_adb_*`/`read_adb_*`、`extract_*`/`export_*`），上游再加调试器也不会漏。已有库通过 v2 迁移就地拓宽（只动仍是旧正则的行，用户改过的不碰）。
- **ScopeSentry 技能的 frontmatter 解析**：`skills/scopesentry/SKILL.md` 的头部此前把 `## name:` 写在分隔线之间，YAML 解析失败导致技能名与描述为空、按名取不到该技能。现改为合法 frontmatter，并补上 `mcps: ScopeSentry` 以对齐代码注释里既定的门控意图。
- **内置依赖的 Node 版本**：Dockerfile 的 Node 由 20 升到 22——REA 要求 `^22.19 || ^24.11 || >=26`，Node 20 下内置的逆向 MCP 起不来。

### 文档

- **README 清掉上游作者的痕迹**：删掉「交流群」整节（那是上游作者的微信公众号 SecSentry 与二维码
  `screenshots/wx.png`——不是本项目的社群，留着会把访客导流到原作者）与「参考」节（指向上游参考项目
  oritera/Cairn）。
- **移除 13 张上游界面截图**：它们展示的是 ARTEX 的界面（旧标志、旧品牌、旧单组导航、旧配色），与本
  仓库当前版本已不一致，接在 README 开头的「截图预览」里会让人以为项目没改。截图待补。上游署名与
  许可（AGPL-3.0 / MIT）原样保留在「来源与致谢」。

### 变更

- **内置 REA 升级**：`rea/` 由 `e05d3399f` 升到上游 `b3c5672ce`（相差 294 个提交，其中 200 个是修复）。本次新增 16 个工具（无移除），新增 GDB / Rizin / Cutter 调试器族与 `inspect_rust_binary`、`inspect_electron_fuses`、`inspect_with_objdump`、`search_bytes` 等。接口未变（启动器路径、`doctor --json` 结构、Node 要求都一致），故 MCP 种子、doctor 端点、`/reverse` 工作台无需改动。
- **内置逆向技能升到上游 v42**（正文 285 → 341 行，4 个 references 更新）。适配点：把 `mcps:` 指向内置 `rea` 执行器，并把所有 `npx -y rea-agents@latest` 指引换成内置启动器 `node rea/scripts/rea.mjs`——本仓库内置 REA，不联网、不装 npm 包。
  - **未收录**上游同时新增的 `rea-ci-tests-audit` 技能：它审的是 **REA 自己的 CI 与测试套件**（面向 REA 维护者，不是逆向分析），且它的正文要求遵循 `AGENTS.md` / `docs/testing.md` / `CONTRIBUTING.md`——这三份文件在本仓库都不存在（REA 的 `docs/` 与仓库级文档我们没有内置），收进来等于让 agent 去读不存在的路径。它还自带一份 `agents/openai.yaml`，与本平台的 MCP 接法无关。
- **重命名 ARTEX → NEMESIS**：Go module 路径、二进制名、环境变量前缀（`ARTEX_*` → `NEMESIS_*`）、Docker 镜像与服务名、前端品牌与登录用户名、脚本与文档全部统一。上游版权与许可（AGPL-3.0）按 §5 保留，来源与致谢见 README。
- 本地安装脚本（`install.sh`）与 Dockerfile 现在会编译内置的 `rea/`（其 `dist/` 不入库）；裸机缺 Node 时会在安装阶段给出明确提示。

### 新增的护栏

- `db/testdata/rea-mcp-tools.txt`：内置 REA 的工具清单快照（207 个）。配一条漂移测试——凡属"附加/执行、抓取、读设备、落盘"族的工具，拦截规则必须命中。**下次升级 rea 时刷新快照，测试会把任何新的动态工具逼到闸门面前。**

## [0.3.15] - 2026-10-07

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `ARTEX`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
