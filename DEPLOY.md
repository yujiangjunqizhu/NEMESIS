# 部署与使用

面向自建部署：从零把 NEMESIS 跑起来，并说明两条主流程（逆向工作台、任务模式）怎么用。

- [1. 前置条件](#1-前置条件)
- [2. 部署](#2-部署)
- [3. 首次配置](#3-首次配置)
- [4. 反向代理与 HTTPS](#4-反向代理与-https)
- [5. 数据、备份与升级](#5-数据备份与升级)
- [6. 使用：逆向工作台](#6-使用逆向工作台)
- [7. 使用：任务模式](#7-使用任务模式)
- [8. 安全与合规](#8-安全与合规)
- [9. 常见问题](#9-常见问题)

---

## 1. 前置条件

| 组件 | 要求 | 说明 |
|---|---|---|
| PostgreSQL | 14+（推荐 16） | 唯一必需的外部依赖 |
| LLM | Anthropic 或 OpenAI 兼容接口 | 在 UI 里配，或用环境变量 |
| Node.js | ≥ 22.23.4 或 ≥ 24.22.1（REA 要求 `^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1`） | Docker 镜像已内置；单二进制部署需自行安装 |
| 分析引擎 | Ghidra（需 ≥ 12.2）/ objdump / LLDB / Frida… | **全部可选**，缺哪个对应能力就报「不可用」，不影响平台启动 |

内存建议：4 GB 起步。逆向大文件时 REA 的峰值内存约为文件体积的 3 倍（实测 298 MB 的 PE 约 1 GB）。

## 2. 部署

### 方式一：Docker Compose（推荐）

```bash
git clone https://github.com/yujiangjunqizhu/NEMESIS.git
cd NEMESIS
cp .env.example .env      # 填 POSTGRES_PASSWORD（必填）
docker compose up -d
```

- 镜像：`ghcr.io/yujiangjunqizhu/nemesis:latest`，多架构（amd64 / arm64）。
- 端口：`8787` 前端 + API；`8788` 流量录制代理（compose 已只绑到 `127.0.0.1`）。
- 挂载：`./data`（数据与密钥）、`./skills`（技能，改了不用重建镜像）、`./samples`（样本，容器内只读）。
- 需要动态调试（Frida / LLDB / gdb）时 compose 已加 `SYS_PTRACE`。

> 本机 `docker compose build` 需要预编译二进制（`dist/<arch>/nemesis`），
> 先用 `./build.sh --target linux/amd64` 生成；只想跑起来的话直接 `pull` 即可。

### 方式二：单二进制

```bash
./build.sh --target linux/amd64     # 产物在 dist/nemesis-linux-amd64/
# 打包：NEMESIS_PACKAGE=1 ./build.sh --target linux/amd64
```

解压后在目标机上：

```bash
cd rea && npm ci && npm run compile && npm prune --omit=dev && cd ..
./start.sh
```

- **必须用 `start.sh` 启动**，不要直接跑 `./nemesis`：页面的「一键更新」依赖它的守护循环换装。
- 前端已内嵌（`-tags embedui`），不需要再起 Node 服务。

### 方式三：源码运行（开发）

```bash
# 后端（需 PostgreSQL）
export NEMESIS_PG_DSN='postgres://user:pass@127.0.0.1:5432/nemesis?sslmode=disable'
go run ./cmd/nemesis -addr :8787 -proxy :8788

# 前端（另一个终端）
cd web && npm ci && npm run dev        # http://localhost:3000
```

前端开发服务器会把 `/api` 代理到 `NEMESIS_API_BASE`（默认 `http://127.0.0.1:8787`）。

### 方式四：安装脚本

```bash
./install.sh     # 检测 Docker，可选「全部 Docker」或「本地编译运行」
```

## 3. 首次配置

1. 打开 `http://<host>:8787`，首次进入 `/setup` **设置管理员密码**（至少 8 位）。
   用户名固定为 `NEMESIS`——当前是单用户模型，没有账号体系。
2. 进「设置 → LLM 配置」添加模型配置（或部署前设 `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`；
   OpenAI 兼容接口另设 `NEMESIS_LLM_BASE_URL`）。
3. 建议按需确认三个开关：
   - **流量捕获**（默认关）：开了才会把 HTTP 请求记进「流量」，供任务绑定证据。
   - **Agent 自动绑定流量**（默认关）：让 worker 在报漏洞时自动关联录到的请求。
   - **工具自动批准**：见 [第 8 节](#8-安全与合规)。
4. 逆向工作台还需要指定样本目录（「逆向分析」页的产物根目录），默认是可执行文件同级的 `samples/`；
   只有该目录内的文件能被登记与分析。

## 4. 反向代理与 HTTPS

前端与 API/SSE 同源，公网只需开放 443。**SSE 必须关闭缓冲**，否则页面能打开但活动流一直转圈：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 只有 SSE 需要走独立域名时才要在**构建期**设 `NEXT_PUBLIC_SSE_BASE`（静态构建时固化，运行时设无效）。

## 5. 数据、备份与升级

**数据在哪**

| 路径 | 内容 |
|---|---|
| PostgreSQL | 任务、发现、资产、会话、LLM 用量 |
| `data/` | SQLite 索引、流量录制、会话文件、`jwt.key` |
| `data/traffic/_ca/` | 录制代理的 MITM CA（要抓 HTTPS 时需被客户端信任） |

**备份**：`pg_dump` + 打包 `data/` 即可。`jwt.key` 决定已签发 token 是否继续有效，务必一起备份。

**升级**

- Docker：`docker compose pull && docker compose up -d`（启动时自动迁移 schema）。
- 二进制：页面「一键更新」，或替换二进制后重启 `start.sh`。
- 迁移是幂等的 `CREATE IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`，可直接从旧版本升级。

> 从备份恢复数据库后，调度器会把触发水位线自动钳到当前最大 id（见 CHANGELOG）。不钳的话，
> 触发器会永久静默、漏洞报告永远不会自动生成。

## 6. 使用：逆向工作台

路径：左侧「逆向分析」（`/reverse`）。三栏布局，栏宽可拖动。

1. **登记产物**：把样本放进产物根目录 → 点「登记产物」选中它。登记时会自动跑一遍指纹与结构探测，
   结果在左栏「概览」和「平台对这个文件跑了哪些检查」里；不可用的探测会给出原因，不是静默失败。
2. **对话**：中栏选智能体（默认「逆向漏洞挖掘」），空态会按产物格式给一键任务。
   智能体自己决定调哪些 REA 工具，右栏实时显示它查到了什么。
3. **右栏四个页签**：运行（寄存器/调用栈/运行观察）、结构（段表/节表/符号/反汇编）、
   内存（hex dump，基址按分节表推导）、调试（反汇编 + 寄存器 + 转储）。
4. **运行观察**：右栏「运行」页签。macOS 走 LLDB（需要开发者工具权限），Linux ELF 走 GDB
   （需要 `gdb`）。断点用函数名或地址，程序参数按空格分隔；命中结果含静态/运行时地址、
   参数寄存器与调用栈，落库后可回看。
5. **模拟执行**：右栏「模拟执行（Unicorn）」。PE 与 ELF（含 Android `.so`）都支持，填导出名、
   `0x` 地址或 `entry`，再填参数；高级选项可指定 PE 加载基址（应用 `.reloc`）或覆盖导入返回值。
6. **受控运行**：右栏「受控运行（沙箱）」。默认 `read-only`（断网 + 只读）；Linux 需要
   `bubblewrap` 且允许用户命名空间（Docker 默认 seccomp 会拦，见第 8 节）。
7. **转任务**：对话顶栏「转为任务」会新建一个挂同一产物的任务，后续获得 planner/worker、
   探索图与自动报告；会话本身保留为分析记录。
8. **产出**：确认的漏洞用 `report_finding` 写入「发现」，可同时带上 Markdown 详细报告
   （对话路径没有 reporter 智能体，报告由分析者一并提交）。漏洞会自动关联当前产物，
   发现列表支持按产物筛选。

更细的步骤、API 示例与排错见 [USAGE-DYNAMIC.md](USAGE-DYNAMIC.md)。

**关于「读不全」**：REA 对单个文件的读入预算默认 64 MiB（`inspect-pe-resources` 可通过
`--max-file-bytes` 提到 512 MiB），托管程序集分析硬上限 128 MiB。大安装包建议先拆包
（7z 等），把组件逐个登记——每个组件都能跑满全部探测，Ghidra 本身不受这个预算限制。

## 7. 使用：任务模式

路径：「任务」→「新建任务」。任务的目标是**网络资产**（域名 / IP / 服务 / 端点），
也可以挂**交付产物**（逆向工作台登记的二进制），两类目标可以同时存在。

1. **描述 + 目标**：写清要达成什么。只写 URL / 域名时，平台会自动建站点并加入范围。
2. **交付产物**（可选）：勾选已登记的产物，任务里的智能体会用 `list_artifacts` 拿到真实路径，
   直接用 REA 打开——不需要把路径手写进目标描述。
3. **LLM 配置链 / 超时 / 覆盖度**：按需调整。
4. 运行中可看：会话（planner 与各 worker）、探索链路（起点→目标→意图→事实→漏洞）、
   发现、测试资产、拦截审批。
5. **报告与流量**：
   - 每条漏洞确认后，reporter 智能体会自动写详细报告；旧漏洞可在详情页点「重新生成」。
   - 开了流量捕获后，worker 的 HTTP 请求会经过录制代理，报漏洞时可按 baseline / proof /
     verification 绑定具体请求。
6. **收口提醒**：worker 连续 12 次工具调用没有任何写回时会收到一次提醒，避免在同一个
   子问题（同一个断点、同一个脚本）上把预算耗光。硬上限是「智能体管理」里的 `max_turns`。

## 8. 安全与合规

**这是攻击性工具，部署方对使用负责。**

- **单用户**：用户名固定 `NEMESIS`，一个密码、一个工作区。多人共用等于共享一个可执行任意命令的
  远端环境——请一人一实例，或只部署在可信网络内。
- **工具自动批准**：`intercept_full_authorize` 打开时智能体所有工具调用都自动放行（保留审计）。
  对外开放前请确认这是你想要的；关掉后每次调用会进入「拦截审批」。
- **样本会被真实执行**：「运行观察」与动态调试会把样本作为子进程启动，样本的外联与写文件都会
  真实发生。只在可接受副作用的样本上使用。同一面板的**受控运行**默认采用 `read-only`（断网 + 只读，
  写入只放行临时目录）：macOS 由 `sandbox-exec` 强制执行，Linux 由 `bubblewrap`（`bwrap`）执行；
  LLDB/GDB 观察本身不套沙箱，需要强制约束时请用受控运行。Linux 容器要启用 bwrap 需要允许用户
  命名空间：Docker 默认 seccomp 会拦下 `unshare`，可在 compose 里加
  `security_opt: ["seccomp=unconfined"]`（会放宽隔离，自行权衡）或使用 privileged 容器。
- **流量录制**会解密 HTTPS（需信任 `data/traffic/_ca/`），不要把代理端口暴露到公网。
- **许可证**：AGPL-3.0。以网络服务形式提供给他人使用时，必须向这些用户公开对应的完整源码。

## 9. 常见问题

**Q：`/reverse` 里 PE 的资源 / 托管元数据探测显示「不可用」**
平台会自动按文件大小把 PE 资源探测的读入预算抬到覆盖文件（上限 512 MiB）。仍不可用的通常是
**托管程序集**：REA 要求把整个 PE 常驻内存，硬上限 128 MiB。另外超过 512 MiB 的文件仍需拆包。
拆包后逐个登记组件，每个组件都能跑满全部探测。

**Q：模拟执行显示「能力未安装」**
PE 与 ELF 模拟都依赖可选的 Python 组件：`pip install --user unicorn pefile capstone`
（Docker 镜像已内置；ELF 只用 unicorn）。未安装时只有这一项不可用，静态分析与其它探测不受影响。

**Q：Linux 上受控运行报「需要 bubblewrap」**
安装 `bubblewrap`（Debian/Ubuntu: `apt-get install bubblewrap`）。容器里还需要允许用户命名空间，
默认 seccomp 下 `bwrap` 会失败；见上文 compose 的 `security_opt` 说明。

**Q：开箱的私有 HTTPS 站点抓不到包**
在客户端信任 `data/traffic/_ca/mitmproxy-ca-cert.pem`；或在设置里确认流量捕获已开启。

**Q：Windows / macOS 上动态调试不可用**
macOS 需要 `DevToolsSecurity -enable`；Linux 需要 ptrace 权限（容器加 `SYS_PTRACE`）。

**Q：任务跑完没有自动报告**
先确认调度器触发了 reporter：`scheduler_state.last_toolcall_id` 不应大于 `activity` 的最大 id
（恢复数据库后由启动逻辑自动修正）。仍为空时在漏洞详情页点「重新生成」。

**Q：Ghidra 启动超时**
REA 启动 Ghidra 的默认预算是 330 秒；平台注入 `REA_GHIDRA_STARTUP_TIMEOUT_MS=1200000`（20 分钟）。
大文件首次导入仍可能超时，可先拆包。

**Q：测试怎么跑**

```bash
NEMESIS_PG_PASSWORD=<你的密码> ./scripts/test.sh          # 每包独立库
NEMESIS_PG_PASSWORD=<你的密码> ./scripts/test.sh ./server  # 单包
```

不要直接 `go test ./...`：多个包会并行跑在同一个库上，互相污染。
