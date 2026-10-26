# 动态能力使用说明（运行观察 / 模拟执行 / 受控运行）

本文覆盖逆向工作台里三条会**真正执行样本**的路径。三条路径解决的问题不同，不要混用：

| 能力 | 什么时候用 | 在哪 | 依赖 |
|---|---|---|---|
| 运行观察 | 要知道某个函数被调用时参数/返回/调用栈是什么（真机） | 右栏「运行」→「开始观察」 | macOS: LLDB + 开发者工具权限；Linux: `gdb` |
| 模拟执行 | 只要一个纯函数的结果（校验/解密/解析），不想跑整程序 | 右栏「模拟执行（Unicorn）」 | `python3` + `unicorn`（PE 还需 `pefile`） |
| 受控运行 | 想看样本启动后做了什么，但要求断网/只读 | 右栏「受控运行（沙箱）」 | macOS: `sandbox-exec`；Linux: `bubblewrap` + 用户命名空间 |

## 0. 先看「本机能力」

工作台左栏的能力卡会探测：运行观察（LLDB/GDB）、模拟执行（Python + Unicorn，PE 还需
pefile）、受控运行（sandbox-exec / bubblewrap + 用户命名空间）、Ghidra/IDA/JADX 配置。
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
- 观察本身不套沙箱：LLDB 的进程归属跟踪依赖 setuid `ps`，沙箱里无法 exec。

## 2. 模拟执行（PE / ELF）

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

## 3. 受控运行（沙箱）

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

## 4. 对话转任务与报告

- 逆向对话顶栏「转为任务」：保留会话、新建挂同一产物的任务，后续走 planner/worker 与
  reporter 自动报告。对话历史不会自动导入任务，但产物和已有发现都还在。
- 对话里登记的漏洞没有 reporter：`report_finding` 没带 `report` 时，平台会按摘要、证据、
  产物身份自动整理一份 Markdown；详情页「生成报告 / 重新生成」可同步重做。
- `list_findings` 在对话里按当前产物列出已登记漏洞；传 `artifact_id` 可看其它产物。

## 5. 按产物看漏洞

- 对话里登记的漏洞会自动绑定当前产物；`report_finding` 也接受显式 `artifact_ids`。
- 漏洞详情「涉及产物」可跳回工作台。
- 工作台顶栏「相关发现 N」直接进入 `发现 → ?artifact=<id>`。
- 发现列表按产物筛选时，左下角会出现可清除的「产物 #id」标记。

## 6. 常见问题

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