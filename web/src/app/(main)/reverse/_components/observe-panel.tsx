"use client";

import * as React from "react";

import { AlertTriangleIcon, CheckIcon, PlayIcon, PlusIcon, Square, WaypointsIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type {
  ContainedRunReply,
  EmulateReply,
  ObserveBreakpoint,
  ObserveEvent,
  ObserveReply,
  RuntimeReply,
} from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

const DEFAULTS = { duration: 10, events: 200, argRegs: 4, frames: 6 };

function StatusNotice({ reply }: { reply: ObserveReply }) {
  if (reply.status === "ok") return null;
  const tone = reply.status === "unavailable" ? "text-muted-foreground" : "text-destructive";
  return (
    <div className={`rounded-md border border-dashed px-3 py-2.5 text-sm ${tone}`}>
      <p>{reply.message || "观察失败。"}</p>
      {reply.remediation && <p className="mt-1 text-xs">{i18nT("建议：")}{reply.remediation}</p>}
      {reply.code && <p className="text-muted-foreground mt-1 font-mono text-xs">{reply.code}</p>}
    </div>
  );
}

// EventRow 渲染一次断点命中：寄存器、调用栈回溯、线程与地址。实时面板里展示
// 智能体自己跑出来的观察时也用它，所以导出。
export function EventRow({ e }: { e: ObserveEvent }) {
  return (
    <div className="flex flex-col gap-1.5 border-b py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted-foreground font-mono text-xs">#{e.sequence}</span>
        <code className="text-primary font-medium">{e.symbol || e.selector || "?"}</code>
        <span className="text-muted-foreground text-xs">+{e.elapsed_ms}ms</span>
        <span className="text-muted-foreground text-xs">thread {e.thread_id}</span>
        {e.receiver_class && (
          <Badge variant="outline" className="text-[10px]">
            {e.receiver_class}
          </Badge>
        )}
        {/* 静态地址和运行时地址并排：两个数之间的差就是 slide。只给运行时地址时，
            用户没法把它和「结构」页签里的符号表对上号。 */}
        <span className="text-muted-foreground ml-auto flex items-center gap-2 font-mono text-xs">
          {e.file_address && (
            <span title={i18nT("静态地址（文件内）")}>file {e.file_address}</span>
          )}
          <span title={i18nT("运行时地址（加载后）")}>load {e.load_address}</span>
        </span>
      </div>

      {e.registers.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {e.registers.map((r) => (
            <span key={r.name} className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">
              <span className="text-chart-3">{r.name}</span>
              <span className="text-muted-foreground">=</span>
              <span className="text-chart-2">{r.value}</span>
            </span>
          ))}
        </div>
      )}

      {e.backtrace.length > 0 && (
        <div className="text-muted-foreground flex flex-col gap-0.5 font-mono text-xs">
          {e.backtrace.map((f, i) => (
            // 回溯帧按调用深度缩进：越靠下越外层，扫一眼就能看出调用链。
            <span key={`${f.load_address}-${i}`} style={{ paddingLeft: `${i * 12}px` }}>
              {i > 0 && <span className="text-muted-foreground/50">↳ </span>}
              {f.symbol || f.module || f.load_address}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

// 已落库的运行数据：进程参数、地址映射（slide）、断点命中。
//
// 这些原本只活在会话文本和上一次 HTTP 响应里，刷新就没了，也没法和「结构」页签里的
// 符号对上号。现在每次观察都落库，这里直接把静态地址与运行时地址并排列出来。
export function RuntimeSummary({
  artifactId,
  refreshKey,
}: {
  artifactId: number;
  refreshKey?: unknown;
}) {
  const [data, setData] = React.useState<RuntimeReply | null>(null);

  React.useEffect(() => {
    let active = true;
    api
      .reverseRuntime(artifactId)
      .then((d) => {
        if (active) setData(d);
      })
      .catch(() => {
        if (active) setData(null);
      });
    return () => {
      active = false;
    };
  }, [artifactId, refreshKey]);

  if (!data || !data.sessions?.length) return null;
  const s = data.sessions[0];
  const obs = (data.observations ?? []).slice(0, 30);

  const hex = (n?: number | null) => (n === undefined || n === null ? "—" : "0x" + n.toString(16));

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <WaypointsIcon className="size-4" />
          {i18nT("运行时坐标")}
        </CardTitle>
        <CardDescription className="text-xs">
          {i18nT("最近一次观察的进程与地址映射已落库，刷新不会丢。静态地址和运行时地址并排给出， 差值就是 slide——不用再自己解 PIE。")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">{i18nT("进程")}</span>
            <span className="font-mono">{s.pid ? `pid ${s.pid}` : "—"} · {s.outcome || "—"}</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">{i18nT("时长")}</span>
            <span className="font-mono">{s.elapsed_ms} ms</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">{i18nT("地址映射")}</span>
            <span className="font-mono" title={s.module_path || ""}>
              {s.module_path ? s.module_path.split("/").pop() : "—"} · slide {s.slide === 0 ? "0" : hex(s.slide)}
            </span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">{i18nT("参数")}</span>
            <span className="max-w-48 truncate font-mono" title={(s.arguments || []).join(" ")}>
              {(s.arguments || []).join(" ") || "—"}
            </span>
          </div>
        </div>

        <div className="flex flex-col gap-1">
          <p className="text-muted-foreground text-xs">
            {i18nT("断点命中")} {(data.observations ?? []).length} {i18nT("条")}{(data.observations ?? []).length > obs.length && `（显示最近 ${obs.length} 条）`}
          </p>
          {obs.length === 0 ? (
            <p className="text-muted-foreground text-xs">{i18nT("这次观察没有命中任何断点（断点未解析或样本没执行到）。")}</p>
          ) : (
            obs.map((o) => (
              <div key={o.id} className="flex min-w-0 flex-wrap items-center gap-2 rounded border px-2 py-1 font-mono text-xs">
                <span className="text-primary font-medium">{o.target_name || "?"}</span>
                <span className="text-muted-foreground">static {hex(o.static_va)}</span>
                <span className="text-muted-foreground">runtime {hex(o.runtime_va)}</span>
                {o.registers.length > 0 && (
                  <span className="text-muted-foreground truncate">
                    {o.registers.map((r) => `${r.name}=${r.value}`).join(" ")}
                  </span>
                )}
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// 常用观察点。
//
// 断点不应该要求用户先知道函数名——那是把"我要知道这个程序干了什么"翻译成 libc 符号表
// 的活儿，小白做不了。这里按"你想知道什么"分组，每条写清停下来能看到什么，点一下就加。
// 函数名都是 LLDB 在已加载镜像里能解析到的（实测 open 解析出 8 处，跨 libdyld /
// libsystem_kernel / libc++），不需要用户理解它们属于哪个库。
const PRESETS: { group: string; hint: string; items: { fn: string; label: string }[] }[] = [
  {
    group: "文件",
    hint: "它动了哪些文件——配置、密钥、缓存通常在这里露出来",
    items: [
      { fn: "open", label: "打开了哪些文件" },
      { fn: "fopen", label: "C 库打开的文件" },
      { fn: "unlink", label: "删了哪些文件" },
    ],
  },
  {
    group: "动态加载",
    hint: "运行时才加载的库常被用来藏功能，静态看不出",
    items: [
      { fn: "dlopen", label: "加载了哪些库" },
      { fn: "dlsym", label: "解析了哪些函数" },
    ],
  },
  {
    group: "内存",
    hint: "大块映射常和解密、shellcode 有关",
    items: [
      { fn: "malloc", label: "内存分配时机与大小" },
      { fn: "mmap", label: "大块内存映射" },
    ],
  },
  {
    group: "进程",
    hint: "看它有没有拉起别的程序",
    items: [
      { fn: "posix_spawn", label: "拉起了哪个子进程" },
      { fn: "execve", label: "替换成别的程序执行" },
    ],
  },
  {
    group: "外联",
    hint: "它主动连出去的地址——分析时最该先确认的一件事",
    items: [
      { fn: "connect", label: "连了哪个地址" },
      { fn: "getaddrinfo", label: "解析了哪个域名" },
    ],
  },
  {
    group: "反调试",
    hint: "它有没有在检测自己是不是被调试",
    items: [{ fn: "ptrace", label: "调试器检测" }],
  },
  {
    group: "环境",
    hint: "它读了哪些环境变量（注入类问题常常从这里进）",
    items: [{ fn: "getenv", label: "读了哪些环境变量" }],
  },
];

export function ObservePanel({
  artifactId,
  isMachO,
  isPE,
  isELF,
  conversationId,
  onRecorded,
  pendingName,
  onPendingHandled,
}: {
  artifactId: number;
  isMachO: boolean;
  // PE 产物走 Unicorn 模拟执行，与 macOS 的 LLDB 观察并列。
  isPE: boolean;
  // Linux ELF：服务端在 Linux 主机上时走 GDB，payload 与 macOS 的 LLDB 同形。
  isELF: boolean;
  // 传会话 id 时，后端会把这次观察记回该会话，于是它会出现在「运行」页签的列表里
  // 并在刷新后保留下来。不传就只在这个组件里显示，一刷新就没了。
  conversationId?: number | null;
  onRecorded?: () => void;
  // 从「结构」页签点某个符号的「观察」时带过来的函数名：直接加进断点，不用手打。
  pendingName?: string | null;
  onPendingHandled?: () => void;
}) {
  const [bps, setBps] = React.useState<ObserveBreakpoint[]>([]);
  const [kind, setKind] = React.useState<"function" | "objc-method">("function");
  const [name, setName] = React.useState("");
  const [duration, setDuration] = React.useState(DEFAULTS.duration);
  const [events, setEvents] = React.useState(DEFAULTS.events);
  // 程序参数：不带参数时，很多函数（解析 argv 之后的代码）根本不会被执行，
  // 断点停在 pending 看着像"观察不到"。空格分隔，不处理引号。
  const [args, setArgs] = React.useState("");
  const [argRegs, setArgRegs] = React.useState(DEFAULTS.argRegs);
  const [frames, setFrames] = React.useState(DEFAULTS.frames);
  const [busy, setBusy] = React.useState(false);
  const [reply, setReply] = React.useState<ObserveReply | null>(null);
  // 观察可能跑满时长（默认 10 秒，最长 10 分钟）；请求一旦发出去，用户必须能中途停。
  // abort 会让浏览器断开请求，服务端 r.Context() 取消，exec.CommandContext 杀掉进程组。
  const observeAbort = React.useRef<AbortController | null>(null);

  // 受控运行：不挂调试器，只按沙箱策略把样本跑一次。LLDB 观察那条路依赖 REA 的
  // 进程归属跟踪（内部要 exec 平台自带的 setuid ps），没法整体套 sandbox-exec，
  // 所以断网/只读在这里以独立入口提供，默认就是最严的 read-only。
  const [runPolicy, setRunPolicy] = React.useState<"read-only" | "network-off" | "off">("read-only");
  const [runBusy, setRunBusy] = React.useState(false);
  const [runReply, setRunReply] = React.useState<ContainedRunReply | null>(null);
  const runAbort = React.useRef<AbortController | null>(null);

  // PE 模拟执行：Unicorn 在用户态跑一个函数，不依赖 Windows 主机。
  const [emuFn, setEmuFn] = React.useState("");
  const [emuArgs, setEmuArgs] = React.useState("");
  const [emuBase, setEmuBase] = React.useState("");
  const [emuStubs, setEmuStubs] = React.useState("");
  const [emuBusy, setEmuBusy] = React.useState(false);
  const [emuReply, setEmuReply] = React.useState<EmulateReply | null>(null);

  async function runEmulation() {
    const fn = emuFn.trim();
    if (!fn) {
      toast.error(i18nT("先填函数名或地址，例如 0x401000"));
      return;
    }
    setEmuBusy(true);
    setEmuReply(null);
    try {
      const values = emuArgs
        .split(/[,\s]+/)
        .map((v) => v.trim())
        .filter(Boolean);
      let stubs: Record<string, string> | undefined;
      if (emuStubs.trim()) {
        try {
          stubs = JSON.parse(emuStubs) as Record<string, string>;
        } catch {
          toast.error(i18nT("导入返回值必须是 JSON，例如 {\"GetTickCount\":\"0x1234\"}"));
          return;
        }
      }
      const r = await api.reverseEmulate(artifactId, {
        function: fn,
        args: values,
        timeout_ms: Math.max(1, duration) * 1000,
        ...(emuBase.trim() ? { base: emuBase.trim() } : {}),
        ...(stubs ? { stubs } : {}),
      });
      setEmuReply(r);
      if (r.status !== "ok") toast.error(r.message || "模拟未成功");
    } catch (e) {
      toast.error("模拟执行失败：" + (e as Error).message);
    } finally {
      setEmuBusy(false);
    }
  }

  async function runContained() {
    const ctrl = new AbortController();
    runAbort.current = ctrl;
    setRunBusy(true);
    setRunReply(null);
    try {
      const r = await api.reverseRun(
        artifactId,
        {
          arguments: args.trim() ? args.trim().split(/\s+/) : [],
          duration_ms: Math.max(1, duration) * 1000,
          policy: runPolicy,
        },
        { signal: ctrl.signal },
      );
      setRunReply(r);
      if (r.message) toast.error(r.message);
    } catch (e) {
      if ((e as Error).name === "AbortError") toast.message(i18nT("已停止受控运行"));
      else toast.error("受控运行失败：" + (e as Error).message);
    } finally {
      runAbort.current = null;
      setRunBusy(false);
    }
  }

  // 从「结构」页签点某个符号的「观察」时，函数名从这里进来。消费后回调清空，
  // 否则切回该页签会把同一个断点再加一遍。
  React.useEffect(() => {
    const v = (pendingName ?? "").trim();
    if (!v) return;
    setBps((prev) =>
      prev.some((b) => b.kind === "function" && b.name === v) ? prev : [...prev, { kind: "function", name: v }],
    );
    onPendingHandled?.();
  }, [pendingName, onPendingHandled]);

  function addBreakpoint() {
    const v = name.trim();
    if (!v) return;
    if (bps.some((b) => b.kind === kind && (b.name ?? b.selector) === v)) {
      toast.error(i18nT("这个断点已经加过了"));
      return;
    }
    setBps([...bps, kind === "function" ? { kind, name: v } : { kind, selector: v, method_type: "any" }]);
    setName("");
  }

  async function run() {
    const ctrl = new AbortController();
    observeAbort.current = ctrl;
    setBusy(true);
    setReply(null);
    try {
      const r = await api.reverseObserve(
        artifactId,
        {
          breakpoints: bps,
          arguments: args.trim() ? args.trim().split(/\s+/) : [],
          duration_ms: duration * 1000,
          max_events: events,
          argument_registers: argRegs,
          backtrace_frames: frames,
          ...(conversationId ? { conversation_id: conversationId } : {}),
        },
        { signal: ctrl.signal },
      );
      setReply(r);
      if (r.status !== "ok") toast.error("观察未成功：" + (r.message || r.status));
      // 记回会话了就让上面的面板重新取数，这次的命中立刻出现在「运行」列表里。
      if (conversationId) onRecorded?.();
    } catch (e) {
      if ((e as Error).name === "AbortError") {
        toast.message(i18nT("已停止观察"));
      } else {
        toast.error("观察失败：" + (e as Error).message);
      }
    } finally {
      observeAbort.current = null;
      setBusy(false);
    }
  }

  function addFn(fn: string) {
    if (bps.some((b) => b.kind === "function" && b.name === fn)) {
      toast.error(i18nT("这个断点已经加过了"));
      return;
    }
    setBps([...bps, { kind: "function", name: fn }]);
  }

  const result = reply?.status === "ok" ? reply.payload : null;
  // REA 在 status:"ok" 时也可能省略这两个数组（例如断点解析失败、进程没跑到）。
  // live-panel 对同一份 payload 是用 `res.events ?? []` 兜的，这里当初漏了——两边对
  // 同一个形状的处理必须一致，否则换个入口进来就白屏。
  const observeSupported = isMachO || isELF;
  const emulateSupported = isPE || isELF;
  const hitEvents = result?.events ?? [];
  const resolvedBps = result?.breakpoints ?? [];
  const capturedText = result?.captured_output?.text ?? "";

  return (
    <div className="flex flex-col gap-4">
      {/* 这条提示不能省：观察会真的把样本当子进程跑起来。 */}
      <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          {i18nT("运行观察会把这个样本作为**子进程真正启动**（LLDB），并可能触发它的网络访问与文件写入。 只对你能接受其副作用的样本使用。")}
        </span>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{i18nT("想看什么")}</CardTitle>
          <CardDescription className="text-xs">
            {i18nT("点一个就加好了。断点 = 让样本执行到这里先停下来，把当时的参数寄存器和调用栈记下来； 不需要先懂函数名。")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          {PRESETS.map((g) => (
            <div key={g.group} className="grid gap-1.5">
              <div className="flex flex-wrap items-baseline gap-2">
                <span className="text-sm font-medium">{g.group}</span>
                <span className="text-muted-foreground text-xs">{g.hint}</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {g.items.map((it) => {
                  const on = bps.some((b) => b.kind === "function" && b.name === it.fn);
                  return (
                    <button
                      key={it.fn}
                      type="button"
                      onClick={() =>
                        on ? setBps(bps.filter((b) => !(b.kind === "function" && b.name === it.fn))) : addFn(it.fn)
                      }
                      className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs transition-colors ${
                        on ? "border-primary bg-primary/10 text-primary" : "hover:border-primary hover:bg-accent"
                      }`}
                      title={`LLDB 断点函数名：${it.fn}`}
                    >
                      {on ? <CheckIcon className="size-3" /> : <PlusIcon className="size-3" />}
                      {it.label}
                      <code className="text-muted-foreground font-mono text-[10px]">{it.fn}</code>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}

          {/* 进阶入口：需要精确到某个自定义函数时才用。默认收起——它会诱导小白去猜函数名，
              而那正是这一步最劝退的地方。 */}
          <details>
            <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs">
              {i18nT("自己指定其它函数名或 Objective-C 方法（进阶）")}
            </summary>
            <div className="grid gap-3 pt-3">
              <div className="flex flex-wrap gap-2">
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value as "function" | "objc-method")}
                  className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
                >
                  <option value="function">{i18nT("函数名")}</option>
                  <option value="objc-method">{i18nT("ObjC 方法")}</option>
                </select>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addBreakpoint();
                    }
                  }}
                  placeholder={
                    kind === "function"
                      ? "符号名，如 getenv、main（不带开头的下划线；从符号表复制的 _main 会自动归一化）"
                      : "如 length、dataTaskWithRequest:completionHandler:"
                  }
                  className="min-w-56 flex-1 font-mono text-xs"
                />
                <Button variant="outline" onClick={addBreakpoint}>
                  <PlusIcon /> {i18nT("添加")}
                </Button>
              </div>
            </div>
          </details>

          {bps.length === 0 ? (
            <p className="text-muted-foreground text-sm">{i18nT("还没有选观察点。上面点一个就行。")}</p>
          ) : (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-muted-foreground text-xs">{i18nT("已选：")}</span>
              {bps.map((b, i) => (
                <span
                  key={`${b.kind}-${b.name ?? b.selector}-${i}`}
                  className="bg-muted flex items-center gap-1 rounded px-2 py-1 font-mono text-xs"
                >
                  {b.name ?? b.selector}
                  <button
                    type="button"
                    aria-label={i18nT("移除断点")}
                    className="hover:text-destructive"
                    onClick={() => setBps(bps.filter((_, j) => j !== i))}
                  >
                    <XIcon className="size-3" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{i18nT("运行参数")}</CardTitle>
          <CardDescription className="text-xs">{i18nT("一般不用动。默认值是实践中够用的。")}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="grid gap-1.5">
            <Label className="text-xs">{i18nT("程序参数")}</Label>
            <Input
              value={args}
              onChange={(e) => setArgs(e.target.value)}
              placeholder={i18nT("空格分隔，例如 AAAA；不填 = 不带参数")}
              className="h-8 font-mono text-xs"
            />
            <span className="text-muted-foreground text-[10px]">
              {i18nT("解析 argv 之后的代码不带参数就不会执行——断点会显示为未解析，看着像观察不到。")}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(
              [
                ["观察时长（秒）", duration, setDuration, 1, 600, "样本跑多久"],
                ["最多事件数", events, setEvents, 1, 100000, "最多记几次命中"],
                ["参数寄存器个数", argRegs, setArgRegs, 0, 8, "函数前几个参数"],
                ["调用栈帧数", frames, setFrames, 0, 64, "往上追几层"],
              ] as const
            ).map(([label, value, set, min, max, hint]) => (
              <div key={label} className="grid gap-1.5">
                <Label className="text-xs">{label}</Label>
                <Input
                  type="number"
                  min={min}
                  max={max}
                  value={value}
                  onChange={(e) => set(Number(e.target.value))}
                  className="h-8 text-xs"
                />
                <span className="text-muted-foreground text-[10px]">{hint}</span>
              </div>
            ))}
          </div>

          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button disabled={busy || bps.length === 0 || !observeSupported}>
                <PlayIcon className={busy ? "animate-pulse" : ""} />
                {busy ? "观察中…（进程在跑）" : "开始观察"}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{i18nT("启动这个样本来观察？")}</AlertDialogTitle>
                <AlertDialogDescription>
                  {i18nT("它会在调试器下作为子进程运行最多")} {duration} {i18nT("秒（macOS 用 LLDB，Linux 用 GDB），观察")} {bps.length} {i18nT("个断点")}
                  {args.trim() ? `，参数：${args.trim()}` : "（不带参数）"}{i18nT("。 样本自身的网络访问和文件写入都会真实发生。")}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{i18nT("取消")}</AlertDialogCancel>
                <AlertDialogAction onClick={() => void run()}>{i18nT("运行")}</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>

          {busy && (
            <Button variant="destructive" onClick={() => observeAbort.current?.abort()}>
              <Square /> {i18nT("停止观察")}
            </Button>
          )}

          {!observeSupported && (
            <p className="text-muted-foreground text-xs">
              {i18nT("运行观察支持 macOS Mach-O 与 Linux ELF；PE 请用下面的模拟执行。")}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{i18nT("受控运行（沙箱）")}</CardTitle>
          <CardDescription className="text-xs">
            {i18nT("不挂调试器，按策略把样本真实跑一次；断网/只读写由 macOS 内核强制，输出与退出码照常回传。")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="grid gap-1.5">
            <Label className="text-xs">{i18nT("策略")}</Label>
            <Select value={runPolicy} onValueChange={(v) => setRunPolicy(v as typeof runPolicy)}>
              <SelectTrigger size="sm" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="read-only">{i18nT("只读 + 断网（默认）")}</SelectItem>
                <SelectItem value="network-off">{i18nT("只断网（可写临时目录）")}</SelectItem>
                <SelectItem value="off">{i18nT("不套沙箱（等同直接运行）")}</SelectItem>
              </SelectContent>
            </Select>
            <span className="text-muted-foreground text-[10px]">
              {i18nT("只读策略下，写操作只放行系统临时目录；工作目录也在其中，相对路径写入会落在隔离目录里。")}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" onClick={() => void runContained()} disabled={runBusy}>
              <PlayIcon className={runBusy ? "animate-pulse" : ""} />
              {runBusy ? "运行中…" : "受控运行"}
            </Button>
            {runBusy && (
              <Button variant="destructive" onClick={() => runAbort.current?.abort()}>
                <Square /> {i18nT("停止")}
              </Button>
            )}
            <span className="text-muted-foreground text-xs">
              {i18nT("最多")} {duration} {i18nT("秒")}{args.trim() ? `，参数：${args.trim()}` : "，不带参数"}
            </span>
          </div>

          {runReply && (
            <div className="grid gap-1.5 rounded-md border px-3 py-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline">{runReply.policy}</Badge>
                <span className="font-mono">
                  exit {runReply.exit_code}
                  {runReply.timed_out ? "（超时终止）" : ""}
                </span>
                <span className="text-muted-foreground">{runReply.duration_ms}ms</span>
                {runReply.sandbox_denied && (
                  <Badge variant="outline" className="text-destructive">
                    {i18nT("疑似被沙箱拦截")}
                  </Badge>
                )}
              </div>
              {runReply.stdout && (
                <pre className="bg-muted max-h-48 overflow-auto rounded p-2 font-mono text-[11px] whitespace-pre-wrap">
                  {runReply.stdout}
                  {runReply.stdout_truncated ? "\n…（输出已截断）" : ""}
                </pre>
              )}
              {runReply.stderr && (
                <pre className="max-h-48 overflow-auto rounded border border-dashed p-2 font-mono text-[11px] whitespace-pre-wrap">
                  {runReply.stderr}
                  {runReply.stderr_truncated ? "\n…（输出已截断）" : ""}
                </pre>
              )}
              {!runReply.stdout && !runReply.stderr && (
                <span className="text-muted-foreground">{i18nT("没有输出。")}</span>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {emulateSupported && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{i18nT("模拟执行（Unicorn）")}</CardTitle>
            <CardDescription className="text-xs">
              {isELF
                ? "在用户态映射 ELF（Android .so 也是 ELF）并跑一个函数；导入函数返回 0，可用高级选项覆盖。"
                : "在用户态把 PE 映射起来跑一个函数；导入函数返回 0，不联网、不碰真机。"}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div className="grid gap-1.5">
              <Label className="text-xs">{i18nT("函数名或地址")}</Label>
              <Input
                value={emuFn}
                onChange={(e) => setEmuFn(e.target.value)}
                placeholder={i18nT("导出名、0x401000（file address）或 entry")}
                className="h-8 font-mono text-xs"
              />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">{i18nT("参数（按调用约定依次传入）")}</Label>
              <Input
                value={emuArgs}
                onChange={(e) => setEmuArgs(e.target.value)}
                placeholder={i18nT("逗号或空格分隔，例如 2, 3")}
                className="h-8 font-mono text-xs"
              />
              <span className="text-muted-foreground text-[10px]">
                {i18nT("x64 前四个参数走 rcx/rdx/r8/r9；x86 按 cdecl 压栈。")}
              </span>
            </div>
            <details className="rounded-md border px-3 py-2">
              <summary className="text-muted-foreground cursor-pointer text-xs">
                {i18nT("高级：重定位基址 / 导入返回值")}
              </summary>
              <div className="mt-2 grid gap-2">
                <Input
                  value={emuBase}
                  onChange={(e) => setEmuBase(e.target.value)}
                  placeholder={i18nT("加载基址（仅 PE，可选），例如 0x150000000；会应用 .reloc")}
                  className="h-8 font-mono text-xs"
                />
                <Input
                  value={emuStubs}
                  onChange={(e) => setEmuStubs(e.target.value)}
                  placeholder={i18nT("导入返回值 JSON，例如 {\"GetTickCount\":\"0x1234\"}")}
                  className="h-8 font-mono text-xs"
                />
              </div>
            </details>
            <Button variant="outline" onClick={() => void runEmulation()} disabled={emuBusy}>
              <PlayIcon className={emuBusy ? "animate-pulse" : ""} />
              {emuBusy ? "模拟中…" : "模拟执行"}
            </Button>

            {emuReply && emuReply.status !== "ok" && (
              <div className="rounded-md border border-dashed px-3 py-2.5 text-sm">
                <p>{emuReply.message || "模拟未成功。"}</p>
                {emuReply.remediation && (
                  <p className="text-muted-foreground mt-1 text-xs">{i18nT("建议：")}{emuReply.remediation}</p>
                )}
                {emuReply.code && (
                  <p className="text-muted-foreground mt-1 font-mono text-xs">{emuReply.code}</p>
                )}
              </div>
            )}

            {emuReply?.status === "ok" && (
              <div className="grid gap-2 rounded-md border px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{emuReply.architecture}</Badge>
                  <code className="text-primary font-mono">{emuReply.function}</code>
                  <span className="text-muted-foreground">
                    {emuReply.stop_reason === "returned" ? "已返回" : `停止：${emuReply.stop_reason}`}
                  </span>
                  {emuReply.relocations_applied ? (
                    <Badge variant="outline">{i18nT("重定位")} {emuReply.relocations_applied} {i18nT("处")}</Badge>
                  ) : null}
                  {emuReply.exit_code != null ? (
                    <span className="font-mono">exit {emuReply.exit_code}</span>
                  ) : emuReply.return_value != null ? (
                    <span className="ml-auto font-mono">
                      {i18nT("返回值")} <span className="text-chart-2">{emuReply.return_value}</span>
                    </span>
                  ) : null}
                </div>
                {(emuReply.import_calls?.length ?? 0) > 0 && (
                  <div className="text-muted-foreground font-mono text-[11px]">
                    {i18nT("导入调用：")}
                    {emuReply.import_calls!.map((c, i) => (
                      <span key={`${c.name}-${i}`} className="ml-1">
                        {c.name}
                        {i < emuReply.import_calls!.length - 1 ? "、" : ""}
                      </span>
                    ))}
                  </div>
                )}
                {emuReply.registers && (
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(emuReply.registers).map(([name, value]) => (
                      <span key={name} className="bg-muted rounded px-1.5 py-0.5 font-mono text-[11px]">
                        <span className="text-chart-3">{name}</span>
                        <span className="text-muted-foreground">=</span>
                        <span className="text-chart-2">{value}</span>
                      </span>
                    ))}
                  </div>
                )}
                {(emuReply.limitations?.length ?? 0) > 0 && (
                  <ul className="text-muted-foreground list-disc pl-4 text-[10px]">
                    {emuReply.limitations!.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {busy && !result && (
        <div className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
          <Spinner /> {i18nT("正在启动样本并等待断点命中…")}
        </div>
      )}

      {reply && <StatusNotice reply={reply} />}

      {result && (
        <>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{i18nT("这次运行")}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-1.5 text-sm">
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">{i18nT("调试器")}</span>
                <span className="font-mono text-xs">{result.debugger?.version || "—"}</span>
              </div>
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">{i18nT("进程结果")}</span>
                <span>
                  {result.process?.outcome || "—"} · pid {result.process?.pid}
                </span>
              </div>
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">{i18nT("断点解析")}</span>
                <span className="flex flex-wrap gap-1.5">
                  {resolvedBps.map((b) => (
                    <Badge
                      key={b.index}
                      variant={b.location_count > 0 ? "outline" : "destructive"}
                      className="text-[10px]"
                    >
                      {b.request.name ?? b.request.selector} → {b.location_count} {i18nT("处")}
                    </Badge>
                  ))}
                </span>
              </div>
              {/* 断点解析到 0 处是常见的坑（符号不在这个镜像里），单独说清楚。 */}
              {resolvedBps.some((b) => b.location_count === 0) && (
                <p className="text-muted-foreground text-xs">
                  {i18nT("解析到 0 处的断点从未命中——通常是因为符号不在被加载的镜像里，而不是样本没执行到那里。")}
                </p>
              )}
            </CardContent>
          </Card>

          {/* 有会话时这次运行已经落库，「运行」页签会渲染同一批命中（并自动切过去）。
              这里不再重复列一遍；运行摘要与样本输出在那边没有，仍保留在这里。 */}
          {conversationId ? (
            <p className="text-muted-foreground text-xs">{i18nT("命中已记入本会话，在「运行」页签查看（跑完会自动切过去）。")}</p>
          ) : (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{i18nT("命中（")}{hitEvents.length}）</CardTitle>
              </CardHeader>
              <CardContent>
                {hitEvents.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{i18nT("观察窗口内没有断点命中。")}</p>
                ) : (
                  hitEvents.map((e) => <EventRow key={e.sequence} e={e} />)
                )}
              </CardContent>
            </Card>
          )}

          {capturedText.trim() !== "" && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {i18nT("样本输出")}{result?.captured_output?.truncated ? "（已截断）" : ""}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="bg-muted max-h-80 overflow-auto rounded-md p-3 font-mono text-xs">{capturedText}</pre>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
