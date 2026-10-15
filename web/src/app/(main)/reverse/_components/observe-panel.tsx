"use client";

import * as React from "react";
import { toast } from "sonner";
import { AlertTriangleIcon, PlayIcon, PlusIcon, XIcon } from "lucide-react";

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
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { ObserveBreakpoint, ObserveEvent, ObserveReply } from "@/lib/types";

const DEFAULTS = { duration: 10, events: 200, argRegs: 4, frames: 6 };

function StatusNotice({ reply }: { reply: ObserveReply }) {
  if (reply.status === "ok") return null;
  const tone = reply.status === "unavailable" ? "text-muted-foreground" : "text-destructive";
  return (
    <div className={`rounded-md border border-dashed px-3 py-2.5 text-sm ${tone}`}>
      <p>{reply.message || "观察失败。"}</p>
      {reply.remediation && <p className="mt-1 text-xs">建议：{reply.remediation}</p>}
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
        <code className="text-muted-foreground ml-auto font-mono text-xs">{e.load_address}</code>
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

export function ObservePanel({ artifactId, isMachO }: { artifactId: number; isMachO: boolean }) {
  const [bps, setBps] = React.useState<ObserveBreakpoint[]>([]);
  const [kind, setKind] = React.useState<"function" | "objc-method">("function");
  const [name, setName] = React.useState("");
  const [duration, setDuration] = React.useState(DEFAULTS.duration);
  const [events, setEvents] = React.useState(DEFAULTS.events);
  const [argRegs, setArgRegs] = React.useState(DEFAULTS.argRegs);
  const [frames, setFrames] = React.useState(DEFAULTS.frames);
  const [busy, setBusy] = React.useState(false);
  const [reply, setReply] = React.useState<ObserveReply | null>(null);

  function addBreakpoint() {
    const v = name.trim();
    if (!v) return;
    if (bps.some((b) => b.kind === kind && (b.name ?? b.selector) === v)) {
      toast.error("这个断点已经加过了");
      return;
    }
    setBps([...bps, kind === "function" ? { kind, name: v } : { kind, selector: v, method_type: "any" }]);
    setName("");
  }

  async function run() {
    setBusy(true);
    setReply(null);
    try {
      const r = await api.reverseObserve(artifactId, {
        breakpoints: bps,
        duration_ms: duration * 1000,
        max_events: events,
        argument_registers: argRegs,
        backtrace_frames: frames,
      });
      setReply(r);
      if (r.status !== "ok") toast.error("观察未成功：" + (r.message || r.status));
    } catch (e) {
      toast.error("观察失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const result = reply?.status === "ok" ? reply.payload : null;

  return (
    <div className="flex flex-col gap-4">
      {/* 这条提示不能省：观察会真的把样本当子进程跑起来。 */}
      <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          运行观察会把这个样本作为**子进程真正启动**（LLDB），并可能触发它的网络访问与文件写入。
          只对你能接受其副作用的样本使用。
        </span>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">断点</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="flex flex-wrap gap-2">
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as "function" | "objc-method")}
              className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
            >
              <option value="function">函数名</option>
              <option value="objc-method">ObjC 选择器</option>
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
              placeholder={kind === "function" ? "例如 open、main、-[NSString length]" : "例如 length、dataTaskWithRequest:completionHandler:"}
              className="min-w-56 flex-1 font-mono text-xs"
            />
            <Button variant="outline" onClick={addBreakpoint}>
              <PlusIcon /> 添加
            </Button>
          </div>

          {bps.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              还没有断点。至少加一个才能在函数入口停下来看寄存器和调用栈。
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {bps.map((b, i) => (
                <span
                  key={`${b.kind}-${b.name ?? b.selector}-${i}`}
                  className="bg-muted flex items-center gap-1 rounded px-2 py-1 font-mono text-xs"
                >
                  <span className="text-muted-foreground">{b.kind === "function" ? "fn" : "objc"}</span>
                  {b.name ?? b.selector}
                  <button
                    type="button"
                    aria-label="移除断点"
                    className="hover:text-destructive"
                    onClick={() => setBps(bps.filter((_, j) => j !== i))}
                  >
                    <XIcon className="size-3" />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(
              [
                ["观察时长（秒）", duration, setDuration, 1, 600],
                ["最多事件数", events, setEvents, 1, 100000],
                ["参数寄存器个数", argRegs, setArgRegs, 0, 8],
                ["调用栈帧数", frames, setFrames, 0, 64],
              ] as const
            ).map(([label, value, set, min, max]) => (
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
              </div>
            ))}
          </div>

          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button disabled={busy || bps.length === 0 || !isMachO}>
                <PlayIcon className={busy ? "animate-pulse" : ""} />
                {busy ? "观察中…（进程在跑）" : "开始观察"}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>启动这个样本来观察？</AlertDialogTitle>
                <AlertDialogDescription>
                  它会在 LLDB 下作为子进程运行最多 {duration} 秒，观察 {bps.length} 个断点。
                  样本自身的网络访问和文件写入都会真实发生。
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>取消</AlertDialogCancel>
                <AlertDialogAction onClick={() => void run()}>运行</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>

          {!isMachO && (
            <p className="text-muted-foreground text-xs">
              当前产物不是 Mach-O，运行观察只支持 macOS 可执行文件。
            </p>
          )}
        </CardContent>
      </Card>

      {busy && !result && (
        <div className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
          <Spinner /> 正在启动样本并等待断点命中…
        </div>
      )}

      {reply && <StatusNotice reply={reply} />}

      {result && (
        <>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">这次运行</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-1.5 text-sm">
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">调试器</span>
                <span className="font-mono text-xs">{result.debugger?.version || "—"}</span>
              </div>
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">进程结果</span>
                <span>{result.process?.outcome || "—"} · pid {result.process?.pid}</span>
              </div>
              <div className="flex gap-3">
                <span className="text-muted-foreground w-24 shrink-0">断点解析</span>
                <span className="flex flex-wrap gap-1.5">
                  {result.breakpoints.map((b) => (
                    <Badge key={b.index} variant={b.location_count > 0 ? "outline" : "destructive"} className="text-[10px]">
                      {b.request.name ?? b.request.selector} → {b.location_count} 处
                    </Badge>
                  ))}
                </span>
              </div>
              {/* 断点解析到 0 处是常见的坑（符号不在这个镜像里），单独说清楚。 */}
              {result.breakpoints.some((b) => b.location_count === 0) && (
                <p className="text-muted-foreground text-xs">
                  解析到 0 处的断点从未命中——通常是因为符号不在被加载的镜像里，而不是样本没执行到那里。
                </p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">命中（{result.events.length}）</CardTitle>
            </CardHeader>
            <CardContent>
              {result.events.length === 0 ? (
                <p className="text-muted-foreground text-sm">观察窗口内没有断点命中。</p>
              ) : (
                result.events.map((e) => <EventRow key={e.sequence} e={e} />)
              )}
            </CardContent>
          </Card>

          {result.captured_output && result.captured_output.text.trim() !== "" && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  样本输出{result.captured_output.truncated ? "（已截断）" : ""}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="bg-muted max-h-80 overflow-auto rounded-md p-3 font-mono text-xs">
                  {result.captured_output.text}
                </pre>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
