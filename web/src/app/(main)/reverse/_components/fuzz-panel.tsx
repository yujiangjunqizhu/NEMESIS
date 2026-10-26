"use client";

import * as React from "react";

import { AlertTriangleIcon, PlayIcon, Square } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FuzzReply } from "@/lib/types";

// =====================================================================
// Fuzzing 面板
// =====================================================================
//
// 两条路径共用一次「有界执行」：
//   binary —— AFL++ -n 直接跑 ELF 本体，闭源样本也能用，但没有覆盖率反馈；
//   source —— 智能体/分析者写 libFuzzer 靶子，有覆盖率，能把 bug 收敛到具体分支。
// 面板只负责收集参数与展示崩溃；执行仍发生在 Linux 执行器容器里。

const isELF = (format?: string) => (format ?? "").toLowerCase() === "elf";

export function FuzzPanel({ artifactId, format }: { artifactId: number; format?: string }) {
  const [mode, setMode] = React.useState<"binary" | "source">("binary");
  const [seconds, setSeconds] = React.useState(60);
  const [argv, setArgv] = React.useState("@@");
  const [stdin, setStdin] = React.useState(false);
  const [timeoutMs, setTimeoutMs] = React.useState(1000);
  const [seeds, setSeeds] = React.useState("");
  const [dictionary, setDictionary] = React.useState("");
  const [source, setSource] = React.useState("");
  const [harnessFn, setHarnessFn] = React.useState("");
  const [harnessMode, setHarnessMode] = React.useState("bytes");
  const [harnessBusy, setHarnessBusy] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [reply, setReply] = React.useState<FuzzReply | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);

  const binarySupported = isELF(format);

  async function run() {
    if (mode === "binary" && !binarySupported) {
      toast.error("二进制模式只支持 Linux ELF；PE/Mach-O 需要对应平台的执行器。");
      return;
    }
    if (mode === "source" && !source.trim()) {
      toast.error("source 模式需要包含 LLVMFuzzerTestOneInput 的靶子源码。");
      return;
    }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setBusy(true);
    setReply(null);
    try {
      const r = await api.reverseFuzz(
        artifactId,
        {
          mode,
          seconds,
          seed_inputs: seeds.split("\n").filter((s) => s.length > 0),
          dictionary: dictionary.split("\n").filter((s) => s.trim().length > 0),
          ...(mode === "binary"
            ? {
                stdin,
                args: stdin ? [] : argv.trim().split(/\s+/).filter(Boolean),
                timeout_ms: timeoutMs,
              }
            : { source }),
        },
        { signal: ctrl.signal },
      );
      setReply(r);
      if (r.status === "error") toast.error("fuzzing 未成功：" + (r.message || "未知原因"));
      else if (r.status === "clean") toast.message("本次没有观察到崩溃");
      else toast.success(`发现 ${r.crashes?.length ?? 0} 个崩溃`);
    } catch (e) {
      if ((e as Error).name === "AbortError") {
        toast.message("已停止等待；执行器里的 fuzzer 仍可能在收尾。");
      } else {
        toast.error("fuzzing 失败：" + (e as Error).message);
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
    }
  }

  function stop() {
    abortRef.current?.abort();
  }

  async function generateHarness() {
    const fn = harnessFn.trim();
    if (!fn) {
      toast.error("先填一个导出函数名，例如 parse_packet。");
      return;
    }
    setHarnessBusy(true);
    try {
      const r = await api.reverseHarness(artifactId, { function: fn, mode: harnessMode });
      setSource(r.code);
      if (r.warning) toast.warning(r.warning);
      else toast.success(`已生成 ${r.mode} 模式 harness`);
    } catch (e) {
      toast.error("生成失败：" + (e as Error).message);
    } finally {
      setHarnessBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          Fuzzing 会把<strong>大量畸形输入</strong>喂给样本并真实执行它：可能触发样本的网络访问、
          文件写入或崩溃。只在 Linux 执行器容器里运行，且只对你能接受其副作用的样本使用。
        </span>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">怎么跑</CardTitle>
          <CardDescription className="text-xs">
            binary 模式不需要源码，但 AFL 在无插桩目标上没有覆盖率反馈——种子和字典决定它能走到哪里。
            有源码时用 source 模式，命中率更高。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label>模式</Label>
              <Select value={mode} onValueChange={(v) => setMode(v as "binary" | "source")}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="binary">binary：直接跑 ELF（AFL++）</SelectItem>
                  <SelectItem value="source">source：libFuzzer 靶子</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>时长（秒）</Label>
              <Input
                type="number"
                min={5}
                max={600}
                value={seconds}
                onChange={(e) => setSeconds(Math.max(5, Math.min(600, Number(e.target.value) || 60)))}
              />
            </div>
          </div>

          {mode === "binary" ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label>argv（@@ 代表输入文件）</Label>
                  <Input value={argv} onChange={(e) => setArgv(e.target.value)} placeholder="@@ 或 -c @@ --fast" />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>单次超时（毫秒）</Label>
                  <Input
                    type="number"
                    min={50}
                    max={30000}
                    value={timeoutMs}
                    onChange={(e) => setTimeoutMs(Math.max(50, Math.min(30000, Number(e.target.value) || 1000)))}
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  className="accent-primary size-4"
                  checked={stdin}
                  onChange={(e) => setStdin(e.target.checked)}
                />
                从 stdin 读输入（勾选后 argv 不能含 @@）
              </label>
            </>
          ) : (
            <div className="flex flex-col gap-1.5">
              <div className="grid items-end gap-2 sm:grid-cols-[1fr_190px_auto]">
                <div className="flex flex-col gap-1.5">
                  <Label>从符号生成 harness</Label>
                  <Input
                    value={harnessFn}
                    onChange={(e) => setHarnessFn(e.target.value)}
                    placeholder="例如 parse_packet"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>入参形态</Label>
                  <Select value={harnessMode} onValueChange={setHarnessMode}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="bytes">bytes（buffer, size）</SelectItem>
                      <SelectItem value="cstring">cstring（NUL 结尾）</SelectItem>
                      <SelectItem value="file">file（临时文件路径）</SelectItem>
                      <SelectItem value="none">none（无输入）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button variant="outline" onClick={generateHarness} disabled={harnessBusy}>
                  {harnessBusy ? <Spinner className="size-4" /> : null}
                  生成
                </Button>
              </div>
              <p className="text-muted-foreground text-[11px]">
                生成的是调用骨架，不是类型推断；编译前按真实签名核对 extern 声明。
              </p>
              <Label>靶子源码（必须含 LLVMFuzzerTestOneInput）</Label>
              <Textarea
                className="min-h-40 font-mono text-xs"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                placeholder={"extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { … }"}
              />
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label>种子（每行一个）</Label>
              <Textarea
                className="min-h-24 font-mono text-xs"
                value={seeds}
                onChange={(e) => setSeeds(e.target.value)}
                placeholder={"例如一段合法的文件头\n不带种子也能跑，但会慢很多"}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>字典（每行一个 token）</Label>
              <Textarea
                className="min-h-24 font-mono text-xs"
                value={dictionary}
                onChange={(e) => setDictionary(e.target.value)}
                placeholder={"GET \nContent-Type: \n../"}
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Button onClick={run} disabled={busy || (mode === "binary" && !binarySupported)}>
              {busy ? <Spinner className="size-4" /> : <PlayIcon className="size-4" />}
              开始 fuzz
            </Button>
            {busy && (
              <Button variant="outline" onClick={stop}>
                <Square className="size-3.5" /> 停止等待
              </Button>
            )}
            {mode === "binary" && !binarySupported && (
              <span className="text-muted-foreground text-xs">当前产物不是 ELF，binary 模式不可用。</span>
            )}
          </div>
        </CardContent>
      </Card>

      {reply && <FuzzResult reply={reply} />}
    </div>
  );
}

function FuzzResult({ reply }: { reply: FuzzReply }) {
  const tone =
    reply.status === "ok"
      ? "text-emerald-600 dark:text-emerald-400"
      : reply.status === "clean"
        ? "text-muted-foreground"
        : "text-destructive";
  const engineLabel =
    reply.engine === "afl-qemu"
      ? "AFL++ QEMU（覆盖率）"
      : reply.engine === "afl-dumb"
        ? "AFL++ dumb（无覆盖率）"
        : reply.engine === "libfuzzer"
          ? "libFuzzer + ASan"
          : "";
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-base">
          结果
          <Badge variant="outline" className={tone}>
            {reply.status === "ok" ? "发现崩溃" : reply.status === "clean" ? "未观察到崩溃" : "未完成"}
          </Badge>
          {engineLabel && <span className="text-muted-foreground text-xs font-normal">{engineLabel}</span>}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {reply.message && <p>{reply.message}</p>}
        {reply.stats && (
          <code className="bg-muted text-muted-foreground block overflow-x-auto rounded px-2 py-1 text-xs">
            {reply.stats}
          </code>
        )}
        {(reply.crashes ?? []).map((c, i) => (
          <div key={`${c.input}-${i}`} className="rounded-md border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline">{c.summary}</Badge>
              <span className="text-muted-foreground font-mono text-[11px]">{c.input}</span>
            </div>
            {c.backtrace && (
              <pre className="bg-muted mt-2 overflow-x-auto rounded p-2 font-mono text-xs whitespace-pre-wrap">
                {c.backtrace}
              </pre>
            )}
            {c.saved_path && (
              <p className="text-muted-foreground mt-1 font-mono text-[11px]">取证副本：{c.saved_path}</p>
            )}
          </div>
        ))}
        {reply.log && (
          <details>
            <summary className="text-muted-foreground cursor-pointer text-xs">fuzzer 输出</summary>
            <pre className="bg-muted mt-1 overflow-x-auto rounded p-2 font-mono text-xs whitespace-pre-wrap">
              {reply.log}
            </pre>
          </details>
        )}
      </CardContent>
    </Card>
  );
}