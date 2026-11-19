"use client";

import * as React from "react";

import { AlertTriangleIcon, PlayIcon, Square } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FuzzReply } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

// =====================================================================
// Fuzzing 面板（实验性 · 仅 binary）
// =====================================================================
//
// AFL++ 直接跑 ELF 本体：不需要源码，有 QEMU 模式时自动走覆盖率引导，否则退回
// dumb mode。它回答「这个二进制在畸形输入下会不会崩」，是崩溃分诊，不是漏洞证明。
//
// source 模式（编译一段 libFuzzer 靶子）已移除：它不链接也不运行产物本身，证明的
// 是重写代码而不是样本，容易把「harness 崩了」误当成「样本有漏洞」。

const isELF = (format?: string) => (format ?? "").toLowerCase() === "elf";

export function FuzzPanel({ artifactId, format }: { artifactId: number; format?: string }) {
  const [seconds, setSeconds] = React.useState(60);
  const [argv, setArgv] = React.useState("@@");
  const [stdin, setStdin] = React.useState(false);
  const [timeoutMs, setTimeoutMs] = React.useState(1000);
  const [seeds, setSeeds] = React.useState("");
  const [dictionary, setDictionary] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [reply, setReply] = React.useState<FuzzReply | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);

  const binarySupported = isELF(format);

  async function run() {
    if (!binarySupported) {
      toast.error(i18nT("二进制模式只支持 Linux ELF；PE/Mach-O 需要对应平台的执行器。"));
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
          mode: "binary",
          seconds,
          seed_inputs: seeds.split("\n").filter((s) => s.length > 0),
          dictionary: dictionary.split("\n").filter((s) => s.trim().length > 0),
          stdin,
          args: stdin ? [] : argv.trim().split(/\s+/).filter(Boolean),
          timeout_ms: timeoutMs,
        },
        { signal: ctrl.signal },
      );
      setReply(r);
      if (r.status === "error") toast.error("fuzzing 未成功：" + (r.message || "未知原因"));
      else if (r.status === "clean") toast.message(i18nT("本次没有观察到崩溃"));
      else toast.success(`发现 ${r.crashes?.length ?? 0} 个崩溃`);
    } catch (e) {
      if ((e as Error).name === "AbortError") {
        toast.message(i18nT("已停止等待；执行器里的 fuzzer 仍可能在收尾。"));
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

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          {i18nT("Fuzzing 会把")}<strong>{i18nT("大量畸形输入")}</strong>{i18nT("喂给样本并真实执行它：可能触发样本的网络访问、 文件写入或崩溃。只在 Linux 执行器里运行，且只对你能接受其副作用的样本使用。")}
          <strong>{i18nT("结果是崩溃分诊，不等于漏洞证明")}</strong>{i18nT("；能走到哪里取决于种子、字典与架构。")}
        </span>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            {i18nT("AFL++ 跑 ELF 本体")}
            <Badge variant="outline" className="text-muted-foreground font-normal">
              {i18nT("实验性")}
            </Badge>
          </CardTitle>
          <CardDescription className="text-xs">
            {i18nT("binary 模式不需要源码；AFL 在无插桩目标上没有覆盖率反馈——种子和字典决定它能走到哪里。 执行器装了 QEMU 模式时会自动走覆盖率引导。")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="flex flex-col gap-1.5">
              <Label>{i18nT("时长（秒）")}</Label>
              <Input
                type="number"
                min={5}
                max={600}
                value={seconds}
                onChange={(e) => setSeconds(Math.max(5, Math.min(600, Number(e.target.value) || 60)))}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>{i18nT("argv（@@ 代表输入文件）")}</Label>
              <Input value={argv} onChange={(e) => setArgv(e.target.value)} placeholder={i18nT("@@ 或 -c @@ --fast")} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>{i18nT("单次超时（毫秒）")}</Label>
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
            {i18nT("从 stdin 读输入（勾选后 argv 不能含 @@）")}
          </label>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label>{i18nT("种子（每行一个）")}</Label>
              <Textarea
                className="min-h-24 font-mono text-xs"
                value={seeds}
                onChange={(e) => setSeeds(e.target.value)}
                placeholder={i18nT("例如一段合法的文件头\n不带种子也能跑，但会慢很多")}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>{i18nT("字典（每行一个 token）")}</Label>
              <Textarea
                className="min-h-24 font-mono text-xs"
                value={dictionary}
                onChange={(e) => setDictionary(e.target.value)}
                placeholder={"GET \nContent-Type: \n../"}
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Button onClick={run} disabled={busy || !binarySupported}>
              {busy ? <Spinner className="size-4" /> : <PlayIcon className="size-4" />}
              {i18nT("开始 fuzz")}
            </Button>
            {busy && (
              <Button variant="outline" onClick={stop}>
                <Square className="size-3.5" /> {i18nT("停止等待")}
              </Button>
            )}
            {!binarySupported && (
              <span className="text-muted-foreground text-xs">{i18nT("当前产物不是 ELF，binary 模式不可用。")}</span>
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
    reply.engine === "afl-qemu" ? "AFL++ QEMU（覆盖率）" : reply.engine === "afl-dumb" ? "AFL++ dumb（无覆盖率）" : "";
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-base">
          {i18nT("结果")}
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
              <p className="text-muted-foreground mt-1 font-mono text-[11px]">{i18nT("取证副本：")}{c.saved_path}</p>
            )}
          </div>
        ))}
        {reply.log && (
          <details>
            <summary className="text-muted-foreground cursor-pointer text-xs">{i18nT("fuzzer 输出")}</summary>
            <pre className="bg-muted mt-1 overflow-x-auto rounded p-2 font-mono text-xs whitespace-pre-wrap">
              {reply.log}
            </pre>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
