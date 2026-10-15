"use client";

import * as React from "react";
import { AlertTriangleIcon, CircleSlashIcon, ClockIcon, CpuIcon, LayersIcon, MemoryStickIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { ArtifactDetail, ConvREAPanel, ListingView } from "@/lib/types";

import { EventRow, ObservePanel } from "./observe-panel";
import { ListingPanel } from "./listing-panel";
import { MachoStructure, ReaFanout } from "./macho-panel";

// 面板展示的是**智能体实际做了什么**（来自这条会话的 conversation_activities），
// 不是另跑一套探测。所以「运行事件」和「工具时间线」随对话增长，「结构/符号/反汇编」
// 则是产物自身的属性，走已有的 listing 接口——谁问都一样，不必重复实现。

function Empty({ text }: { text: string }) {
  return <p className="text-muted-foreground py-6 text-sm">{text}</p>;
}

// ---- 运行事件：智能体跑 observe_native_calls 拿到的寄存器与调用栈 ----
function RunEvents({ panel }: { panel: ConvREAPanel }) {
  if (panel.observe.length === 0) {
    return (
      <Empty text="这次对话还没有运行观察。让智能体实际跑一下样本（observe_native_calls），命中断点后的参数寄存器与调用栈会出现在这里。" />
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {panel.observe.map((run, i) => {
        const res = run.normalized;
        if (!res) {
          // 没跑成也要把原因显示出来：引擎缺失、会话被丢弃、断点解析不到，都是
          // 有用的结论，比一片空白强。
          return (
            <Card key={`${run.seq}-${i}`}>
              <CardContent className="flex items-start gap-2 py-3 text-sm">
                <CircleSlashIcon className="text-muted-foreground mt-0.5 size-4 shrink-0" />
                <div className="min-w-0">
                  <p className="text-muted-foreground text-xs">第 {i + 1} 次观察 · 未取得结果</p>
                  <p className="text-destructive mt-0.5 break-all text-xs">{run.error || "未知原因"}</p>
                </div>
              </CardContent>
            </Card>
          );
        }
        const events = res.events ?? [];
        const unresolved = (res.breakpoints ?? []).filter((b) => b.location_count === 0);
        return (
          <Card key={`${run.seq}-${i}`}>
            <CardContent className="flex flex-col gap-3 py-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-medium">第 {i + 1} 次观察</span>
                <Badge variant="outline" className="text-[10px]">
                  {events.length} 次命中
                </Badge>
                {res.debugger?.version && (
                  <span className="text-muted-foreground font-mono">{res.debugger.version}</span>
                )}
                {res.process?.outcome && (
                  <span className="text-muted-foreground">进程 {res.process.outcome} · pid {res.process.pid}</span>
                )}
              </div>
              {unresolved.length > 0 && (
                <p className="text-muted-foreground text-xs">
                  {unresolved.map((b) => b.request.name ?? b.request.selector).join("、")} 解析到 0 处，
                  从未命中——通常是符号不在被加载的镜像里。
                </p>
              )}
              {events.length === 0 ? (
                <p className="text-muted-foreground text-sm">观察窗口内没有断点命中。</p>
              ) : (
                <div className="flex flex-col divide-y">
                  {events.map((e) => (
                    <EventRow key={e.sequence} e={e} />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}

// ---- 工具时间线：智能体这次到底做了什么 ----
// 包含非 REA 的工具调用：智能体经常绕开 REA 干活（REA 的 PE 工具对 >64MiB 的文件
// 直接拒绝，实测一个 186MB 的安装包，真正解出块链的是 25 次 Bash）。只列 REA 会让
// 面板看上去"什么都没做"。
function ToolTimeline({ panel }: { panel: ConvREAPanel }) {
  const rea = panel.timeline.filter((e) => e.is_rea).length;
  if (panel.timeline.length === 0) {
    return <Empty text="这次对话还没有工具调用。描述你想知道什么，智能体会自己决定调哪些工具。" />;
  }
  return (
    <div className="flex flex-col gap-2">
      <p className="text-muted-foreground text-xs">
        共 {panel.timeline.length} 次调用，其中 {rea} 次走 REA
      </p>
      <div className="flex flex-col divide-y rounded-md border">
        {panel.timeline.map((e, i) => (
          <div
            key={`${e.seq}-${i}`}
            className={`flex flex-col gap-1 px-3 py-2 ${e.is_rea ? "" : "opacity-70"}`}
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className={e.is_error ? "text-destructive shrink-0" : "shrink-0 text-emerald-600 dark:text-emerald-400"}>
                {e.is_error ? "✗" : "✓"}
              </span>
              <code className={`font-mono text-xs ${e.is_rea ? "text-primary" : "text-foreground/70"}`}>
                {e.name}
              </code>
              {!e.is_rea && (
                <Badge variant="outline" className="shrink-0 text-[10px]">
                  非 REA
                </Badge>
              )}
              <span className="text-muted-foreground ml-auto shrink-0 font-mono text-xs">{e.created_at}</span>
            </div>
            {e.args && e.args !== "{}" && (
              <code className="text-muted-foreground min-w-0 truncate font-mono text-[11px]">{e.args}</code>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export function LivePanel({
  conversationId,
  detail,
  tick,
}: {
  conversationId: number | null;
  // 选中产物的完整探测结果。结构页签用它渲染段表与 REA 清点，所以传 detail
  // 而不是只传 id——避免再取一次同样的数据。
  detail: ArtifactDetail | null;
  // 对话每有新步骤就自增，用来触发面板重新取数。
  tick: number;
}) {
  const [panel, setPanel] = React.useState<ConvREAPanel | null>(null);
  const [tab, setTab] = React.useState("events");

  React.useEffect(() => {
    if (conversationId == null) {
      setPanel(null);
      return;
    }
    let cancelled = false;
    api
      .conversationREA(conversationId)
      .then((r) => {
        if (!cancelled) setPanel(r);
      })
      .catch(() => {
        /* 会话刚建、还没有活动时不报错 */
      });
    return () => {
      cancelled = true;
    };
  }, [conversationId, tick]);

  if (conversationId == null) {
    return (
      <div className="text-muted-foreground flex h-full items-center justify-center p-6 text-sm">
        选一个产物开始对话，这里会显示智能体的实时进展。
      </div>
    );
  }

  const observeCount = panel?.observe.length ?? 0;
  const toolCount = panel?.timeline.length ?? 0;

  return (
    <Tabs value={tab} onValueChange={setTab} className="min-h-0 gap-3">
      <TabsList className="grid w-full grid-cols-4">
        <TabsTrigger value="events" title="运行事件">
          <CpuIcon className="size-3.5" />
          {observeCount > 0 && <span className="ml-1 text-xs">{observeCount}</span>}
        </TabsTrigger>
        <TabsTrigger value="structure" title="结构与反汇编">
          <LayersIcon className="size-3.5" />
        </TabsTrigger>
        <TabsTrigger value="timeline" title="工具时间线">
          <ClockIcon className="size-3.5" />
          {toolCount > 0 && <span className="ml-1 text-xs">{toolCount}</span>}
        </TabsTrigger>
        <TabsTrigger value="memory" title="内存">
          <MemoryStickIcon className="size-3.5" />
        </TabsTrigger>
      </TabsList>

      <TabsContent value="events" className="min-h-0 overflow-auto">
        <div className="flex flex-col gap-4">
          {panel && <RunEvents panel={panel} />}
          {/* 手动入口：智能体没跑、或想自己选断点时用。它会真的执行样本，所以组件
              内部有确认弹窗。 */}
          {detail && (
            <details>
              <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                手动运行观察（自己指定断点）
              </summary>
              <div className="pt-2">
                <ObservePanel artifactId={detail.id} isMachO={(detail.format ?? "").startsWith("mach-o")} />
              </div>
            </details>
          )}
        </div>
      </TabsContent>

      <TabsContent value="structure" className="min-h-0 overflow-auto">
        {detail == null ? (
          <Empty text="还没有选中产物，看不到结构。" />
        ) : (
          <div className="flex flex-col gap-4">
            {/* 段表是加载视图，objdump 的节表是链接视图，两者互补。 */}
            <MachoStructure detail={detail} />
            {(["sections", "symbols", "disassemble"] as ListingView[]).map((v) => (
              <details key={v} open={v === "sections"}>
                <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                  {v === "sections" ? "节表（objdump）" : v === "symbols" ? "符号" : "反汇编"}
                </summary>
                <div className="pt-2">
                  <ListingPanel artifactId={detail.id} view={v} />
                </div>
              </details>
            ))}
            <ReaFanout detail={detail} />
          </div>
        )}
      </TabsContent>

      <TabsContent value="timeline" className="min-h-0 overflow-auto">
        {panel && <ToolTimeline panel={panel} />}
      </TabsContent>

      <TabsContent value="memory" className="min-h-0 overflow-auto">
        {/* 十六进制内存要走 read_bytes / search_bytes，那两个绑的是「分析引擎」
            （Hopper/Ghidra/IDA）。本机没装，所以如实说不可用并给出下一步，
            而不是伪造一个空表格。 */}
        <div className="flex flex-col gap-3">
          <div className="text-muted-foreground flex items-start gap-2 rounded-md border border-dashed px-3 py-2.5 text-sm">
            <CircleSlashIcon className="mt-0.5 size-4 shrink-0" />
            <div>
              <p>十六进制内存视图需要「分析引擎」，当前没有配置。</p>
              <p className="mt-1 text-xs">
                REA 的 read_bytes / search_bytes 绑在 Hopper / Ghidra / IDA 上，装好其中一个后这两个工具才可用；
                运行时内存（断点处读栈与堆）还要求 Linux 的 /proc 回读，macOS 上拿不到。
              </p>
            </div>
          </div>
          <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
            <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              现在能拿到的是<strong>寄存器与调用栈</strong>（「运行事件」页签）——那是 LLDB
              在断点处读出来的，不需要分析引擎。
            </span>
          </div>
        </div>
      </TabsContent>
    </Tabs>
  );
}
