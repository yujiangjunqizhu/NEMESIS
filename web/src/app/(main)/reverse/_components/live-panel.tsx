"use client";

import * as React from "react";

import { BugIcon, CircleSlashIcon, CpuIcon, FlaskConicalIcon, LayersIcon, MemoryStickIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { ArtifactDetail, ConvREAPanel, ListingView } from "@/lib/types";

import { DebuggerPanel } from "./debugger-panel";
import { FuzzPanel } from "./fuzz-panel";
import { ListingPanel } from "./listing-panel";
import { MachoStructure, ReaFanout } from "./macho-panel";
import { MemoryPanel } from "./memory-panel";
import { EventRow, ObservePanel, RuntimeSummary } from "./observe-panel";
import { t as i18nT } from "@/lib/i18n";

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
      <Empty text={i18nT("这次对话还没有运行观察。让智能体实际跑一下样本（observe_native_calls），命中断点后的参数寄存器与调用栈会出现在这里。")} />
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
                  <p className="text-muted-foreground text-xs">{i18nT("第")} {i + 1} {i18nT("次观察 · 未取得结果")}</p>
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
                <span className="font-medium">{i18nT("第")} {i + 1} {i18nT("次观察")}</span>
                <Badge variant="outline" className="text-[10px]">
                  {events.length} {i18nT("次命中")}
                </Badge>
                {res.debugger?.version && (
                  <span className="text-muted-foreground font-mono">{res.debugger.version}</span>
                )}
                {res.process?.outcome && (
                  <span className="text-muted-foreground">
                    {i18nT("进程")} {res.process.outcome} · pid {res.process.pid}
                  </span>
                )}
              </div>
              {unresolved.length > 0 && (
                <p className="text-muted-foreground text-xs">
                  {unresolved.map((b) => b.request.name ?? b.request.selector).join("、")} {i18nT("解析到 0 处， 从未命中——通常是符号不在被加载的镜像里。")}
                </p>
              )}
              {events.length === 0 ? (
                <p className="text-muted-foreground text-sm">{i18nT("观察窗口内没有断点命中。")}</p>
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
    return <Empty text={i18nT("这次对话还没有工具调用。描述你想知道什么，智能体会自己决定调哪些工具。")} />;
  }
  return (
    <div className="flex flex-col gap-2">
      <p className="text-muted-foreground text-xs">
        {i18nT("共")} {panel.timeline.length} {i18nT("次调用，其中")} {rea} {i18nT("次走 REA")}
      </p>
      <div className="flex flex-col divide-y rounded-md border">
        {panel.timeline.map((e, i) => (
          <div key={`${e.seq}-${i}`} className={`flex flex-col gap-1 px-3 py-2 ${e.is_rea ? "" : "opacity-70"}`}>
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={e.is_error ? "text-destructive shrink-0" : "shrink-0 text-emerald-600 dark:text-emerald-400"}
              >
                {e.is_error ? "✗" : "✓"}
              </span>
              <code className={`font-mono text-xs ${e.is_rea ? "text-primary" : "text-foreground/70"}`}>{e.name}</code>
              {!e.is_rea && (
                <Badge variant="outline" className="shrink-0 text-[10px]">
                  {i18nT("非 REA")}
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
  // 手动跑的观察由后端记回会话，落库后要重新取一次才看得见。父级的 tick 只在对话
  // 有新步骤时自增，管不到手动操作，所以这里再开一个自己的计数器。
  const [manualTick, setManualTick] = React.useState(0);
  // 用户一旦自己点过页签，就不再替他切——否则每次轮询刷新都把页面跳回去。
  const userChoseTab = React.useRef(false);
  // 从「结构」页签的符号表点「观察」时，把函数名交给「运行」页签的观察表单。
  const [pendingObserve, setPendingObserve] = React.useState<string | null>(null);
  // 「自己跑一次观察」默认折叠；从符号表点「观察」时自动展开，否则用户点了按钮却看不到表单。
  const [manualOpen, setManualOpen] = React.useState(false);
  // 已落库的运行时命中数，用于符号表的角标。
  const [runtimeHits, setRuntimeHits] = React.useState<Record<string, number>>({});

  React.useEffect(() => {
    if (!detail) {
      setRuntimeHits({});
      return;
    }
    let cancelled = false;
    api
      .reverseRuntime(detail.id)
      .then((r) => {
        if (!cancelled) setRuntimeHits(r.hits ?? {});
      })
      .catch(() => {
        if (!cancelled) setRuntimeHits({});
      });
    return () => {
      cancelled = true;
    };
  }, [detail, manualTick, tick]);

  React.useEffect(() => {
    if (conversationId == null) {
      setPanel(null);
      return;
    }
    let cancelled = false;
    api
      .conversationREA(conversationId)
      .then((r) => {
        if (cancelled) return;
        setPanel(r);
        // 有运行记录就默认看「运行」（那是用户最想看的寄存器）；没有就默认「结构」——
        // 第一次选中产物时，"这文件到底是什么"才是该先看的东西，落在空的运行页上
        // 只会让人以为面板坏了。
        if (!userChoseTab.current) setTab(r.observe.length ? "events" : "structure");
      })
      .catch(() => {
        /* 会话刚建、还没有活动时不报错 */
      });
    return () => {
      cancelled = true;
    };
  }, [conversationId, tick, manualTick]);

  if (conversationId == null) {
    return (
      <div className="text-muted-foreground flex h-full items-center justify-center p-6 text-center text-sm">
        {i18nT("在中间提问后，智能体调用的 REA 工具、寄存器与调用栈会实时出现在这里。")}
      </div>
    );
  }

  const observeCount = panel?.observe.length ?? 0;
  const toolCount = panel?.timeline.length ?? 0;

  return (
    // h-full 让页签内容在卡片里撑开；否则 TabsContent 高度塌成 0，页签看着全是空白。
    <Tabs
      value={tab}
      onValueChange={(v) => {
        userChoseTab.current = true;
        setTab(v);
      }}
      className="flex h-full min-h-0 flex-col gap-3"
    >
      <TabsList className="grid w-full shrink-0 grid-cols-5">
        <TabsTrigger value="events" title={i18nT("运行事件：寄存器与调用栈")}>
          <CpuIcon className="size-3.5" />
          <span className="ml-1 hidden xl:inline">{i18nT("运行")}</span>
          {observeCount > 0 && <span className="ml-1 text-xs">{observeCount}</span>}
        </TabsTrigger>
        <TabsTrigger value="structure" title={i18nT("结构：段表/节表/符号/反汇编")}>
          <LayersIcon className="size-3.5" />
          <span className="ml-1 hidden xl:inline">{i18nT("结构")}</span>
        </TabsTrigger>
        <TabsTrigger value="memory" title={i18nT("内存：按地址读原始字节（引擎内存镜像）")}>
          <MemoryStickIcon className="size-3.5" />
          <span className="ml-1 hidden xl:inline">{i18nT("内存")}</span>
        </TabsTrigger>
        {/* 调试页签把上面三个面并排：反汇编、寄存器、转储一眼同屏，省掉来回切。
            文字沿用 hidden xl:inline——五个页签平摊宽度，窄屏只留图标才不挤崩。 */}
        <TabsTrigger value="debug" title={i18nT("调试：反汇编 / 寄存器 / 转储同屏")}>
          <BugIcon className="size-3.5" />
          <span className="ml-1 hidden xl:inline">{i18nT("调试")}</span>
        </TabsTrigger>
        <TabsTrigger value="fuzz" title={i18nT("Fuzzing：把畸形输入喂给样本，观察是否崩溃")}>
          <FlaskConicalIcon className="size-3.5" />
          <span className="ml-1 hidden xl:inline">Fuzz</span>
        </TabsTrigger>
      </TabsList>

      <TabsContent value="events" className="min-h-0 flex-1 overflow-auto">
        <div className="flex flex-col gap-4">
          {/* 面板第一行给小白的一句话：这页是什么、什么时候有内容。 */}
          <p className="text-muted-foreground text-xs">
            {i18nT("智能体跑过的「运行观察」在这里：每次命中的参数寄存器与调用栈。它没跑过就展开下面 「自己跑一次观察」，点几个观察点即可，不需要知道函数名。")}
          </p>
          {/* 已落库的运行时数据放在最上面：刷新、换会话都不该丢，而且静态/运行时地址
              要能直接对上，不用回头翻对话。 */}
          {detail && <RuntimeSummary artifactId={detail.id} refreshKey={`${manualTick}-${tick}`} />}
          {panel && <RunEvents panel={panel} />}
          {/* 手动入口：智能体没跑、或想自己选断点时用。它会真的执行样本，所以组件
              内部有确认弹窗。 */}
          {detail && (
            <details
              open={manualOpen}
              onToggle={(e) => setManualOpen((e.currentTarget as HTMLDetailsElement).open)}
            >
              <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                {i18nT("自己跑一次观察：选观察点 → 看参数寄存器与调用栈")}
              </summary>
              <div className="pt-2">
                <ObservePanel
                  artifactId={detail.id}
                  isMachO={(detail.format ?? "").startsWith("mach-o")}
                  isPE={(detail.format ?? "") === "pe"}
                  isELF={(detail.format ?? "").startsWith("elf")}
                  conversationId={conversationId}
                  pendingName={pendingObserve}
                  onPendingHandled={() => setPendingObserve(null)}
                  onRecorded={() => {
                    // 手动跑完的观察已经写进会话了。让它直接落到「运行」页签，而不是
                    // 留在「调试」里再渲染一份同样的命中——同一批事件看两遍。
                    setManualTick((t) => t + 1);
                    setTab("events");
                  }}
                />
              </div>
            </details>
          )}
          {/* 工具时间线原先是第四个页签。它是"智能体有没有在干活"的监督信息，不是分析
              结果——对刚上手的人来说四个页签里有一个看不懂，整排就都不想点了。折进这里，
              要查的时候一展开就有。 */}
          {panel && toolCount > 0 && (
            <details>
              <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                {i18nT("这条会话调了哪些工具（")}{toolCount}）
              </summary>
              <div className="pt-2">
                <ToolTimeline panel={panel} />
              </div>
            </details>
          )}
        </div>
      </TabsContent>

      <TabsContent value="structure" className="min-h-0 flex-1 overflow-auto">
        <p className="text-muted-foreground mb-3 text-xs">
          {i18nT("安装包/ASAR 先看容器条目；原生二进制看段表、节表、符号与反汇编——逆向的地基信息。")}
        </p>
        {detail == null ? (
          <Empty text={i18nT("还没有选中产物，看不到结构。")} />
        ) : (
          <div className="flex flex-col gap-4">
            {/* 容器条目只在探测到这一项时出现：普通 ELF/PE 不该被一条「不是容器」
                的提示占位。安装包与 ASAR 的内层文件是后续分析的入口。 */}
            {detail.probes?.some((p) => p.operation === "container-entries") && (
              <details open>
                <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                  {i18nT("容器条目")}
                </summary>
                <div className="pt-2">
                  <ListingPanel artifactId={detail.id} view="entries" />
                </div>
              </details>
            )}
            {/* 段表是加载视图，objdump 的节表是链接视图，两者互补。 */}
            <MachoStructure detail={detail} />
            {/* 节表和反汇编默认展开：两者是"看不到就等于没有"的东西——实测用户点开
                「结构」页签只看到节表，就以为反汇编不存在，而它其实有 141 行。
                符号量大且通常按需查，保持折叠。 */}
            {(["sections", "symbols", "disassemble"] as ListingView[]).map((v) => (
              <details key={v} open={v !== "symbols"}>
                <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                  {v === "sections" ? "节表（objdump）" : v === "symbols" ? "符号" : "反汇编"}
                </summary>
                <div className="pt-2">
                  <ListingPanel
                    artifactId={detail.id}
                    view={v}
                    hits={runtimeHits}
                    onObserve={(name) => {
                      // 静态 → 动态的桥：符号表里点一下，函数名直接进「运行」表单，
                      // 并把那个页签展开。
                      setPendingObserve(name);
                      setManualOpen(true);
                      userChoseTab.current = true;
                      setTab("events");
                    }}
                  />
                </div>
              </details>
            ))}
            <ReaFanout detail={detail} />
          </div>
        )}
      </TabsContent>

      <TabsContent value="memory" className="min-h-0 flex-1 overflow-auto">
        {/* 内存原本写的是"需要分析引擎，当前没有配置"——这是错的：Ghidra 12.1.4 配置完好
            （rea doctor 报 available: true），read_bytes 实测能读出字节。现在直接给读表。 */}
        {detail == null ? (
          <Empty text={i18nT("还没有选中产物，读不了内存。")} />
        ) : (
          <MemoryPanel artifactId={detail.id} format={detail.format} />
        )}
      </TabsContent>

      {/* 调试视图内容自己带滚动（各窗格独立滚），所以这里 overflow-hidden 而不是
          auto——若让整页滚，反汇编往下翻时寄存器与转储会被滚出视野，同屏就没意义了。 */}
      <TabsContent value="debug" className="min-h-0 flex-1 overflow-hidden">
        <DebuggerPanel detail={detail} panel={panel} />
      </TabsContent>

      <TabsContent value="fuzz" className="min-h-0 flex-1 overflow-auto">
        {detail == null ? (
          <Empty text={i18nT("还没有选中产物，没法 fuzz。")} />
        ) : (
          <FuzzPanel artifactId={detail.id} format={detail.format} />
        )}
      </TabsContent>
    </Tabs>
  );
}
