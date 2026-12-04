"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronLeftIcon, ChevronRightIcon, ChevronUpIcon, Loader2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { api } from "@/lib/api";
import { t as i18nT } from "@/lib/i18n";
import type { ArtifactDetail, ConvREAPanel, ListingInsn, ListingPage, MemoryReadReply } from "@/lib/types";

import { MemoryError, toAscii, toRows } from "./memory-panel";
import { EventRow } from "./observe-panel";

// 「调试」页签：仿 x64dbg 的三窗格——反汇编（主）/ 寄存器（右）/ 转储（下）一眼同屏。
//
// 为什么要把原来分散在「运行」「结构」「内存」三个页签里的东西再拼一次：逆向里
// "这条指令在跳哪、此刻 x0 是什么、那块地址放着什么字节"是同一个判断的三个面，
// 来回切页签会把思考打断。这里不引入任何新后端能力，只是把已有三处的取数并排摆开。
//
// 数据来源刻意分成两条：反汇编与转储走产物自身的 listing / memory 接口（谁问都一样，
// 是文件的静态属性）；寄存器来自这条会话的「运行观察」——那是运行时状态，只有智能体
// 实际把样本跑起来过才有。所以寄存器窗格天然可能是空的，这必须写在界面上，
// 而不是让它看起来像坏了。

const ASM_PAGE = 200; // 反汇编每屏指令数，与 listing-panel 的分页粒度一致
const MEM_PAGE = 256; // 转储每屏字节数；正好是 16 行 × 16 字节，凑满一屏
// 反汇编窗格要放得下「地址 / 机器码 / 指令」三列；页签窄于这个总宽就改成上下堆叠。
const DISASM_MIN_W = 288;
const REGS_MIN_W = 160;
const SIDE_BY_SIDE_W = DISASM_MIN_W + REGS_MIN_W;

// 十六进制地址解析。listing 里给的地址是 "0x…" 字符串，用户手填的可能是裸十六进制，
// 也可能是 "0X…"。统一走 BigInt，非法输入返回 null 而不是抛——地址栏每敲一个字符
// 就解析一次，抛异常会把整个窗格带崩。
function parseAddr(s: string | null | undefined): bigint | null {
  if (s == null) return null;
  const t = s.trim();
  if (!t) return null;
  try {
    return BigInt(/^0x/i.test(t) ? t : "0x" + t);
  } catch {
    return null;
  }
}

function fmtAddr(v: bigint): string {
  return "0x" + v.toString(16);
}

// 各格式的默认加载基址，与「内存」页签保持一致——给错会让第一次点读就落在未映射处。
function defaultAddress(format?: string | null): string {
  const f = (format ?? "").toLowerCase();
  if (f.startsWith("mach-o")) return "0x100000000";
  if (f === "pe") return "0x140000000";
  return "0x0";
}

// 反汇编的每一行。列宽固定成三栏（地址 / 原始字节 / 指令）而不是按 kind 各自排版：
// 三栏对齐后竖着扫一眼地址与助记符就成列，这才是 x64dbg 能一眼读的原因。
// 只有 section 是横幅，不占列。
function DebugAsmLine({ row, onPick }: { row: ListingInsn; onPick: (addr: string) => void }) {
  if (row.kind === "section") {
    return <div className="bg-muted/60 text-primary mt-2 rounded px-2 py-0.5 font-semibold first:mt-0">{row.text}</div>;
  }
  // func / note 行按后端约定可能没有 address（只有 text）。地址列留空即可，
  // 但列位要占住，否则后面两栏会错位。
  const address = row.address;
  return (
    <div className="grid grid-cols-[5.5rem_minmax(3.5rem,7rem)_minmax(0,1fr)] gap-2">
      {address ? (
        // 点地址 = 把下面转储窗口切到这里。这是三窗格联动的唯一入口，所以整列可点、
        // 且要有 hover 反馈，否则用户不会想到它能点。
        <button
          type="button"
          onClick={() => onPick(address)}
          title={i18nT("在下方转储窗口打开这个地址")}
          className="text-muted-foreground hover:text-primary truncate text-left hover:underline"
        >
          {address}
        </button>
      ) : (
        <span />
      )}
      <span className="text-chart-4 truncate">{row.bytes}</span>
      <span className="min-w-0">
        {row.kind === "func" ? (
          <span className="text-chart-3 font-semibold">{`<${row.text}>:`}</span>
        ) : row.kind === "note" ? (
          <span className="text-muted-foreground/70">{row.text}</span>
        ) : (
          <>
            <span className="text-primary">{row.mnemonic}</span>
            {row.operands ? <span className="text-chart-2"> {row.operands}</span> : null}
          </>
        )}
      </span>
    </div>
  );
}

// 反汇编窗格：取数、分页、渲染。
function DisasmPane({ artifactId, onPick }: { artifactId: number; onPick: (addr: string) => void }) {
  const [offset, setOffset] = React.useState(0);
  const [data, setData] = React.useState<ListingPage<ListingInsn> | null>(null);
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .reverseListing<ListingInsn>(artifactId, "disassemble", { offset, limit: ASM_PAGE })
      .then((r) => {
        if (!cancelled) setData(r);
      })
      .catch(() => {
        // 取数失败不弹 toast：这个窗格在面板里一直挂着，重试会刷屏。用行内提示代替。
        if (!cancelled) setData(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [artifactId, offset]);

  // rows 可能是 null（后端无数据时给 null 而非 []），一律先兜成数组再用。
  const rows = data?.rows ?? [];
  const total = data?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + ASM_PAGE, total);

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-1.5">
      <div className="flex items-center gap-2">
        <span className="text-muted-foreground text-[10px] font-medium tracking-wide uppercase">{i18nT("反汇编")}</span>
        <span className="text-muted-foreground ml-auto text-xs">
          {loading ? "读取中…" : total === 0 ? "无内容" : `${from}–${to} / ${total}`}
        </span>
        <Button
          variant="outline"
          size="icon"
          className="size-6"
          disabled={offset === 0 || loading}
          onClick={() => setOffset(Math.max(0, offset - ASM_PAGE))}
          title={i18nT("上一页")}
        >
          <ChevronUpIcon className="size-3.5" />
        </Button>
        <Button
          variant="outline"
          size="icon"
          className="size-6"
          disabled={to >= total || loading}
          onClick={() => setOffset(offset + ASM_PAGE)}
          title={i18nT("下一页")}
        >
          <ChevronDownIcon className="size-3.5" />
        </Button>
      </div>

      <div className="bg-background min-h-0 flex-1 overflow-auto rounded-md border p-2 font-mono text-xs leading-relaxed">
        {loading && !data ? (
          <div className="text-muted-foreground flex items-center gap-2 py-6">
            <Loader2Icon className="size-3.5 animate-spin" /> {i18nT("正在读取反汇编…")}
          </div>
        ) : data && data.status !== "ok" ? (
          <p className={`py-6 ${data.status === "unavailable" ? "text-muted-foreground" : "text-destructive"}`}>
            {data.message || "反汇编不可用。"}
          </p>
        ) : rows.length === 0 ? (
          <p className="text-muted-foreground py-6">{i18nT("没有反汇编内容。")}</p>
        ) : (
          rows.map((r, i) => <DebugAsmLine key={`${r.line}-${i}`} row={r} onPick={onPick} />)
        )}
      </div>
    </div>
  );
}

// 寄存器窗格：取这条会话最近一次「运行观察」的最后一个命中，复用「运行」页签里
// 已经渲染寄存器与调用栈的 EventRow——它处理过 null 数组与缩进等细节，没必要重写。
function RegisterPane({ panel }: { panel: ConvREAPanel | null }) {
  const runs = panel?.observe ?? [];
  // 从后往前找最近一次成功的观察：失败的记录没有 normalized，跳过它们而不是停住——
  // 用户想看的是"最近一次真实命中"，不是"最近一次尝试"。
  const lastRun = [...runs].reverse().find((r) => r.normalized);
  const events = lastRun?.normalized?.events ?? [];
  const raw = events.length > 0 ? events[events.length - 1] : null;
  // EventRow 直接 .map 了 registers 与 backtrace，没有兜空。后端在无数据时会给 null
  // 而非 []（这个项目踩过好几次），传进去会当场白屏。复用它的渲染、但在边界把这两个
  // 数组补齐——这样既不改 observe-panel，又不把空数组的坑带进新页签。
  const last = raw ? { ...raw, registers: raw.registers ?? [], backtrace: raw.backtrace ?? [] } : null;

  return (
    // 高窄屏（xl 以上）是右侧定宽栏、随行高撑满；窄屏是上下堆叠，得给个固定高度
    // 让它自己滚——否则内容多时会把转储窗格挤出 TabsContent 的可视区（那里是
    // overflow-hidden，挤出去就没了）。
    <div className="flex h-full min-h-0 w-full flex-col gap-1.5">
      <span className="text-muted-foreground text-[10px] font-medium tracking-wide uppercase">{i18nT("寄存器")}</span>
      <div className="min-h-0 flex-1 overflow-auto rounded-md border p-2">
        {last ? (
          <>
            <p className="text-muted-foreground mb-1 text-[10px]">
              {i18nT("最近一次命中（第")} {events.length} {i18nT("次）的寄存器与调用栈")}
            </p>
            <EventRow e={last} />
          </>
        ) : (
          // 空态的文案要给出下一步动作，而不是只说"没有数据"：寄存器只有在样本真的
          // 被跑起来过之后才存在，用户多半是还没让智能体跑过一次。
          <p className="text-muted-foreground p-1 text-xs leading-relaxed">
            {i18nT(
              "还没有运行观察记录。让智能体跑一次观察，或点上方「运行」页签自己跑一次——命中断点后的参数寄存器与调用栈会出现在这里。",
            )}
          </p>
        )}
      </div>
    </div>
  );
}

// 转储窗格：从选定地址起读一屏字节，可整屏前后翻。翻页用固定 256 字节窗口而不是
// 让用户自己填长度——这是"跟着反汇编往下看"的用法，手填长度会打断节奏。
function DumpPane({
  artifactId,
  address,
  onAddressChange,
}: {
  artifactId: number;
  address: string | null;
  onAddressChange: (addr: string) => void;
}) {
  const [input, setInput] = React.useState(address ?? "");
  const [data, setData] = React.useState<MemoryReadReply | null>(null);
  const [loading, setLoading] = React.useState(false);

  // 外部改了地址（点反汇编地址列、翻页）时同步输入框，让框里始终显示当前窗口的起点。
  React.useEffect(() => {
    setInput(address ?? "");
  }, [address]);

  React.useEffect(() => {
    if (address == null) {
      setData(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    api
      .reverseReadMemory(artifactId, address, MEM_PAGE)
      .then((r) => {
        // 首次读会撞引擎冷启动导入（大产物要几分钟），所以这里不做任何超时截断；
        // 读失败也照常把 error 显示出来，而不是静默留白。
        if (!cancelled) setData(r);
      })
      .catch((e) => {
        if (!cancelled) setData({ address, length: 0, error: (e as Error).message });
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [artifactId, address]);

  const cur = parseAddr(address);
  const rows = data?.bytes_hex ? toRows(data.bytes_hex, data.address) : [];

  const step = (dir: 1 | -1) => {
    const base = cur ?? parseAddr(input);
    if (base == null) return;
    let next = base + BigInt(dir) * BigInt(MEM_PAGE);
    if (next < BigInt(0)) next = BigInt(0);
    onAddressChange(fmtAddr(next));
  };

  const submit = () => {
    const p = parseAddr(input);
    if (p == null) return;
    onAddressChange(fmtAddr(p));
  };

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-[10px] font-medium tracking-wide uppercase">{i18nT("转储")}</span>
        <Input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") submit();
          }}
          placeholder={i18nT("十六进制地址，如 0x100000000")}
          className="h-6 w-44 font-mono text-xs"
        />
        <span className="text-muted-foreground text-xs">
          {data?.bytes_hex ? `${data.length} 字节` : loading ? "读取中…" : "未读"}
        </span>
        {/* 读到未映射处提前结束是有用的结论（段边界），要说出来而不是假装这就是全部。
            只在读到了字节时才显示：读取失败时它和报错并排出现，读起来像自相矛盾。 */}
        {data?.complete === false && data?.bytes_hex && (
          <span className="text-xs text-amber-600 dark:text-amber-400">{i18nT("已到未映射边界")}</span>
        )}
        <div className="ml-auto flex items-center gap-1">
          <Button
            variant="outline"
            size="icon"
            className="size-6"
            disabled={cur == null || cur <= BigInt(0) || loading}
            onClick={() => step(-1)}
            title={i18nT("上一屏（-256 字节）")}
          >
            <ChevronLeftIcon className="size-3.5" />
          </Button>
          <Button
            variant="outline"
            size="icon"
            className="size-6"
            disabled={cur == null || loading}
            onClick={() => step(1)}
            title={i18nT("下一屏（+256 字节）")}
          >
            <ChevronRightIcon className="size-3.5" />
          </Button>
        </div>
      </div>

      <div className="bg-background min-h-0 flex-1 overflow-auto rounded-md border">
        {data?.error ? (
          <div className="p-2">
            <MemoryError reply={data} />
          </div>
        ) : loading && !data?.bytes_hex ? (
          <div className="text-muted-foreground flex items-center gap-2 p-2 text-xs">
            <Loader2Icon className="size-3.5 animate-spin" /> {i18nT("首次读取要导入分析引擎，可能会等待较久…")}
          </div>
        ) : rows.length === 0 ? (
          <p className="text-muted-foreground p-2 text-xs">
            {i18nT("点上方反汇编里的地址，或在上面的地址栏填一个地址。")}
          </p>
        ) : (
          <table className="w-full border-collapse font-mono text-xs">
            <tbody>
              {rows.map((r) => (
                <tr key={r.addr} className="hover:bg-accent/50">
                  <td className="text-muted-foreground px-2 py-0.5 align-top whitespace-nowrap">{r.addr}</td>
                  <td className="px-2 py-0.5 align-top whitespace-nowrap">
                    {r.bytes.map((b, i) => (
                      <span key={`${r.addr}:${i}`} className="mr-1.5 inline-block">
                        {b}
                      </span>
                    ))}
                  </td>
                  <td className="px-2 py-0.5 align-top whitespace-nowrap text-emerald-700 dark:text-emerald-400">
                    {toAscii(r.bytes)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

export function DebuggerPanel({ detail, panel }: { detail: ArtifactDetail | null; panel: ConvREAPanel | null }) {
  // 转储窗口的当前起点。初值给该格式的默认加载基址——第一次进来就是一段有内容的
  // 内存，而不是空窗格等着用户去猜地址。
  const [memAddr, setMemAddr] = React.useState<string | null>(() => defaultAddress(detail?.format));

  // 换产物要重置转储起点：否则会把上一个文件的默认基址带过来，看着像读错了目标。
  React.useEffect(() => {
    setMemAddr(defaultAddress(detail?.format));
  }, [detail?.id, detail?.format]);

  // 反汇编与寄存器是否并排，取决于这个页签自己有多宽，而不是整个窗口：右栏可以被拖到
  // 很窄，那时并排会把反汇编（本页的主角）挤成一条缝，而寄存器有最小宽度保底。
  const rootRef = React.useRef<HTMLDivElement | null>(null);
  const [wide, setWide] = React.useState(true);
  React.useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => setWide(el.getBoundingClientRect().width >= SIDE_BY_SIDE_W);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  if (detail == null) {
    return <p className="text-muted-foreground py-6 text-sm">{i18nT("还没有选中产物，打不开调试视图。")}</p>;
  }

  return (
    // 反汇编与寄存器并排（够宽时），转储在下——三个面同时可见。整块用 h-full 撑满页签，
    // 各窗格各自滚动；两条分隔线都可拖动，否则长函数/多寄存器时只能二选一。
    <div ref={rootRef} className="h-full min-h-0">
      <ResizablePanelGroup orientation="vertical" className="h-full min-h-0">
        <ResizablePanel id="debug-top" defaultSize="64%" minSize="25%" className="min-h-0">
          <ResizablePanelGroup orientation={wide ? "horizontal" : "vertical"} className="h-full min-h-0">
            <ResizablePanel
              id="debug-disasm"
              defaultSize="76%"
              minSize={wide ? `${DISASM_MIN_W}px` : "20%"}
              className="min-h-0 min-w-0"
            >
              <DisasmPane artifactId={detail.id} onPick={setMemAddr} />
            </ResizablePanel>
            <ResizableHandle withHandle className="after:w-3" />
            <ResizablePanel id="debug-regs" defaultSize="24%" minSize={wide ? "10rem" : "20%"} className="min-h-0">
              <RegisterPane panel={panel} />
            </ResizablePanel>
          </ResizablePanelGroup>
        </ResizablePanel>
        <ResizableHandle withHandle />
        <ResizablePanel id="debug-dump" defaultSize="36%" minSize="20%" className="min-h-0">
          <DumpPane artifactId={detail.id} address={memAddr} onAddressChange={setMemAddr} />
        </ResizablePanel>
      </ResizablePanelGroup>
    </div>
  );
}
