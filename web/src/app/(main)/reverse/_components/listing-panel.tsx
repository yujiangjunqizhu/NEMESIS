"use client";

import * as React from "react";
import { toast } from "sonner";
import { AlertTriangleIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type {
  ListingEntry,
  ListingInsn,
  ListingPage,
  ListingSection,
  ListingSymbol,
  ListingView,
} from "@/lib/types";

import { fmtSize } from "./dir-browser";
import { t as i18nT } from "@/lib/i18n";

const PAGE_SIZE = 200;

function hex(n: number): string {
  return "0x" + n.toString(16);
}

// REA 单次输出有 16 MiB 上限，超出部分它自己会打上 output_truncated。这里照实
// 说出来——把截断的清单当完整的展示，比不展示更误导。
function TruncationNotice({ page }: { page: ListingPage<unknown> }) {
  if (page.truncated) {
    return (
      <div className="text-destructive flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs">
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
        <span>
          {i18nT("输出被截断：REA 单次上限 16 MiB（completion=")}{page.completion || "unknown"}{i18nT("）。下方")}
          <span className="font-medium"> {i18nT("不是完整清单")}</span>{i18nT("，只覆盖前一段。")}
        </span>
      </div>
    );
  }
  return null;
}

function StateNotice({ page }: { page: ListingPage<unknown> }) {
  if (page.status === "ok") return null;
  const tone = page.status === "unavailable" ? "text-muted-foreground" : "text-destructive";
  return (
    <div className={`rounded-md border border-dashed px-3 py-2.5 text-sm ${tone}`}>
      <p>{page.message || (page.status === "unavailable" ? "该视图不可用。" : "读取失败。")}</p>
      {page.remediation && <p className="mt-1 text-xs">{i18nT("建议：")}{page.remediation}</p>}
      {page.code && <p className="text-muted-foreground mt-1 font-mono text-xs">{page.code}</p>}
    </div>
  );
}

function SectionsTable({ rows }: { rows: ListingSection[] }) {
  return (
    <div className="overflow-auto rounded-md border">
      <Table className="font-mono text-xs">
        <TableHeader className="bg-card sticky top-0 z-10">
          <TableRow>
            <TableHead className="w-12">#</TableHead>
            <TableHead>{i18nT("节名")}</TableHead>
            <TableHead className="w-20">{i18nT("类型")}</TableHead>
            <TableHead className="w-24 text-right">{i18nT("大小")}</TableHead>
            <TableHead className="w-36">{i18nT("虚拟地址")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((s, i) => (
            <TableRow key={`${s.name}-${i}`}>
              <TableCell className="text-muted-foreground">{i}</TableCell>
              <TableCell className="text-primary font-medium">{s.name}</TableCell>
              <TableCell>
                {s.type ? (
                  <Badge variant="outline" className="text-[10px]">
                    {s.type}
                  </Badge>
                ) : (
                  <span className="text-muted-foreground">—</span>
                )}
              </TableCell>
              <TableCell className="text-right">{fmtSize(s.size)}</TableCell>
              <TableCell className="text-muted-foreground">{hex(s.vma)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function SymbolsTable({
  rows,
  hits,
  onObserve,
}: {
  rows: ListingSymbol[];
  hits?: Record<string, number>;
  onObserve?: (name: string) => void;
}) {
  return (
    <div className="overflow-auto rounded-md border">
      <Table className="font-mono text-xs">
        <TableHeader className="bg-card sticky top-0 z-10">
          <TableRow>
            <TableHead className="w-32">{i18nT("地址")}</TableHead>
            <TableHead className="w-16">{i18nT("标志")}</TableHead>
            <TableHead className="w-40">{i18nT("节")}</TableHead>
            <TableHead>{i18nT("名称")}</TableHead>
            {onObserve && <TableHead className="w-20 text-right">{i18nT("运行时")}</TableHead>}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((s, i) => {
            const hit =
              hits?.[s.name] ??
              // 观察结果里的符号名是 LLDB 口径（main），符号表是 Mach-O 口径（_main）。
              // 两个都查一次，否则命中角标永远不出现。
              hits?.[s.name.replace(/^_(?!_)/, "")] ??
              0;
            return (
              <TableRow key={`${s.address}-${s.name}-${i}`}>
                <TableCell className="text-muted-foreground">{s.address}</TableCell>
                <TableCell className="text-chart-4">{s.kind || "—"}</TableCell>
                <TableCell className="text-chart-3">{s.section || "—"}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-2">
                    <span className="text-primary">{s.name}</span>
                    {/* 命中次数把静态符号和运行时观察连起来：有数字就说明这个函数被
                        真正执行过，没数字则可能是死代码或尚未覆盖的路径。 */}
                    {hit > 0 && (
                      <Badge variant="outline" className="text-[10px]">
                        {hit} {i18nT("次命中")}
                      </Badge>
                    )}
                  </div>
                </TableCell>
                {onObserve && (
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 px-2 text-xs"
                      title={`在运行时观察 ${s.name}`}
                      onClick={() => onObserve(s.name)}
                    >
                      {i18nT("观察")}
                    </Button>
                  </TableCell>
                )}
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

// 反汇编按行渲染，颜色沿用 HttpCodeBlock 的角色：地址灰、机器码 chart-4、
// 助记符 primary、操作数 chart-2、节横幅用底色块区分。
function AsmLine({ row }: { row: ListingInsn }) {
  if (row.kind === "section") {
    return (
      <div className="bg-muted/60 text-primary mt-2 rounded px-2 py-0.5 font-semibold first:mt-0">
        {row.text}
      </div>
    );
  }
  if (row.kind === "func") {
    return (
      <div className="pt-2">
        <span className="text-muted-foreground">{row.address}</span>{" "}
        <span className="text-chart-3 font-semibold">&lt;{row.text}&gt;:</span>
      </div>
    );
  }
  if (row.kind === "note") {
    return <div className="text-muted-foreground/70">{row.text}</div>;
  }
  return (
    <div className="grid grid-cols-[5.5rem_minmax(4rem,9rem)_minmax(0,1fr)] gap-3">
      <span className="text-muted-foreground">{row.address}</span>
      <span className="text-chart-4 truncate">{row.bytes}</span>
      <span className="min-w-0">
        <span className="text-primary">{row.mnemonic}</span>
        {row.operands ? <span className="text-chart-2"> {row.operands}</span> : null}
      </span>
    </div>
  );
}

function Disassembly({ rows }: { rows: ListingInsn[] }) {
  return (
    <div className="bg-background max-h-[calc(100vh-22rem)] overflow-auto rounded-md border p-2 font-mono text-xs leading-relaxed">
      {rows.map((r, i) => (
        <AsmLine key={`${r.line}-${i}`} row={r} />
      ))}
    </div>
  );
}

// Swift 修饰名：Mach-O 会再在前面加一个下划线，所以实际看到的是 _$s… / __T…。
const SWIFT_MANGLED = /^_(\$s|\$S)|^__T/;

// SwiftDemangle 把当前页里看起来是 Swift 修饰名的符号发给 swift-demangle 还原。
// 只发当前页——整张符号表可能几万条，一次全发既慢又没意义。
function SwiftDemangle({ artifactId, rows }: { artifactId: number; rows: ListingSymbol[] }) {
  const [busy, setBusy] = React.useState(false);
  const [out, setOut] = React.useState<{ input: string; output: string }[] | null>(null);

  const candidates = rows.filter((r) => SWIFT_MANGLED.test(r.name));
  if (candidates.length === 0 && !out) return null;

  async function run() {
    setBusy(true);
    try {
      const r = await api.reverseDemangle(
        artifactId,
        candidates.map((c) => c.name),
      );
      if (r.status !== "ok") {
        toast.error("还原失败：" + (r.message || r.status));
        return;
      }
      const syms = (r.payload?.symbols ?? []).filter((s) => s.status === "demangled");
      setOut(syms.map((s) => ({ input: s.input, output: s.output })));
    } catch (e) {
      toast.error("还原失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2 rounded-md border px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" disabled={busy || candidates.length === 0} onClick={() => void run()}>
          {busy ? "还原中…" : `还原 Swift 符号（${candidates.length}）`}
        </Button>
        <span className="text-muted-foreground text-xs">{i18nT("只处理当前页里的 Swift 修饰名")}</span>
      </div>
      {out && (
        <div className="flex flex-col gap-1">
          {out.length === 0 ? (
            <p className="text-muted-foreground text-xs">{i18nT("没有还原出可读名字。")}</p>
          ) : (
            out.map((s) => (
              <div key={s.input} className="font-mono text-xs">
                <div className="text-muted-foreground truncate">{s.input}</div>
                <div className="text-primary truncate pl-3">→ {s.output}</div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

// 容器条目：安装包 / ASAR / zip 的内层文件。原生二进制才有段/节/符号，容器
// 的"结构"就是它装了什么。
function EntriesTable({ rows }: { rows: ListingEntry[] }) {
  return (
    <div className="overflow-auto rounded-md border">
      <Table className="font-mono text-xs">
        <TableHeader className="bg-card sticky top-0 z-10">
          <TableRow>
            <TableHead>{i18nT("条目")}</TableHead>
            <TableHead className="w-20">{i18nT("类型")}</TableHead>
            <TableHead className="w-24 text-right">{i18nT("大小")}</TableHead>
            <TableHead className="w-24 text-right">{i18nT("压缩后")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((e, i) => (
            <TableRow key={`${e.name}-${i}`}>
              <TableCell className="text-primary break-all">
                {e.name}
                {e.unpacked && (
                  <Badge variant="outline" className="ml-2 text-[10px]">
                    unpacked
                  </Badge>
                )}
              </TableCell>
              <TableCell>
                {e.kind === "dir" ? (
                  <Badge variant="outline" className="text-[10px]">
                    {i18nT("目录")}
                  </Badge>
                ) : (
                  <span className="text-muted-foreground">{i18nT("文件")}</span>
                )}
              </TableCell>
              <TableCell className="text-right">{e.size ? fmtSize(e.size) : "—"}</TableCell>
              <TableCell className="text-muted-foreground text-right">
                {e.packed ? fmtSize(e.packed) : "—"}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

// ListingPanel 负责取数、搜索与分页；具体表格由上面的三个组件渲染。
export function ListingPanel({
  artifactId,
  view,
  hits,
  onObserve,
}: {
  artifactId: number;
  view: ListingView;
  // 运行观察命中的符号 → 次数。给了就在符号表里标出来。
  hits?: Record<string, number>;
  // 给符号表加「观察」按钮：点一下把这个函数名交给「运行」页签当断点。
  onObserve?: (name: string) => void;
}) {
  const [raw, setRaw] = React.useState("");
  const [q, setQ] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [data, setData] = React.useState<
    ListingPage<ListingSection | ListingSymbol | ListingInsn | ListingEntry> | null
  >(null);
  const [loading, setLoading] = React.useState(false);

  const searchable = view !== "sections";

  React.useEffect(() => {
    const t = window.setTimeout(() => setQ(raw.trim()), 300);
    return () => window.clearTimeout(t);
  }, [raw]);

  // 换视图或改搜索词都要回到第一页，否则会停在上一次的偏移上看到空白。
  React.useEffect(() => {
    setOffset(0);
  }, [view, q]);

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .reverseListing<ListingSection | ListingSymbol | ListingInsn | ListingEntry>(artifactId, view, {
        offset,
        limit: view === "sections" ? 5000 : PAGE_SIZE,
        q: q || undefined,
      })
      .then((r) => {
        if (!cancelled) setData(r);
      })
      .catch((e) => {
        if (!cancelled) toast.error("读取失败：" + (e as Error).message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [artifactId, view, offset, q]);

  const rows = (data?.rows ?? []) as ListingSection[] & ListingSymbol[] & ListingInsn[] & ListingEntry[];
  const total = data?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + PAGE_SIZE, total);

  return (
    <div className="flex min-h-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        {searchable && (
          <div className="relative min-w-56 flex-1">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
            <Input
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              placeholder={
                view === "symbols"
                  ? "搜索符号名 / 节 / 地址"
                  : view === "entries"
                    ? "搜索条目名"
                    : "搜索指令、地址或操作数"
              }
              className="h-8 pl-8 font-mono text-xs"
            />
          </div>
        )}
        <span className="text-muted-foreground ml-auto text-xs">
          {loading ? "读取中…" : total === 0 ? "没有匹配项" : `共 ${total} 项`}
        </span>
        {view !== "sections" && total > PAGE_SIZE && (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={offset === 0 || loading}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
              {i18nT("上一页")}
            </Button>
            <span className="text-muted-foreground text-xs">
              {from}–{to}
            </span>
            <Button
              variant="outline"
              size="sm"
              disabled={to >= total || loading}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              {i18nT("下一页")}
            </Button>
          </div>
        )}
      </div>

      {data && <StateNotice page={data} />}
      {data && data.status === "ok" && view === "disassemble" && <TruncationNotice page={data} />}

      {loading && !data ? (
        <div className="text-muted-foreground flex items-center gap-2 py-8 text-sm">
          <Spinner /> {i18nT("正在读取…")}
        </div>
      ) : data?.status === "ok" ? (
        rows.length === 0 ? (
          <p className="text-muted-foreground py-6 text-sm">{i18nT("没有匹配的内容。")}</p>
        ) : view === "sections" ? (
          <SectionsTable rows={rows as unknown as ListingSection[]} />
        ) : view === "entries" ? (
          <EntriesTable rows={rows as unknown as ListingEntry[]} />
        ) : view === "symbols" ? (
          <div className="flex flex-col gap-3">
            <SwiftDemangle artifactId={artifactId} rows={rows as unknown as ListingSymbol[]} />
            <SymbolsTable
              rows={rows as unknown as ListingSymbol[]}
              hits={hits}
              onObserve={onObserve}
            />
          </div>
        ) : (
          <Disassembly rows={rows as unknown as ListingInsn[]} />
        )
      ) : null}
    </div>
  );
}
