"use client";

import * as React from "react";
import { CompassIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { ArtifactDetail } from "@/lib/types";

import { fmtSize } from "./dir-browser";
import { t as i18nT } from "@/lib/i18n";

// =====================================================================
// inspect_macho 与 inspect_artifact 的呈现
// =====================================================================
// 两者的 payload 都是 REA 的嵌套结构（items/total/exhaustive/limitations 包裹）。
// 字段一律按可选处理：REA 会按二进制不同省略数组，写死索引会在别的样本上炸。

type MachoPerm = { raw?: string; read?: boolean; write?: boolean; execute?: boolean };
type MachoSection = { name?: string; size?: number | null; address?: string | null };
type MachoSegment = {
  name?: string;
  vm_address?: string;
  vm_size?: number;
  file_offset?: number;
  file_size?: number;
  initial_permissions?: MachoPerm;
  sections?: { items?: MachoSection[] };
};
type MachoNamed = { name?: string; address?: string | null; source?: string | null; reexport?: boolean | null };
type MachoPayload = {
  format?: string;
  word_size?: number | null;
  endian?: string | null;
  uuid?: string | null;
  selected_architecture?: { name?: string } | null;
  segments?: { items?: MachoSegment[] };
  imports?: { items?: MachoNamed[] };
  exports?: { items?: MachoNamed[] };
  dependencies?: { items?: MachoNamed[] };
};

// payloadOf 取某个操作的最新成功探测结果。界面上多个卡片都按操作名取数，
// 放这里共用，免得各自复制一份。
export function payloadOf(detail: ArtifactDetail, operation: string): Record<string, unknown> | null {
  const p = detail.probes.find((x) => x.operation === operation && x.status === "ok");
  return p && p.payload && typeof p.payload === "object" ? (p.payload as Record<string, unknown>) : null;
}

// payloadOfPrefix 取以某前缀开头的操作（objdump 的多个视图靠后缀区分）。
export function payloadOfPrefix(detail: ArtifactDetail, prefix: string): Record<string, unknown> | null {
  // 这里必须容忍 probes 缺失：后端在探测全失败时会给出 null，直接 .find 会让整个
  // 逆向页崩掉（实测踩过），而"这个文件没探测出东西"本身是正常状态，不该白屏。
  const p = (detail.probes ?? []).find((x) => x.operation.startsWith(prefix) && x.status === "ok");
  return p && p.payload && typeof p.payload === "object" ? (p.payload as Record<string, unknown>) : null;
}

function PermBadge({ p }: { p?: MachoPerm }) {
  if (!p) return <span className="text-muted-foreground">—</span>;
  const flag = (on: boolean | undefined, ch: string, cls: string) => (
    <span className={on ? cls : "text-muted-foreground/30"}>{ch}</span>
  );
  return (
    <span className="font-mono text-xs">
      {flag(p.read, "r", "text-emerald-600 dark:text-emerald-400")}
      {flag(p.write, "w", "text-amber-600 dark:text-amber-400")}
      {flag(p.execute, "x", "text-destructive")}
    </span>
  );
}

// MachoStructure 是「结构」页签的上半部分：段表（带 r/w/x）、导入导出的库与符号。
// objdump 的节表在下半部分——两者互补：段是加载视图，节是链接视图。
export function MachoStructure({ detail }: { detail: ArtifactDetail }) {
  const m = payloadOf(detail, "inspect-macho") as unknown as MachoPayload | null;
  if (!m) return null;

  const segments = m.segments?.items ?? [];
  const imports = m.imports?.items ?? [];
  const exports = m.exports?.items ?? [];
  const deps = m.dependencies?.items ?? [];

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            Mach-O
            {m.format && (
              <Badge variant="outline" className="text-[10px]">
                {m.format}
              </Badge>
            )}
            {m.selected_architecture?.name && (
              <Badge variant="outline" className="text-[10px]">
                {m.selected_architecture.name}
              </Badge>
            )}
            {m.word_size && (
              <Badge variant="outline" className="text-[10px]">
                {m.word_size} {i18nT("位")}
              </Badge>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3">
          {m.uuid && (
            <div className="flex gap-3 text-sm">
              <span className="text-muted-foreground w-20 shrink-0">UUID</span>
              <code className="font-mono text-xs">{m.uuid}</code>
            </div>
          )}

          <div className="overflow-auto rounded-md border">
            <Table className="font-mono text-xs">
              <TableHeader className="bg-card">
                <TableRow>
                  <TableHead>{i18nT("段")}</TableHead>
                  <TableHead className="w-20">{i18nT("权限")}</TableHead>
                  <TableHead className="w-32">{i18nT("虚拟地址")}</TableHead>
                  <TableHead className="w-24 text-right">{i18nT("虚拟大小")}</TableHead>
                  <TableHead className="w-20 text-right">{i18nT("文件偏移")}</TableHead>
                  <TableHead className="w-24 text-right">{i18nT("文件大小")}</TableHead>
                  <TableHead className="w-16 text-right">{i18nT("节数")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {segments.map((s, i) => (
                  <React.Fragment key={`${s.name}-${i}`}>
                    <TableRow>
                      <TableCell className="text-primary font-medium">{s.name}</TableCell>
                      <TableCell>
                        <PermBadge p={s.initial_permissions} />
                      </TableCell>
                      <TableCell className="text-muted-foreground">{s.vm_address ?? "—"}</TableCell>
                      <TableCell className="text-right">{fmtSize(s.vm_size ?? 0)}</TableCell>
                      <TableCell className="text-muted-foreground text-right">
                        {s.file_offset != null ? `0x${s.file_offset.toString(16)}` : "—"}
                      </TableCell>
                      <TableCell className="text-right">{fmtSize(s.file_size ?? 0)}</TableCell>
                      <TableCell className="text-muted-foreground text-right">
                        {s.sections?.items?.length ?? 0}
                      </TableCell>
                    </TableRow>
                    {(s.sections?.items ?? []).map((sec, j) => (
                      <TableRow key={`${s.name}-${sec.name}-${j}`} className="bg-muted/30">
                        <TableCell className="text-muted-foreground pl-6">{sec.name}</TableCell>
                        <TableCell />
                        <TableCell className="text-muted-foreground">{sec.address ?? "—"}</TableCell>
                        <TableCell className="text-right">{fmtSize(sec.size ?? 0)}</TableCell>
                        <TableCell colSpan={3} />
                      </TableRow>
                    ))}
                  </React.Fragment>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {deps.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("依赖的库（")}{deps.length}）</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-1.5">
            {deps.map((d, i) => (
              <code key={`${d.name}-${i}`} className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">
                {d.name}
              </code>
            ))}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {(
          [
            ["导入（" + imports.length + "）", imports, "source"],
            ["导出（" + exports.length + "）", exports, "address"],
          ] as const
        ).map(([title, rows, sub]) => (
          <Card key={title}>
            <CardHeader>
              <CardTitle className="text-base">{title}</CardTitle>
            </CardHeader>
            <CardContent className="flex max-h-72 flex-col overflow-auto">
              {rows.length === 0 ? (
                <p className="text-muted-foreground text-sm">{i18nT("无。")}</p>
              ) : (
                rows.map((r, i) => (
                  <div key={`${r.name}-${i}`} className="flex items-center gap-2 border-b py-1 font-mono text-xs last:border-b-0">
                    <span className="text-primary min-w-0 truncate">{r.name}</span>
                    <span className="text-muted-foreground ml-auto shrink-0">
                      {sub === "source" ? (r.source ?? "") : (r.address ?? "")}
                    </span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

type FanoutPayload = {
  observations?: { kind?: string; value?: unknown }[];
  next_probes?: { operation?: string; rationale?: string; authority?: string }[];
  unexplored_branches?: { detail?: string; reason?: string }[];
  limitations?: string[];
  coverage?: unknown;
};

// ReaFanout 显示 REA 对这份文件的清点结论：它看到了什么、还建议做什么、哪些没做。
// 「建议的下一步」尤其有用——比如它说 open_binary 需要 native-analysis-provider，
// 就解释了为什么函数级分析在这台机器上不可用。
export function ReaFanout({ detail }: { detail: ArtifactDetail }) {
  const f = payloadOf(detail, "inspect-artifact") as unknown as FanoutPayload | null;
  if (!f) return null;

  const observations = f.observations ?? [];
  const nextProbes = f.next_probes ?? [];
  const branches = f.unexplored_branches ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CompassIcon className="text-muted-foreground size-4" /> {i18nT("REA 的清点与建议")}
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        <div>
          <p className="text-muted-foreground mb-1 text-xs">{i18nT("观察（")}{observations.length}）</p>
          {observations.length === 0 ? (
            <p className="text-muted-foreground text-sm">{i18nT("无。")}</p>
          ) : (
            <div className="flex flex-col gap-1">
              {observations.map((o, i) => (
                <div key={`${o.kind}-${i}`} className="flex flex-wrap items-baseline gap-2">
                  <Badge variant="outline" className="shrink-0 text-[10px]">
                    {o.kind}
                  </Badge>
                  <code className="text-muted-foreground min-w-0 truncate text-xs">
                    {JSON.stringify(o.value)}
                  </code>
                </div>
              ))}
            </div>
          )}
        </div>

        {nextProbes.length > 0 && (
          <div>
            <p className="text-muted-foreground mb-1 text-xs">{i18nT("REA 建议的下一步")}</p>
            <div className="flex flex-col gap-1.5">
              {nextProbes.map((p, i) => (
                <div key={`${p.operation}-${i}`} className="rounded-md border px-2 py-1.5">
                  <code className="text-primary font-mono text-xs">{p.operation}</code>
                  {p.rationale && <p className="text-muted-foreground mt-0.5 text-xs">{p.rationale}</p>}
                  {p.authority && (
                    <p className="text-muted-foreground/70 mt-0.5 font-mono text-[10px]">{i18nT("需要：")}{p.authority}</p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {branches.length > 0 && (
          <details>
            <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs">
              {i18nT("没走到的分支（")}{branches.length}）
            </summary>
            <div className="mt-1.5 flex flex-col gap-1">
              {branches.map((b, i) => (
                <div key={i} className="text-muted-foreground text-xs">
                  <span>{b.detail}</span>
                  {b.reason && <span className="text-muted-foreground/70 font-mono"> （{b.reason}）</span>}
                </div>
              ))}
            </div>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
