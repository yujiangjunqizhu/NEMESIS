"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CheckCircle2Icon,
  CircleSlashIcon,
  DiffIcon,
  FileWarningIcon,
  FingerprintIcon,
  GitCompareIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Artifact, ArtifactCompare, ArtifactDetail, ArtifactProbe, SampleFile } from "@/lib/types";

function fmtSize(n: number): string {
  if (!n) return "-";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

// 三态刻意分开呈现：unavailable 是"REA 明确说这个能力现在不适用/引擎没装"，
// 那是一句有用的答复；error 才是"真的跑挂了"。混成一个红色叉会把前者也误导。
function ProbeStatus({ status }: { status: ArtifactProbe["status"] }) {
  if (status === "ok") {
    return (
      <span className="flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
        <CheckCircle2Icon className="size-3.5" /> 可用
      </span>
    );
  }
  if (status === "unavailable") {
    return (
      <span className="text-muted-foreground flex items-center gap-1 text-xs">
        <CircleSlashIcon className="size-3.5" /> 不适用
      </span>
    );
  }
  return (
    <span className="text-destructive flex items-center gap-1 text-xs">
      <FileWarningIcon className="size-3.5" /> 失败
    </span>
  );
}

export default function ReversePage() {
  const [artifacts, setArtifacts] = React.useState<Artifact[]>([]);
  const [samples, setSamples] = React.useState<SampleFile[]>([]);
  const [samplesDir, setSamplesDir] = React.useState("");
  const [detail, setDetail] = React.useState<ArtifactDetail | null>(null);
  // 版本对比：选两个产物，看分节表差异。
  const [cmpLeft, setCmpLeft] = React.useState("");
  const [cmpRight, setCmpRight] = React.useState("");
  const [cmp, setCmp] = React.useState<ArtifactCompare | null>(null);
  const [cmpBusy, setCmpBusy] = React.useState(false);

  const [path, setPath] = React.useState("");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [reprobeing, setReprobeing] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .reverseArtifacts()
      .then(setArtifacts)
      .catch(() => {});
    api
      .reverseSamples()
      .then((r) => {
        setSamples(r.files ?? []);
        setSamplesDir(r.dir);
      })
      .catch(() => {});
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  async function openDetail(id: number) {
    setCmp(null); // 看详情时收起对比结果，否则右侧会停在上一次的 diff 上
    try {
      setDetail(await api.reverseArtifact(id));
    } catch (e) {
      toast.error("读取产物失败：" + (e as Error).message);
    }
  }

  async function register() {
    const p = path.trim();
    if (!p) {
      toast.error("请先选择或填写产物路径");
      return;
    }
    setBusy(true);
    try {
      const d = await api.reverseRegister({ path: p, note: note.trim() || undefined });
      setDetail(d);
      toast.success(`已登记并分析：${d.name}`);
      setPath("");
      setNote("");
      load();
    } catch (e) {
      toast.error("登记失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function reprobe() {
    if (!detail) return;
    setReprobeing(true);
    try {
      setDetail(await api.reverseReprobe(detail.id));
      toast.success("已重新探测");
      load();
    } catch (e) {
      toast.error("重新探测失败：" + (e as Error).message);
    } finally {
      setReprobeing(false);
    }
  }

  async function runCompare() {
    const l = Number(cmpLeft);
    const r = Number(cmpRight);
    if (!l || !r) {
      toast.error("请选择左右两个产物");
      return;
    }
    if (l === r) {
      toast.error("两个产物不能相同");
      return;
    }
    setCmpBusy(true);
    setCmp(null);
    try {
      setCmp(await api.reverseCompare(l, r));
      setDetail(null);
    } catch (e) {
      toast.error("对比失败：" + (e as Error).message);
    } finally {
      setCmpBusy(false);
    }
  }

  async function remove(a: Artifact) {
    try {
      await api.reverseDelete(a.id);
      if (detail?.id === a.id) setDetail(null);
      toast.success(`已移除：${a.name}`);
      load();
    } catch (e) {
      toast.error("移除失败：" + (e as Error).message);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="text-xl font-semibold">逆向分析</h1>
        <p className="text-muted-foreground mt-1 text-sm">
          把一个交付产物登记进来，拿到它的指纹与被分析出来的事实。分析引擎按需接入——缺引擎时这里会
          <span className="text-foreground"> 如实说明缺什么</span>，而不是静默失败。
        </p>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,22rem)_minmax(0,1fr)]">
        {/* 左：登记 + 产物清单 */}
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">登记产物</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3">
              <div className="grid gap-1.5">
                <Label htmlFor="artifact-path">产物路径</Label>
                <Input
                  id="artifact-path"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  placeholder="samples/ 下的相对路径，或点下面的文件"
                />
                <p className="text-muted-foreground text-xs">
                  只允许分析 <code className="font-mono">{samplesDir || "samples"}</code> 内的文件。
                </p>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="artifact-note">备注（可选）</Label>
                <Input
                  id="artifact-note"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="例如：v2.1.0 客户端安装包"
                />
              </div>
              <Button onClick={register} disabled={busy}>
                <FingerprintIcon className={busy ? "animate-pulse" : ""} />
                {busy ? "分析中…" : "登记并分析"}
              </Button>

              {samples.length > 0 && (
                <div className="grid gap-1.5">
                  <span className="text-muted-foreground text-xs">samples 目录里已有</span>
                  <div className="flex flex-col gap-1">
                    {samples.map((f) => (
                      <button
                        key={f.path}
                        type="button"
                        onClick={() => setPath(f.path)}
                        className="hover:bg-accent flex items-center justify-between rounded-md border px-2 py-1.5 text-left text-xs"
                      >
                        <span className="truncate font-mono">{f.name}</span>
                        <span className="text-muted-foreground ml-2 shrink-0">{fmtSize(f.size_bytes)}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">已登记（{artifacts.length}）</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2">
              {artifacts.length === 0 ? (
                <p className="text-muted-foreground text-sm">
                  还没有产物。把样本放进 samples 目录，或直接填路径登记。
                </p>
              ) : (
                artifacts.map((a) => (
                  <div
                    key={a.id}
                    className={`hover:bg-accent flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 ${
                      detail?.id === a.id ? "border-primary" : ""
                    }`}
                    onClick={() => openDetail(a.id)}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{a.name}</div>
                      <div className="text-muted-foreground truncate font-mono text-xs">
                        {a.sha256.slice(0, 12)}… · {fmtSize(a.size_bytes)}
                      </div>
                    </div>
                    {a.format && (
                      <Badge variant="outline" className="shrink-0 text-xs">
                        {a.architecture ? `${a.format}/${a.architecture}` : a.format}
                      </Badge>
                    )}
                    <Button
                      size="icon"
                      variant="ghost"
                      aria-label="移除"
                      onClick={(e) => {
                        e.stopPropagation();
                        remove(a);
                      }}
                    >
                      <Trash2Icon className="text-destructive" />
                    </Button>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">版本对比</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-xs leading-relaxed">
                比对两个产物的分节表——"同一软件两个版本之间哪变了"是逆向挖洞最常见的入口。
              </p>
              <div className="grid gap-1.5">
                <Label htmlFor="cmp-left">左（旧）</Label>
                <select
                  id="cmp-left"
                  value={cmpLeft}
                  onChange={(e) => setCmpLeft(e.target.value)}
                  className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
                >
                  <option value="">选择产物…</option>
                  {artifacts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cmp-right">右（新）</Label>
                <select
                  id="cmp-right"
                  value={cmpRight}
                  onChange={(e) => setCmpRight(e.target.value)}
                  className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
                >
                  <option value="">选择产物…</option>
                  {artifacts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <Button onClick={runCompare} disabled={cmpBusy || artifacts.length < 2}>
                <GitCompareIcon className={cmpBusy ? "animate-pulse" : ""} />
                {cmpBusy ? "对比中…" : "对比"}
              </Button>
              {artifacts.length < 2 && (
                <p className="text-muted-foreground text-xs">至少需要两个已登记的产物。</p>
              )}
            </CardContent>
          </Card>
        </div>

        {/* 右：对比结果 或 详情 */}
        <div className="min-w-0">
          {cmp ? (
            <div className="flex flex-col gap-4">
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <DiffIcon className="text-muted-foreground size-4 shrink-0" />
                    <CardTitle className="min-w-0 truncate text-base">
                      {cmp.left.name} → {cmp.right.name}
                    </CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="grid gap-1.5 text-sm">
                  <div className="flex gap-2">
                    <span className="text-muted-foreground w-20 shrink-0">摘要</span>
                    <span>
                      {cmp.same_digest
                        ? "两份内容完全相同（同一摘要）"
                        : `大小 ${cmp.size_delta >= 0 ? "增加" : "减少"} ${fmtSize(Math.abs(cmp.size_delta))}`}
                    </span>
                  </div>
                  {[cmp.left, cmp.right].map((a, i) => (
                    <div key={a.id} className="flex gap-2">
                      <span className="text-muted-foreground w-20 shrink-0">{i === 0 ? "左（旧）" : "右（新）"}</span>
                      <span className="min-w-0">
                        {a.format ?? "未知格式"}
                        {a.architecture ? ` / ${a.architecture}` : ""} · {fmtSize(a.size_bytes)} ·{" "}
                        <code className="font-mono text-xs">{a.sha256.slice(0, 12)}…</code>
                      </span>
                    </div>
                  ))}
                  {cmp.format_mismatch && (
                    <p className="text-destructive text-xs">
                      两侧格式或架构不同——这不是「同一软件的两个版本」，下面的逐项差异仅供参考。
                    </p>
                  )}
                  {(cmp.left_error || cmp.right_error) && (
                    <p className="text-muted-foreground text-xs">
                      无法取得分节表：{[cmp.left_error, cmp.right_error].filter(Boolean).join(" / ")}
                    </p>
                  )}
                </CardContent>
              </Card>

              {cmp.sections && (
                <>
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-base">
                        变化的节（{cmp.sections.changed.length}）· 未变 {cmp.sections.unchanged_count}
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="flex flex-col divide-y">
                      {cmp.sections.changed.length === 0 ? (
                        <p className="text-muted-foreground text-sm">没有大小或地址变化的节。</p>
                      ) : (
                        cmp.sections.changed.map((c, i) => (
                          <div
                            key={`${c.name}-${i}`}
                            className="flex items-center gap-2 py-2 text-sm first:pt-0 last:pb-0"
                          >
                            <code className="font-mono">{c.name}</code>
                            <span className="text-muted-foreground ml-auto text-xs">
                              {fmtSize(c.left_size ?? 0)} → {fmtSize(c.right_size ?? 0)}
                              {c.size_delta === 0 ? (
                                // 大小没变但仍被列出 → 是地址挪了；别把它显示成"增加了 0"
                                <span> （大小未变，地址变化）</span>
                              ) : (
                                <span
                                  className={
                                    c.size_delta > 0
                                      ? "text-emerald-600 dark:text-emerald-400"
                                      : "text-destructive"
                                  }
                                >
                                  {" "}
                                  ({c.size_delta > 0 ? "+" : "−"}
                                  {fmtSize(Math.abs(c.size_delta))})
                                </span>
                              )}
                            </span>
                          </div>
                        ))
                      )}
                    </CardContent>
                  </Card>

                  <Card>
                    <CardHeader>
                      <CardTitle className="text-base">
                        新增（{cmp.sections.added.length}）· 移除（{cmp.sections.removed.length}）
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="grid gap-1.5 text-sm">
                      {cmp.sections.added.map((c, i) => (
                        <div key={`a-${c.name}-${i}`} className="flex items-center gap-2">
                          <span className="text-emerald-600 dark:text-emerald-400 w-8 shrink-0 text-xs">新增</span>
                          <code className="font-mono">{c.name}</code>
                          <span className="text-muted-foreground ml-auto text-xs">{fmtSize(c.right_size ?? 0)}</span>
                        </div>
                      ))}
                      {cmp.sections.removed.map((c, i) => (
                        <div key={`r-${c.name}-${i}`} className="flex items-center gap-2">
                          <span className="text-destructive w-8 shrink-0 text-xs">移除</span>
                          <code className="font-mono">{c.name}</code>
                          <span className="text-muted-foreground ml-auto text-xs">{fmtSize(c.left_size ?? 0)}</span>
                        </div>
                      ))}
                      {cmp.sections.added.length === 0 && cmp.sections.removed.length === 0 && (
                        <p className="text-muted-foreground text-sm">没有新增或移除的节。</p>
                      )}
                    </CardContent>
                  </Card>
                </>
              )}
            </div>
          ) : !detail ? (
            <Card className="h-full">
              <CardContent className="text-muted-foreground flex h-full min-h-64 items-center justify-center text-sm">
                选一个产物，或登记一个新的。
              </CardContent>
            </Card>
          ) : (
            <div className="flex flex-col gap-4">
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <CardTitle className="min-w-0 truncate text-base">{detail.name}</CardTitle>
                    {detail.format && (
                      <Badge className="shrink-0 text-xs">
                        {detail.architecture ? `${detail.format} / ${detail.architecture}` : detail.format}
                      </Badge>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      className="ml-auto shrink-0"
                      disabled={reprobeing}
                      onClick={reprobe}
                    >
                      <RefreshCwIcon className={reprobeing ? "animate-spin" : ""} /> 重新探测
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="grid gap-1.5 text-sm">
                  <div className="flex gap-2">
                    <span className="text-muted-foreground w-16 shrink-0">SHA-256</span>
                    <code className="font-mono text-xs break-all">{detail.sha256}</code>
                  </div>
                  <div className="flex gap-2">
                    <span className="text-muted-foreground w-16 shrink-0">大小</span>
                    <span>{fmtSize(detail.size_bytes)}</span>
                  </div>
                  <div className="flex gap-2">
                    <span className="text-muted-foreground w-16 shrink-0">路径</span>
                    <code className="font-mono text-xs break-all">{detail.path}</code>
                  </div>
                  {detail.note && (
                    <div className="flex gap-2">
                      <span className="text-muted-foreground w-16 shrink-0">备注</span>
                      <span>{detail.note}</span>
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-base">分析结果（{detail.probes.length}）</CardTitle>
                </CardHeader>
                <CardContent className="flex flex-col divide-y">
                  {detail.probes.length === 0 ? (
                    <p className="text-muted-foreground text-sm">还没有探测结果。</p>
                  ) : (
                    detail.probes.map((p) => (
                      <div key={p.id} className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0">
                        <div className="flex items-center gap-2">
                          <code className="font-mono text-sm">{p.operation}</code>
                          <ProbeStatus status={p.status} />
                          {p.provider && (
                            <span className="text-muted-foreground ml-auto truncate text-xs">{p.provider}</span>
                          )}
                        </div>
                        {p.evidence_id && (
                          <div className="text-muted-foreground font-mono text-xs">
                            evidence {p.evidence_id.slice(0, 18)}…
                          </div>
                        )}
                        {p.message && <p className="text-muted-foreground text-xs">{p.message}</p>}
                        {p.remediation && (
                          <p className="text-muted-foreground text-xs">建议：{p.remediation}</p>
                        )}
                        {p.payload != null && (
                          <details className="group">
                            <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs">
                              展开原始结果
                            </summary>
                            <pre className="bg-muted mt-1.5 max-h-80 overflow-auto rounded-md p-3 text-xs">
                              {JSON.stringify(p.payload, null, 2)}
                            </pre>
                          </details>
                        )}
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
