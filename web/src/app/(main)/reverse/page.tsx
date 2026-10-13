"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CheckCircle2Icon,
  CircleSlashIcon,
  FileWarningIcon,
  FingerprintIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Artifact, ArtifactDetail, ArtifactProbe, SampleFile } from "@/lib/types";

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
        </div>

        {/* 右：详情 */}
        <div className="min-w-0">
          {!detail ? (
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
