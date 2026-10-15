"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CheckCircle2Icon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CircleSlashIcon,
  FileWarningIcon,
  FolderOpenIcon,
  GitCompareIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";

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
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { Artifact, ArtifactCompare, ArtifactDetail, ArtifactProbe, Conversation } from "@/lib/types";

import { ChatLane } from "./_components/chat-lane";
import { DirBrowserDialog, fmtSize } from "./_components/dir-browser";
import { LivePanel } from "./_components/live-panel";
import { payloadOfPrefix } from "./_components/macho-panel";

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

// 概览 tab 里每张卡片的取值来自已有的探测 payload，不再额外跑 REA。
function KV({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-32 shrink-0">{k}</span>
      <span className="min-w-0 break-all">{v}</span>
    </div>
  );
}

function Overview({ detail }: { detail: ArtifactDetail }) {
  const sig = payloadOfPrefix(detail, "inspect-signature");
  const go = payloadOfPrefix(detail, "inspect-go-binary");
  const rust = payloadOfPrefix(detail, "inspect-rust-binary");
  const layout = payloadOfPrefix(detail, "inspect-binary-layout");

  const binary = (go ?? rust ?? layout) as Record<string, unknown> | null;
  const buildInfo = (go?.build_info ?? null) as Record<string, unknown> | null;
  const main = (buildInfo?.module ?? null) as Record<string, unknown> | null;
  const mainMod = (main?.main ?? null) as Record<string, unknown> | null;

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">身份</CardTitle>
        </CardHeader>
        <CardContent>
          <KV
            k="名称"
            v={<span className="font-medium">{detail.name}</span>}
          />
          <KV
            k="格式 / 架构"
            v={
              detail.format ? (
                <span className="flex flex-wrap gap-1.5">
                  <Badge variant="outline">{detail.format}</Badge>
                  {detail.architecture && <Badge variant="outline">{detail.architecture}</Badge>}
                </span>
              ) : (
                <span className="text-muted-foreground">未识别</span>
              )
            }
          />
          <KV k="大小" v={fmtSize(detail.size_bytes)} />
          <KV k="SHA-256" v={<code className="font-mono text-xs">{detail.sha256}</code>} />
          <KV k="路径" v={<code className="font-mono text-xs">{detail.path}</code>} />
          {detail.note && <KV k="备注" v={detail.note} />}
        </CardContent>
      </Card>

      {binary && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">二进制</CardTitle>
          </CardHeader>
          <CardContent>
            {typeof binary.bits !== "undefined" && <KV k="位数" v={`${binary.bits} 位`} />}
            {typeof binary.byte_order === "string" && <KV k="字节序" v={binary.byte_order} />}
            {typeof binary.format === "string" && <KV k="容器格式" v={String(binary.format)} />}
          </CardContent>
        </Card>
      )}

      {sig && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">代码签名</CardTitle>
          </CardHeader>
          <CardContent>
            <KV
              k="已签名"
              v={sig.signed ? <span className="text-emerald-600 dark:text-emerald-400">是</span> : <span className="text-muted-foreground">否</span>}
            />
            {typeof sig.format === "string" && <KV k="格式" v={String(sig.format)} />}
            {typeof sig.identifier === "string" && <KV k="标识" v={String(sig.identifier)} />}
            {Array.isArray(sig.cdhashes) && sig.cdhashes.length > 0 && (
              <KV k="CDHash" v={<code className="font-mono text-xs">{sig.cdhashes.join(", ")}</code>} />
            )}
          </CardContent>
        </Card>
      )}

      {mainMod && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Go 构建信息</CardTitle>
          </CardHeader>
          <CardContent>
            {typeof mainMod.path === "string" && <KV k="主模块" v={<code className="font-mono text-xs">{String(mainMod.path)}</code>} />}
            {typeof mainMod.version === "string" && mainMod.version !== "" && (
              <KV k="版本" v={<code className="font-mono text-xs">{String(mainMod.version)}</code>} />
            )}
            {typeof main?.path === "string" && <KV k="构建目标" v={<code className="font-mono text-xs">{String(main.path)}</code>} />}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">探测明细（{detail.probes.length}）</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col divide-y">
          {detail.probes.map((p) => (
            <div key={p.id} className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0">
              <div className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-sm">{p.operation}</code>
                <ProbeStatus status={p.status} />
                {p.provider && (
                  <span className="text-muted-foreground ml-auto truncate text-xs">{p.provider}</span>
                )}
              </div>
              {p.message && <p className="text-muted-foreground text-xs">{p.message}</p>}
              {p.remediation && <p className="text-muted-foreground text-xs">建议：{p.remediation}</p>}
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
          ))}
        </CardContent>
      </Card>
    </div>
  );
}

export default function ReversePage() {
  const [artifacts, setArtifacts] = React.useState<Artifact[]>([]);
  const [detail, setDetail] = React.useState<ArtifactDetail | null>(null);
  const [browserOpen, setBrowserOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [reprobeing, setReprobeing] = React.useState(false);

  // 对话式逆向：一个产物对应一条会话（懒创建，首次发言时才落库）。
  const [conversations, setConversations] = React.useState<Conversation[]>([]);
  const [activeConvId, setActiveConvId] = React.useState<number | null>(null);
  // 面板靠它得知「对话有新步骤了」，每次自增就重新取数。
  const [tick, setTick] = React.useState(0);
  const [panelOpen, setPanelOpen] = React.useState(true);

  // 版本对比
  const [cmpLeft, setCmpLeft] = React.useState("");
  const [cmpRight, setCmpRight] = React.useState("");
  const [cmp, setCmp] = React.useState<ArtifactCompare | null>(null);
  const [cmpBusy, setCmpBusy] = React.useState(false);

  const select = React.useCallback(
    async (id: number) => {
      setCmp(null);
      try {
        const d = await api.reverseArtifact(id);
        setDetail(d);
        // 找这个产物已有的会话（同一产物只留一条线程）；没有就留空，等首次发言再建。
        const bound = conversations.find((c) => c.artifact_id === id && c.agent_key === "reverse");
        setActiveConvId(bound ? bound.id : null);
      } catch (e) {
        toast.error("读取产物失败：" + (e as Error).message);
      }
    },
    [conversations],
  );

  const loadList = React.useCallback(async () => {
    try {
      const list = await api.reverseArtifacts();
      setArtifacts(list);
      return list;
    } catch {
      return [] as Artifact[];
    }
  }, []);

  // 进页面就选中第一个产物，别让中间和右边空着。
  React.useEffect(() => {
    void (async () => {
      const list = await loadList();
      try {
        setConversations(await api.conversations());
      } catch {
        /* 还没有任何会话 */
      }
      if (list[0]) void select(list[0].id);
    })();
    // select 依赖 conversations，放进依赖会反复触发；这里只求开屏选一次。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadList]);

  // 首次发言后会话才存在，补进列表并选中它。
  function onConversationReady(id: number) {
    setActiveConvId(id);
    void api
      .conversations()
      .then(setConversations)
      .catch(() => {});
  }


  async function register(path: string, name: string, note: string) {
    setBusy(true);
    try {
      const d = await api.reverseRegister({ path, note: note || undefined });
      setDetail(d);
      setActiveConvId(null); // 新产物还没有会话，首次发言时再建
      toast.success(`已登记并分析：${d.name || name}`);
      setBrowserOpen(false);
      void loadList();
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
      void loadList();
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
      toast.success(`已移除：${a.name}`);
      const list = await loadList();
      if (detail?.id === a.id) {
        if (list[0]) void select(list[0].id);
        else setDetail(null);
      }
    } catch (e) {
      toast.error("移除失败：" + (e as Error).message);
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold">逆向分析</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            选一个交付产物，用自然语言说你想知道什么——智能体自己调 REA 工具去查，右侧实时显示它拿到了什么。
          </p>
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <Button variant="outline" onClick={() => setPanelOpen((o) => !o)} title="实时面板">
            {panelOpen ? <ChevronRightIcon /> : <ChevronLeftIcon />}
            {panelOpen ? "收起面板" : "展开面板"}
          </Button>
          <Button onClick={() => setBrowserOpen(true)} disabled={busy}>
            <FolderOpenIcon className={busy ? "animate-pulse" : ""} />
            {busy ? "分析中…" : "登记产物"}
          </Button>
        </div>
      </div>

      <div
        className={`grid min-h-0 flex-1 gap-3 ${
          panelOpen ? "lg:grid-cols-[17rem_minmax(0,1fr)_26rem]" : "lg:grid-cols-[17rem_minmax(0,1fr)]"
        }`}
      >
        {/* ── 左：产物列表 + 概览 + 版本对比 ── */}
        <div className="flex min-h-0 min-w-0 flex-col gap-3 overflow-auto">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">已登记（{artifacts.length}）</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2">
              {artifacts.length === 0 ? (
                <p className="text-muted-foreground text-sm">
                  还没有产物。点右上角「登记产物」选一个文件，根目录可以在选择器里改。
                </p>
              ) : (
                artifacts.map((a) => (
                  <div
                    key={a.id}
                    className={`hover:bg-accent flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 ${
                      detail?.id === a.id ? "border-primary" : ""
                    }`}
                    onClick={() => void select(a.id)}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{a.name}</div>
                      {/* 格式放在第二行：竖排窄栏里徽章和删除键挤同一行会把按钮顶出卡片边界。 */}
                      <div className="text-muted-foreground flex min-w-0 items-center gap-1.5 pt-0.5 text-xs">
                        <span className="truncate font-mono">
                          {a.sha256.slice(0, 12)}… · {fmtSize(a.size_bytes)}
                        </span>
                        {a.format && (
                          <Badge variant="outline" className="shrink-0 text-[10px]">
                            {a.architecture ? `${a.format}/${a.architecture}` : a.format}
                          </Badge>
                        )}
                      </div>
                    </div>
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="shrink-0"
                          aria-label="移除"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Trash2Icon className="text-destructive" />
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>移除「{a.name}」？</AlertDialogTitle>
                          <AlertDialogDescription>
                            它的分析结果会一并删除，无法恢复。样本文件本身不动；用它的会话会解除绑定但仍保留。
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>取消</AlertDialogCancel>
                          <AlertDialogAction onClick={() => void remove(a)}>移除</AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {detail && (
            <details open>
              <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                概览
              </summary>
              <div className="pt-2">
                <Overview detail={detail} />
              </div>
            </details>
          )}

          <details>
            <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
              版本对比（{artifacts.length}）
            </summary>
            <div className="grid gap-2 pt-2">
              <p className="text-muted-foreground text-xs leading-relaxed">
                比对两个产物的分节表——「同一软件两个版本之间哪变了」是逆向挖洞最常见的入口。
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
              <Button onClick={runCompare} disabled={cmpBusy || artifacts.length < 2} size="sm">
                <GitCompareIcon className={cmpBusy ? "animate-pulse" : ""} />
                {cmpBusy ? "对比中…" : "对比"}
              </Button>
              {artifacts.length < 2 && (
                <p className="text-muted-foreground text-xs">至少需要两个已登记的产物。</p>
              )}
            </div>
          </details>
        </div>

        {/* ── 中：对话（对比结果占用同一位置）── */}
        <Card className="flex min-h-0 min-w-0 flex-col overflow-hidden py-0">
          <CardHeader className="shrink-0 border-b py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="min-w-0 truncate text-sm">
                {cmp ? "版本对比结果" : detail ? `与「${detail.name}」对话` : "对话式逆向"}
              </CardTitle>
              {detail && !cmp && (
                <>
                  {detail.format && (
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {detail.architecture ? `${detail.format} / ${detail.architecture}` : detail.format}
                    </Badge>
                  )}
                  <span className="text-muted-foreground shrink-0 text-xs">{fmtSize(detail.size_bytes)}</span>
                  {activeConvId != null && (
                    <span className="text-muted-foreground shrink-0 text-xs">会话 #{activeConvId}</span>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto shrink-0"
                    disabled={reprobeing}
                    onClick={reprobe}
                  >
                    <RefreshCwIcon className={reprobeing ? "animate-spin" : ""} /> 重新探测
                  </Button>
                </>
              )}
              {cmp && (
                <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setCmp(null)}>
                  返回对话
                </Button>
              )}
            </div>
          </CardHeader>

          {cmp ? (
            <CardContent className="min-h-0 flex-1 overflow-auto py-3">
              <div className="flex flex-col gap-4">
                <div className="grid gap-1.5 text-sm">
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
                      <span className="text-muted-foreground w-20 shrink-0">
                        {i === 0 ? "左（旧）" : "右（新）"}
                      </span>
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
                </div>

                {cmp.sections && (
                  <>
                    <div>
                      <p className="mb-1 text-sm font-medium">
                        变化的节（{cmp.sections.changed.length}）· 未变 {cmp.sections.unchanged_count}
                      </p>
                      {cmp.sections.changed.length === 0 ? (
                        <p className="text-muted-foreground text-sm">没有大小或地址变化的节。</p>
                      ) : (
                        <div className="flex flex-col divide-y rounded-md border px-3">
                          {cmp.sections.changed.map((c, i) => (
                            <div key={`${c.name}-${i}`} className="flex items-center gap-2 py-2 text-sm">
                              <code className="font-mono">{c.name}</code>
                              <span className="text-muted-foreground ml-auto text-xs">
                                {fmtSize(c.left_size ?? 0)} → {fmtSize(c.right_size ?? 0)}
                                {c.size_delta === 0 ? (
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
                          ))}
                        </div>
                      )}
                    </div>

                    <div>
                      <p className="mb-1 text-sm font-medium">
                        新增（{cmp.sections.added.length}）· 移除（{cmp.sections.removed.length}）
                      </p>
                      <div className="flex flex-col gap-1 rounded-md border px-3 py-2 text-sm">
                        {cmp.sections.added.map((c, i) => (
                          <div key={`a-${c.name}-${i}`} className="flex items-center gap-2">
                            <span className="w-8 shrink-0 text-xs text-emerald-600 dark:text-emerald-400">
                              新增
                            </span>
                            <code className="font-mono">{c.name}</code>
                            <span className="text-muted-foreground ml-auto text-xs">
                              {fmtSize(c.right_size ?? 0)}
                            </span>
                          </div>
                        ))}
                        {cmp.sections.removed.map((c, i) => (
                          <div key={`r-${c.name}-${i}`} className="flex items-center gap-2">
                            <span className="text-destructive w-8 shrink-0 text-xs">移除</span>
                            <code className="font-mono">{c.name}</code>
                            <span className="text-muted-foreground ml-auto text-xs">
                              {fmtSize(c.left_size ?? 0)}
                            </span>
                          </div>
                        ))}
                        {cmp.sections.added.length === 0 && cmp.sections.removed.length === 0 && (
                          <p className="text-muted-foreground text-sm">没有新增或移除的节。</p>
                        )}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </CardContent>
          ) : (
            <ChatLane
              conversationId={activeConvId}
              artifactId={detail?.id ?? null}
              artifactName={detail?.name}
              onConversationReady={onConversationReady}
              onProgress={() => setTick((t) => t + 1)}
            />
          )}
        </Card>

        {/* ── 右：实时面板 ── */}
        {panelOpen && (
          <Card className="flex min-h-0 min-w-0 flex-col overflow-hidden py-0">
            <CardHeader className="shrink-0 border-b py-2.5">
              <CardTitle className="text-sm">实时面板</CardTitle>
            </CardHeader>
            <CardContent className="min-h-0 flex-1 overflow-auto py-3">
              <LivePanel conversationId={activeConvId} detail={detail} tick={tick} />
            </CardContent>
          </Card>
        )}
      </div>

      <DirBrowserDialog
        open={browserOpen}
        onOpenChange={setBrowserOpen}
        busy={busy}
        onPick={(path, name, note) => void register(path, name, note)}
      />
    </div>
  );
}
