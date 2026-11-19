"use client";

import * as React from "react";

import { BotIcon, RefreshCwIcon, RotateCcwIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { EvolutionProposal, EvolutionReply, PromptOverlay } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

// 自我进化：经验自动生成运行时提示覆盖。
// 默认自动模式：安全闸门通过即应用，不需要逐条审批；人工可随时回滚。

const STATUS_LABEL: Record<EvolutionProposal["status"], string> = {
  draft: "待应用",
  approved: "已批准",
  applied: "已应用",
  rejected: "已拒绝",
  rolled_back: "已回滚",
};

function statusTone(s: EvolutionProposal["status"]): string {
  switch (s) {
    case "applied":
      return "text-emerald-600 dark:text-emerald-400";
    case "rejected":
      return "text-destructive";
    case "rolled_back":
      return "text-muted-foreground";
    default:
      return "text-amber-600 dark:text-amber-400";
  }
}

function scopeLabel(scope: string): string {
  if (scope === "planner") return "planner";
  if (scope === "worker") return "worker";
  return "planner 与 worker";
}

function overlayState(p: EvolutionProposal, overlay?: PromptOverlay): string {
  if (overlay) return `已生效 · 已注入 ${overlay.use_count} 次`;
  if (p.status === "rolled_back") return "已回滚 · 不再注入";
  if (p.status === "applied") return "已应用 · 当前没有活跃提示";
  return "未生效";
}

// ProposalChange 把「这条提案到底改了什么」摊开：注入到哪个角色的提示、实际追加的
// 文本、当前是否生效以及被注入次数。只展示提案正文容易让人以为它只是一块看板。
function ProposalChange({ p, overlay }: { p: EvolutionProposal; overlay?: PromptOverlay }) {
  const scope = scopeLabel(p.target_scope);
  // 与 agent/learnings.go 的 clipText(content, 600) 对齐。
  const clipped = p.content.length > 600 ? p.content.slice(0, 600) + "…" : p.content;
  return (
    <details className="bg-muted/20 rounded-md border px-3 py-2 text-xs">
      <summary className="text-muted-foreground cursor-pointer select-none">
        {i18nT("具体改动：追加到")} {scope} {i18nT("的系统提示 ·")} {overlayState(p, overlay)}
      </summary>
      <div className="mt-2 grid gap-1.5">
        <p className="text-muted-foreground">
          {i18nT("应用前不注入；应用后在")} {scope} {i18nT("每次运行的系统提示末尾追加下面这段（最多同时注入 5 条， 与当前证据冲突时以证据为准）：")}
        </p>
        <pre className="bg-background overflow-auto rounded p-2 font-mono text-[11px] whitespace-pre-wrap">
          {`【自我进化提示（平台从已验证经验自动生成并应用；与当前证据冲突时以证据为准）】：\n- ${clipped}`}
        </pre>
        <p className="text-muted-foreground">
          {i18nT("作用域：")}{p.target_scope} {i18nT("· 状态：")}{STATUS_LABEL[p.status]}
          {p.applied_at ? ` · 应用时间：${new Date(p.applied_at).toLocaleString()}` : ""}
          {p.status === "rolled_back" && p.rolled_back_at
            ? ` · 回滚时间：${new Date(p.rolled_back_at).toLocaleString()}`
            : ""}
          {overlay?.last_used_at ? ` · 最近注入：${new Date(overlay.last_used_at).toLocaleString()}` : ""}
        </p>
      </div>
    </details>
  );
}

export default function EvolutionPage() {
  const [data, setData] = React.useState<EvolutionReply | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.evolution());
    } catch (e) {
      toast.error("加载自我进化状态失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function toggleAuto(enabled: boolean) {
    setBusy("auto");
    try {
      await api.evolutionSetAuto(enabled);
      toast.success(enabled ? "已开启自动进化" : "已暂停自动进化（只生成提案，不自动应用）");
      await load();
    } catch (e) {
      toast.error("切换失败：" + (e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function generate() {
    setBusy("generate");
    try {
      const r = await api.evolutionGenerate();
      toast.success(`生成 ${r.created} 条提案，自动应用 ${r.applied} 条`);
      await load();
    } catch (e) {
      toast.error("生成失败：" + (e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function apply(p: EvolutionProposal) {
    setBusy(`apply-${p.id}`);
    try {
      await api.evolutionApply(p.id);
      toast.success(p.status === "rolled_back" ? "已重新启用" : "已应用为运行时提示");
      await load();
    } catch (e) {
      toast.error("应用失败：" + (e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function rollback(p: EvolutionProposal) {
    setBusy(`rollback-${p.id}`);
    try {
      await api.evolutionRollback(p.id, "人工回滚");
      toast.message(i18nT("已回滚，相关提示不再注入"));
      await load();
    } catch (e) {
      toast.error("回滚失败：" + (e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const status = data?.status;
  const proposals = data?.proposals ?? [];
  const overlays: PromptOverlay[] = data?.overlays ?? [];

  return (
    <div className="flex h-full flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <SparklesIcon className="size-5" /> {i18nT("自我进化")}
          </h1>
          <p className="text-muted-foreground max-w-3xl text-sm">
            {i18nT("任务结束后，平台把已验证经验自动提炼成改进提案；通过证据门槛和内容安全扫描后， 自动应用为 planner/worker 的运行时提示。人工只在需要时回滚，不作为必经审批。")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-sm">{i18nT("自动应用")}</span>
          <Switch checked={status?.auto ?? true} disabled={busy === "auto"} onCheckedChange={toggleAuto} />
          <Button variant="outline" onClick={generate} disabled={busy === "generate"}>
            {busy === "generate" ? <Spinner className="size-4" /> : <RefreshCwIcon className="size-4" />}
            {i18nT("立即生成提案")}
          </Button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>{i18nT("提案总数")}</CardDescription>
            <CardTitle className="text-2xl">{status?.proposals ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>{i18nT("已应用")}</CardDescription>
            <CardTitle className="text-2xl text-emerald-600 dark:text-emerald-400">{status?.applied ?? 0}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>{i18nT("活跃提示")}</CardDescription>
            <CardTitle className="text-2xl">{status?.active_overlays ?? 0}</CardTitle>
          </CardHeader>
        </Card>
      </div>

      {loading && !data ? (
        <p className="text-muted-foreground py-8 text-center text-sm">{i18nT("加载中…")}</p>
      ) : proposals.length === 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("还没有进化提案")}</CardTitle>
            <CardDescription>
              {i18nT("同一格式/漏洞类型在至少 2 个任务中被确认，或失败路径被 2 个以上任务重复撞到，才会生成提案。 点「立即生成提案」可手动触发一次。")}
            </CardDescription>
          </CardHeader>
        </Card>
      ) : (
        <div className="grid gap-3">
          {proposals.map((p) => (
            <Card key={p.id}>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center gap-2">
                  <BotIcon className="size-4" />
                  <CardTitle className="text-base">{p.title}</CardTitle>
                  <Badge variant="outline" className={statusTone(p.status)}>
                    {STATUS_LABEL[p.status]}
                  </Badge>
                  {p.auto_applied && <Badge variant="secondary">{i18nT("自动应用")}</Badge>}
                  <Badge variant="outline">{p.target_scope}</Badge>
                </div>
                <CardDescription className="text-xs">
                  {p.rationale}
                  {p.source_learning_ids?.length ? ` · 来源经验 ${p.source_learning_ids.join(", ")}` : ""}
                  {p.status === "rolled_back" && p.rollback_reason ? ` · 回滚原因：${p.rollback_reason}` : ""}                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <p className="text-sm whitespace-pre-wrap">{p.content}</p>
                <ProposalChange p={p} overlay={overlays.find((o) => o.proposal_id === p.id)} />
                <div className="flex gap-2">
                  {(p.status === "draft" || p.status === "rolled_back") && (
                    <Button size="sm" onClick={() => apply(p)} disabled={busy === `apply-${p.id}`}>
                      {p.status === "rolled_back" ? "重新启用" : "应用"}
                    </Button>
                  )}
                  {p.status === "applied" && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => rollback(p)}
                      disabled={busy === `rollback-${p.id}`}
                    >
                      <RotateCcwIcon className="size-3.5" /> {i18nT("回滚")}
                    </Button>
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {overlays.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">{i18nT("当前生效的运行时提示")}</CardTitle>
            <CardDescription>{i18nT("planner/worker 每次运行都会读到的提示覆盖（按创建时间倒序，最多 5 条）。")}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-2">
            {overlays.map((o) => (
              <div key={o.id} className="rounded-md border p-2 text-xs">
                <div className="text-muted-foreground mb-1 flex items-center gap-2">
                  <Badge variant="outline">{o.scope}</Badge>
                  <span>{i18nT("使用")} {o.use_count} {i18nT("次")}</span>
                  {o.proposal_id ? <span>{i18nT("提案 #")}{o.proposal_id}</span> : null}
                </div>
                <p className="whitespace-pre-wrap">{o.content}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}