"use client";

import * as React from "react";

import { CheckIcon, RefreshCwIcon, SearchIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Learning } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

// 经验库：任务终态后自动从【已确认漏洞】提炼，规划时作为假设召回。
// 这页只做查看、检索和人工反馈；经验不会直接改 finding 或 prompt。

const FORMATS = ["all", "elf", "pe", "mach-o", "apk", "unknown"];

function confidenceTone(v: number): string {
  if (v >= 0.85) return "text-emerald-600 dark:text-emerald-400";
  if (v >= 0.6) return "text-amber-600 dark:text-amber-400";
  return "text-muted-foreground";
}

export default function LearningsPage() {
  const [items, setItems] = React.useState<Learning[]>([]);
  const [q, setQ] = React.useState("");
  const [format, setFormat] = React.useState("all");
  const [vuln, setVuln] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState<number | null>(null);
  const [taskID, setTaskID] = React.useState("");
  const [distilling, setDistilling] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.learnings({
        q: q.trim() || undefined,
        format: format === "all" ? undefined : format,
        vulnClass: vuln.trim() || undefined,
        limit: 100,
      });
      setItems(r.learnings ?? []);
    } catch (e) {
      toast.error("加载经验库失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [q, format, vuln]);

  React.useEffect(() => {
    const t = window.setTimeout(load, 250);
    return () => window.clearTimeout(t);
  }, [load]);

  async function feedback(l: Learning, signal: "confirmed" | "false_positive" | "used") {
    setBusy(l.id);
    try {
      const updated = await api.learningFeedback(l.id, signal);
      setItems((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      if (signal === "false_positive") {
        // 误报降权后，如果掉到很低，下次仍会显示但排序靠后；这里不隐藏，保留出处。
        toast.message(i18nT("已记为误报，置信度已下调"));
      } else if (signal === "confirmed") {
        toast.success(i18nT("已确认，置信度已上调"));
      } else {
        toast.message(i18nT("已记录一次使用"));
      }
    } catch (e) {
      toast.error("反馈失败：" + (e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function distill() {
    const id = Number(taskID);
    if (!Number.isInteger(id) || id <= 0) {
      toast.error(i18nT("填一个有效的任务 ID"));
      return;
    }
    setDistilling(true);
    try {
      const r = await api.distillTaskLearnings(id);
      toast.success(`提炼完成：新增 ${r.created}，强化 ${r.reinforced}`);
      await load();
    } catch (e) {
      toast.error("提炼失败：" + (e as Error).message);
    } finally {
      setDistilling(false);
    }
  }

  return (
    <div className="flex h-full flex-col gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{i18nT("经验库")}</h1>
        <p className="text-muted-foreground text-sm">
          {i18nT("任务结束后自动从已确认漏洞提炼跨任务经验；规划/执行时按格式与关键词召回，作为")}
          <strong>{i18nT("假设")}</strong>{i18nT("注入，必须用当前证据复验。误报/确认会调整置信度。")}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-56 flex-1">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-4" />
          <Input
            className="pl-8"
            placeholder={i18nT("搜索标题 / 模式 / 漏洞类型…")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        <Select value={format} onValueChange={setFormat}>
          <SelectTrigger className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {FORMATS.map((f) => (
              <SelectItem key={f} value={f}>
                {f === "all" ? "全部格式" : f}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          className="w-44"
          placeholder={i18nT("漏洞类型过滤")}
          value={vuln}
          onChange={(e) => setVuln(e.target.value)}
        />
        <div className="flex items-center gap-2">
          <Input
            className="w-28"
            placeholder={i18nT("任务 ID")}
            value={taskID}
            onChange={(e) => setTaskID(e.target.value)}
          />
          <Button variant="outline" onClick={distill} disabled={distilling}>
            {distilling ? <Spinner className="size-4" /> : <RefreshCwIcon className="size-4" />}
            {i18nT("重新提炼")}
          </Button>
        </div>
      </div>

      {loading && items.length === 0 ? (
        <p className="text-muted-foreground py-10 text-center text-sm">{i18nT("加载中…")}</p>
      ) : items.length === 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("还没有经验")}</CardTitle>
            <CardDescription>
              {i18nT("任务进入 done / failed / timeout 后，平台会把其中状态为 confirmed / fixed / resolved 的漏洞提炼成经验；pending 的猜测不会进库。也可以在上面填任务 ID 手动重跑。")}
            </CardDescription>
          </CardHeader>
        </Card>
      ) : (
        <div className="grid gap-3">
          {items.map((l) => (
            <Card key={l.id}>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="text-base">{l.title}</CardTitle>
                  <Badge variant="outline" className={confidenceTone(l.confidence)}>
                    {Math.round(l.confidence * 100)}%
                  </Badge>
                  {l.kind === "negative" && <Badge variant="destructive">{i18nT("避免路径")}</Badge>}
                  {l.target_format && <Badge variant="secondary">{l.target_format}</Badge>}
                  {l.vuln_class && <Badge variant="outline">{l.vuln_class}</Badge>}
                </div>
                <CardDescription className="text-xs">
                  {i18nT("来源：")}{l.source_task_id ? `任务 #${l.source_task_id}` : "未知任务"}
                  {l.source_finding_id ? ` · 漏洞 #${l.source_finding_id}` : ""} {i18nT("· 确认")}{" "}
                  {l.confirmations} {i18nT("· 误报")} {l.false_positives} {i18nT("· 使用")} {l.usage_count} {i18nT("· 出现")}{" "}
                  {l.seen_count} {i18nT("次")}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3 text-sm">
                <p className="whitespace-pre-wrap">{l.pattern}</p>
                {l.evidence && (
                  <pre className="bg-muted text-muted-foreground max-h-40 overflow-auto rounded p-2 font-mono text-xs whitespace-pre-wrap">
                    {l.evidence}
                  </pre>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="sm" variant="outline" disabled={busy === l.id} onClick={() => feedback(l, "confirmed")}>
                    <CheckIcon className="size-3.5" /> {i18nT("确认")}
                  </Button>
                  <Button size="sm" variant="outline" disabled={busy === l.id} onClick={() => feedback(l, "false_positive")}>
                    <XIcon className="size-3.5" /> {i18nT("误报")}
                  </Button>
                  <Button size="sm" variant="ghost" disabled={busy === l.id} onClick={() => feedback(l, "used")}>
                    {i18nT("标记使用")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}