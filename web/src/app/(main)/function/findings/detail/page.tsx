"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, RefreshCwIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";
import { t as i18nT } from "@/lib/i18n";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  // CVSS 编辑缓冲：finding 变化（加载/保存后）时同步回填。
  const [cvssScore, setCvssScore] = React.useState("");
  const [cvssVector, setCvssVector] = React.useState("");

  React.useEffect(() => {
    if (!finding) return;
    setCvssScore(finding.cvss_score != null ? String(finding.cvss_score) : "");
    setCvssVector(finding.cvss_vector ?? "");
  }, [finding]);

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const saveCVSS = React.useCallback(async () => {
    if (!finding || finding.inherited) return;
    const score = Number(cvssScore);
    if (!Number.isFinite(score) || score < 0 || score > 10) {
      toast.error(i18nT("CVSS 分值需在 0–10 之间"));
      return;
    }
    try {
      const updated = await api.updateFinding(id, {
        cvss_score: score,
        cvss_vector: cvssVector.trim(),
      });
      setFinding(updated);
      toast.success(i18nT("CVSS 已保存"));
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    }
  }, [cvssScore, cvssVector, finding, id]);

  // 人工让 reporter 重写详细报告。reporter 是一整个智能体回合（读节点证据、
  // 读流量、写 Markdown），所以这里是异步的：触发后轮询，直到报告变长/变化。
  const [regenerating, setRegenerating] = React.useState(false);
  async function regenerateReport() {
    if (regenerating || !finding) return;
    const before = finding.report ?? "";
    setRegenerating(true);
    try {
      const res = await api.regenerateFindingReport(id);
      if (res.status === "generated") {
        // 独立漏洞（无任务上下文）由平台按已落库的摘要/证据立即整理，不需要轮询。
        const f = await api.getFinding(id, contextTaskId || undefined);
        setFinding(f);
        setRegenerating(false);
        toast.success(i18nT("详细报告已生成"));
        return;
      }
      toast.message(i18nT("已交给 reporter 生成，通常几十秒内完成"));
    } catch (e) {
      setRegenerating(false);
      toast.error("触发失败：" + (e as Error).message);
      return;
    }
    for (let i = 0; i < 36; i++) {
      await new Promise((r) => setTimeout(r, 5000));
      try {
        const f = await api.getFinding(id, contextTaskId || undefined);
        if ((f.report ?? "") !== before) {
          setFinding(f);
          setRegenerating(false);
          toast.success(i18nT("详细报告已更新"));
          return;
        }
      } catch {
        /* 传输抖动，继续等 */
      }
    }
    setRegenerating(false);
    toast.error(i18nT("等待超时：reporter 可能还在跑，稍后刷新页面看看"));
  }

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> {i18nT("返回发现列表")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "未分类";

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">{i18nT("来源任务 #")}{finding.source_task_id} {i18nT("· 只读")}</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">{i18nT("概览")}</TabsTrigger>
          <TabsTrigger value="lineage">{i18nT("链路图")}</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{i18nT("摘要")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </CardContent>
              </Card>
              <FindingRetestPanel key={`retest-${id}`} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{i18nT("证据 / PoC")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">{i18nT("（无证据）")}</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={`traffic-${id}`}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">{i18nT("详细报告")}</CardTitle>
                  <div className="flex items-center gap-2">
                    {/* 任务漏洞交给 reporter；逆向对话里的独立漏洞没有探索节点，
                        由平台按已落库的摘要/证据立即整理。继承来的漏洞只读。 */}
                    {!finding.inherited && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={regenerating}
                        onClick={() => void regenerateReport()}
                        title={
                          finding.task_id
                            ? "让 reporter 智能体重新读取节点证据和流量，重写这份报告"
                            : "按已登记的摘要、证据与产物信息生成一份可读报告"
                        }
                      >
                        <RefreshCwIcon className={regenerating ? "animate-spin" : undefined} />
                        {regenerating ? "生成中…" : finding.task_id ? "重新生成" : "生成报告"}
                      </Button>
                    )}
                    {finding.report && <CopyButton text={finding.report} successMessage={i18nT("已复制详细报告")} />}
                  </div>
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>{i18nT("流量证据已变更，详细报告待更新。")}</AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">{i18nT("暂无详细报告。")}</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">{i18nT("状态")}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label={i18nT("漏洞 ID")}>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label={i18nT("严重等级")}>
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* CVSS 评估（可选） */}
                <FieldRow label="CVSS">
                  {finding.inherited ? (
                    <span className="text-sm">
                      {finding.cvss_score != null
                        ? `${finding.cvss_score.toFixed(1)} · ${finding.cvss_vector || "（无向量）"}`
                        : "—"}
                    </span>
                  ) : (
                    <div className="flex w-full min-w-56 flex-col items-end gap-1">
                      <div className="flex items-center gap-1">
                        <Input
                          aria-label={i18nT("CVSS 分值")}
                          className="h-7 w-16 text-right"
                          type="number"
                          min={0}
                          max={10}
                          step={0.1}
                          value={cvssScore}
                          onChange={(e) => setCvssScore(e.target.value)}
                        />
                        <Button size="sm" variant="outline" className="h-7" onClick={() => void saveCVSS()}>
                          {i18nT("保存")}
                        </Button>
                      </div>
                      <Input
                        aria-label={i18nT("CVSS 向量")}
                        className="h-7 w-full font-mono text-xs"
                        placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                        value={cvssVector}
                        onChange={(e) => setCvssVector(e.target.value)}
                      />
                    </div>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label={i18nT("处理状态")}>
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 漏洞类型 */}
                <FieldRow label={i18nT("漏洞类型")}>
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 涉及资产 */}
                <FieldRow label={i18nT("涉及资产")}>
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 涉及产物（逆向工作台） */}
                <FieldRow label={i18nT("涉及产物")}>
                  {finding.artifacts && finding.artifacts.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.artifacts.map((a) => (
                        <Link
                          key={a.id}
                          href={`/reverse?artifact=${a.id}`}
                          className="inline-flex max-w-[16rem] items-center gap-1 rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-primary hover:underline"
                          title={`${a.format || "未知格式"} · ${a.path}`}
                        >
                          <span className="truncate">{a.name}</span>
                          <ArrowUpRightIcon className="size-3 shrink-0" />
                        </Link>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label={i18nT("所属任务")}>
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">{i18nT("—（任务已删除）")}</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label={i18nT("发现时间")}>
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
