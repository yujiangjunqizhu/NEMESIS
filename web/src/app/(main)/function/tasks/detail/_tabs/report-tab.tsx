"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { startPolling } from "@/lib/polling";
import { copyText } from "@/lib/utils";
import { t as i18nT } from "@/lib/i18n";

export function ReportTab({ taskId, live = false }: { taskId: string; live?: boolean }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);

  // 任务运行中也刷新：报告是随发现持续增长的，只取一次会让用户在跑到一半时
  // 停在「暂无报告」，直到切走再切回来才更新。
  React.useEffect(() => {
    let active = true;
    setLoading(true);
    const load = () =>
      api
        .report(taskId)
        .then((text) => {
          if (active) setReport(text);
        })
        .catch(() => {
          if (active) setReport("");
        });
    const first = load();
    void first.finally(() => {
      if (active) setLoading(false);
    });
    const stop = live ? startPolling(() => void load(), 5000) : null;
    return () => {
      active = false;
      stop?.();
    };
  }, [taskId, live]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(i18nT("已复制 Markdown"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(i18nT("复制失败，请手动选择文本复制"));
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {i18nT("加载中…")}
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {i18nT("暂无报告")}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {i18nT("漏洞挖掘报告（Markdown）")}
        </CardTitle>
        <div className="flex gap-2">
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} {i18nT("复制")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
