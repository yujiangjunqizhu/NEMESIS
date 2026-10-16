"use client";

import * as React from "react";
import { BugIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ArtifactDetail, ArtifactFindingInput } from "@/lib/types";

// 人工把逆向结论写成「发现」。
//
// 存在的理由：agent 的 report_finding 是任务内工具（往探索图写），逆向工作在对话里、
// 没有探索图，实测两条高危发现被这个前置条件全挡下。这里给一条不依赖探索图的人工通路。
//
// 一个诚实的限制写在描述里：产物来源是记在证据开头的（不是外键），所以「发现」页按产物
// 筛不出来。宁可先说清楚，也不要让人以为它和产物是硬关联。

const SEVERITIES: { value: ArtifactFindingInput["severity"]; label: string }[] = [
  { value: "critical", label: "严重" },
  { value: "high", label: "高危" },
  { value: "medium", label: "中危" },
  { value: "low", label: "低危" },
];

export function FindingDialog({ detail }: { detail: ArtifactDetail | null }) {
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [name, setName] = React.useState("");
  const [vulnclass, setVulnclass] = React.useState("");
  const [severity, setSeverity] = React.useState<ArtifactFindingInput["severity"]>("medium");
  const [summary, setSummary] = React.useState("");
  const [evidence, setEvidence] = React.useState("");

  async function submit() {
    if (!detail) return;
    if (!name.trim() || !summary.trim()) {
      toast.error("名称和一句话结论都要填");
      return;
    }
    setBusy(true);
    try {
      const r = await api.reverseReportFinding(detail.id, {
        name: name.trim(),
        vulnclass: vulnclass.trim() || undefined,
        severity,
        summary: summary.trim(),
        evidence: evidence.trim(),
      });
      toast.success(`已写入「发现」#${r.id}，可在左侧「发现」页查看`);
      setOpen(false);
      setName("");
      setVulnclass("");
      setSummary("");
      setEvidence("");
    } catch (e) {
      toast.error("写入失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" disabled={!detail} title="把这一轮的结论登记为漏洞发现">
          <BugIcon /> 存为发现
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>把结论存为发现</DialogTitle>
          <DialogDescription className="text-xs">
            针对「{detail?.name}」。产物信息（名称、id、SHA-256）会自动附在证据开头——
            它是文本来源标注，不是数据库关联，所以「发现」页按产物筛不出来。
          </DialogDescription>
        </DialogHeader>

        <FieldGroup className="gap-3">
          <Field>
            <FieldLabel htmlFor="fd-name">漏洞名称</FieldLabel>
            <Input
              id="fd-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="如：签名二进制可注入未签名 dylib"
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field>
              <FieldLabel htmlFor="fd-class">漏洞类型（可选）</FieldLabel>
              <Input
                id="fd-class"
                value={vulnclass}
                onChange={(e) => setVulnclass(e.target.value)}
                placeholder="如：代码注入"
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="fd-sev">严重度</FieldLabel>
              <Select value={severity} onValueChange={(v) => setSeverity(v as ArtifactFindingInput["severity"])}>
                <SelectTrigger id="fd-sev">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {SEVERITIES.map((s) => (
                      <SelectItem key={s.value} value={s.value}>
                        {s.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          </div>
          <Field>
            <FieldLabel htmlFor="fd-summary">一句话结论</FieldLabel>
            <Textarea
              id="fd-summary"
              rows={2}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="说清是什么问题、为什么它能被利用"
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="fd-evidence">证据（可选）</FieldLabel>
            <Textarea
              id="fd-evidence"
              rows={6}
              className="font-mono text-xs"
              value={evidence}
              onChange={(e) => setEvidence(e.target.value)}
              placeholder={"命令、原始输出、地址/偏移、复现步骤。\n没证据的推测请写明「推测」，别写成结论。"}
            />
          </Field>
        </FieldGroup>

        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={busy}>
            {busy ? <Loader2Icon className="animate-spin" /> : <BugIcon />}
            {busy ? "写入中…" : "写入发现"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}