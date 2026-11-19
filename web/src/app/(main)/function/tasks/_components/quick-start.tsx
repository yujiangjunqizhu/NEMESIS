"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { PaperclipIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { appendUploads } from "@/lib/task-uploads";
import type { ChatAttachment } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

// 完整的「新建任务」有描述、目标、模板、分类、来源任务、企业范围、LLM 链、超时、心跳、
// 种子意图、覆盖度、任务级拦截规则十几项。绝大多数任务的差别只在前两项：要做什么，
// 对什么做。这个抽屉就只问这两件，其余全部走后端默认——不选模板、LLM 跟随全局激活、
// 心跳 10 分钟、覆盖度开、不限时。
//
// 它不替代原表单：需要精细控制时还是走「新建任务」。
export function QuickStartSheet({ onCreated }: { onCreated: () => void }) {
  const router = useRouter();
  const [open, setOpen] = React.useState(false);
  const [goal, setGoal] = React.useState("");
  const [files, setFiles] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  // null = 还没查出来。未配置 LLM 时任务仍能创建，但引擎会一直空转等配置
  // （engine.go 的循环在 ReadyFor 之前 no-op），所以要先讲清楚，而不是让人以为卡住了。
  const [llmConfigured, setLlmConfigured] = React.useState<boolean | null>(null);
  const draftIdRef = React.useRef("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  async function onOpenChange(next: boolean) {
    setOpen(next);
    if (!next) return;
    try {
      const s = await api.stats();
      setLlmConfigured(Boolean(s.llm_configured));
    } catch {
      setLlmConfigured(null);
    }
  }

  async function pickFiles(list: FileList | null) {
    if (!list || list.length === 0) return;
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, Array.from(list));
      setFiles((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function create() {
    const g = goal.trim();
    if (!g) {
      toast.error(i18nT("先写一句目标"));
      return;
    }
    setCreating(true);
    try {
      // 描述 = 目标 + 样本清单（worker 按绝对路径 Read/Bash 打开）。没有样本时不要追加
      // 空的上传块——那会留下一个只有标题的段落，看起来像没写完。
      const description = files.length > 0 ? appendUploads(`目标：${g}`, files) : `目标：${g}`;
      const task = await api.createTask({ description, goal: g, coverageEnabled: true });
      toast.success(i18nT("任务已创建，正在后台拆解目标"));
      setGoal("");
      setFiles([]);
      draftIdRef.current = "";
      setOpen(false);
      onCreated();
      router.push(`/function/tasks/detail?id=${task.id}`);
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setCreating(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetTrigger asChild>
        <Button size="sm" variant="outline" title={i18nT("只填目标和样本，其余走默认")}>
          <SparklesIcon /> {i18nT("快速开始")}
        </Button>
      </SheetTrigger>
      <SheetContent side="right" className="w-full! max-w-none! gap-0 p-0 sm:w-[28rem]! sm:max-w-[28rem]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>{i18nT("快速开始")}</SheetTitle>
          <SheetDescription>{i18nT("只填目标和目标样本，其余参数按默认：不套模板、LLM 跟随全局、不限时。")}</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            {llmConfigured === false && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
                {i18nT("还没有可用的 LLM 配置。任务能建，但引擎会一直空转等待配置。")}
                <Link href="/system/llm" className="ml-1 underline underline-offset-2" onClick={() => setOpen(false)}>
                  {i18nT("去配置 →")}
                </Link>
              </div>
            )}

            <div className="grid gap-2">
              <Label htmlFor="quick-goal">{i18nT("目标")}</Label>
              <Textarea
                id="quick-goal"
                className="min-h-24"
                placeholder={i18nT("想达成什么，例如：对 sample.apk 做逆向，定位可被利用的缺陷")}
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
                autoFocus
              />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="quick-files">{i18nT("目标样本（可选）")}</Label>
              <input
                ref={fileInputRef}
                id="quick-files"
                type="file"
                multiple
                className="hidden"
                onChange={(e) => void pickFiles(e.target.files)}
              />
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={uploading}
                  onClick={() => fileInputRef.current?.click()}
                >
                  <PaperclipIcon /> {uploading ? "上传中…" : "选择文件"}
                </Button>
                <span className="text-muted-foreground text-xs">
                  {files.length === 0 ? "不选也行：只给一句目标" : `已选 ${files.length} 个，路径会写进任务描述`}
                </span>
              </div>
              {files.length > 0 && (
                <ul className="text-muted-foreground grid gap-1 text-xs">
                  {files.map((f) => (
                    <li key={f.abs ?? f.path} className="truncate font-mono" title={f.abs ?? f.path}>
                      {f.name}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>

        <SheetFooter className="border-t p-6">
          <Button onClick={() => void create()} disabled={creating || uploading || !goal.trim()}>
            {creating ? "创建中…" : "创建并开跑"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
