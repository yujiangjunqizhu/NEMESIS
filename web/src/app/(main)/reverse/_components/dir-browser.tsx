"use client";

import * as React from "react";
import { toast } from "sonner";
import { ChevronLeftIcon, FileIcon, FolderIcon, LoaderCircleIcon, Settings2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { BrowseResult } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

export function fmtSize(n: number): string {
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

// 工作台只分析「分析根目录」之下的文件，所以这里是个受限的文件选择器，不是一个
// 通用文件管理器：根目录本身可改，改完立即生效，选择范围随之伸缩。
export function DirBrowserDialog({
  open,
  onOpenChange,
  onPick,
  busy,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onPick: (path: string, name: string, note: string) => void;
  busy: boolean;
}) {
  const [data, setData] = React.useState<BrowseResult | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [rootDraft, setRootDraft] = React.useState("");
  const [savingRoot, setSavingRoot] = React.useState(false);
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async (path: string) => {
    setLoading(true);
    try {
      const r = await api.reverseBrowse(path || undefined);
      setData(r);
      setRootDraft(r.root);
    } catch (e) {
      toast.error("读取目录失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (open) {
      setNote("");
      void load("");
    }
  }, [open, load]);

  async function saveRoot() {
    setSavingRoot(true);
    try {
      await api.reverseSetRoot(rootDraft.trim());
      toast.success(i18nT("分析根目录已更新"));
      await load("");
    } catch (e) {
      toast.error("设置失败：" + (e as Error).message);
    } finally {
      setSavingRoot(false);
    }
  }

  const crumbs = (data?.path ?? "").split("/").filter(Boolean);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{i18nT("选择要分析的产物")}</DialogTitle>
          <DialogDescription>
            {i18nT("产物路径会交给 REA 去调 objdump / codesign 这类本机工具，所以只开放根目录之下的文件。")}
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-1.5">
          <Label htmlFor="reverse-root" className="flex items-center gap-1.5">
            <Settings2Icon className="size-3.5" /> {i18nT("分析根目录")}
          </Label>
          <div className="flex gap-2">
            <Input
              id="reverse-root"
              value={rootDraft}
              onChange={(e) => setRootDraft(e.target.value)}
              placeholder="/path/to/your/samples"
              className="font-mono text-xs"
            />
            <Button variant="outline" onClick={saveRoot} disabled={savingRoot}>
              {savingRoot ? "保存中…" : "保存"}
            </Button>
          </div>
        </div>

        <div className="grid gap-1.5">
          <Label htmlFor="reverse-note">{i18nT("备注（可选）")}</Label>
          <Input
            id="reverse-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder={i18nT("例如：v2.1.0 客户端安装包")}
          />
        </div>

        <div className="flex min-w-0 items-center gap-1 text-xs">
          <Button
            variant="ghost"
            size="sm"
            className="h-6 shrink-0 px-1.5"
            disabled={!data?.parent && crumbs.length === 0}
            onClick={() => void load(data?.parent ?? "")}
          >
            <ChevronLeftIcon className="size-3.5" /> {i18nT("上级")}
          </Button>
          <button
            type="button"
            className="hover:text-foreground text-muted-foreground shrink-0 font-mono"
            onClick={() => void load("")}
          >
            /
          </button>
          {crumbs.map((c, i) => (
            <span key={`${c}-${i}`} className="flex min-w-0 items-center gap-1">
              <button
                type="button"
                className="hover:text-foreground text-muted-foreground truncate font-mono"
                onClick={() => void load(crumbs.slice(0, i + 1).join("/"))}
              >
                {c}
              </button>
              {i < crumbs.length - 1 && <span className="text-muted-foreground">/</span>}
            </span>
          ))}
          {loading && <LoaderCircleIcon className="text-muted-foreground ml-auto size-3.5 animate-spin" />}
        </div>

        <div className="max-h-80 min-h-40 overflow-auto rounded-md border">
          {data && data.dirs.length === 0 && data.files.length === 0 && (
            <p className="text-muted-foreground p-4 text-sm">
              {i18nT("这个目录是空的。把待分析的产物放进来，或把上面的根目录改到你的样本目录。")}
            </p>
          )}
          <ul className="divide-y">
            {data?.dirs.map((d) => (
              <li key={d.path}>
                <button
                  type="button"
                  onClick={() => void load(d.path)}
                  className="hover:bg-accent flex w-full items-center gap-2 px-3 py-2 text-left text-sm"
                >
                  <FolderIcon className="text-primary size-4 shrink-0" />
                  <span className="truncate font-mono">{d.name}</span>
                </button>
              </li>
            ))}
            {data?.files.map((f) => (
              <li key={f.path}>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onPick(f.path, f.name, note.trim())}
                  className="hover:bg-accent flex w-full items-center gap-2 px-3 py-2 text-left text-sm disabled:opacity-60"
                >
                  <FileIcon className="text-muted-foreground size-4 shrink-0" />
                  <span className="truncate font-mono">{f.name}</span>
                  <span className="text-muted-foreground ml-auto shrink-0 text-xs">{fmtSize(f.size_bytes)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </DialogContent>
    </Dialog>
  );
}
