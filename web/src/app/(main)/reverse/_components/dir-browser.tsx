"use client";

import * as React from "react";

import {
  ChevronLeftIcon,
  FileIcon,
  FolderIcon,
  FolderOpenIcon,
  LoaderCircleIcon,
  SearchIcon,
  Settings2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { t as i18nT } from "@/lib/i18n";
import type { BrowseResult } from "@/lib/types";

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

// 按扩展名猜一个文件是否值得分析。平台真正判断格式靠的是文件头而不是扩展名，
// 所以这只是启发式：用来在混着文档、图片、密钥的目录里把可执行文件和安装包排到前面。
// 扩展名为空的文件（Linux 可执行文件、解包出来的 Mach-O）不能排除，它们多半正是目标。
const ANALYZABLE_EXT = new Set([
  "exe",
  "dll",
  "sys",
  "msi",
  "msix",
  "appx",
  "efi",
  "drv",
  "cpl",
  "scr",
  "apk",
  "aab",
  "apks",
  "xapk",
  "dex",
  "jar",
  "so",
  "elf",
  "ko",
  "o",
  "dylib",
  "kext",
  "app",
  "dmg",
  "pkg",
  "ipa",
  "deb",
  "rpm",
  "asar",
  "zip",
  "tar",
  "gz",
  "tgz",
  "bz2",
  "xz",
  "7z",
  "rar",
  "iso",
  "img",
  "firm",
  "bin",
  "dat",
]);

export function likelyAnalyzable(name: string): boolean {
  const lower = name.toLowerCase();
  const dot = lower.lastIndexOf(".");
  // 没有扩展名，或者以 .tar.xx 结尾的压缩包，都当作可能的目标。
  if (dot < 0) return true;
  if (/\.(tar\.(gz|bz2|xz)|tgz)$/.test(lower)) return true;
  return ANALYZABLE_EXT.has(lower.slice(dot + 1));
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
  // 先选中、再点「登记」：以前点一下文件名就直接开始分析，于是备注只能在选文件之前填，
  // 顺序是反的，也容易误点。换目录会清掉选中项，免得登记成上一个目录里的文件。
  const [picked, setPicked] = React.useState<BrowseResult["files"][number] | null>(null);
  const [query, setQuery] = React.useState("");
  // 根目录下常常混着文档、图片、密钥这类没法分析的文件；默认只列 likely 用得上的，
  // 需要时可以关掉这个过滤。
  const [analyzableOnly, setAnalyzableOnly] = React.useState(true);

  const load = React.useCallback(async (path: string) => {
    setLoading(true);
    try {
      const r = await api.reverseBrowse(path || undefined);
      setData(r);
      setRootDraft(r.root);
      setPicked(null);
    } catch (e) {
      toast.error("读取目录失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (open) {
      setNote("");
      setPicked(null);
      setQuery("");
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

  const q = query.trim().toLowerCase();
  const dirs = q ? (data?.dirs ?? []).filter((d) => d.name.toLowerCase().includes(q)) : (data?.dirs ?? []);
  const allFiles = data?.files ?? [];
  const files = allFiles.filter(
    (f) => (!analyzableOnly || likelyAnalyzable(f.name)) && (!q || f.name.toLowerCase().includes(q)),
  );
  const hiddenByFilter = allFiles.filter((f) => !likelyAnalyzable(f.name)).length;

  function confirmPick() {
    if (picked) onPick(picked.path, picked.name, note.trim());
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="grid max-h-[90vh] gap-4 overflow-hidden sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{i18nT("选择要分析的产物")}</DialogTitle>
          <DialogDescription>
            {i18nT(
              "在下面的文件列表里选中一个文件，点「登记并分析」。产物路径会交给 REA 去调 objdump / codesign 这类本机工具，所以只开放根目录之下的文件。",
            )}
          </DialogDescription>
        </DialogHeader>

        {/* 按使用的顺序排列：先找到文件，再写备注，最后登记。
            以前「备注」排在文件列表上面——用户还没选文件就先被要求写备注。 */}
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

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-48 flex-1">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
            <Input
              aria-label={i18nT("搜索文件或文件夹")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={i18nT("搜索文件或文件夹")}
              className="h-8 pl-8 text-xs"
            />
          </div>
          <label className="text-muted-foreground flex shrink-0 cursor-pointer items-center gap-1.5 text-xs">
            <input
              type="checkbox"
              checked={analyzableOnly}
              onChange={(e) => setAnalyzableOnly(e.target.checked)}
              className="size-3.5"
            />
            {i18nT("只显示可分析的文件")}
          </label>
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

        {/* 列表区按剩余高度撑开（而不是固定 320px）：对话框变高后多出来的空间都给它。 */}
        <div className="min-h-48 flex-1 overflow-auto rounded-md border">
          {data && allFiles.length === 0 && (data.dirs ?? []).length === 0 && (
            <p className="text-muted-foreground p-4 text-sm">
              {i18nT("这个目录是空的。把待分析的产物放进来，或把上面的根目录改到你的样本目录。")}
            </p>
          )}
          {data && dirs.length === 0 && files.length === 0 && (allFiles.length > 0 || (data.dirs ?? []).length > 0) && (
            <p className="text-muted-foreground p-4 text-sm">
              {q
                ? i18nT("没有名称包含「") + query + i18nT("」的文件或文件夹。")
                : i18nT("这个目录里没有看起来可分析的文件。") +
                  (hiddenByFilter > 0
                    ? i18nT("已隐藏 ") +
                      hiddenByFilter +
                      i18nT(" 个其它文件，取消勾选「只显示可分析的文件」可以显示它们。")
                    : "")}
            </p>
          )}
          <ul className="divide-y">
            {dirs.map((d) => (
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
            {files.map((f) => {
              const on = picked?.path === f.path;
              return (
                <li key={f.path}>
                  <button
                    type="button"
                    disabled={busy}
                    aria-pressed={on}
                    onClick={() => setPicked(on ? null : f)}
                    className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm disabled:opacity-60 ${
                      on ? "bg-primary/10" : "hover:bg-accent"
                    }`}
                  >
                    <FileIcon className={`size-4 shrink-0 ${on ? "text-primary" : "text-muted-foreground"}`} />
                    <span className={`truncate font-mono ${on ? "text-primary font-medium" : ""}`}>{f.name}</span>
                    <span className="text-muted-foreground ml-auto shrink-0 text-xs">{fmtSize(f.size_bytes)}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="reverse-note">{i18nT("备注（可选）")}</Label>
            <Input
              id="reverse-note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder={i18nT("例如：v2.1.0 客户端安装包")}
              onKeyDown={(e) => {
                if (e.key === "Enter" && picked && !busy) {
                  e.preventDefault();
                  confirmPick();
                }
              }}
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <span className="text-muted-foreground mr-auto min-w-0 truncate text-xs">
              {picked ? (
                <>
                  {i18nT("已选中：")}
                  <code className="font-mono">{picked.name}</code>
                </>
              ) : (
                i18nT("先在列表里点一个文件")
              )}
            </span>
            <Button onClick={confirmPick} disabled={!picked || busy}>
              {busy ? <LoaderCircleIcon className="animate-spin" /> : <FolderOpenIcon />}
              {busy ? i18nT("分析中…") : i18nT("登记并分析")}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
