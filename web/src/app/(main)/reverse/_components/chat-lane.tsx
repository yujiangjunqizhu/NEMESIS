"use client";

import * as React from "react";

import { ArrowUpIcon, Loader2Icon, PaperclipIcon, SparklesIcon, Square, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Transcript } from "@/components/transcript";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { t as i18nT } from "@/lib/i18n";
import { appendUploads } from "@/lib/task-uploads";
import type { Activity, ChatAttachment } from "@/lib/types";

// 对话式逆向的主输入面：智能体自己决定调哪些 REA 工具，面板跟着它的调用走。
//
// 轮询而不是 SSE，与聊天页一致（会话路径本来就是 ?since=cursor 拉取，没有 per-conversation
// 的 SSE 广播）。间隔同为 1 秒。
const POLL_MS = 1000;
// 首屏只取最近 60 步：长会话（几百步）一次糊进 Transcript 会把整个对话区撑成
// "全在最下面"。更早的历史按需经 hasMore 加载。
const HISTORY_PAGE = 60;

export function ChatLane({
  conversationId,
  artifactId,
  artifactName,
  agentKey,
  suggestions,
  onConversationReady,
  onProgress,
}: {
  conversationId: number | null;
  // 产物 id 用来在首次发言时建会话。会话懒创建：光是点着看看不该在库里留下空会话。
  artifactId: number | null;
  artifactName?: string;
  // 首次发言建会话时用的智能体。默认 reverse（逆向漏洞挖掘）。
  agentKey?: string;
  // 一键任务：按当前产物的格式给几条现成问法。逆向的难点是"不知道该问什么"，
  // 让用户点一下就能开工，比自己想词有用得多。
  suggestions?: { label: string; prompt: string }[];
  onConversationReady: (id: number) => void;
  // 每次拉到新步骤就回调一次，让右侧面板跟着刷新。
  onProgress: () => void;
}) {
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const [loadingOlder, setLoadingOlder] = React.useState(false);
  const cursorRef = React.useRef(0);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  // 用户是否还"贴着底部"。长会话每秒轮询一次，无条件贴底会让人根本没法往回翻。
  const stickToBottom = React.useRef(true);
  const sendMode = useChatSendMode();
  // 首次发言要「先建会话、再发消息」，两件事之间用户可能又点了产物，所以用 ref
  // 记住这次发送属于哪个会话。
  const convRef = React.useRef<number | null>(conversationId);
  convRef.current = conversationId;

  // 附件：拖进来或点回形针选，先上传到暂存区拿绝对路径，发送时折进消息正文
  // （智能体用 Read/Bash 按路径打开）。暂存区不需要先有会话，所以首条消息也能带文件。
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [dragging, setDragging] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const draftIdRef = React.useRef("");

  async function uploadFiles(list: FileList | null) {
    const arr = list ? Array.from(list) : [];
    if (arr.length === 0 || uploading) return;
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, arr);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  // 换会话就重载：历史 + 游标都归零，否则会把上一条会话的步骤混进来。
  // biome-ignore lint/correctness/useExhaustiveDependencies: onProgress 是父级每次渲染新建的函数，加入依赖会无限重载（仅在换会话时重置）
  React.useEffect(() => {
    if (conversationId == null) {
      setMessages([]);
      setRunning(false);
      cursorRef.current = 0;
      return;
    }
    let cancelled = false;
    setLoading(true);
    cursorRef.current = 0;
    stickToBottom.current = true; // 换会话就等于换上下文，重新跟随底部
    api
      .conversationHistory(conversationId, 0, HISTORY_PAGE)
      .then((r) => {
        if (cancelled) return;
        setMessages(r.items);
        cursorRef.current = r.cursor;
        setRunning(r.running);
        setHasMore(r.hasMore);
        onProgress();
      })
      .catch(() => {
        /* 新会话没有历史，正常 */
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // onProgress 有意不入依赖：它是父级每次渲染新建的函数，放进来会无限重载。
  }, [conversationId]);

  // 运行中才轮询；停下来就不再发请求。
  // biome-ignore lint/correctness/useExhaustiveDependencies: onProgress 同上是父级新建的函数；轮询只随会话与运行状态重启
  React.useEffect(() => {
    if (conversationId == null || !running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keep = true;
      try {
        const r = await api.conversationMessages(conversationId, cursorRef.current);
        if (!live) return;
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
          cursorRef.current = Math.max(cursorRef.current, r.cursor);
          onProgress();
        }
        keep = r.running;
        setRunning(r.running);
      } catch {
        /* 传输抖动，继续轮询 */
      } finally {
        if (live && keep) timer = setTimeout(() => void tick(), POLL_MS);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conversationId, running]);

  // 只有用户本来就在底部时才跟着贴底。原先是无条件 scrollTop = scrollHeight，
  // 长会话里每秒一次轮询都把你拽回最下面——想往回翻根本翻不了，这是"一直在下拉"的来源。
  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    // 留 80px 容差：差一像素就判定"用户离开了底部"会让跟随变得极不稳定。
    stickToBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  }

  // 只看 messages.length 不够：Transcript 里的正文是进入视口后才拉取的（useInView），
  // 打开历史会话时底部几条先以折叠高度贴底，正文到达后内容继续变高，而消息条数没变，
  // 于是视口停在了中间——最新一轮对话被挤出视野。改为跟随内容高度变化。
  React.useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const stick = () => {
      if (stickToBottom.current) el.scrollTop = el.scrollHeight;
    };
    stick();
    const ro = new ResizeObserver(stick);
    for (const child of el.children) ro.observe(child);
    return () => ro.disconnect();
  }, [messages.length]);

  // 「加载更早」：以当前已显示的最旧 seq 为游标向前翻一页。
  async function loadOlder() {
    const id = conversationId;
    const oldest = messages.length ? Math.min(...messages.map((m) => m.seq)) : null;
    if (id == null || !hasMore || loadingOlder || oldest == null) return;
    setLoadingOlder(true);
    try {
      const page = await api.conversationHistory(id, oldest, HISTORY_PAGE);
      setMessages((prev) => mergeActivities(page.items, prev));
      setHasMore(page.hasMore);
    } catch {
      /* 传输抖动，按钮还在，可以再点 */
    } finally {
      setLoadingOlder(false);
    }
  }

  // text 只给「一键任务」用：点按钮时直接把手上的问法发出去，不经过输入框。
  async function send(text?: string) {
    const typed = (text ?? input).trim();
    if (!typed && attachments.length === 0) return;
    // 会话标题用用户自己写的那句；附件清单只折进正文——否则标题里会塞满绝对路径。
    const msg = attachments.length > 0 ? appendUploads(typed, attachments) : typed;
    setInput("");
    try {
      let id = convRef.current;
      if (id == null) {
        if (artifactId == null) {
          toast.error(i18nT("请先选择一个产物"));
          setInput(typed);
          return;
        }
        // 懒创建：绑定产物、用选定的智能体（默认 reverse——REA 工具通过 MCP 可见性直接授予）。
        const conv = await api.createConversation(
          agentKey || "reverse",
          (typed || "带附件的提问").slice(0, 40),
          null,
          artifactId,
        );
        id = conv.id;
        onConversationReady(id);
      }
      await api.sendConversationMessage(id, msg);
      setAttachments([]); // 发送成功才清；失败留着重试
      setRunning(true); // 立刻开始轮询
    } catch (e) {
      setInput(typed); // 发失败就还给用户，别把字吞了
      toast.error("发送失败：" + (e as Error).message);
    }
  }

  async function stop() {
    const id = convRef.current;
    if (id == null) return;
    try {
      await api.stopConversation(id);
    } catch {
      /* 已经停了 */
    }
  }

  if (artifactId == null && conversationId == null) {
    return (
      <div className="text-muted-foreground flex h-full items-center justify-center p-6 text-center text-sm">
        {i18nT("在左边选一个产物，就可以用自然语言让它开始逆向。")}
      </div>
    );
  }

  return (
    // 拖放是纯指针操作；等价的键盘/无障碍入口是下面那个「添加文件」回形针按钮，
    // 所以这里不再给容器加 role/tabIndex（那只会多出一个无标签的可聚焦元素）。
    // biome-ignore lint/a11y/noStaticElementInteractions: 键盘等价入口由回形针按钮提供
    <div
      className="relative flex min-h-0 flex-1 flex-col"
      onDragOver={(e) => {
        // 只接文件；选中文字拖过来不该触发上传 UI。
        if (!e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        // 拖过内部子元素也会触发 dragleave，relatedTarget 还在容器里就不算离开。
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        void uploadFiles(e.dataTransfer.files);
      }}
    >
      {dragging && (
        <div className="bg-background/80 pointer-events-none absolute inset-0 z-10 flex items-center justify-center rounded-md border-2 border-dashed border-primary">
          <span className="text-sm font-medium">{i18nT("松手即作为附件加入这条消息")}</span>
        </div>
      )}
      <div ref={scrollRef} onScroll={onScroll} className="min-h-0 flex-1 overflow-auto px-4 py-3">
        {loading && messages.length === 0 ? (
          <div className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
            <Loader2Icon className="size-4 animate-spin" /> {i18nT("读取对话…")}
          </div>
        ) : messages.length === 0 ? (
          <div className="flex flex-col gap-3 py-6 text-sm">
            <p className="text-muted-foreground">
              {i18nT("针对「")}
              {artifactName || "这个产物"}
              {i18nT("」提问，智能体会自己挑 REA 工具去查。")}
            </p>
            {/* 一键任务：把"该问什么"变成可点的按钮。逆向最劝退的一步就是面对空输入框，
                所以这里给的问法按产物格式走——Mach-O 和 PE 该问的东西不一样。 */}
            {suggestions?.length ? (
              <div className="flex flex-col gap-1.5">
                <p className="text-muted-foreground text-xs">{i18nT("点一下直接开始，或者自己在下面输入：")}</p>
                {suggestions.map((s) => (
                  <button
                    key={s.label}
                    type="button"
                    onClick={() => void send(s.prompt)}
                    className="hover:border-primary hover:bg-accent flex items-center gap-2 rounded-md border px-3 py-2 text-left text-xs transition-colors"
                  >
                    <SparklesIcon className="text-muted-foreground size-3.5 shrink-0" />
                    <span className="min-w-0 flex-1">{s.label}</span>
                    <ArrowUpIcon className="text-muted-foreground size-3.5 shrink-0 rotate-45" />
                  </button>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">
                {i18nT("例如：它是什么格式？入口点在哪？导入了哪些可疑符号？")}
              </p>
            )}
          </div>
        ) : (
          <>
            {/* 长会话只载最近几页；更早的历史按需加载，别把整个对话糊在页面里。 */}
            {hasMore && (
              <div className="pb-2 text-center">
                <Button variant="ghost" size="sm" disabled={loadingOlder} onClick={() => void loadOlder()}>
                  {loadingOlder ? "加载中…" : "加载更早的对话"}
                </Button>
              </div>
            )}
            <Transcript
              activity={messages}
              live={running}
              chat
              fetchDetail={(seq) =>
                conversationId == null ? Promise.resolve("") : api.conversationMsgDetail(conversationId, seq)
              }
            />
          </>
        )}
      </div>

      <div className="border-t p-3">
        {attachments.length > 0 && (
          <div className="mb-2 flex flex-wrap gap-1.5">
            {attachments.map((a) => (
              <span
                key={a.abs ?? a.path}
                className="bg-muted flex max-w-56 items-center gap-1 rounded px-2 py-0.5 text-xs"
                title={a.abs ?? a.path}
              >
                <PaperclipIcon className="size-3 shrink-0" />
                <span className="truncate">{a.name}</span>
                <button
                  type="button"
                  aria-label={`移除附件 ${a.name}`}
                  className="hover:text-foreground text-muted-foreground"
                  onClick={() => setAttachments((prev) => prev.filter((x) => x !== a))}
                >
                  <XIcon className="size-3" />
                </button>
              </span>
            ))}
          </div>
        )}
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => void uploadFiles(e.target.files)}
        />
        <div className="flex items-end gap-2">
          <Button
            size="icon"
            variant="ghost"
            disabled={uploading}
            onClick={() => fileInputRef.current?.click()}
            title={i18nT("添加文件（也可以直接拖进对话区）")}
            aria-label={i18nT("添加文件")}
          >
            {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon />}
          </Button>
          <Textarea
            className="max-h-40 min-h-10 min-w-0 flex-1 resize-none"
            rows={1}
            placeholder={i18nT("描述你想知道什么…（文件可直接拖进来）")}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (!shouldSubmitOnKey(e, sendMode)) return;
              e.preventDefault();
              void send();
            }}
          />
          {running ? (
            <Button size="icon" variant="destructive" onClick={stop} title={i18nT("停止本次运行")}>
              <Square className="size-3.5 fill-current" />
            </Button>
          ) : (
            <Button
              size="icon"
              onClick={() => void send()}
              disabled={(!input.trim() && attachments.length === 0) || uploading}
              title={i18nT("发送")}
              aria-label={i18nT("发送消息")}
            >
              <ArrowUpIcon />
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
