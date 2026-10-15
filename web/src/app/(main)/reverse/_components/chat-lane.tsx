"use client";

import * as React from "react";
import { toast } from "sonner";
import { ArrowUpIcon, Loader2Icon, Square } from "lucide-react";

import { Transcript } from "@/components/transcript";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { mergeActivities } from "@/lib/activity-merge";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import type { Activity } from "@/lib/types";

// 对话式逆向的主输入面：智能体自己决定调哪些 REA 工具，面板跟着它的调用走。
//
// 轮询而不是 SSE，与聊天页一致（会话路径本来就是 ?since=cursor 拉取，没有 per-conversation
// 的 SSE 广播）。间隔同为 1 秒。
const POLL_MS = 1000;
const HISTORY_PAGE = 200;

export function ChatLane({
  conversationId,
  artifactId,
  artifactName,
  onConversationReady,
  onProgress,
}: {
  conversationId: number | null;
  // 产物 id 用来在首次发言时建会话。会话懒创建：光是点着看看不该在库里留下空会话。
  artifactId: number | null;
  artifactName?: string;
  onConversationReady: (id: number) => void;
  // 每次拉到新步骤就回调一次，让右侧面板跟着刷新。
  onProgress: () => void;
}) {
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const cursorRef = React.useRef(0);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const sendMode = useChatSendMode();
  // 首次发言要「先建会话、再发消息」，两件事之间用户可能又点了产物，所以用 ref
  // 记住这次发送属于哪个会话。
  const convRef = React.useRef<number | null>(conversationId);
  convRef.current = conversationId;

  // 换会话就重载：历史 + 游标都归零，否则会把上一条会话的步骤混进来。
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
    api
      .conversationHistory(conversationId, 0, HISTORY_PAGE)
      .then((r) => {
        if (cancelled) return;
        setMessages(r.items);
        cursorRef.current = r.cursor;
        setRunning(r.running);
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conversationId]);

  // 运行中才轮询；停下来就不再发请求。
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

  // 新内容到了就贴底。
  React.useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages.length]);

  async function send() {
    const msg = input.trim();
    if (!msg) return;
    setInput("");
    try {
      let id = convRef.current;
      if (id == null) {
        if (artifactId == null) {
          toast.error("请先选择一个产物");
          setInput(msg);
          return;
        }
        // 懒创建：绑定产物、用 reverse 智能体（它的 REA 工具由技能门控解锁）。
        const conv = await api.createConversation("reverse", msg.slice(0, 40), null, artifactId);
        id = conv.id;
        onConversationReady(id);
      }
      await api.sendConversationMessage(id, msg);
      setRunning(true); // 立刻开始轮询
    } catch (e) {
      setInput(msg); // 发失败就还给用户，别把字吞了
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
        在左边选一个产物，就可以用自然语言让它开始逆向。
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto px-4 py-3">
        {loading && messages.length === 0 ? (
          <div className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
            <Loader2Icon className="size-4 animate-spin" /> 读取对话…
          </div>
        ) : messages.length === 0 ? (
          <div className="text-muted-foreground flex flex-col gap-2 py-6 text-sm">
            <p>针对「{artifactName || "这个产物"}」提问，智能体会自己挑 REA 工具去查。</p>
            <p className="text-xs">例如：</p>
            <ul className="list-inside list-disc text-xs">
              <li>它是什么格式？入口点在哪？</li>
              <li>导入导出了哪些符号？有没有可疑的字符串？</li>
              <li>实际跑一下，在 open 入口下断点，看参数寄存器和调用栈。</li>
            </ul>
          </div>
        ) : (
          <Transcript
            activity={messages}
            live={running}
            chat
            fetchDetail={(seq) =>
              conversationId == null ? Promise.resolve("") : api.conversationMsgDetail(conversationId, seq)
            }
          />
        )}
      </div>

      <div className="border-t p-3">
        <div className="flex items-end gap-2">
          <Textarea
            className="max-h-40 min-h-10 min-w-0 flex-1 resize-none"
            rows={1}
            placeholder="描述你想知道什么…"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (!shouldSubmitOnKey(e, sendMode)) return;
              e.preventDefault();
              void send();
            }}
          />
          {running ? (
            <Button size="icon" variant="destructive" onClick={stop} title="停止本次运行">
              <Square className="size-3.5 fill-current" />
            </Button>
          ) : (
            <Button size="icon" onClick={send} disabled={!input.trim()} title="发送" aria-label="发送消息">
              <ArrowUpIcon />
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
