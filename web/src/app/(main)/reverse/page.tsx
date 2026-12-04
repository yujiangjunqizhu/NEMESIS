"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  AlertTriangleIcon,
  ArrowUpRightIcon,
  BugIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CircleSlashIcon,
  FileWarningIcon,
  FolderOpenIcon,
  GitCompareIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { useIsLg } from "@/hooks/use-lg";
import { api } from "@/lib/api";
import { t as i18nT } from "@/lib/i18n";
import type {
  Artifact,
  ArtifactCompare,
  ArtifactDetail,
  ArtifactProbe,
  Conversation,
  ReverseCapabilities,
} from "@/lib/types";

import { ChatLane } from "./_components/chat-lane";
import { DirBrowserDialog, fmtSize } from "./_components/dir-browser";
import { LivePanel } from "./_components/live-panel";
import { payloadOfPrefix } from "./_components/macho-panel";
import { ThreeColumns } from "./_components/three-columns";

// 三态刻意分开呈现：unavailable 是"REA 明确说这个能力现在不适用/引擎没装"，
// 那是一句有用的答复；error 才是"真的跑挂了"。混成一个红色叉会把前者也误导。
function ProbeStatus({ status }: { status: ArtifactProbe["status"] }) {
  if (status === "ok") {
    return (
      <span className="flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
        <CheckCircle2Icon className="size-3.5" /> {i18nT("可用")}
      </span>
    );
  }
  if (status === "unavailable") {
    return (
      <span className="text-muted-foreground flex items-center gap-1 text-xs">
        <CircleSlashIcon className="size-3.5" /> {i18nT("不适用")}
      </span>
    );
  }
  return (
    <span className="text-destructive flex items-center gap-1 text-xs">
      <FileWarningIcon className="size-3.5" /> {i18nT("失败")}
    </span>
  );
}

// 概览 tab 里每张卡片的取值来自已有的探测 payload，不再额外跑 REA。
function KV({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex gap-3 py-1 text-sm">
      {/* 标签列从 w-32 收到 w-20：左栏只有 17rem，w-32(128px) 把取值挤到不足 100px，
          SHA 这类长值截断后只剩几个字符。最长的标签「容器格式」也只要 80px。 */}
      <span className="text-muted-foreground w-20 shrink-0">{k}</span>
      <span className="min-w-0 break-all">{v}</span>
    </div>
  );
}

function Overview({ detail }: { detail: ArtifactDetail }) {
  const sig = payloadOfPrefix(detail, "inspect-signature");
  const go = payloadOfPrefix(detail, "inspect-go-binary");
  const rust = payloadOfPrefix(detail, "inspect-rust-binary");
  const layout = payloadOfPrefix(detail, "inspect-binary-layout");

  const binary = (go ?? rust ?? layout) as Record<string, unknown> | null;
  // PE 的专门探测（inspect-pe-resources / inspect-managed-artifact / list-architectures）
  // 对大文件有 64MB 硬上限，超了直接 unavailable；而上面这几个前缀又都是 Mach-O / Go /**
  // Rust 专用。结果就是一个 285MB 的 PE 在概览里只剩"身份"——连它其实是 32 位都看不出来。
  // objdump 那组不受这个限制，file_headers 里的格式/架构/入口点先垫上。
  const fileHeaders = (payloadOfPrefix(detail, "inspect-with-objdump file_headers")?.stdout ?? "") as string;
  const fhFormat = /file format (\S+)/.exec(fileHeaders)?.[1];
  const fhArch = /architecture: (\S+)/.exec(fileHeaders)?.[1];
  const fhEntry = /start address: (0x[0-9a-fA-F]+)/.exec(fileHeaders)?.[1];
  const buildInfo = (go?.build_info ?? null) as Record<string, unknown> | null;
  const main = (buildInfo?.module ?? null) as Record<string, unknown> | null;
  const mainMod = (main?.main ?? null) as Record<string, unknown> | null;

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{i18nT("身份")}</CardTitle>
        </CardHeader>
        <CardContent>
          {/* 名称/格式/大小不在这里重复：产物列表每行已经显示，中栏对话标题也带着。
              这里只留"核对样本时才会看"的东西。 */}
          <KV
            k="SHA-256"
            v={
              <span className="flex min-w-0 items-center gap-1.5">
                {/* 整串 64 位十六进制在窄栏里会折成四五行，把卡片撑得比别的都高。
                    截断显示，完整值留在 title 与复制按钮里。 */}
                <code className="truncate font-mono text-xs" title={detail.sha256}>
                  {detail.sha256 ? `${detail.sha256.slice(0, 16)}…` : "—"}
                </code>
                <CopyButton
                  text={detail.sha256}
                  label={null}
                  size="icon"
                  variant="ghost"
                  className="size-6 shrink-0"
                  successMessage={i18nT("已复制 SHA-256")}
                />
              </span>
            }
          />
          <KV k={i18nT("路径")} v={<code className="font-mono text-xs">{detail.path}</code>} />
          {detail.note && <KV k={i18nT("备注")} v={detail.note} />}
        </CardContent>
      </Card>

      {binary && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("二进制")}</CardTitle>
          </CardHeader>
          <CardContent>
            {typeof binary.bits !== "undefined" && <KV k={i18nT("位数")} v={`${binary.bits} 位`} />}
            {typeof binary.byte_order === "string" && <KV k={i18nT("字节序")} v={binary.byte_order} />}
            {typeof binary.format === "string" && <KV k={i18nT("容器格式")} v={String(binary.format)} />}
          </CardContent>
        </Card>
      )}

      {/* 没有分析引擎视角的结构信息时，退回到 objdump 的头信息——
          至少把"它是什么、哪个架构、入口在哪"讲清楚。 */}
      {!binary && (fhFormat || fhArch || fhEntry) && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("二进制")}</CardTitle>
          </CardHeader>
          <CardContent>
            {fhFormat && <KV k={i18nT("容器格式")} v={<code className="font-mono text-xs">{fhFormat}</code>} />}
            {fhArch && <KV k={i18nT("架构")} v={<code className="font-mono text-xs">{fhArch}</code>} />}
            {fhEntry && <KV k={i18nT("入口点")} v={<code className="font-mono text-xs">{fhEntry}</code>} />}
            <KV
              k={i18nT("来源")}
              v={<span className="text-muted-foreground text-xs">{i18nT("objdump（分析引擎未参与）")}</span>}
            />
          </CardContent>
        </Card>
      )}

      {sig && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("代码签名")}</CardTitle>
          </CardHeader>
          <CardContent>
            <KV
              k={i18nT("已签名")}
              v={
                sig.signed ? (
                  <span className="text-emerald-600 dark:text-emerald-400">{i18nT("是")}</span>
                ) : (
                  <span className="text-muted-foreground">{i18nT("否")}</span>
                )
              }
            />
            {typeof sig.format === "string" && <KV k={i18nT("格式")} v={String(sig.format)} />}
            {typeof sig.identifier === "string" && <KV k={i18nT("标识")} v={String(sig.identifier)} />}
            {Array.isArray(sig.cdhashes) && sig.cdhashes.length > 0 && (
              <KV k="CDHash" v={<code className="font-mono text-xs">{sig.cdhashes.join(", ")}</code>} />
            )}
          </CardContent>
        </Card>
      )}

      {mainMod && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{i18nT("Go 构建信息")}</CardTitle>
          </CardHeader>
          <CardContent>
            {typeof mainMod.path === "string" && (
              <KV k={i18nT("主模块")} v={<code className="font-mono text-xs">{String(mainMod.path)}</code>} />
            )}
            {typeof mainMod.version === "string" && mainMod.version !== "" && (
              <KV k={i18nT("版本")} v={<code className="font-mono text-xs">{String(mainMod.version)}</code>} />
            )}
            {typeof main?.path === "string" && (
              <KV k={i18nT("构建目标")} v={<code className="font-mono text-xs">{String(main.path)}</code>} />
            )}
          </CardContent>
        </Card>
      )}

      {/* 探测明细原先是一张常开的卡片，列着 10 条内部操作名（inspect-macho、
          list-architectures…）——对刚上手的人就是一堆看不懂的词。它不是给人读的结论，
          是"某个功能为什么用不了"的排查入口，所以折起来，标题也改成人话。 */}
      <details>
        <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
          {i18nT("平台对这个文件跑了哪些检查（")}
          {detail.probes.length}）
        </summary>
        <div className="pt-2">
          <Card>
            <CardContent className="flex flex-col divide-y pt-4">
              <p className="text-muted-foreground pb-3 text-xs">
                {i18nT(
                  "登记时平台会自动跑一遍指纹与结构分析。某一步显示「不可用」时，这里就是原因所在 （例如它解析不了某种格式，于是回退到看文件头魔数）。",
                )}
              </p>
              {detail.probes.map((p) => (
                <div key={p.id} className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="font-mono text-sm">{p.operation}</code>
                    <ProbeStatus status={p.status} />
                    {p.provider && <span className="text-muted-foreground ml-auto truncate text-xs">{p.provider}</span>}
                  </div>
                  {p.message && <p className="text-muted-foreground text-xs">{p.message}</p>}
                  {p.remediation && (
                    <p className="text-muted-foreground text-xs">
                      {i18nT("建议：")}
                      {p.remediation}
                    </p>
                  )}
                  {p.payload != null && (
                    <details className="group">
                      <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs">
                        {i18nT("展开原始结果")}
                      </summary>
                      <pre className="bg-muted mt-1.5 max-h-80 overflow-auto rounded-md p-3 text-xs">
                        {JSON.stringify(p.payload, null, 2)}
                      </pre>
                    </details>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      </details>
    </div>
  );
}

// 一键任务：按产物格式给现成问法。
//
// 逆向最劝退的一步不是工具难用，是面对空输入框想不出该问什么。而 Mach-O / PE /
// 包容器该从哪下手本来就不一样，所以这里按格式给，而不是给一组通用废话。
// 提示词写给智能体看，所以可以说"用什么方法"，不必像给小白那样绕。
function suggestionsFor(a: ArtifactDetail | null): { label: string; prompt: string }[] {
  if (!a) return [];
  const f = (a.format ?? "").toLowerCase();
  const first = {
    label: i18nT("它是什么，从哪开始看"),
    prompt: `先用几句话讲清「${a.name}」是什么、它的角色是什么。然后给出你认为最值得先看的三个点，每个都附证据（地址、文件偏移或具体文件名），不要泛泛而谈。`,
  };
  const dangerous = {
    label: i18nT("危险 API 调用点索引"),
    prompt:
      "列出这个产物的敏感 API 调用点：进程创建、动态库加载、内存属性修改、反调试/反分析、网络外联、凭据与加密。按调用点数从多到少排，每个 API 给出全部调用点地址，并指出最值得先审的那个函数。",
  };

  if (f.startsWith("mach-o")) {
    return [
      first,
      dangerous,
      {
        label: i18nT("反调试 / 完整性自校验"),
        prompt:
          "查这个样本有没有反调试与完整性自校验（ptrace/PT_DENY_ATTACH、csops、代码签名校验、自哈希比对），指出具体位置和它们保护的是什么，以及是否可绕过。",
      },
      {
        label: i18nT("断网跑一次，看它启动时读了什么"),
        prompt:
          "在 macOS sandbox-exec 自带策略下断网启动这个样本，用 LLDB 在 open 和入口函数下断点，记录参数寄存器与调用栈，报告它启动阶段读了哪些文件、加载了哪些镜像。只在本机跑，不要让它联网。",
      },
    ];
  }
  if (f.startsWith("elf")) {
    return [
      first,
      dangerous,
      {
        label: i18nT("JNI 入口与可达性"),
        prompt:
          "列出这个 ELF/.so 的 JNI 入口（Java_* 导出或 RegisterNatives），说明每个入口接收什么参数、被哪些 Java 方法调用；然后按可达性排序，指出最值得先审的 native 函数并给证据。",
      },
      {
        label: i18nT("离线跑一个校验函数"),
        prompt:
          "挑一个自包含、不需要 JNIEnv 的函数（例如校验、解密或哈希），在逆向工作台的模拟执行里用代表性输入跑一次，报告返回值、寄存器与导入调用；说明哪些结论是模拟得到的、哪些仍需真机验证。",
      },
    ];
  }
  if (f.includes("apk") || f.includes("android")) {
    return [
      first,
      {
        label: i18nT("攻击面：导出组件与 WebView"),
        prompt:
          "从 Manifest 枚举导出组件（activity/service/receiver/provider）、intent filter 与深链，指出哪些能由外部触发；再检查 WebView 的 JS 桥、文件访问与 SSL 处理，各给证据。",
      },
      {
        label: i18nT("native 库与 JNI 入口"),
        prompt:
          "找出 APK 里的 native 库与 loadLibrary 调用点，列出 JNI 入口并映射回 Java/Kotlin 调用方；指出哪些 native 函数处理外部输入或敏感数据，给文件偏移/地址。",
      },
      dangerous,
    ];
  }
  if (f === "pe") {
    return [
      first,
      dangerous,
      {
        label: i18nT("编译器 / 加壳 / 资源"),
        prompt: "识别这个 PE 的编译器与链接器版本、有没有加壳或混淆、资源段里有什么，各给证据。",
      },
      {
        label: i18nT("导入表里最可疑的符号"),
        prompt:
          "从导入表里挑出真正值得注意的符号（进程注入、凭据窃取、反调试、动态解析），给出它们的调用点地址，并说明为什么可疑。",
      },
    ];
  }
  return [
    first,
    {
      label: i18nT("解包并列出结构"),
      prompt: `把「${a.name}」解包，列出顶层目录结构与文件类型分布，指出哪些文件最值得深挖，并说明理由。`,
    },
    {
      label: i18nT("扫字符串找线索"),
      prompt: "扫描里面的字符串，找出 URL、文件路径、密钥或令牌、协议关键字，按可疑程度排序并给出来源偏移。",
    },
  ];
}

export default function ReversePage() {
  const router = useRouter();
  const [artifacts, setArtifacts] = React.useState<Artifact[]>([]);
  const [caps, setCaps] = React.useState<ReverseCapabilities | null>(null);
  const [detail, setDetail] = React.useState<ArtifactDetail | null>(null);
  const [browserOpen, setBrowserOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [reprobeing, setReprobeing] = React.useState(false);
  React.useEffect(() => {
    api
      .reverseCapabilities()
      .then(setCaps)
      .catch(() => {
        /* ignore */
      });
  }, []);

  // 当前产物的相关发现数：给顶栏一个「按产物看漏洞」的入口。
  const [findingCount, setFindingCount] = React.useState<number | null>(null);
  const [promoteBusy, setPromoteBusy] = React.useState(false);

  // 对话式逆向：一个产物可以有多条会话（不同智能体各一条），用 tab 切换。
  const [conversations, setConversations] = React.useState<Conversation[]>([]);
  const [activeConvId, setActiveConvId] = React.useState<number | null>(null);
  // 面板靠它得知「对话有新步骤了」，每次自增就重新取数。
  const [tick, setTick] = React.useState(0);
  // 右栏默认收起：没有会话时它只有一句占位，却按分栏宽度吃掉四成宽度，把中间的对话
  // 挤成一条。第一次真的进入会话（新建或点开历史）时自动展开一次；之后用户自己收起
  // 就尊重他的选择，不再反复弹开。
  const [panelOpen, setPanelOpen] = React.useState(false);
  const autoOpenedPanel = React.useRef(false);
  // 用户有没有亲自操作过面板（点过「展开/收起」或拖过分隔条）。操作过之后完全尊重他。
  const userTouchedPanel = React.useRef(false);
  React.useEffect(() => {
    if (activeConvId != null && !autoOpenedPanel.current) {
      autoOpenedPanel.current = true;
      setPanelOpen(true);
    }
  }, [activeConvId]);
  // 上面那次自动展开会一直留着：从有会话的产物切到没有会话的产物后，右栏里只剩一句
  // 「在中间提问后…」，却仍占着四分之一宽度。没有会话、用户也没亲自操作过面板时把它收回去；
  // 他自己展开过（比如想先看「结构」页签）就保持不动。
  React.useEffect(() => {
    if (activeConvId != null || userTouchedPanel.current || !autoOpenedPanel.current) return;
    autoOpenedPanel.current = false;
    setPanelOpen(false);
  }, [activeConvId]);
  // 窄屏没有横向三栏的余地，退回上下堆叠；分栏的拖动也就无从谈起。
  const isLg = useIsLg();

  // 当前产物绑定的会话（按创建顺序），中栏用 tab 展示。
  const boundConvs = React.useMemo(
    () => conversations.filter((c) => c.artifact_id === detail?.id).sort((a, b) => a.id - b.id),
    [conversations, detail?.id],
  );

  React.useEffect(() => {
    if (!detail?.id) {
      setFindingCount(null);
      return;
    }
    let cancelled = false;
    api
      .reverseArtifactFindings(detail.id, { limit: 1 })
      .then((r) => {
        if (!cancelled) setFindingCount(r.total);
      })
      .catch(() => {
        if (!cancelled) setFindingCount(null);
      });
    return () => {
      cancelled = true;
    };
  }, [detail?.id]);

  // 新建一条会话：选智能体。会话懒创建——这里只切到"待创建"态，首次发言才落库。
  const [pendingAgent, setPendingAgent] = React.useState<string | null>(null);
  const [agentPickerOpen, setAgentPickerOpen] = React.useState(false);
  const [chatAgents, setChatAgents] = React.useState<{ key: string; name: string }[]>([]);
  React.useEffect(() => {
    api
      .agents()
      .then((list) =>
        setChatAgents(list.filter((a) => a.role === "assistant").map((a) => ({ key: a.key, name: a.name }))),
      )
      .catch(() => {
        /* ignore */
      });
  }, []);

  // 智能体列表还没加载出来、或该 key 不在列表里时，宁可不显示名字，也不要把 "reverse"
  // 这种内部 key 摆给用户看（既有注释也说过：小白看不懂 reverse #6 是什么）。
  const pendingAgentName = pendingAgent ? chatAgents.find((a) => a.key === pendingAgent)?.name : undefined;

  // 版本对比
  const [cmpLeft, setCmpLeft] = React.useState("");
  const [cmpRight, setCmpRight] = React.useState("");
  const [cmp, setCmp] = React.useState<ArtifactCompare | null>(null);
  const [cmpBusy, setCmpBusy] = React.useState(false);

  const select = React.useCallback(
    async (id: number) => {
      setCmp(null);
      try {
        const d = await api.reverseArtifact(id);
        setDetail(d);
        // 切到这个产物最后用过的那条会话；没有就留空（首次发言时再建）。
        // 一个产物可以有多条会话（不同智能体各一条），tab 条会全列出来。
        const mine = conversations.filter((c) => c.artifact_id === id).sort((a, b) => b.id - a.id);
        setActiveConvId(mine[0] ? mine[0].id : null);
        setPendingAgent(null);
      } catch (e) {
        toast.error("读取产物失败：" + (e as Error).message);
      }
    },
    [conversations],
  );

  // 样本文件已不在磁盘上的产物 id。列表里要把它们标出来：这些行看上去和别的一样，
  // 但内存、调试、重新探测对它们都不会成功。
  const [missing, setMissing] = React.useState<Set<number>>(new Set());

  const loadList = React.useCallback(async () => {
    try {
      const r = await api.reverseArtifactsWithMissing();
      setArtifacts(r.artifacts);
      setMissing(r.missing);
      return r.artifacts;
    } catch {
      return [] as Artifact[];
    }
  }, []);

  // 进页面就选中第一个产物，别让中间和右边空着。
  // biome-ignore lint/correctness/useExhaustiveDependencies: select 依赖 conversations，放进依赖会反复触发；这里只求开屏选一次
  React.useEffect(() => {
    void (async () => {
      const list = await loadList();
      try {
        setConversations(await api.conversations());
      } catch {
        /* 还没有任何会话 */
      }
      // 深链：/reverse?artifact=<id>（发现详情里的「涉及产物」跳转）。
      // 找不到就退回第一个产物，别让链接失效时页面空着。
      const wanted = Number(new URLSearchParams(window.location.search).get("artifact"));
      const target = list.find((a) => a.id === wanted) ?? list[0];
      if (target) void select(target.id);
    })();
  }, [loadList]);

  // 版本对比的两个下拉。以前每次都要先点两次选产物；现在默认「左=当前产物、右=另一个
  // 最新的产物」，用户自己选过就不再覆盖。「同一软件两个版本之间哪变了」正是这里最常用
  // 的入口，预填能省掉两次交互。
  React.useEffect(() => {
    if (!detail) return;
    setCmpLeft((prev) => prev || String(detail.id));
    setCmpRight((prev) => {
      if (prev) return prev;
      const other = artifacts.find((a) => a.id !== detail.id);
      return other ? String(other.id) : "";
    });
  }, [detail, artifacts]);

  // 把当前逆向对话升级为任务：会话保留为分析记录，任务侧获得 planner/worker、
  // 探索图与 reporter 报告链；产物随任务一起挂过去。
  async function promoteToTask() {
    if (!activeConvId || promoteBusy) return;
    setPromoteBusy(true);
    try {
      const task = await api.promoteConversation(activeConvId);
      toast.success(i18nT("已创建任务，正在跳转…"));
      router.push(`/function/tasks/detail?id=${task.id}`);
    } catch (e) {
      toast.error("转为任务失败：" + (e as Error).message);
    } finally {
      setPromoteBusy(false);
    }
  }

  // 首次发言后会话才存在，补进列表并选中它。
  function onConversationReady(id: number) {
    setActiveConvId(id);
    setPendingAgent(null); // 新会话已落库，不再是"待创建"态
    void api
      .conversations()
      .then(setConversations)
      .catch(() => {
        /* ignore */
      });
  }

  async function register(path: string, name: string, note: string) {
    setBusy(true);
    try {
      const d = await api.reverseRegister({ path, note: note || undefined });
      setDetail(d);
      setActiveConvId(null); // 新产物还没有会话，首次发言时再建
      toast.success(`已登记并分析：${d.name || name}`);
      setBrowserOpen(false);
      void loadList();
    } catch (e) {
      toast.error("登记失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function reprobe() {
    if (!detail) return;
    setReprobeing(true);
    try {
      setDetail(await api.reverseReprobe(detail.id));
      toast.success(i18nT("已重新探测"));
      void loadList();
    } catch (e) {
      toast.error("重新探测失败：" + (e as Error).message);
    } finally {
      setReprobeing(false);
    }
  }

  async function runCompare() {
    const l = Number(cmpLeft);
    const r = Number(cmpRight);
    if (!l || !r) {
      toast.error(i18nT("请选择左右两个产物"));
      return;
    }
    if (l === r) {
      toast.error(i18nT("两个产物不能相同"));
      return;
    }
    setCmpBusy(true);
    setCmp(null);
    try {
      setCmp(await api.reverseCompare(l, r));
      setDetail(null);
    } catch (e) {
      toast.error("对比失败：" + (e as Error).message);
    } finally {
      setCmpBusy(false);
    }
  }

  async function remove(a: Artifact) {
    try {
      await api.reverseDelete(a.id);
      toast.success(`已移除：${a.name}`);
      const list = await loadList();
      if (detail?.id === a.id) {
        if (list[0]) void select(list[0].id);
        else setDetail(null);
      }
    } catch (e) {
      toast.error("移除失败：" + (e as Error).message);
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* shrink-0：外层已经是固定高度，标题行不该被三栏挤压缩短。 */}
      <div className="flex shrink-0 flex-wrap items-start gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold">{i18nT("逆向分析")}</h1>
          {/* 三步引导。选中产物后就收成一句话——一直挂着的说明会变成噪音，
              而这个页面原来的问题正是"不知道从哪下手"。 */}
          {detail ? (
            <p className="text-muted-foreground mt-1 text-sm">
              {i18nT("正在看「")}
              {detail.name}
              {i18nT("」。对话区有一键任务，右侧面板跟着智能体的调用实时更新。")}
            </p>
          ) : (
            <div className="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm">
              {artifacts.length === 0 ? (
                <>
                  <span className="text-foreground font-medium">{i18nT("① 先登记一个产物")}</span>
                  <span className="opacity-50">→</span>
                  <span>{i18nT("② 提问")}</span>
                  <span className="opacity-50">→</span>
                  <span>{i18nT("③ 右侧看结果")}</span>
                  <span className="text-xs opacity-80">{i18nT("（点右上角「登记产物」选一个文件）")}</span>
                </>
              ) : (
                <>
                  <span className="text-foreground font-medium">{i18nT("① 在左栏点一个产物")}</span>
                  <span className="opacity-50">→</span>
                  <span>{i18nT("② 用「一键任务」或自己提问")}</span>
                  <span className="opacity-50">→</span>
                  <span>{i18nT("③ 右侧面板看它查到了什么")}</span>
                </>
              )}
            </div>
          )}
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <Button
            variant="outline"
            onClick={() => {
              userTouchedPanel.current = true;
              setPanelOpen((o) => !o);
            }}
            title={i18nT("实时面板")}
          >
            {panelOpen ? <ChevronRightIcon /> : <ChevronLeftIcon />}
            {panelOpen ? "收起面板" : "展开面板"}
          </Button>
          {activeConvId != null && (
            <Button
              variant="outline"
              onClick={() => void promoteToTask()}
              disabled={promoteBusy}
              title={i18nT("会话保留，另建一个挂同一产物的任务（planner/worker + 自动报告）")}
            >
              <ArrowUpRightIcon /> {promoteBusy ? "创建中…" : "转为任务"}
            </Button>
          )}
          {detail && (
            <Button variant="outline" asChild title={i18nT("只看这个产物关联的发现")}>
              <Link href={`/function/findings?artifact=${detail.id}`}>
                <BugIcon /> {i18nT("相关发现")}
                {findingCount ? ` ${findingCount}` : ""}
              </Link>
            </Button>
          )}
          <Button variant="outline" asChild title={i18nT("查看全部发现")}>
            <Link href="/function/findings">
              <BugIcon /> {i18nT("全部发现")}
            </Link>
          </Button>
          <Button onClick={() => setBrowserOpen(true)} disabled={busy}>
            <FolderOpenIcon className={busy ? "animate-pulse" : ""} />
            {busy ? "分析中…" : "登记产物"}
          </Button>
        </div>
      </div>

      {/* 选中的产物文件已不在磁盘上：这是内存、调试、重新探测失败的真实原因，
          而以前界面上只有 REA 的一句英文提示。在页头说清楚，并给出能解决它的办法。 */}
      {detail && missing.has(detail.id) && (
        <div className="border-amber-500/40 bg-amber-500/5 text-foreground flex shrink-0 flex-wrap items-center gap-x-2 gap-y-1 rounded-md border px-3 py-2 text-sm">
          <AlertTriangleIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>
            {i18nT(
              "这个产物的样本文件已不在磁盘上，所以读不了内存、反汇编，也没法重新探测。之前的对话和发现仍然可以查看。",
            )}
          </span>
          <code className="text-muted-foreground min-w-0 max-w-full truncate font-mono text-xs" title={detail.path}>
            {detail.path}
          </code>
          <span className="text-muted-foreground">
            {i18nT("把文件放回这个位置，或点「登记产物」重新登记它现在的路径。")}
          </span>
        </div>
      )}

      <ThreeColumns
        isLg={isLg}
        rightOpen={panelOpen}
        // 拖分隔条也是用户对面板的操作，同样要记住，之后的自动收起不再插手。
        onRightOpenChange={(open) => {
          userTouchedPanel.current = true;
          setPanelOpen(open);
        }}
        left={
          <>
            {/* ── 左：产物列表 + 概览 + 版本对比 ── */}
            {/* 子项一律 shrink-0：flex 列里默认允许收缩，一次展开「概览」就会把上面的
                产物列表卡挤成一条、内容被裁掉。这里要的是"整栏滚动"，不是"压缩卡片"。 */}
            <div className="flex min-h-0 min-w-0 flex-col gap-3 overflow-auto">
              <Card className="shrink-0">
                <CardHeader>
                  <CardTitle className="text-base">
                    {i18nT("已登记的产物（")}
                    {artifacts.length}）
                  </CardTitle>
                </CardHeader>
                <CardContent className="grid gap-2">
                  {artifacts.length === 0 ? (
                    <p className="text-muted-foreground text-sm">
                      {i18nT(
                        "还没有产物。点右上角「登记产物」选一个文件（根目录可以在选择器里改）。 登记 = 把这个文件记进工作台并跑一遍指纹与结构分析，之后就能对它提问。",
                      )}
                    </p>
                  ) : (
                    artifacts.map((a) => (
                      <div
                        key={a.id}
                        role="button"
                        tabIndex={0}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            void select(a.id);
                          }
                        }}
                        className={`hover:bg-accent flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 ${
                          detail?.id === a.id ? "border-primary" : ""
                        }`}
                        onClick={() => void select(a.id)}
                      >
                        <div className="min-w-0 flex-1">
                          {/* 窄栏里长文件名必然要截断（Common.Build-2026… 这种），截断后
                          悬停给全名，否则用户没法确认自己点的是哪个。 */}
                          <div className="truncate text-sm font-medium" title={a.name}>
                            {a.name}
                          </div>
                          {/* 第二行只留"多大 / 什么格式"——哈希对选产物没有帮助，完整值在「概览」里，
                        放进窄栏只会把这一行撑爆、逼得格式徽章被裁掉。 */}
                          <div className="text-muted-foreground flex min-w-0 flex-wrap items-center gap-x-1.5 pt-0.5 text-xs">
                            <span className="shrink-0">{fmtSize(a.size_bytes)}</span>
                            {a.format && (
                              <Badge variant="outline" className="max-w-full truncate text-[10px]">
                                {a.architecture ? `${a.format}/${a.architecture}` : a.format}
                              </Badge>
                            )}
                            {/* 这一行看上去和别的没区别，但它的样本文件已经不在磁盘上：
                                内存、调试、重新探测都不会成功。标出来，别让人去撞报错。 */}
                            {missing.has(a.id) && (
                              <Badge
                                variant="outline"
                                className="shrink-0 border-amber-500/50 text-[10px] text-amber-700 dark:text-amber-400"
                                title={i18nT("登记时的路径现在找不到这个文件：") + a.path}
                              >
                                {i18nT("文件已丢失")}
                              </Badge>
                            )}
                          </div>
                        </div>
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="shrink-0"
                              aria-label={i18nT("移除")}
                              onClick={(e) => e.stopPropagation()}
                            >
                              <Trash2Icon className="text-destructive" />
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>
                                {i18nT("移除「")}
                                {a.name}」？
                              </AlertDialogTitle>
                              <AlertDialogDescription>
                                {i18nT(
                                  "它的分析结果会一并删除，无法恢复。样本文件本身不动；用它的会话会解除绑定但仍保留。",
                                )}
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>{i18nT("取消")}</AlertDialogCancel>
                              <AlertDialogAction onClick={() => void remove(a)}>{i18nT("移除")}</AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              {caps && (
                <Card className="shrink-0">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">{i18nT("本机能力")}</CardTitle>
                    <p className="text-muted-foreground text-[10px]">{caps.platform}</p>
                  </CardHeader>
                  <CardContent className="grid gap-1.5">
                    {caps.items.map((item) => (
                      <div key={item.key} className="flex items-start gap-2" title={item.detail || item.hint}>
                        {item.available ? (
                          <CheckCircle2Icon className="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <CircleSlashIcon className="text-muted-foreground mt-0.5 size-3.5 shrink-0" />
                        )}
                        <div className="min-w-0">
                          <p className="text-xs">{item.label}</p>
                          <p className="text-muted-foreground truncate text-[10px]">
                            {item.available ? item.detail || "可用" : item.hint || "不可用"}
                          </p>
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {detail && (
                // 默认收起：这段（身份/二进制/签名）内容很高，展开时左栏被撑满，中间的
                // 对话区被挤窄——而它其实只在核对样本时需要。摘要把格式与哈希前缀带出来，
                // 不展开也能确认"我在看的是哪一个"。
                <details className="shrink-0">
                  <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                    {i18nT("概览")}
                    <span className="ml-2 font-mono text-xs opacity-70">
                      {detail.format ?? "?"}
                      {detail.sha256 ? ` · ${detail.sha256.slice(0, 12)}…` : ""}
                    </span>
                  </summary>
                  <div className="pt-2">
                    <Overview detail={detail} />
                  </div>
                </details>
              )}

              <details className="shrink-0">
                <summary className="hover:text-foreground text-muted-foreground cursor-pointer text-sm">
                  {i18nT("版本对比：同一软件两个版本之间哪变了")}
                </summary>
                <div className="grid gap-2 pt-2">
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    {i18nT("比对两个产物的分节表——「同一软件两个版本之间哪变了」是逆向挖洞最常见的入口。")}
                  </p>
                  <div className="grid gap-1.5">
                    <Label htmlFor="cmp-left">{i18nT("左（旧）")}</Label>
                    <select
                      id="cmp-left"
                      value={cmpLeft}
                      onChange={(e) => setCmpLeft(e.target.value)}
                      className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
                    >
                      <option value="">{i18nT("选择产物…")}</option>
                      {artifacts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="cmp-right">{i18nT("右（新）")}</Label>
                    <select
                      id="cmp-right"
                      value={cmpRight}
                      onChange={(e) => setCmpRight(e.target.value)}
                      className="border-input bg-background rounded-md border px-2 py-1.5 text-sm"
                    >
                      <option value="">{i18nT("选择产物…")}</option>
                      {artifacts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <Button onClick={runCompare} disabled={cmpBusy || artifacts.length < 2} size="sm">
                    <GitCompareIcon className={cmpBusy ? "animate-pulse" : ""} />
                    {cmpBusy ? "对比中…" : "对比"}
                  </Button>
                  {artifacts.length < 2 && (
                    <p className="text-muted-foreground text-xs">{i18nT("至少需要两个已登记的产物。")}</p>
                  )}
                </div>
              </details>
            </div>
          </>
        }
        middle={
          <>
            {/* ── 中：对话（对比结果占用同一位置）── */}
            {/* flex-1 必须加：否则卡片按内容高度收缩，输入框停在中途，下面留一大片空白。 */}
            <Card className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden py-0">
              <CardHeader className="shrink-0 border-b py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="min-w-0 truncate text-sm">
                    {cmp ? "版本对比结果" : detail ? `与「${detail.name}」对话` : "对话式逆向"}
                  </CardTitle>
                  {detail && !cmp && (
                    <>
                      {detail.format && (
                        <Badge variant="outline" className="shrink-0 text-[10px]">
                          {detail.architecture ? `${detail.format} / ${detail.architecture}` : detail.format}
                        </Badge>
                      )}
                      <span className="text-muted-foreground shrink-0 text-xs">{fmtSize(detail.size_bytes)}</span>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="ml-auto shrink-0"
                        // 样本文件已丢失时重新探测不会成功（它会重新跑一遍登记时的分析），
                        // 与其让人点下去撞报错，不如在这里就说明原因。
                        disabled={reprobeing || missing.has(detail.id)}
                        title={
                          missing.has(detail.id)
                            ? i18nT("样本文件已不在磁盘上，无法重新探测。把文件放回原处后再试。")
                            : i18nT("重新跑一遍登记时的分析")
                        }
                        onClick={reprobe}
                      >
                        <RefreshCwIcon className={reprobeing ? "animate-spin" : ""} /> {i18nT("重新探测")}
                      </Button>
                    </>
                  )}
                  {cmp && (
                    <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setCmp(null)}>
                      {i18nT("返回对话")}
                    </Button>
                  )}
                </div>

                {/* 会话 tab：一个产物可以有多条会话（不同智能体各一条）。
                长会话只载最近几页，更早的在对话区里点「加载更早」。 */}
                {detail && !cmp && (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    {boundConvs.map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => {
                          setActiveConvId(c.id);
                          setPendingAgent(null);
                        }}
                        className={`flex max-w-[12rem] items-center gap-1 rounded-md border px-2 py-1 text-xs ${
                          activeConvId === c.id && !pendingAgent
                            ? "border-primary bg-primary/10 text-primary"
                            : "text-muted-foreground hover:bg-accent"
                        }`}
                        title={`${c.title || `会话 #${c.id}`}（${c.agent_key}）`}
                      >
                        {/* 显示会话标题而不是 "agent_key #id"：后者是给调试用的，小白看不懂
                        「reverse #6」是什么。智能体名放进 title，悬停才看到。 */}
                        <span className="truncate">{c.title || `会话 #${c.id}`}</span>
                        {c.running && (
                          <span
                            className="size-1.5 shrink-0 animate-pulse rounded-full bg-emerald-500"
                            title={i18nT("正在运行")}
                          />
                        )}
                      </button>
                    ))}
                    {pendingAgent && (
                      <button
                        type="button"
                        onClick={() => setActiveConvId(null)}
                        className="border-primary bg-primary/10 text-primary rounded-md border px-2 py-1 text-xs"
                      >
                        {i18nT("新会话")}
                        {pendingAgentName ? `（${pendingAgentName}）` : ""} {i18nT("· 未发送")}
                      </button>
                    )}
                    <div className="relative flex items-center gap-0.5">
                      {/* 以前「+ 新会话」会先弹一个智能体列表让人选，而默认值就是 reverse
                      ——逆向工作台里九成九都该用它。现在主按钮直接开一条默认会话，想换
                      智能体才点右边的小箭头。 */}
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => {
                          setPendingAgent("reverse");
                          setActiveConvId(null);
                          setAgentPickerOpen(false);
                        }}
                        title={i18nT("新建一条会话（默认「逆向漏洞挖掘」智能体）")}
                      >
                        {i18nT("+ 新会话")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 w-6 px-0"
                        onClick={() => setAgentPickerOpen((o) => !o)}
                        title={i18nT("用其他智能体新建会话")}
                        aria-label={i18nT("用其他智能体新建会话")}
                      >
                        <ChevronDownIcon className="size-3.5" />
                      </Button>
                      {agentPickerOpen && (
                        <div className="bg-popover absolute top-full left-0 z-20 mt-1 grid w-44 gap-0.5 rounded-md border p-1 shadow-md">
                          {chatAgents.map((a) => (
                            <button
                              key={a.key}
                              type="button"
                              className="hover:bg-accent rounded px-2 py-1 text-left text-xs"
                              onClick={() => {
                                setPendingAgent(a.key);
                                setActiveConvId(null);
                                setAgentPickerOpen(false);
                              }}
                            >
                              {a.name}
                              <span className="text-muted-foreground ml-1 font-mono text-[10px]">{a.key}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </CardHeader>

              {cmp ? (
                <CardContent className="min-h-0 flex-1 overflow-auto py-3">
                  <div className="flex flex-col gap-4">
                    <div className="grid gap-1.5 text-sm">
                      <div className="flex gap-2">
                        <span className="text-muted-foreground w-20 shrink-0">{i18nT("摘要")}</span>
                        <span>
                          {cmp.same_digest
                            ? "两份内容完全相同（同一摘要）"
                            : `大小 ${cmp.size_delta >= 0 ? "增加" : "减少"} ${fmtSize(Math.abs(cmp.size_delta))}`}
                        </span>
                      </div>
                      {[cmp.left, cmp.right].map((a, i) => (
                        <div key={a.id} className="flex gap-2">
                          <span className="text-muted-foreground w-20 shrink-0">
                            {i === 0 ? "左（旧）" : "右（新）"}
                          </span>
                          <span className="min-w-0">
                            {a.format ?? "未知格式"}
                            {a.architecture ? ` / ${a.architecture}` : ""} · {fmtSize(a.size_bytes)} ·{" "}
                            <code className="font-mono text-xs">{a.sha256.slice(0, 12)}…</code>
                          </span>
                        </div>
                      ))}
                      {cmp.format_mismatch && (
                        <p className="text-destructive text-xs">
                          {i18nT("两侧格式或架构不同——这不是「同一软件的两个版本」，下面的逐项差异仅供参考。")}
                        </p>
                      )}
                      {(cmp.left_error || cmp.right_error) && (
                        <p className="text-muted-foreground text-xs">
                          {i18nT("无法取得分节表：")}
                          {[cmp.left_error, cmp.right_error].filter(Boolean).join(" / ")}
                        </p>
                      )}
                    </div>

                    {cmp.sections && (
                      <>
                        <div>
                          <p className="mb-1 text-sm font-medium">
                            {i18nT("变化的节（")}
                            {cmp.sections.changed.length}
                            {i18nT("）· 未变")} {cmp.sections.unchanged_count}
                          </p>
                          {cmp.sections.changed.length === 0 ? (
                            <p className="text-muted-foreground text-sm">{i18nT("没有大小或地址变化的节。")}</p>
                          ) : (
                            <div className="flex flex-col divide-y rounded-md border px-3">
                              {cmp.sections.changed.map((c, i) => (
                                <div key={`${c.name}-${i}`} className="flex items-center gap-2 py-2 text-sm">
                                  <code className="font-mono">{c.name}</code>
                                  <span className="text-muted-foreground ml-auto text-xs">
                                    {fmtSize(c.left_size ?? 0)} → {fmtSize(c.right_size ?? 0)}
                                    {c.size_delta === 0 ? (
                                      <span> {i18nT("（大小未变，地址变化）")}</span>
                                    ) : (
                                      <span
                                        className={
                                          c.size_delta > 0
                                            ? "text-emerald-600 dark:text-emerald-400"
                                            : "text-destructive"
                                        }
                                      >
                                        {" "}
                                        ({c.size_delta > 0 ? "+" : "−"}
                                        {fmtSize(Math.abs(c.size_delta))})
                                      </span>
                                    )}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>

                        <div>
                          <p className="mb-1 text-sm font-medium">
                            {i18nT("新增（")}
                            {cmp.sections.added.length}
                            {i18nT("）· 移除（")}
                            {cmp.sections.removed.length}）
                          </p>
                          <div className="flex flex-col gap-1 rounded-md border px-3 py-2 text-sm">
                            {cmp.sections.added.map((c, i) => (
                              <div key={`a-${c.name}-${i}`} className="flex items-center gap-2">
                                <span className="w-8 shrink-0 text-xs text-emerald-600 dark:text-emerald-400">
                                  {i18nT("新增")}
                                </span>
                                <code className="font-mono">{c.name}</code>
                                <span className="text-muted-foreground ml-auto text-xs">
                                  {fmtSize(c.right_size ?? 0)}
                                </span>
                              </div>
                            ))}
                            {cmp.sections.removed.map((c, i) => (
                              <div key={`r-${c.name}-${i}`} className="flex items-center gap-2">
                                <span className="text-destructive w-8 shrink-0 text-xs">{i18nT("移除")}</span>
                                <code className="font-mono">{c.name}</code>
                                <span className="text-muted-foreground ml-auto text-xs">
                                  {fmtSize(c.left_size ?? 0)}
                                </span>
                              </div>
                            ))}
                            {cmp.sections.added.length === 0 && cmp.sections.removed.length === 0 && (
                              <p className="text-muted-foreground text-sm">{i18nT("没有新增或移除的节。")}</p>
                            )}
                          </div>
                        </div>
                      </>
                    )}

                    {cmp.functions && (
                      <div className="flex flex-col gap-2">
                        <div>
                          <p className="mb-1 text-sm font-medium">
                            {i18nT("变化的函数（")}
                            {cmp.functions.changed.length}
                            {i18nT("）· 未变")} {cmp.functions.unchanged_count}
                          </p>
                          {cmp.functions.changed.length === 0 ? (
                            <p className="text-muted-foreground text-sm">{i18nT("没有函数级变化。")}</p>
                          ) : (
                            <div className="flex flex-col divide-y rounded-md border px-3">
                              {cmp.functions.changed.map((c) => (
                                <div key={`fc-${c.name}`} className="flex items-center gap-2 py-2 text-sm">
                                  <code className="min-w-0 truncate font-mono">{c.name}</code>
                                  <span className="text-muted-foreground ml-auto shrink-0 text-xs">
                                    {c.left.instructions} → {c.right.instructions} {i18nT("条指令")}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                          {cmp.functions.truncated && (
                            <p className="text-muted-foreground mt-1 text-xs">
                              {i18nT("列表已截断，只显示前 300 个。")}
                            </p>
                          )}
                        </div>

                        <div>
                          <p className="mb-1 text-sm font-medium">
                            {i18nT("新增函数（")}
                            {cmp.functions.added.length}
                            {i18nT("）· 移除（")}
                            {cmp.functions.removed.length}）
                          </p>
                          <div className="flex flex-col gap-1 rounded-md border px-3 py-2 text-sm">
                            {cmp.functions.added.map((f) => (
                              <div key={`fa-${f.name}`} className="flex items-center gap-2">
                                <span className="w-8 shrink-0 text-xs text-emerald-600 dark:text-emerald-400">
                                  {i18nT("新增")}
                                </span>
                                <code className="min-w-0 truncate font-mono">{f.name}</code>
                                <span className="text-muted-foreground ml-auto shrink-0 text-xs">
                                  {f.instructions} {i18nT("条")}
                                </span>
                              </div>
                            ))}
                            {cmp.functions.removed.map((f) => (
                              <div key={`fr-${f.name}`} className="flex items-center gap-2">
                                <span className="text-destructive w-8 shrink-0 text-xs">{i18nT("移除")}</span>
                                <code className="min-w-0 truncate font-mono">{f.name}</code>
                                <span className="text-muted-foreground ml-auto shrink-0 text-xs">
                                  {f.instructions} {i18nT("条")}
                                </span>
                              </div>
                            ))}
                            {cmp.functions.added.length === 0 && cmp.functions.removed.length === 0 && (
                              <p className="text-muted-foreground text-sm">{i18nT("没有新增或移除的函数。")}</p>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                    {cmp.functions_error && !cmp.functions && (
                      <p className="text-muted-foreground text-xs">
                        {i18nT("函数级对比不可用：")}
                        {cmp.functions_error}
                      </p>
                    )}
                  </div>
                </CardContent>
              ) : (
                <ChatLane
                  conversationId={activeConvId}
                  artifactId={detail?.id ?? null}
                  artifactName={detail?.name}
                  agentKey={pendingAgent ?? undefined}
                  suggestions={suggestionsFor(detail)}
                  onConversationReady={onConversationReady}
                  onProgress={() => setTick((t) => t + 1)}
                />
              )}
            </Card>
          </>
        }
        right={
          <>
            {/* ── 右：实时面板 ── */}
            {/* flex-1 不能省：ResizablePanel 是 flex 列，卡片不拉伸高度时，内部 Tabs
                的 h-full 会算出 0——「调试」页签整块空白，而「结构」因为内容撑开了卡片
                看起来正常，很容易被误判成"只有结构有东西"。 */}
            <Card className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden py-0">
              <CardHeader className="shrink-0 border-b py-2.5">
                <CardTitle className="text-sm">{i18nT("实时面板")}</CardTitle>
              </CardHeader>
              <CardContent className="min-h-0 flex-1 overflow-auto py-3">
                <LivePanel conversationId={activeConvId} detail={detail} tick={tick} />
              </CardContent>
            </Card>
          </>
        }
      />

      <DirBrowserDialog
        open={browserOpen}
        onOpenChange={setBrowserOpen}
        busy={busy}
        onPick={(path, name, note) => void register(path, name, note)}
      />
    </div>
  );
}
