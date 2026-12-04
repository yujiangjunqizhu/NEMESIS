"use client";

import * as React from "react";

import { Loader2Icon, MemoryStickIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { t as i18nT } from "@/lib/i18n";
import type { ListingSection, MemoryReadReply } from "@/lib/types";

// 内存视图：按地址读原始字节，以标准 hex dump 呈现（偏移 / 十六进制 / ASCII）。
//
// 读的是**分析引擎已初始化的内存镜像**（含 loader 重定位后的值），不是进程运行时的
// 栈和堆——后者要 Linux 的 /proc 回读，macOS 上拿不到。这个区别必须写在界面上：
// 用户看到"内存"两个字很容易以为是在看断点处的栈。

const ROW = 16;

// 上次读的地址与长度记在本地。这不是可有可无的便利：同一个地址反复看（段头、入口点、
// 字符串表）是这个页签的主要用法，每次刷新都手打一遍十六进制地址很折磨人。
const LS_ADDR = "reverse.mem.address";
const LS_LEN = "reverse.mem.length";
// 最近一次成功读取的快照（按产物）。页签切走会卸载本组件，仅靠地址/长度只能恢复
// 输入框、恢复不了已经读到的字节；把结果也存进 sessionStorage，切回来立刻有内容。
const SNAP_PREFIX = "reverse.mem.snapshot.";

type MemSnapshot = { address: string; length: number; reply: MemoryReadReply };

function readSnapshot(artifactId: number): MemSnapshot | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(`${SNAP_PREFIX}${artifactId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as MemSnapshot;
    if (!parsed?.address || !parsed?.reply) return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeSnapshot(artifactId: number, snap: MemSnapshot) {
  try {
    window.sessionStorage.setItem(`${SNAP_PREFIX}${artifactId}`, JSON.stringify(snap));
  } catch {
    /* 配额/隐私模式，忽略 */
  }
}

function readLS(key: string, fallback: string) {
  if (typeof window === "undefined") return fallback;
  try {
    return window.localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function writeLS(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* 隐私模式下写不了，忽略即可 */
  }
}

// 导出给「调试」页签的转储窗格复用：它要的也是"偏移 / 十六进制 / ASCII"三列，
// 只是把翻页粒度从"手填长度"换成固定 256 字节的窗口。与其在那份里再抄一遍解析
// 与转义，不如让两处共用同一套——字节渲染的边界（奇数字节、非法字符）出过一次
// 岔子就够多了。
export function toRows(hex: string, base: string) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, "");
  const bytes: string[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) bytes.push(clean.slice(i, i + 2));
  let start: bigint | null = null;
  try {
    start = BigInt(base);
  } catch {
    start = null;
  }
  const rows: { addr: string; bytes: string[] }[] = [];
  for (let i = 0; i < bytes.length; i += ROW) {
    const offset = i;
    rows.push({
      addr: start === null ? `+${offset.toString(16)}` : `0x${(start + BigInt(offset)).toString(16)}`,
      bytes: bytes.slice(i, i + ROW),
    });
  }
  return rows;
}

export function toAscii(bytes: string[]) {
  return bytes
    .map((b) => {
      const c = parseInt(b, 16);
      return c >= 0x20 && c <= 0x7e ? String.fromCharCode(c) : ".";
    })
    .join("");
}

// 读内存失败的说明。「内存」页签和「调试」页签的转储窗格显示的是同一种失败，
// 所以共用这一份：按原因给出说得通的解释和下一步，REA 的原始提示只作为细节保留。
// 样本文件被移走时后端只回 reason=file_missing，不再带一句用不上的建议——
// 以前这里统一建议「重新探测可预热」，而那个操作对文件丢失毫无作用。
export function MemoryError({ reply }: { reply: MemoryReadReply }) {
  if (!reply.error) return null;
  const missing = reply.reason === "file_missing";
  return (
    <Alert variant={missing ? "default" : "destructive"}>
      <AlertDescription>
        {missing ? (
          <>
            <p className="font-medium">{i18nT("样本文件已不在磁盘上，读不了内存。")}</p>
            <p className="text-muted-foreground mt-1 text-xs">
              {i18nT(
                "这个产物登记时的路径现在找不到文件——样本被移动、重命名或删除后都会这样。列表里的历史分析结果仍可查看；要继续分析，请把文件放回原处，或重新登记它现在的位置。",
              )}
            </p>
          </>
        ) : (
          <>
            <p>{reply.error}</p>
            {reply.error_hint && <p className="mt-1 text-xs opacity-90">{reply.error_hint}</p>}
          </>
        )}
      </AlertDescription>
    </Alert>
  );
}

// 各格式的默认加载基址。PE 与 Mach-O 的首选地址不同，给错会让用户第一次点下去就
// 读到未映射（然后以为功能坏了）。
// 按格式给的**兜底**地址。只在分节表还没取到时用。
// PE 这里只能给一个猜测：同一个 "pe" 既可能是 x64（基址 0x140000000）也可能是 32 位
// （0x400000），见下面 deriveImageBase 的说明。
function defaultAddress(format?: string | null) {
  const f = (format ?? "").toLowerCase();
  if (f.startsWith("mach-o")) return "0x100000000";
  if (f === "pe") return "0x400000";
  return "0x0";
}

// 镜像基址从分节表推：最小节的 VMA 向下对齐到 64 KB。
//
// 不能按格式写死。实测 FinClaw-0.1.12-win-x64.exe：名字是 x64、平台也识别成 "pe"，
// 但主程序其实是 **coff-i386** 的 NSIS 存根——按 x64 基址 0x140000000 去读，REA 直接
// 回 "Analysis input is invalid"；而 0x400000 读回来正是 MZ 头。分节表的 VMA 是加载后
// 的地址，最小那个向下对齐就是基址，对 32/64 位都成立。
//
// 用 Math.floor 而不是 `& ~0xffff`：JS 的位运算会截成 32 位有符号整数，0x140000000
// 这么算会溢出成负数。
const baseCache = new Map<number, string>();

async function deriveImageBase(artifactId: number): Promise<string | null> {
  const hit = baseCache.get(artifactId);
  if (hit) return hit;
  try {
    const page = await api.reverseListing<ListingSection>(artifactId, "sections");
    const vas = (page.rows ?? []).map((r) => Number(r.vma)).filter((v) => Number.isFinite(v) && v > 0);
    if (vas.length === 0) return null;
    const base = Math.floor(Math.min(...vas) / 0x10000) * 0x10000;
    const addr = "0x" + base.toString(16);
    baseCache.set(artifactId, addr);
    return addr;
  } catch {
    return null; // 取不到就沿用格式兜底，不阻断读内存
  }
}

export function MemoryPanel({ artifactId, format }: { artifactId: number; format?: string | null }) {
  // 按产物分别记：同一个工作台里通常同时开着 Mach-O 和 PE，共用一个键会互相覆盖。
  const addrKey = `${LS_ADDR}.${artifactId}`;
  const lenKey = `${LS_LEN}.${artifactId}`;
  const cached = React.useMemo(() => readSnapshot(artifactId), [artifactId]);
  const [address, setAddress] = React.useState(() => cached?.address ?? readLS(addrKey, defaultAddress(format)));
  const [length, setLength] = React.useState(() => String(cached?.length ?? readLS(lenKey, "256")));

  // 分节表到了再校正默认地址。用户手动改过（localStorage 里有值）就不动他的。
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.localStorage.getItem(addrKey)) return;
    let cancelled = false;
    void deriveImageBase(artifactId).then((base) => {
      if (!cancelled && base) setAddress(base);
    });
    return () => {
      cancelled = true;
    };
  }, [artifactId, addrKey]);
  const [busy, setBusy] = React.useState(false);
  const [reply, setReply] = React.useState<MemoryReadReply | null>(cached?.reply ?? null);

  // 切换产物/重新挂载时恢复该产物最近一次成功读取；没有快照才回到空态。
  React.useEffect(() => {
    const snap = readSnapshot(artifactId);
    if (snap) {
      setAddress(snap.address);
      setLength(String(snap.length));
      setReply(snap.reply);
    } else {
      setReply(null);
    }
  }, [artifactId]);

  async function read() {
    const addr = address.trim();
    if (!addr) {
      toast.error(i18nT("填一个十六进制地址，例如 0x100000000"));
      return;
    }
    const n = Number(length);
    setBusy(true);
    setReply(null);
    writeLS(addrKey, addr);
    writeLS(lenKey, String(Number.isFinite(n) ? n : 256));
    try {
      const got = await api.reverseReadMemory(artifactId, addr, Number.isFinite(n) ? n : 256);
      setReply(got);
      if (!got.error) {
        writeSnapshot(artifactId, { address: addr, length: Number.isFinite(n) ? n : 256, reply: got });
      }
    } catch (e) {
      toast.error("读取失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const rows = reply?.bytes_hex ? toRows(reply.bytes_hex, reply.address) : [];

  return (
    <div className="flex flex-col gap-3">
      <p className="text-muted-foreground text-xs leading-relaxed">
        {i18nT("按地址看这个文件被加载后的原始字节（十六进制 + ASCII）。读的是分析引擎里的")}
        <strong>{i18nT("已初始化内存镜像")}</strong>
        {i18nT("，含 loader 重定位后的值——不是进程跑起来之后的 栈与堆。运行时内存要 Linux 的")}{" "}
        <code className="font-mono">/proc</code> {i18nT("回读，macOS 上拿不到；断点处的寄存器与调用栈在「运行」页签。")}
      </p>

      <FieldGroup className="flex-row flex-wrap items-end gap-2">
        <Field className="w-52">
          <FieldLabel htmlFor="mem-addr">{i18nT("地址（十六进制）")}</FieldLabel>
          <Input
            id="mem-addr"
            className="font-mono text-xs"
            value={address}
            placeholder="0x100000000"
            onChange={(e) => setAddress(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void read();
            }}
          />
        </Field>
        <Field className="w-28">
          <FieldLabel htmlFor="mem-len">{i18nT("字节数")}</FieldLabel>
          <Input
            id="mem-len"
            type="number"
            min={1}
            max={4096}
            value={length}
            onChange={(e) => setLength(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void read();
            }}
          />
        </Field>
        <Button size="sm" disabled={busy} onClick={() => void read()}>
          {busy ? <Loader2Icon className="animate-spin" /> : <MemoryStickIcon />}
          {busy ? "读取中…" : "读取"}
        </Button>
      </FieldGroup>

      {busy && (
        <p className="text-muted-foreground text-xs">
          {i18nT("首次读取要把目标导入分析引擎（大文件可能几分钟），之后的读取是秒级。")}
        </p>
      )}

      {reply && <MemoryError reply={reply} />}

      {reply && !reply.error && rows.length === 0 && (
        <p className="text-muted-foreground text-sm">{i18nT("这个地址没有返回任何字节。")}</p>
      )}

      {rows.length > 0 && (
        <Card>
          <CardHeader className="py-2.5">
            <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-mono text-xs">{reply?.address}</span>
              <span className="text-muted-foreground text-xs">
                {reply?.length} {i18nT("字节")}
              </span>
              {/* 未读满是有意义的结论（段边界），要说出来而不是假装这就是全部。 */}
              {reply?.complete === false && (
                <span className="text-amber-600 dark:text-amber-400 text-xs">
                  {i18nT("读到未映射/未初始化处提前结束")}
                </span>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="overflow-auto p-0">
            <table className="w-full border-collapse font-mono text-xs">
              <tbody>
                {rows.map((r) => (
                  <tr key={r.addr} className="hover:bg-accent/50">
                    <td className="text-muted-foreground px-3 py-0.5 align-top whitespace-nowrap">{r.addr}</td>
                    <td className="px-2 py-0.5 align-top whitespace-nowrap">
                      {r.bytes.map((b, i) => (
                        <span key={`${r.addr}:${i}`} className="mr-2 inline-block">
                          {b}
                        </span>
                      ))}
                    </td>
                    <td className="px-3 py-0.5 align-top whitespace-nowrap text-emerald-700 dark:text-emerald-400">
                      {toAscii(r.bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
