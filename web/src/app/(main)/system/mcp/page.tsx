"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CircleCheckIcon,
  CircleXIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { MCPServer, MCPTool, Agent, MCPDoctorResult, MCPCallResult } from "@/lib/types";
import { t as i18nT } from "@/lib/i18n";

type Transport = "stdio" | "http" | "sse";

// ---- MCP 工具控制台的 schema 辅助 ----
// REA 这类服务器的 schema 把类型与描述放在 $defs 里、properties 用 $ref 指过去，
// 所以先把引用解开，否则参数说明全是空的 $ref。
type JSONSchema = Record<string, unknown>;

function deref(schema: JSONSchema | undefined, node: unknown): JSONSchema {
  let cur = node as JSONSchema | undefined;
  let guard = 0;
  while (cur && typeof cur === "object" && typeof cur.$ref === "string" && guard++ < 10) {
    const path = cur.$ref.replace(/^#\//, "").split("/");
    let target: unknown = schema;
    for (const seg of path) target = (target as JSONSchema | undefined)?.[seg];
    if (!target) break;
    cur = { ...(target as JSONSchema), ...cur };
  }
  return (cur ?? {}) as JSONSchema;
}

type ParamDoc = { name: string; type: string; required: boolean; description: string };

function paramDocs(schema: JSONSchema | undefined): ParamDoc[] {
  const props = (schema?.properties ?? {}) as Record<string, unknown>;
  const required = new Set<string>(
    Array.isArray(schema?.required) ? (schema?.required as string[]) : [],
  );
  return Object.entries(props).map(([name, raw]) => {
    const n = deref(schema, raw);
    const type =
      typeof n.type === "string"
        ? n.type
        : Array.isArray(n.enum)
          ? "enum"
          : Array.isArray(n.anyOf)
            ? "anyOf"
            : "—";
    return {
      name,
      type,
      required: required.has(name),
      description: typeof n.description === "string" ? n.description : "",
    };
  });
}

// 只把必填项放进骨架：多数工具还有一堆可选项，全填进去等于让人先删一半。
function argsSkeleton(schema: JSONSchema | undefined): Record<string, unknown> {
  const props = (schema?.properties ?? {}) as Record<string, unknown>;
  const required = Array.isArray(schema?.required) ? (schema?.required as string[]) : [];
  const out: Record<string, unknown> = {};
  for (const name of required) {
    const n = deref(schema, props[name]);
    const t = n.type;
    out[name] = t === "boolean" ? false : t === "number" || t === "integer" ? 0 : t === "array" ? [] : t === "object" ? {} : "";
  }
  return out;
}

type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [doctor, setDoctor] = React.useState<MCPDoctorResult | null>(null);
  const [doctorLoading, setDoctorLoading] = React.useState(false);
  // 工具控制台：手动跑某个工具一次，看看它到底返回什么。
  const [toolQuery, setToolQuery] = React.useState("");
  const [callTool, setCallTool] = React.useState<MCPTool | null>(null);
  const [callArgs, setCallArgs] = React.useState("{}");
  const [callResult, setCallResult] = React.useState<MCPCallResult | null>(null);
  const [callBusy, setCallBusy] = React.useState(false);

  const load = React.useCallback(() => {
    api.agents().then(setAgents).catch(() => { /* ignore */ });
    api
      .mcpServers()
      .then((ss) => {
        setServers(ss);
        ss.forEach((s) => {
          void api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => { /* ignore */ });
        });
      })
      .catch(() => { /* ignore */ });
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setForm(emptyForm);
    setTools([]);
    setDoctor(null);
    setTab("config");
    setOpen(true);
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setTab("config");
    setOpen(true);
    setDoctor(null);
    void loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error(i18nT("请填写名称"));
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error(i18nT("请填写命令"));
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error(i18nT("请填写远程 URL"));
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // 远程模式下 env 即请求头
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? form.args.trim().split(/\s+/) : [],
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        enabled: editing ? editing.enabled : true,
        ...base,
      });
      toast.success(editing ? "已保存" : "已添加 MCP 服务器");
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(`发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error("刷新失败：" + (e as Error).message);
    } finally {
      setRefreshing(false);
    }
  }

  async function runDoctor() {
    if (!editing) return;
    setDoctorLoading(true);
    try {
      setDoctor(await api.mcpDoctor(editing.id));
    } catch (e) {
      toast.error("环境自检失败：" + (e as Error).message);
    } finally {
      setDoctorLoading(false);
    }
  }

  function openCall(t: MCPTool) {
    setCallTool(t);
    setCallArgs(JSON.stringify(argsSkeleton(t.schema), null, 2));
    setCallResult(null);
  }

  async function runCall() {
    if (!editing || !callTool) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = callArgs.trim() ? JSON.parse(callArgs) : {};
    } catch (e) {
      toast.error("参数不是合法 JSON：" + (e as Error).message);
      return;
    }
    setCallBusy(true);
    setCallResult(null);
    try {
      setCallResult(await api.mcpCallTool(editing.id, callTool.name, parsed));
    } catch (e) {
      toast.error("调用失败：" + (e as Error).message);
    } finally {
      setCallBusy(false);
    }
  }

  async function removeServer(s: MCPServer) {    try {
      await api.deleteMcpServer(s.id);
      toast.success(`已删除：${s.name}`);
      setOpen(false);
      load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "取消" : "授予"}「${agentName}」可见`);
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>{i18nT("传输方式")}</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              {i18nT("stdio（本地）")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              {i18nT("http（远程）")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              {i18nT("sse（旧版）")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">{i18nT("名称")}</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">{i18nT("命令")}</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">{i18nT("参数（空格分隔）")}</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">{i18nT("远程 URL")}</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label htmlFor="mcp-insecure" className="flex items-center gap-2 text-sm">
              <Checkbox
                id="mcp-insecure"
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              {i18nT("跳过 TLS 证书校验（自签证书）")}
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "请求头（每行 KEY=VALUE，如 Authorization=Bearer xxx）"
              : "环境变量（每行 KEY=VALUE）"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={
              form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"
            }
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    // 环境自检只对内置的 REA 执行器有意义（后端也只认它）；别在别的 server 上
    // 摆一个必然报错的按钮。
    const canDoctor =
      !!editing &&
      editing.transport === "stdio" &&
      (editing.args ?? []).some((a) => a.includes("rea.mjs"));
    const okCount = doctor ? doctor.checks.filter((c) => c.ok).length : 0;
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{tools.length} {i18nT("个工具")}</span>
          <div className="flex items-center gap-2">
            {canDoctor && (
              <Button
                size="sm"
                variant="outline"
                disabled={doctorLoading}
                onClick={runDoctor}
              >
                <ShieldCheckIcon className={doctorLoading ? "animate-pulse" : ""} /> {i18nT("环境自检")}
              </Button>
            )}
            <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
              <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> {i18nT("刷新")}
            </Button>
          </div>
        </div>
        {doctor && (
          <div className="rounded-md border p-3">
            <div className="flex items-center gap-2 text-sm">
              {doctor.healthy ? (
                <CircleCheckIcon className="size-4 shrink-0 text-emerald-500" />
              ) : (
                <CircleXIcon className="text-muted-foreground size-4 shrink-0" />
              )}
              <span className="font-medium">
                {doctor.healthy
                  ? "环境就绪"
                  : `环境不完整 · ${okCount}/${doctor.checks.length} 项就绪`}
              </span>
            </div>
            <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
              {i18nT("分析引擎是按需的：核心静态分析只依赖 Node，缺引擎只影响对应能力。")}
            </p>
            <ul className="mt-2 flex flex-col gap-1.5">
              {doctor.checks.map((c) => (
                <li key={c.name} className="flex items-start gap-2 text-xs">
                  {c.ok ? (
                    <CircleCheckIcon className="mt-0.5 size-3.5 shrink-0 text-emerald-500" />
                  ) : (
                    <CircleXIcon className="text-muted-foreground mt-0.5 size-3.5 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <code className="font-mono">{c.name}</code>
                    {c.detail ? (
                      <span className="text-muted-foreground"> · {c.detail}</span>
                    ) : null}
                    {!c.ok && c.remediation ? (
                      <p className="text-muted-foreground mt-0.5">{c.remediation}</p>
                    ) : null}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">{i18nT("加载中…")}</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{i18nT("尚未发现工具，点击刷新重新获取。")}</p>
        ) : (
          <div className="flex flex-col gap-2">
            <Input
              value={toolQuery}
              onChange={(e) => setToolQuery(e.target.value)}
              placeholder={`在 ${tools.length} 个工具里搜名字或描述…`}
            />
            {(() => {
              const q = toolQuery.trim().toLowerCase();
              const shown = q
                ? tools.filter(
                    (t) =>
                      t.name.toLowerCase().includes(q) || (t.description ?? "").toLowerCase().includes(q),
                  )
                : tools;
              if (shown.length === 0) {
                return <p className="text-muted-foreground text-sm">{i18nT("没有匹配的工具。")}</p>;
              }
              return (
                <div className="flex flex-col divide-y">
                  {shown.map((t) => {
                    const open = callTool?.name === t.name;
                    const docs = open ? paramDocs(t.schema) : [];
                    return (
                      <div key={t.name} className="py-2.5">
                        <div className="flex items-start gap-2">
                          <div className="min-w-0 flex-1">
                            <code className="font-mono text-sm">
                              {editing ? t.name.replace(`mcp__${editing.name}__`, "") : t.name}
                            </code>
                            {t.description && (
                              <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">
                                {t.description}
                              </p>
                            )}
                          </div>
                          <Button
                            size="sm"
                            variant={open ? "default" : "outline"}
                            className="shrink-0"
                            onClick={() => (open ? setCallTool(null) : openCall(t))}
                          >
                            {open ? "收起" : "调用"}
                          </Button>
                        </div>

                        {open && (
                          <div className="bg-muted/40 mt-2 flex flex-col gap-2 rounded-md border p-3">
                            {docs.length > 0 && (
                              <div className="flex flex-col gap-1">
                                <span className="text-muted-foreground text-xs">{i18nT("参数")}</span>
                                {docs.map((d) => (
                                  <div key={d.name} className="text-xs">
                                    <code className="font-mono">{d.name}</code>
                                    <span className="text-muted-foreground">
                                      {" "}
                                      {d.type}
                                      {d.required ? " · 必填" : " · 可选"}
                                      {d.description ? ` — ${d.description}` : ""}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            )}
                            <div className="grid gap-1">
                              <span className="text-muted-foreground text-xs">
                                {i18nT("参数 JSON（已按 schema 预填必填项）")}
                              </span>
                              <textarea
                                value={callArgs}
                                onChange={(e) => setCallArgs(e.target.value)}
                                spellCheck={false}
                                rows={Math.min(12, Math.max(3, callArgs.split("\n").length))}
                                className="w-full rounded-md border bg-transparent p-2 font-mono text-xs"
                              />
                            </div>
                            <div className="flex items-center gap-2">
                              <Button size="sm" disabled={callBusy} onClick={runCall}>
                                <PlayIcon className={callBusy ? "animate-pulse" : ""} />
                                {callBusy ? "运行中…" : "运行"}
                              </Button>
                              {callResult && (
                                <span className="text-muted-foreground text-xs">
                                  {callResult.elapsed_ms} ms
                                  {callResult.is_error ? " · 工具报错" : ""}
                                </span>
                              )}
                            </div>
                            {callResult && (
                              <pre
                                className={`max-h-96 overflow-auto rounded-md border p-2 text-xs whitespace-pre-wrap ${
                                  callResult.is_error ? "text-destructive" : ""
                                }`}
                              >
                                {callResult.output || "(空输出)"}
                              </pre>
                            )}
                            <p className="text-muted-foreground text-xs">
                              {i18nT("这个调用是你直接发起的，不经过 agent 的审批闸门——按下运行就是你的授权。")}
                            </p>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              );
            })()}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">{i18nT("外部 MCP 工具服务器 · 按 Agent 授权可见")}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/70 hover:bg-muted/60 hover:shadow-sm flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">{i18nT("添加 MCP")}</span>
        </button>

        {servers.map((s) => (
          <Card
            key={s.id}
            onClick={() => openEdit(s)}
            className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
          >
            <CardHeader>
              <div className="flex items-center gap-2">
                <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <Badge variant="outline" className="uppercase">
                  {s.transport}
                </Badge>
                <div className="ml-auto flex items-center gap-2">
                  <Switch
                    checked={s.enabled}
                    onCheckedChange={() => toggleEnabled(s)}
                    onClick={(e) => e.stopPropagation()}
                    aria-label={i18nT("启用")}
                  />
                  <Button
                    size="icon"
                    variant="outline"
                    aria-label={i18nT("删除")}
                    onClick={(e) => {
                      e.stopPropagation();
                      void removeServer(s);
                    }}
                  >
                    <Trash2Icon className="text-destructive" />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-sm">
                {s.tools && s.tools.length > 0 ? `${s.tools.length} 个工具` : "尚未发现工具"}
              </p>
              <div className="grid gap-2">
                <span className="text-muted-foreground text-xs">{i18nT("可见性（按 Agent 授权）")}</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => (
                    <label key={a.key} htmlFor={`mcp-vis-${s.id}-${a.id}`} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        id={`mcp-vis-${s.id}-${a.id}`}
                        checked={(visibility[s.id] ?? []).includes(a.id)}
                        onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                        onClick={(e) => e.stopPropagation()}
                      />
                      {a.name}
                    </label>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent
          side="right"
          className="w-full data-[side=right]:sm:max-w-lg"
        >
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : "添加 MCP 服务器"}</SheetTitle>
            <SheetDescription>
              {i18nT("stdio（本地起进程）或 http（远程 Streamable HTTP）")}
            </SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">{i18nT("配置")}</TabsTrigger>
                <TabsTrigger value="tools">
                  {i18nT("工具列表")}{tools.length ? `（${tools.length}）` : ""}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    {i18nT("保存")}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> {i18nT("添加")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
