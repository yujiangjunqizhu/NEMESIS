import {
  Activity,
  Binary,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

// 分组按"看什么"而不是"系统怎么分"来切：原来是「功能」一个平铺大杂烩
// （总览、对话、探索、发现、流量、执行日志、资产全塞在一起），现在拆成
// 总览 / 漏洞挖掘 / 执行与证据 三段，路径与 id 一律不动。
//
// 【已收起的入口】下面被注掉的三条是 ARTEX 渗透流程的遗留面，NEMESIS 的逆向挖掘
// 工作流用不到，且在当前部署里没有数据源——收的是导航，不是代码：路由、后端、
// 页面文件全都在，取消注释并补回对应图标 import 即可恢复。
//   资产同步   /function/sync          依赖 ScopeSentry，实测 configured:false、
//                                       reachable:false，整页无内容可做
//   资产拦截   /system/intercept/assets 针对渗透目标资产的放行规则，配合资产同步用
//   LLM 录制   /function/llm-records    录制 LLM 原始报文，纯排障工具，0 条记录
//   通知推送   /system/notify           0 个渠道、0 条投递记录，用户明确要求去掉
//
// 刻意保留的：工作空间（有真实目录）、资产（有 2 条）、流量（录制代理在 8788 上
// 实际运行）——这些是能用的功能，只是还没被用到，不该当"多余"删掉。
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "总览",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: "漏洞挖掘",
    items: [
      { id: "reverse", title: "逆向分析", url: "/reverse", icon: Binary },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      // { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
    ],
  },
  {
    id: 3,
    label: "执行与证据",
    items: [
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      // { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: Radio },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 4,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      // { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      // { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
