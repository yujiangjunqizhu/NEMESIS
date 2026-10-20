import {
  Activity,
  Binary,
  Bug,
  FolderOpen,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Settings2,
  Target,
  Terminal,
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
  /**
   * 额外的"这组页面都算我"前缀。例如「设置」指向 /system/settings，但用户可能停在
   * /system/llm：没有它，侧栏在设置子页上不高亮，看起来像没选中任何入口。
   */
  activePrefix?: string;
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

// 顶级只留「动作」：任务 / 逆向分析 / 对话 / 仪表盘。其余按「今天要不要点它」分层：
//
// - 「记录」是一个折叠组。发现 / 流量 / 工具执行 / 工作空间都是查阅类视图，平时不点，
//   平铺会把四个动作挤到下面。任务内的发现与资产在任务详情自己的 tab 里（per-task 视角）；
//   这里的「发现」是跨任务的聚合视图（有分组与筛选），塞不进单个任务，所以留在折叠组，
//   而不是让它变成一个只能手敲 URL 的孤儿页。
// - 「设置」把原来 8 个系统入口收成一个，进去由页面顶部的页签切换
//   （system/_components/settings-tabs.tsx）。旧 URL 一个都没动，静态导出里仍然直达。
//
// 【已收起的入口】下面被注掉的是 ARTEX 渗透流程的遗留面，NEMESIS 的逆向挖掘工作流
// 用不到，且在当前部署里没有数据源——收的是导航，不是代码：路由、后端、页面文件全都在。
//   资产同步   /function/sync
//   资产拦截   /system/intercept/assets
//   LLM 录制   /function/llm-records
//   通知推送   /system/notify
//
// 资产页保留在路由里（任务详情有 assets tab），只是不再占顶级导航。
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    items: [
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "reverse", title: "逆向分析", url: "/reverse", icon: Binary },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
    ],
  },
  {
    id: 2,
    items: [
      {
        id: "records",
        title: "记录",
        icon: FolderOpen,
        subItems: [
          { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
          { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
          { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
          { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
        ],
      },
    ],
  },
  {
    id: 3,
    items: [{ id: "settings", title: "设置", url: "/system/settings", activePrefix: "/system", icon: Settings2 }],
  },
];
