"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { cn } from "@/lib/utils";

// 原来「系统」在侧栏占了 8 个顶级入口（LLM / Agent / MCP / Skill / 工具 / 拦截规则 /
// 审批记录 / 日志 / 系统配置）。收成一个「设置」后，靠这条页签在它们之间切换。
//
// 用链接而不是本地 state 的 Tabs：静态导出（output:"export"）下每个旧 URL 都要能直达、
// 能在刷新和分享后还原，state 版页签做不到；而把 8 个页面主体抽成 panel 再塞进同一个
// 路由，改动面与回归风险都大得多。这里只统一"从哪里进"，页面本身一行不动。
const SETTINGS_TABS = [
  { href: "/system/settings", label: "系统配置" },
  { href: "/system/llm", label: "LLM" },
  { href: "/system/agents", label: "Agent" },
  { href: "/system/mcp", label: "MCP" },
  { href: "/system/skills", label: "Skill" },
  { href: "/system/tools", label: "工具" },
  { href: "/system/learnings", label: "经验库" },
  { href: "/system/evolution", label: "自我进化" },
  { href: "/system/intercept", label: "拦截规则" },
  { href: "/system/intercept/approvals", label: "审批记录" },
  { href: "/system/logs", label: "日志" },
];

// 取「最长匹配」而不是逐个相等判断：/system/intercept 是 /system/intercept/approvals
// 的前缀，只做相等会漏掉；只做前缀又会让父级在子页上同时高亮。
function activeHref(path: string): string {
  let best = "";
  for (const tab of SETTINGS_TABS) {
    if ((path === tab.href || path.startsWith(`${tab.href}/`)) && tab.href.length > best.length) {
      best = tab.href;
    }
  }
  return best;
}

export function SettingsTabs() {
  // 静态导出开了 trailingSlash：pathname 是 "/system/llm/"，先去掉尾斜杠再比。
  const path = (usePathname() ?? "").replace(/\/+$/, "") || "/";
  const active = activeHref(path);

  return (
    <nav className="no-scrollbar -mx-1 overflow-x-auto px-1">
      <div className="bg-muted/60 inline-flex min-w-max items-center gap-1 rounded-lg p-1">
        {SETTINGS_TABS.map((tab) => (
          <Link
            key={tab.href}
            href={tab.href}
            aria-current={active === tab.href ? "page" : undefined}
            className={cn(
              "rounded-md px-3 py-1 text-sm whitespace-nowrap transition-colors",
              active === tab.href
                ? "bg-background text-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {tab.label}
          </Link>
        ))}
      </div>
    </nav>
  );
}
