"use client";

import * as React from "react";
import { AlertTriangleIcon, RotateCcwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { t as i18nT } from "@/lib/i18n";

// (main) 分组的错误边界。
//
// 为什么必须要有：在它之前，任何一个渲染期异常（哪怕只是后端某次返回了 null 而组件
// 直接 .length）都会让 React 卸载整棵树——用户看到的是**纯白页面，所有按钮点不动**，
// 而且没有任何提示，看起来像"整个应用挂了"。实测踩过一次：产物详情的一个 null 字段
// 就是这样把整个逆向工作台打成白屏的。
//
// 有了它，异常被拦在这一层：侧边栏、顶部栏都还在，用户能换页继续干活，并且能看到
// 到底出了什么错——而不是对着一片空白猜。
export default function MainError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  React.useEffect(() => {
    // 控制台留一份完整错误：页面上只给摘要，排查时还是要看栈。
    console.error("[page error]", error);
  }, [error]);

  return (
    <div className="flex min-h-0 flex-1 items-center justify-center p-6">
      <Card className="w-full max-w-xl">
        <CardContent className="flex flex-col gap-3 py-6">
          <div className="flex items-start gap-3">
            <AlertTriangleIcon className="mt-0.5 size-5 shrink-0 text-amber-600 dark:text-amber-400" />
            <div className="min-w-0">
              <p className="font-medium">{i18nT("这个页面出错了")}</p>
              <p className="text-muted-foreground mt-1 text-sm">
                {i18nT("页面本身遇到异常被拦在这里，侧边栏和其它页面不受影响。已经完成的分析数据不会因为这个丢掉。")}
              </p>
            </div>
          </div>

          <pre className="bg-muted max-h-48 overflow-auto rounded-md p-3 font-mono text-xs whitespace-pre-wrap">
            {error.message || String(error)}
            {error.digest ? `\n\ndigest: ${error.digest}` : ""}
          </pre>

          <div className="flex flex-wrap gap-2">
            {/* reset() 让 React 重试渲染这一层。数据问题是瞬时的（比如某个请求刚好返回了
                半截数据），重试往往就好了——所以这是第一选择，刷新整页是兜底。 */}
            <Button size="sm" onClick={reset}>
              <RotateCcwIcon /> {i18nT("重试")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => window.location.reload()}>
              {i18nT("刷新整页")}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}