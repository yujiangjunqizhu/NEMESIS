"use client";

import * as React from "react";

import { type Layout, type LayoutChangedMeta, useDefaultLayout, usePanelRef } from "react-resizable-panels";

import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";

// 逆向工作台的三栏骨架。
//
// 宽屏用可拖动的分栏。栏宽是**像素**语义（groupResizeBehavior="preserve-pixel-size"）：
// 这几栏装的是定宽内容——产物名、哈希、寄存器表——按百分比缩放会在窗口变大时把它们
// 拉成一条长线，而窗口变小时又把中间对话挤没。像素语义下中间栏吸收窗口的变化。
// 布局记在 localStorage，刷新后保持。
//
// 窄屏（< lg）横向三栏会挤成三条缝，所以维持原来的上下堆叠。
export function ThreeColumns({
  isLg,
  left,
  middle,
  right,
  rightOpen,
  onRightOpenChange,
}: {
  isLg: boolean;
  left: React.ReactNode;
  middle: React.ReactNode;
  right: React.ReactNode;
  // 右栏是否展开。宽屏下真正的状态在分栏身上（拖分隔条也能折叠），这个值只是镜像；
  // 窄屏下没有分栏，它直接决定渲不渲染右栏。
  rightOpen: boolean;
  onRightOpenChange: (open: boolean) => void;
}) {
  const panelRef = usePanelRef();
  const layout = useDefaultLayout({
    id: "reverse-cols",
    // 只存用户拖出来的布局：否则程序性折叠（点「收起面板」）也会被当成用户的意图存下来，
    // 下次进来右栏是塌的，看起来像坏了。
    onlySaveAfterUserInteractions: true,
  });

  // 按钮 → 分栏：收起时折叠到 0，而不是卸载。卸载会改变面板集合，让存下来的布局对不上号；
  // 折叠保持 id 稳定，展开时能回到用户自己拖过的宽度。
  React.useEffect(() => {
    if (!isLg) return;
    const p = panelRef.current;
    if (!p) return;
    if (rightOpen) p.expand();
    else p.collapse();
  }, [isLg, rightOpen, panelRef]);

  if (!isLg) {
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-3">
        {left}
        {middle}
        {/* 窄屏是上下堆叠：右栏没有分栏给的固定高度，必须自己占一段视口高，
            否则内部的 h-full 页签会算成 0，「调试」等页签整块空白。 */}
        {rightOpen && <div className="flex h-[70vh] w-full shrink-0 flex-col">{right}</div>}
      </div>
    );
  }

  return (
    <ResizablePanelGroup
      id="reverse-cols"
      orientation="horizontal"
      defaultLayout={layout.defaultLayout}
      onLayoutChanged={(l: Layout, meta: LayoutChangedMeta) => {
        layout.onLayoutChanged(l, meta);
        // 直接拖分隔条把右栏拖没、或拖回来时，按钮文案要跟着变；否则再点一下会像「没反应」。
        const p = panelRef.current;
        if (p) onRightOpenChange(!p.isCollapsed());
      }}
      className="min-h-0 flex-1"
    >
      <ResizablePanel
        id="artifacts"
        defaultSize="17rem"
        minSize="12rem"
        maxSize="34rem"
        groupResizeBehavior="preserve-pixel-size"
        // overflow-hidden 而不是 auto：左栏里已经有自己的滚动容器，两层滚动会生出两条
        // 滚动条、并让"到底该滚谁"变得不确定。这里只负责裁剪到分栏边界。
        className="flex min-h-0 min-w-0 flex-col gap-3 overflow-hidden pr-1.5"
      >
        {left}
      </ResizablePanel>

      <ResizableHandle withHandle className="after:w-3" />

      <ResizablePanel id="chat" minSize="20rem" className="flex min-h-0 min-w-0 flex-col gap-3 overflow-hidden px-1.5">
        {middle}
      </ResizablePanel>

      <ResizableHandle withHandle className="after:w-3" />

      <ResizablePanel
        id="panel"
        defaultSize="26rem"
        minSize="16rem"
        maxSize="60rem"
        collapsible
        collapsedSize="0px"
        panelRef={panelRef}
        groupResizeBehavior="preserve-pixel-size"
        className="flex min-h-0 min-w-0 flex-col gap-3 overflow-hidden pl-1.5"
      >
        {/* 折叠时把内容也卸掉：面板本体必须留着（id 要稳定），但里面的 LivePanel 会按秒
            轮询，塌成 0 宽还继续取数纯属浪费。 */}
        {rightOpen ? right : null}
      </ResizablePanel>
    </ResizablePanelGroup>
  );
}
