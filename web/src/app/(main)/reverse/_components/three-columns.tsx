"use client";

import * as React from "react";

import {
  type Layout,
  type LayoutChangedMeta,
  useDefaultLayout,
  useGroupRef,
  usePanelRef,
} from "react-resizable-panels";

import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";

// 左右两栏的设计宽度（像素）。它们装的是定宽内容——产物名、哈希、寄存器表——所以要按像素
// 给足，剩下的宽度归中间的对话区。
const LEFT_W = 272;
const RIGHT_W = 416;
const REM = 16;
// 三个面板各自的最小宽度（与下面 JSX 里的 minSize 保持一致）。
const LEFT_MIN = 12 * REM;
const CHAT_MIN = 20 * REM;
const PANEL_MIN = 24 * REM;
// 横向分栏可用的最小容器宽度：再窄的话三个面板连最小宽度都放不下。库在约束无解时会
// **放弃整次布局变更**（合计凑不回 100% 就原样返回），于是右栏既展不开也收不回去，
// 按钮文案却在变（实测 1024 宽的窗口：右栏卡在 234px，左栏被挤到 176px）。
// 所以容器窄于这个值时不用分栏，改用上下堆叠。
const SIDE_BY_SIDE_MIN_W = LEFT_MIN + CHAT_MIN + PANEL_MIN + 2;

// 按组宽度算一份布局：左右两栏拿各自的设计宽度，剩下的归中间的对话区。
//
// 不能只靠各面板的 defaultSize：库会把它换算成像素后**按比例归一化**成百分比，于是窗口比
// 设计宽度窄时三栏一起等比缩水（实测 1680 宽：左栏 272 → 192，右栏 416 → 256），中栏的
// minSize 再先保住自己，两侧被挤得更窄。这里按当前组宽度自己算，像素值才是字面意思。
//
// rightOpen=false 时右栏宽度为 0。这只用于运行时的 setLayout（收起右栏）；
// 传给首次挂载的 defaultLayout 时必须传 true——库见到布局里有 0 会把整份布局当成无效而
// 丢弃，退回三栏均分（实测左栏被撑到 453px）。
function initialLayout(groupW: number, rightOpen: boolean): Layout {
  // 两条分隔条各占 1px。
  const usable = Math.max(1, groupW - 2);
  const chatMin = 20 * REM;
  const rightWant = rightOpen ? RIGHT_W : 0;
  // 放不下设计宽度时按比例收，但保住中栏的最小宽度。
  const want = LEFT_W + rightWant + chatMin;
  const k = usable >= want ? 1 : Math.max(0, (usable - chatMin) / (LEFT_W + rightWant));
  const left = LEFT_W * k;
  const right = rightWant * k;
  return {
    artifacts: (left / usable) * 100,
    chat: ((usable - left - right) / usable) * 100,
    panel: (right / usable) * 100,
  };
}

// 逆向工作台的三栏骨架。
//
// 宽屏用可拖动的分栏。栏宽是**像素**语义（groupResizeBehavior="preserve-pixel-size"）：
// 按百分比缩放会在窗口变大时把它们拉成一条长线，而窗口变小时又把中间对话挤没。
// 像素语义下中间栏吸收窗口的变化。布局记在 localStorage，刷新后保持。
//
// 窄屏横向三栏会挤成三条缝，所以维持原来的上下堆叠。是否用分栏由容器宽度决定
// （见 SIDE_BY_SIDE_MIN_W），而不是只看窗口断点。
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
  const groupApi = useGroupRef();
  const layout = useDefaultLayout({
    id: "reverse-cols",
    // 只存用户拖出来的布局：否则程序性折叠（点「收起面板」）也会被当成用户的意图存下来，
    // 下次进来右栏是塌的，看起来像坏了。
    onlySaveAfterUserInteractions: true,
  });
  const groupRef = React.useRef<HTMLDivElement | null>(null);
  // 外层容器在两种布局下都渲染，宽度始终量得到：从分栏缩到堆叠、再拉宽回分栏，
  // 靠的都是这个值。
  const [groupW, setGroupW] = React.useState(0);
  React.useEffect(() => {
    const el = groupRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => setGroupW(el.getBoundingClientRect().width);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  // 横向分栏要窗口够宽（isLg），**并且**容器放得下三个面板的最小宽度（见 SIDE_BY_SIDE_MIN_W）。
  // 宽度还没量到（首次渲染）时先按堆叠处理，量到后再切换。
  const sideBySide = isLg && groupW >= SIDE_BY_SIDE_MIN_W;
  // 按当前宽度算出的布局。宽度还没量到（首次渲染）时是 undefined，此时分栏组先不挂载。
  //
  // 为什么要等：库只在面板注册前的首帧读 defaultLayout，注册之后就只认它内部的布局。
  // 先挂载再 setLayout 来不及——布局效果跑在同一个提交里，那时面板还没注册完，
  // setLayout 落到了「均分」上（实测窗口从窄拉宽后左栏被撑到 453px）。
  const computed = groupW > 0 ? initialLayout(groupW, true) : undefined;
  // 用户拖过之后以保存的布局为准。但保存的布局必须还放得下当前容器：用户在大窗口里把右栏
  // 拖得很宽，换到小窗口后那份布局会让最小宽度无解，这时退回按当前宽度算的设计布局。
  const saved = layout.defaultLayout;
  const usable = groupW - 2;
  const savedFits =
    saved != null &&
    [saved.artifacts, saved.chat, saved.panel].every((pct) => typeof pct === "number") &&
    (saved.artifacts / 100) * usable >= LEFT_MIN - 1 &&
    (saved.chat / 100) * usable >= CHAT_MIN - 1 &&
    ((saved.panel / 100) * usable >= PANEL_MIN - 1 || saved.panel === 0);
  const defaultLayout = (savedFits ? saved : undefined) ?? computed;
  // 分栏组只在有布局可用时挂载。ready 由 false 变 true 就是它刚挂载（包括从堆叠切回
  // 分栏后的重新挂载），下面的效果据此把右栏的折叠状态再同步一次。
  const ready = sideBySide && defaultLayout != null;

  // 按钮 → 分栏：收起时折叠到 0，而不是卸载。卸载会改变面板集合，让存下来的布局对不上号；
  // 折叠保持 id 稳定，展开时能回到用户自己拖过的宽度。
  //
  // 只在展开/收起状态变化（或分栏组刚挂载）时执行，宽度当场实测而不读 state：否则窗口
  // 每次缩放都会把布局重置回设计宽度，打断用户正在进行的拖动。
  React.useEffect(() => {
    if (!ready) return;
    const p = panelRef.current;
    if (!p) return;
    if (!rightOpen) {
      p.collapse();
      return;
    }
    // 展开：整份布局一起设，而不是只调右栏。只让右栏自己恢复的话有两个毛病——
    // resize 到固定宽度时库会按比例压缩另外两栏来腾地方（实测左栏从 272px 被摊薄到 263px），
    // 而 expand() 恢复的是库记住的「折叠前宽度」，页面一加载就被折叠过的右栏并不知道
    // 那个宽度，只会落到最小值（实测 384px，调试视图因此偏窄）。
    // 用户拖过就用他保存的那份，否则用设计宽度。
    const width = groupRef.current?.getBoundingClientRect().width ?? 0;
    if (width > 0) {
      groupApi.current?.setLayout(defaultLayout);
    }
  }, [rightOpen, panelRef, groupApi, ready, defaultLayout]);

  if (!sideBySide) {
    return (
      <div ref={groupRef} className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
        {left}
        {middle}
        {/* 窄屏是上下堆叠：右栏没有分栏给的固定高度，必须自己占一段视口高，
            否则内部的 h-full 页签会算成 0，「调试」等页签整块空白。 */}
        {rightOpen && <div className="flex h-[70vh] w-full shrink-0 flex-col">{right}</div>}
      </div>
    );
  }

  return (
    <div ref={groupRef} className="flex min-h-0 min-w-0 flex-1">
      {/* 量到宽度之前不挂载分栏组（见 computed 的说明）。 */}
      {ready && (
        <ResizablePanelGroup
          id="reverse-cols"
          orientation="horizontal"
          defaultLayout={defaultLayout}
          groupRef={groupApi}
          onLayoutChanged={(l: Layout, meta: LayoutChangedMeta) => {
            layout.onLayoutChanged(l, meta);
            // 直接拖分隔条把右栏拖没、或拖回来时，按钮文案要跟着变；否则再点一下会像「没反应」。
            // 只在用户亲自拖动时通知：程序性的折叠/展开是父级发起的，回传会让它把自动
            // 展开误记成用户的操作。
            if (!meta.isUserInteraction) return;
            const p = panelRef.current;
            if (p) onRightOpenChange(!p.isCollapsed());
          }}
          className="min-h-0 flex-1"
        >
          <ResizablePanel
            id="artifacts"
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

          <ResizablePanel
            id="chat"
            minSize="20rem"
            className="flex min-h-0 min-w-0 flex-col gap-3 overflow-hidden px-1.5"
          >
            {middle}
          </ResizablePanel>

          <ResizableHandle withHandle className="after:w-3" />

          <ResizablePanel
            id="panel"
            minSize="24rem"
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
      )}
    </div>
  );
}
