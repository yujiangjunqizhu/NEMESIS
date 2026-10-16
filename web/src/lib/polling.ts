// 后台标签页里的轮询。
//
// 页面被切到后台时只是 hidden，组件并不卸载，于是所有 setInterval 照跑：一个把
// dashboard 留在后台的标签页，仍在每 5s 发十几条请求，这些请求最后都落在后端数据库上。
// 浏览器对隐藏页面的定时器确实有节流，但节流不是停止。
//
// setInterval 给不出"可见性"这层语义，所以轮询统一走这里：隐藏时停表；回到前台**立刻
// 补一次**（否则用户先盯着一个停住的界面等满一个间隔），再恢复原节奏。
//
// 返回停止函数，unmount 时调用它——不要再用 clearInterval(返回值)。
export type PollingEnv = {
  /** 可见性来源，默认 document。 */
  doc?: {
    hidden: boolean;
    addEventListener(type: "visibilitychange", listener: () => void): void;
    removeEventListener(type: "visibilitychange", listener: () => void): void;
  };
  /** 定时器实现，默认全局 setInterval/clearInterval（测试可注入以便手动驱动）。 */
  setTimer?: (handler: PollingTick, ms: number) => ReturnType<typeof setInterval>;
  clearTimer?: (handle: ReturnType<typeof setInterval>) => void;
};

// 回调可以是 async：调用方的 loader 本来就多是 async，也各自 catch 了自己的错误
// （轮询是尽力而为）。返回值一律丢弃——这正是原来 `setInterval(load, …)` 的行为。
// 类型上必须显式写出这个联合，否则 lint/nursery/noMisusedPromises（本项目设为 error）
// 会把传 async 函数当成误用，尽管这里并不需要 await。
export type PollingTick = () => void | Promise<void>;

export function startPolling(tick: PollingTick, ms: number, env: PollingEnv = {}): () => void {
  const doc = env.doc ?? document;
  const setTimer = env.setTimer ?? setInterval;
  const clearTimer = env.clearTimer ?? clearInterval;

  let handle: ReturnType<typeof setInterval> | undefined;
  const stopTimer = () => {
    if (handle !== undefined) {
      clearTimer(handle);
      handle = undefined;
    }
  };

  const onVisibilityChange = () => {
    if (doc.hidden) {
      stopTimer();
      return;
    }
    void tick();
    stopTimer();
    handle = setTimer(tick, ms);
  };

  doc.addEventListener("visibilitychange", onVisibilityChange);
  if (!doc.hidden) handle = setTimer(tick, ms);

  return () => {
    doc.removeEventListener("visibilitychange", onVisibilityChange);
    stopTimer();
  };
}
