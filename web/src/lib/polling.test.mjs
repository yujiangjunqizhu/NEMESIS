import { startPolling } from "./polling.ts";
import assert from "node:assert/strict";
import test from "node:test";

// 手写的可见性来源与定时器：这样一个用例就能精确断言"隐藏时停表、回到前台补拍一次"，
// 不用等真实时间，也不依赖 DOM。
function harness(hidden = false) {
  const listeners = new Set();
  const timers = new Map();
  let nextId = 1;
  return {
    doc: {
      hidden,
      addEventListener(_type, listener) {
        listeners.add(listener);
      },
      removeEventListener(_type, listener) {
        listeners.delete(listener);
      },
    },
    setTimer(handler) {
      const id = nextId++;
      timers.set(id, handler);
      return id;
    },
    clearTimer(id) {
      timers.delete(id);
    },
    setHidden(value) {
      this.doc.hidden = value;
      for (const listener of listeners) listener();
    },
    /** 手动触发一"拍"：调用当前所有活动定时器的回调。 */
    fire() {
      for (const handler of [...timers.values()]) handler();
    },
    activeTimers: () => timers.size,
    listenerCount: () => listeners.size,
  };
}

test("可见时立刻开始按节奏跑", () => {
  const h = harness(false);
  let ticks = 0;
  const stop = startPolling(() => ticks++, 5000, h);

  assert.equal(h.activeTimers(), 1, "可见时应有活动定时器");
  assert.equal(ticks, 0, "不应在启动时立刻补拍");
  h.fire();
  h.fire();
  assert.equal(ticks, 2);
  stop();
});

test("切到后台停表，不再发请求", () => {
  const h = harness(false);
  let ticks = 0;
  const stop = startPolling(() => ticks++, 5000, h);
  h.fire();
  assert.equal(ticks, 1);

  h.setHidden(true);
  assert.equal(h.activeTimers(), 0, "隐藏后必须没有活动定时器——这正是省下的请求");
  h.fire(); // 即便有人手动驱动，也不该还有定时器
  assert.equal(ticks, 1, "隐藏期间不应再 tick");
  stop();
});

test("回到前台立刻补一次，然后恢复节奏", () => {
  const h = harness(false);
  let ticks = 0;
  const stop = startPolling(() => ticks++, 5000, h);

  h.setHidden(true);
  h.setHidden(false);
  assert.equal(ticks, 1, "回到前台应先补一次，不让用户白等一个间隔");
  assert.equal(h.activeTimers(), 1, "并恢复定时器");
  h.fire();
  assert.equal(ticks, 2);
  stop();
});

test("重复的可见性事件不会叠出多个定时器", () => {
  const h = harness(false);
  let ticks = 0;
  const stop = startPolling(() => ticks++, 5000, h);

  h.setHidden(false); // 已经是可见，再来一次可见事件
  h.setHidden(false);
  assert.equal(h.activeTimers(), 1, "不应累积定时器");
  h.setHidden(true);
  h.setHidden(true);
  assert.equal(h.activeTimers(), 0);
  stop();
});

test("停止函数清掉定时器与监听器（unmount 不留尾巴）", () => {
  const h = harness(false);
  const stop = startPolling(() => undefined, 5000, h);
  assert.equal(h.activeTimers(), 1);
  stop();
  assert.equal(h.activeTimers(), 0, "停止后不应再有定时器");
  assert.equal(h.listenerCount(), 0, "停止后不应再挂着 visibilitychange 监听器");
});

test("隐藏状态下启动：不跑，回到前台才跑", () => {
  const h = harness(true);
  let ticks = 0;
  const stop = startPolling(() => ticks++, 5000, h);
  assert.equal(h.activeTimers(), 0, "隐藏时启动不该开表");
  assert.equal(ticks, 0);
  h.setHidden(false);
  assert.equal(ticks, 1);
  assert.equal(h.activeTimers(), 1);
  stop();
});
