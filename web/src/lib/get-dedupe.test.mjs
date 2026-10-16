import { createGetDeduper } from "./get-dedupe.ts";
import assert from "node:assert/strict";
import test from "node:test";

// 可控时钟：跨过复用窗口不必真的等。
const clock = (t = 0) => ({
  t,
  now() {
    return this.t;
  },
});

test("同一个 GET 在同一瞬间只发一次，两个调用方拿到同一份结果", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });
  let loads = 0;
  const load = () => {
    loads++;
    return Promise.resolve({ n: loads });
  };

  const [a, b] = await Promise.all([d.run("k", load), d.run("k", load)]);
  assert.equal(loads, 1, "并发两次 run 应只触发一次 load");
  assert.deepEqual(a, { n: 1 });
  assert.deepEqual(b, { n: 1 });
});

test("窗口内的重复调用复用结果，窗口外重新取", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });
  let loads = 0;
  const load = () => {
    loads++;
    return Promise.resolve(loads);
  };

  assert.equal(await d.run("k", load), 1);
  c.t = 999;
  assert.equal(await d.run("k", load), 1, "窗口内应复用");
  assert.equal(loads, 1);

  c.t = 1000;
  assert.equal(await d.run("k", load), 2, "到达窗口边界应重新取");
  assert.equal(loads, 2);
});

test("不同 key 互不影响", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });
  const seen = [];
  const load = (v) => () => {
    seen.push(v);
    return Promise.resolve(v);
  };

  assert.equal(await d.run("a", load("a1")), "a1");
  assert.equal(await d.run("b", load("b1")), "b1");
  assert.equal(await d.run("a", load("a2")), "a1", "a 仍在窗口内");
  assert.deepEqual(seen, ["a1", "b1"]);
});

test("invalidate 之后必须重新取", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });
  let loads = 0;
  const load = () => {
    loads++;
    return Promise.resolve(loads);
  };

  assert.equal(await d.run("k", load), 1);
  d.invalidate();
  assert.equal(await d.run("k", load), 2, "作废后不该复用旧值");
  assert.equal(loads, 2);
});

// 这条是这段逻辑里最容易写错的地方：清空缓存并不够。一个在作废**之前**就已经发出的
// GET，会带着作废之前的数据回来；如果它照常落缓存，刚被写请求作废的旧值就又回去了，
// 于是"改完立刻读"读到写之前的旧值。
test("作废前发出的在途 GET 不得把旧值写回缓存", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });

  let releaseLate;
  const late = new Promise((resolve) => {
    releaseLate = resolve;
  });
  const inFlight = d.run("k", () => late);

  d.invalidate(); // 写请求到达
  releaseLate("写之前的数据");
  assert.equal(await inFlight, "写之前的数据", "在途请求仍须返回给它自己的调用方");

  let loads = 0;
  const got = await d.run("k", () => {
    loads++;
    return Promise.resolve("写之后的数据");
  });
  assert.equal(loads, 1, "作废后必须重新取，说明旧值没有落回缓存");
  assert.equal(got, "写之后的数据");
});

test("load 失败不落缓存，后续调用会重试", async () => {
  const c = clock();
  const d = createGetDeduper({ windowMs: 1000, now: () => c.t });
  let loads = 0;
  const load = () => {
    loads++;
    if (loads === 1) return Promise.reject(new Error("boom"));
    return Promise.resolve("ok");
  };

  await assert.rejects(() => d.run("k", load), /boom/);
  assert.equal(await d.run("k", load), "ok", "失败不该被缓存");
  assert.equal(loads, 2);
});
