// 同一瞬间发出的相同 GET 合并成一次请求，外加一个很短的复用窗口。
//
// 抽成独立模块是为了能直接测：api.ts 依赖 @/ 路径别名，node:test 里引不动，而这里
// 恰好是有状态、最容易写错的那部分（进行中的请求表、写请求作废缓存、代际计数）。
//
// 关于两个容易搞错的地方：
//   - windowMs 必须小于应用自己最短的轮询间隔。sessions-tab 每 2s 拉一次进度，
//     窗口比它长，进度看起来就是卡住的。它把"同一瞬间的重复"收成一次，不是缓存层。
//   - invalidate() 不能只是 clear()。清空之后，一个在作废之前就已经发出的 GET 仍会
//     带着旧数据回来，若照常落缓存，就把刚作废的值又放回去了。所以用代际计数，
//     只允许代际一致的 GET 落缓存。

export type GetDeduperOptions = {
  windowMs: number;
  /** 可注入的时钟，测试用来跨过复用窗口而不真的等待。 */
  now?: () => number;
};

export type GetDeduper = {
  /** 取 key 对应的值；命中窗口或已有在途请求时不再调用 load。 */
  run: <T>(key: string, load: () => Promise<T>) => Promise<T>;
  /** 作废全部缓存与在途记录（写请求后调用）。 */
  invalidate: () => void;
};

export function createGetDeduper({ windowMs, now = Date.now }: GetDeduperOptions): GetDeduper {
  const cache = new Map<string, { at: number; value: unknown }>();
  const inflight = new Map<string, Promise<unknown>>();
  let generation = 0;

  return {
    run<T>(key: string, load: () => Promise<T>): Promise<T> {
      const hit = cache.get(key);
      if (hit && now() - hit.at < windowMs) {
        return Promise.resolve(hit.value as T);
      }
      const pending = inflight.get(key);
      if (pending) {
        return pending as Promise<T>;
      }
      const generationAtStart = generation;
      const request = load()
        .then((value) => {
          if (generationAtStart === generation) {
            cache.set(key, { at: now(), value });
          }
          return value;
        })
        .finally(() => {
          inflight.delete(key);
        });
      inflight.set(key, request);
      return request;
    },

    invalidate() {
      generation++;
      cache.clear();
      inflight.clear();
    },
  };
}
