"use client";

import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";

export type TokenTrendPoint = {
  date: string;
  input: number;
  output: number;
  cacheRead: number;
};

// 这张图由 dashboard 用 next/dynamic 懒加载。recharts 约 360 KB 原始 / 105 KB gzip，
// 加上它在 @/components/ui/chart 里的那层封装，是 dashboard 首屏最大的一块；而全仓库
// 只有这一处画图。静态引入等于让每个打开后台的人都先下完图表库。
//
// 所以这里只放图表本身：配色与格式化由调用方传进来，免得为了拿配置反过来 import 一份
// 带 recharts 的模块，把懒加载又绕回去。
export default function TokenTrendChart({
  data,
  config,
  formatValue,
}: {
  data: TokenTrendPoint[];
  config: ChartConfig;
  formatValue: (n: number) => string;
}) {
  return (
    <ChartContainer config={config} className="h-[200px] w-full">
      <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
        <CartesianGrid vertical={false} />
        <XAxis
          dataKey="date"
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 10 }}
          tickMargin={6}
          interval="preserveStartEnd"
        />
        <YAxis
          tickFormatter={(v) => formatValue(Number(v))}
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 10 }}
          width={44}
        />
        <ChartTooltip
          cursor={false}
          content={
            <ChartTooltipContent
              indicator="line"
              formatter={(value, name) => (
                <div className="flex w-full items-center justify-between gap-4">
                  <span>{config[String(name)]?.label ?? String(name)}</span>
                  <span className="font-mono font-semibold tabular-nums">{formatValue(Number(value))}</span>
                </div>
              )}
            />
          }
        />
        <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
        <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
        <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ChartContainer>
  );
}
