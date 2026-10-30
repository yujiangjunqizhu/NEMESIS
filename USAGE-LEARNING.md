# 经验库与自我进化使用说明

本页说明平台如何把一次任务的结果沉淀成**跨任务经验**，以及如何把这些经验自动变成
planner/worker 的运行时提示。它不修改代码、不修改 `skills/` 文件，也不绕过证据规则。

## 0. 三样东西，别混

| 层 | 作用域 | 内容 | 谁会读 |
|---|---|---|---|
| 探索图（exploration graph） | 单个任务 | intent / fact / finding / hint | 本任务的 planner 与 worker |
| 经验库（task_learnings） | 跨任务 | 目标格式 + 漏洞类型 + 可复用模式 + 证据摘要 | 新任务的 planner/worker（top-5 召回）、`search_learnings` 工具 |
| 自我进化（evolution_proposals / prompt_overlays） | 跨任务、运行时 | 从经验自动生成的改进提示 | 活跃 overlay 会被注入 planner/worker |

经验库回答“以前类似目标出过什么问题”；自我进化回答“平台要不要因此改变自己的提示”。

## 1. 经验是怎么来的

### 自动提炼

任务进入 `done / failed / timeout` 后，Manager 异步执行一次
`db.DistillTaskLearnings(taskID)`，不阻塞状态写入。

- **正向经验**：只取状态为 `confirmed / fixed / resolved` 的 finding；`pending` 的猜测
  不会入库。
- **负向经验**：`blocked / exhausted` 的意图会生成“避开：…”经验，记录尝试方向、结果和
  `blocked_reason`，避免下个任务重复死路。
- 目标格式来自任务挂的产物（artifact format）；没有产物时记为 `unknown`。
- 同一模式用 fingerprint 去重；再次出现时增加 `seen_count`/`confirmations`，不会重复堆积。
- 任务会标记 `learnings_distilled_at`；需要复测后重新提炼时，用 UI 的「重新提炼」或 API。

### 手动提炼

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/api/tasks/12/learnings/distill
```

## 2. 经验怎么被使用

### 自动召回

planner 和 worker 每次运行会按“任务描述 + 目标 + 当前意图”检索 top-5 经验，注入到提示里，
措辞明确标注：**这是历史假设，必须用当前证据复验，不能直接当 finding**。

`agent` 里还有一个显式工具：

```text
search_learnings(q, format, vuln_class, limit)
```

返回结构的核心字段：

```json
{
  "learnings": [
    {
      "id": 3,
      "kind": "positive",
      "target_format": "elf",
      "vuln_class": "stack overflow",
      "title": "unbounded strcpy into fixed stack buffer",
      "pattern": "argv input copied without bounds check",
      "confidence": 0.9,
      "confirmations": 2,
      "false_positives": 0,
      "source_task_id": 12
    }
  ]
}
```

### 检索规则（当前实现）

- 结构化过滤：目标格式、漏洞类型。
- 排序：置信度、确认次数、误报扣分、关键词/短语命中、格式匹配。
- 不是向量检索：中文/技术词按短语和 bigram 匹配，语料变大后可以替换成 embedding，但
  API 形状不变。

## 3. 自我进化怎么发生

### 自动提案

任务提炼出新经验/强化旧经验后，平台会调用 `GenerateEvolutionProposals`：

- **正向提案**：同一 `target_format + vuln_class` 在至少 **2 个任务**中被确认
  （或同一模式被确认 ≥2 次），且置信度 ≥ 0.75。
- **负向提案**：同一格式的失败路径被至少 **2 个任务**重复撞到。
- 提案内容是一条可执行的排查提示，例如：
  > 当目标格式为 elf 且出现 stack overflow 线索时，优先按以下已验证经验排查：……。
  > 仍然必须用当前样本/请求复现并给出证据，不能仅凭经验就登记漏洞。

提案按内容指纹去重，状态从 `draft` 开始。

### 安全闸门与自动应用

默认 `evolution_auto=1`：提案通过安全扫描后**自动应用**，不逐条人工审批。

- 内容长度 ≤ 1200 字。
- 拒绝包含“忽略之前/绕过/关闭护栏/无需验证/直接报告/自动利用/exfiltr”等指令的内容。
- 不生成代码执行、不写文件路径、不包含目标凭据。
- 应用动作只是往 `prompt_overlays` 插入一条 active 记录，不改代码或 skill 文件。

关闭自动模式后，提案留在 `draft`，需要在「系统 → 自我进化」点「应用」：

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/api/evolution/auto \
  -H 'Content-Type: application/json' -d '{"enabled":false}'
```

### 运行时注入

`prompt_overlays` 中 `active=true` 且 `scope` 为 `planner` / `worker` / `all` 的提示，
会在对应 agent 的提示里注入（最多 5 条，按创建时间倒序）。注入块标明：

> 平台从已验证经验自动生成并应用；与当前证据冲突时以证据为准。

### 自动回滚

在「经验库」把某条经验标为**误报**时：

1. 该经验的 `false_positives` +1、置信度下调；
2. 所有 `source_learning_ids` 包含它的已应用提案自动变成 `rolled_back`；
3. 对应 prompt overlay 立即停用（`active=false`），后续运行不再注入。

也可以人工回滚：

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/api/evolution/proposals/7/rollback \
  -H 'Content-Type: application/json' -d '{"reason":"人工回滚"}'
```

## 4. 界面操作

### 系统 → 经验库（`/system/learnings`）

- 搜索标题/模式/漏洞类型，按格式过滤。
- 查看置信度、来源任务/漏洞、确认/误报/使用次数。
- 按钮：
  - **确认**：置信度 +0.05，confirmations +1；
  - **误报**：置信度 -0.25，false_positives +1，并触发相关 overlay 自动回滚；
  - **标记使用**：usage_count +1。
- 「重新提炼」：填任务 ID，强制重跑该任务的提炼（复测后状态变了时用）。

### 系统 → 自我进化（`/system/evolution`）

- 查看提案总数、已应用数、活跃提示数。
- 自动应用开关（默认开）。
- 「立即生成提案」：手动跑一次 `GenerateEvolutionProposals` + 自动应用。
- 提案列表：状态、来源经验、内容；draft 可手动应用，applied 可回滚。
- 当前生效的运行时提示（scope、使用次数、内容）。

## 5. API 一览

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/learnings?q=&format=&vuln_class=&task_id=&limit=` | 检索/列出经验 |
| GET | `/api/learnings/{id}` | 单条经验 |
| POST | `/api/learnings/{id}/feedback` | `{"signal":"confirmed"\|"false_positive"\|"used"}` |
| POST | `/api/tasks/{id}/learnings/distill` | 手动提炼任务经验 |
| GET | `/api/evolution` | 自动模式、提案、活跃 overlay |
| POST | `/api/evolution/generate` | 生成提案并（自动模式下）应用 |
| POST | `/api/evolution/auto` | `{"enabled":true/false}` |
| POST | `/api/evolution/proposals/{id}/apply` | 手动应用 |
| POST | `/api/evolution/proposals/{id}/rollback` | `{"reason":"..."}` |

示例：

```bash
TOKEN=<平台 JWT>
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8787/api/learnings?q=stack&format=elf'
```

## 6. 数据表（排查用）

```sql
-- 经验
SELECT id, kind, target_format, vuln_class, title, confidence,
       confirmations, false_positives, seen_count, source_task_ids
FROM task_learnings ORDER BY updated_at DESC LIMIT 20;

-- 提案
SELECT id, title, status, auto_applied, source_learning_ids, rollback_reason
FROM evolution_proposals ORDER BY updated_at DESC;

-- 生效提示
SELECT id, proposal_id, scope, active, use_count, left(content, 120)
FROM prompt_overlays WHERE active ORDER BY created_at DESC;

-- 某任务是否已提炼
SELECT learnings_distilled_at FROM tasks WHERE id = 12;
```

## 7. 边界与已知限制

- **不改代码、不改 skill 文件**：自我进化只影响运行时提示；要改技能文档仍需人工提交。
- **没有 A/B 效果评估**：当前闸门是“多任务证据 + 置信度 + 内容安全扫描”，不是“自动证明
  新提示提升命中率”。后续可以在基准集上做对照实验再决定是否保留。
- **没有向量语义检索**：关键词/短语排序，语料变大后可能漏召回。
- **负经验只来自 blocked/exhausted 意图**：更细的“参数不可注入”等否定结论目前仍是 fact，
  尚未全部转成经验。
- **经验可能过时**：目标版本变化后，旧经验仍有概率被召回；报告里必须保留“已复验”标记。
- **自动模式下仍可能学到坏模式**：安全闸门只拦截明显危险指令，不判断技术正确性；人工看到
  误报时务必在经验库标记，触发自动回滚。

## 8. 验证

```bash
NEMESIS_PG_PASSWORD=nemesisdev ./scripts/test.sh db
NEMESIS_PG_PASSWORD=nemesisdev ./scripts/test.sh agent
NEMESIS_PG_PASSWORD=nemesisdev ./scripts/test.sh server
```

覆盖：经验提炼/去重/格式过滤/反馈、负经验、提案生成、自动应用、内容安全拒绝、
误报级联回滚、planner/worker 注入。