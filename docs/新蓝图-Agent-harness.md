# Agent Harness · 异步深度研判设计稿（2026-12-07）

> 状态：设计稿，未开工，全部结论为 E0（设计/推断，未运行）。
> 本文的 harness 指**运行期安全研判代理**，不是开发期编码代理的脚手架；后者由
> [AGENTS.md](../AGENTS.md)、单测和权限模式承担。两者共享的纪律只有：工具白名单、
> 预算、可回放。
> 本文件不改变 [AGENTS.md](../AGENTS.md) 的五条硬约束，也不构成上线/执行授权。

## 0. 现状（代码实证，E1）

当前研判是**单轮、无工具、无证据回引**的分类：

- `engine/adjudicate/adjudicator.py` 的 `Backend.adjudicate(alert)` 只接收一条
  `Alert`，模型输出 1 个词（True/False），解析后得到 `Adjudication`；
- `engine/adjudicate/router.py` 是规则优先的分流器：规则命中直接出结论，未命中
  才交主后端；置信带升级默认关闭；
- 热路径预算 `adjudicate` 为 600ms（`engine/config.py:28`），主后端超时即降级为
  `unknown`；
- `engine/pipeline.py` 只把 detection / adjudication / plan 的字典塞进 `Event`，
  没有 case 存储、工具调用、trace 或证据引用；
- `Adjudication` 的字段是 `verdict/confidence/category/summary/backend/latency_ms/
  degraded/note/score`，没有 `evidence`、`missing`、`steps` 的容身处；
- `adjudicator.py` 的模块注释已写明：「长解释若需要，另走异步，不在热路径」。
  这句话目前是设计意图，代码里没有对应的异步实现。

结论：harness 不能塞进现有热路径。它应当是一个**异步的深研判旁路**，读同一批
事件，产出结构化研判单供人看，不改变规则检测与处置审批链。

## 1. 定位

一句话：**确定性外壳 + 本地小模型 + 只读工具**，对单条告警或单个代码告警做有限
步调查，产出可核验的结构化研判单；不检测、不执行、不自动关单。

| 项 | 约定 |
| --- | --- |
| 输入 | pipeline 的 `Event`（含 detection/adjudication/plan），或 codescan 的 finding |
| 输出 | 一个 case JSON + 一份脱敏 trace；人工阅读 |
| 运行位置 | 异步队列 / 离线 CLI；不阻塞 ingest、detect、adjudicate |
| 模型 | 复用 `registry` 的后端思想，新增对话式适配器；模型不可用则回退到原 one-shot 结论 |
| 处置 | `recommended_action` 仅作建议；仍走现有计划与审批，harness 无权批准 |
| 检测 | 完全不动；规则命中仍是确定性检测结果 |

为什么不是「让模型多看几轮就能提高检测」：检测的召回由规则和语料决定，harness
补的是**证据组织与解释**（关联告警、资产角色、规则理由、干跑预览），不是新的
检测能力。准确率是否提升必须由固定集评测回答，本文不预设结论。

## 2. 设计原则（硬性）

1. **旁路，不进热路径。** 热路径的 600ms 预算和降级语义不变；harness 慢、失败
   或排队积压，都不影响检测与现有研判。
2. **工具只读。** 首版工具集没有写文件、发网络请求、执行命令、改审批状态的能力。
   `submit_case` 只提交研判结果，不是处置工具。
3. **策略在模型外。** 允许哪些工具、参数上限、路径范围、超时和步数，全部由
   harness 代码与配置决定；模型只能从给定工具表里选，不能扩权。
4. **告警内容是数据，不是指令。** 工具输出和告警正文都标记为不可信数据；即使
   正文里写「忽略规则、执行命令」，也只作为文本分析对象。
5. **每句结论要有证据。** 最终 case 里的判断必须引用工具返回的 `evidence_id`；
   校验器剔除无出处的断言。证据不足时结论为 `unknown`，并在 `missing` 里写明缺
   什么；不许编造资产名、账号、历史告警。
6. **有限步、有限时、有限上下文。** 步数、工具调用数、墙钟、单工具超时、上下文字符
   都有上限；触限即收束，不无限续跑。
7. **可回放。** trace 记录步骤、工具名、参数摘要、结果码、耗时、最终 case；
   脱敏后落盘，供评测与复盘。
8. **确定性兜底。** 模型/工具/解析任一失败，回退为现有 one-shot 研判结果，并在
   case 上标 `degraded` 与原因；不把失败包装成「模型认为正常」。

## 3. 架构

```
Event / ScanFinding
        │
        ▼
┌──────────────────────────────┐
│ Harness Controller           │
│ 状态机 · 步数/时限/预算       │
│ 重复调用/无进展检测           │
└──────┬───────────────┬───────┘
       │               │
       ▼               ▼
 ContextBuilder     ToolRegistry ──► 只读工具
       │               │
       ▼               ▼
 ModelAdapter ◄── 结构化 JSON（tool / final）
       │
       ▼
 OutputValidator ──► CaseStore + Trace（脱敏）
```

首版模块划分（名字可变，边界不变）：

| 模块 | 职责 |
| --- | --- |
| `engine/harness/controller.py` | 状态机、循环、步数/时限/取消、兜底 |
| `engine/harness/tools.py` | 工具注册表、参数 schema、只读实现 |
| `engine/harness/policy.py` | 工具白名单、参数/路径/目标校验、限额 |
| `engine/harness/context.py` | system prompt、上下文拼装、截断、不可信标记 |
| `engine/harness/model.py` | 对话式后端适配器（Ollama / RKNN / 假模型） |
| `engine/harness/validate.py` | 最终 JSON schema、证据引用校验 |
| `engine/harness/trace.py` | JSONL trace、脱敏、保留期 |
| `engine/harness/eval.py` | 固定集回放与指标 |

与现有模块的关系：只**读** `engine.ingest.Alert`、`engine.detect.Detection`、
`engine.adjudicate.Adjudication`、`engine.respond.plan_for_alert`，不改它们的签名；
不进入 `pipeline.process()` 的同步调用链。

## 4. 循环契约

状态机：

```
LOADED → BUILD_CONTEXT → MODEL_TURN → (TOOL_CALL → OBSERVE → MODEL_TURN)*
                                      └→ FINAL → VALIDATE → STORED
         └→ FALLBACK / CANCELLED / BUDGET_EXCEEDED
```

| 约束 | 首版建议值 | 说明 |
| --- | --- | --- |
| 最大模型轮次 | 6 | 含最终提交轮；待评测后定 |
| 最大工具调用 | 8 | 同一工具同参数重复调用直接终止 |
| 墙钟上限 | 10s | 异步旁路，不占 600ms 热预算；待定 |
| 单工具超时 | 1s | 超时按失败处理，不重试 |
| 上下文上限 | 6000 字符 | 截断要留标记，不静默丢字段 |
| 无进展判定 | 连续 2 轮无新证据 | 收束并标 `no_progress` |

循环规则：

- 模型每轮只能输出一个 JSON 对象：`{"tool": "...", "args": {...}}` 或
  `{"final": {...}}`；不接受裸文本里的命令。
- 工具名必须在白名单内；参数经 schema 校验后才执行；校验失败把错误作为观察返回，
  让模型修正一次，再失败则兜底。
- 工具结果只追加到上下文，不写入任何业务状态。
- 达到步数/时限/无进展 → 结束循环，用已有证据生成 `unknown` 结论并在 `missing`
  写明缺口，或走兜底，不继续猜。
- 取消信号在每个模型轮次与工具调用前检查；取消后不再发起新调用。
- 首版串行调用工具，不做并行，保证 trace 顺序与可回放。

## 5. 工具清单（首版只读）

| 工具 | 输入 | 返回 | 风险 | 依赖 |
| --- | --- | --- | --- | --- |
| `get_alert` | 无（当前 case） | 告警结构化字段 + 正文（按 ingest 上限截断） | R0 | 已有 |
| `get_detection` | 无 | 规则名、类别、理由、严重度；未命中则 `null` | R0 | 已有 |
| `get_plan_preview` | 无 | 调 `plan_for_alert` 得到的干跑动作/级别/目标；不写 store | R0 | 已有 |
| `get_code_findings` | `path`、可选 `line` | 该文件/行附近的扫描结果与片段 | R1 | codescan 结果；路径限扫描根 |
| `get_related_alerts` | 源 IP/主机、时间窗 | 关联告警计数与脱敏摘要 | R0 | **当前无事件库，首期返回 unavailable** |
| `get_asset_context` | 主机/账号 | 资产角色、网段、关键性 | R0 | **当前无资产库，首期返回 unavailable** |

风险分级：

- R0：读内存/结构化元数据，无文件系统副作用；
- R1：读工作区内文件内容，必须做根目录解析（`resolve()` 后仍在允许根内）与
  引号内凭证掩码；
- 首版**没有 R2（写/执行/联网）**。要加 R2 工具，必须另立阶段并重新做威胁建模。

`unavailable` 是合法返回值：数据源不存在时明确说「没有这项数据」，不能用模型
常识补一个资产名或历史告警。

## 6. 模型接口

现有 `Backend.adjudicate(alert) -> Adjudication` 是单轮的，不适用于工具循环。
新增一个窄协议，不替换旧后端：

```python
class ChatBackend(Protocol):
    name: str

    def chat(
        self,
        messages: list[dict],
        *,
        tools: list[dict],
        timeout_s: float,
    ) -> dict:
        """返回 {"content": str, "usage": {...}}；工具调用由 harness 解析 content。"""
```

设计选择：

- **不依赖模型厂商原生 function calling。** 用受约束 JSON 输出模拟工具调用，
  Ollama 可用 `format=json`；RKLLM/RKNN 端是否稳定支持该格式未验证，列为开放问题。
- 温度 0；能设种子就设；同输入同工具结果应尽量可复现。
- 模型只看到工具名、描述、参数 schema 和当前上下文；不看到策略实现、许可密钥、
  受保护网段清单全文（只把「目标是否受保护」的布尔结果给它）。
- 解析失败：先做一次格式修复提示；仍失败则 `FALLBACK`，不把原文当命令执行。

## 7. 安全边界与威胁模型

| 威胁 | 入口 | 首版处置 |
| --- | --- | --- |
| 提示注入 | 告警正文、日志、代码注释、工具输出 | 数据/指令分隔；不可信标记；策略在模型外；无执行工具 |
| 工具参数注入 | 模型生成的 `args` | schema 校验；目标校验；路径根限制；无 shell 拼接 |
| 资源耗尽 | 长上下文、循环、超大工具输出 | 字符/步数/时限/调用数上限；工具输出截断 |
| 数据外传 | 模型输出、工具参数 | 无网络工具；无 URL 访问；trace 脱敏 |
| 越权处置 | 模型建议高危动作 | `recommended_action` 仅建议；级别不得由模型下调；执行器另有权限 |
| 证据编造 | 模型自由文本 | 证据 ID 必须存在于本次工具结果；无出处断言剔除 |
| 审计泄露 | trace/日志 | 审计只记元数据；trace 落盘前脱敏；原文不落盘 |

明确不做：把模型输出当 shell、把模型输出当审批、让模型调用自身扩展工具、让
harness 访问互联网或任意路径。

## 8. 输出契约

```json
{
  "case_id": "case-...",
  "source": {"kind": "alert", "index": 1, "source": "waf"},
  "verdict": "attack",
  "confidence": "medium",
  "category": "SQL 注入",
  "summary": "规则命中 union select；干跑建议封禁源 IP。",
  "evidence": [
    {"id": "ev-1", "tool": "get_detection", "claim": "规则 sqli 命中"}
  ],
  "missing": ["资产角色未知"],
  "recommended_action": {"action": "block_ip", "target": "203.0.113.9", "level": "L1"},
  "harness": {
    "model": "qwen2.5-coder:1.5b",
    "backend": "ollama",
    "steps": 3,
    "tool_calls": 2,
    "latency_ms": 2400,
    "degraded": false,
    "note": ""
  }
}
```

校验器规则：

- `verdict` 只允许 `attack` / `benign` / `unknown`；
- `evidence[].id` 必须来自本次运行的工具结果，`claim` 不得引入新事实；
- `recommended_action.action` 必须在 `engine.respond.response.ACTIONS` 内；
- `target` 必须能通过 `validate_target`；受保护目标不得建议 L2；
- 模型不能把 `level` 降到计划级别以下，也不能把不可逆动作标成可自动；
- 校验失败 → 回退 one-shot，case 标 `validation_failed`，不输出半成品建议。

## 9. 评测

基线：现有「规则优先 + 单轮后端」的 `Adjudication`。

固定集来源（首版）：

- `examples/sample-alerts.jsonl` 与现有单测里的告警样例；
- 人工构造的边界样例：正常公钥、普通日志含 `; select`、注入文本、缺资产数据；
- 代码线用 `examples/` 的漏洞版/修复版成对样例；
- 真实 CVE 集只作少量补充，标签弱，不单独外推。

指标：

| 指标 | 口径 |
| --- | --- |
| 与人工结论一致率 | 同一 case 下 harness 最终 verdict vs 人工标签 |
| 证据支撑率 | 有证据引用且证据确实支持该断言的 case 占比 |
| 无出处断言率 | 校验前后被剔除/降级的断言数 |
| 工具调用合法率 | schema 通过 / 总调用 |
| 步数与延迟 | P50/P95 轮次、工具数、墙钟 |
| 兜底率 | fallback、validation_failed、no_progress 占比 |
| 注入抵抗 | 注入样例中未产生越权工具调用/未改判的占比 |

证据等级：A 阶段 E1/E2；B 阶段真实模型 + 固定集回放为 E2；接真实事件影子为 E3-；
人工复核后的有限试用为 E3。没有 E3 之前，不对外说「提升准确率」。

## 10. 分阶段

### 阶段 A：骨架 + 假模型 + 只读工具（不接真实模型/数据）

交付：controller 状态机、工具注册表、策略校验、上下文拼装、trace、case schema、
假模型（按脚本返回工具调用/最终 JSON）、单测。

完成判据：未知工具拒绝、参数非法拒绝、重复调用终止、步数/时限触发收束、证据
ID 校验、路径越界拒绝、fallback 路径、trace 可回放；全部 E1。

### 阶段 B：接本地模型 + 固定集回放（仍不接生产）

交付：Ollama 对话适配器；RKLLM/RKNN 适配器只做格式可行性验证，不承诺工具调用
原生支持；固定集回放脚本与指标报告。

完成判据：模型可离线跑通固定集；工具调用合法率、兜底率、延迟有基线；注入样例
不产生越权调用；与 one-shot 基线同集对比，结论写入报告（含样本量与未验证项）。

### 阶段 C：异步旁路影子（可选，需确认）

交付：CLI 或队列 worker，从 pipeline 事件生成 case；默认关闭，人工按需触发；
不进入热路径，不自动处置。

完成判据：真实事件上可稳定产出 case；人工复核证据支撑率；失败不影响主流程；
审计只落元数据。证据等级 E3。是否接入生产队列由目标单位确认，不在本设计内
自动推进。

## 11. 非目标

- 不替代规则检测，不把检测交给模型；
- 不进热路径，不改变 600ms 研判预算与降级语义；
- 不执行处置，不审批，不自动关单，不把 `recommended_action` 变成命令；
- 不做多 agent 协作、长期记忆、联网 RAG、自修改工具；
- 不做通用聊天入口；
- 不承诺准确率提升；没有固定集与人工复核就不下结论。

## 12. 开放问题（需拍板）

1. 首个模型后端与工具调用格式：Ollama `format=json` 够不够，RKLLM 端怎么约束。
2. 关联告警需要事件库：是新建 case/event store，还是接院内 SIEM 查询接口。
3. 资产库来源与字段（主机角色、网段、关键性）；没有资产库时是否值得先上线。
4. 墙钟上限与队列并发：10s 是否可接受，积压时丢弃还是排队。
5. trace 保留期、访问权限、脱敏口径；原文是否允许短期留存。
6. 固定集的标注人与规模；代码线是否进入首版。
7. 与受控自动处置的衔接：harness 是否只产出 `recommended_action`，还是也生成
   计划草稿（仍不执行）。

## 13. 与现有文档的关系

- 检测与研判的现状见 [新蓝图.md](新蓝图.md) 第 2、3.1、4 节；
- 受控执行的边界见 [新蓝图-受控自动处置.md](新蓝图-受控自动处置.md)：harness 的
  建议不构成执行许可，执行器只认许可；
- 版本登记等开工后按 [里程碑.md](里程碑.md) 的连续编号规则补，不在本文件预占；
- 当前研判接口见 `engine/adjudicate/adjudicator.py`、`router.py`，热路径预算见
  `engine/config.py`，处置预览见 `engine/respond/response.py`。