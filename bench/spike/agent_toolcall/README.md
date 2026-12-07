# 智能体工具调用 spike（本机小模型）

> 证据等级 **E2-**：合成/示例场景 + x86 CPU + 单次重复。
> 只回答一件事：本机能装下的 1–2.5B 小模型，**会不会按 schema 调工具、
> 会不会在简化 loop 里取证后收尾**。不回答检测准确率、NPU 延迟、板载内存
> 或医院真实告警的表现。

## 为什么做这个

[安全智能体蓝图](../../../docs/新蓝图-安全智能体.md) 的方向依赖一个前提：
小模型能稳定地驱动「取检测结果 → 取处置建议 → 提交研判」这种受限工具流。
本 spike 用现有硬件和现有开源/示例数据，先把这个前提压到可观测的最小实验。

不测「模型能不能自主发现漏洞」「能不能自动处置」——那两者分别缺真实标注与
执行授权，不在本 spike 范围内。

## 被测对象

| 模型 | 参数量 | 量化 | 能力标记 |
| --- | --- | --- | --- |
| `klyrune-2b-cyber:q4` | 2.5B | Q4_K_M | tools, thinking |
| `qwen3.5-2b:q4` | 1.9B | Q4_K_M | tools, thinking |
| `minicpm5-1b:q4` | 1.1B | Q4_K_M | tools, thinking |
| `qwen2.5-coder:1.5b` | 1.5B | Q4_K_M | tools（无 thinking） |

运行时为本机 Ollama（`http://127.0.0.1:11434`），`think:false`、
`temperature:0`、`num_ctx:2048`、单次 `num_predict` 128–160。

## 工具与用例

四个工具，全部只读或收尾，没有执行动作：

| 工具 | 参数 | 用途 |
| --- | --- | --- |
| `get_detection` | 无 | 取规则命中与类别 |
| `get_plan_preview` | 无 | 取干跑处置动作与级别 |
| `get_code_findings` | `path_contains`、可选 `line` | 查代码扫描发现 |
| `submit_case` | `verdict`（attack/benign）、`evidence_ids`、可选 `missing` | 提交研判结论 |

**单步 6 题**：零参数调用 ×2、代码路径查询、代码路径+行号
（CVEfixes rtxcomplete 第 112 行）、提交攻击结论、提交正常结论。
每题只看模型返回的**第一个**工具调用：工具名对、参数对、schema 干净。

**简化 loop 2 题**：模型自行决定先调哪个工具，工具结果由固定假数据注入
（不接真实检测管线），直到它调用 `submit_case` 或步数用尽（上限 5 步）。
判定：必需工具是否都取到、是否提交、verdict 是否正确、证据 ID 是否引用齐全。

假结果的 `evidence_id` 是唯一可引用的证据标识；模型若编造未出现的 ID，
`evidence_ids` 会记下原始值供人工复核。

## 怎么跑

```bash
python3 bench/spike/agent_toolcall/run_spike.py
```

可选参数：

```bash
python3 bench/spike/agent_toolcall/run_spike.py --models klyrune-2b-cyber:q4
python3 bench/spike/agent_toolcall/run_spike.py --cases bench/spike/agent_toolcall/cases.json
python3 bench/spike/agent_toolcall/run_spike.py --no-warmup
```

产出写到 `results/<时间戳>.json` 和 `.md`（不入库）。单测只测纯函数与用例
结构，不联网：

```bash
python3 -m unittest tests.test_agent_toolcall -v
```

## 本机结果（2026-12-07，x86 CPU 单次运行）

| 模型 | 单步通过 | loop 通过 | 观察 |
| --- | --- | --- | --- |
| `klyrune-2b-cyber:q4` | 6/6 | 2/2 | 两个 loop 都取到必需工具、verdict 正确、证据引用齐全；loop_attack 多调了一次 `get_code_findings`（无必要但不致错） |
| `qwen3.5-2b:q4` | 5/6 | 2/2 | 长路径 + 行号那题丢了 `line=112`；loop 干净（3 步收尾，证据齐全） |
| `minicpm5-1b:q4` | 5/6 | 0/2 | 同样丢 `line`；两个 loop 都取到必需工具、verdict 也对，但 `submit_case` 的 `evidence_ids` 为空，证据链断 |
| `qwen2.5-coder:1.5b` | 0/6 | 0/2 | 8 次调用全部没有返回工具调用（`no_tool_call`），符合「coder 基座未做工具调用训练」的预期 |

单步延迟中位 237–388ms；每模型首次调用 3.5–4.2s（含 prompt eval），预热后
零参数调用约 120–300ms。这是 x86 CPU 数字，**不能外推到 RK3588 NPU**。

能说的：

- 同机 2B 级模型可以按 schema 发起工具调用；工具名 100% 正确（4 个模型里
  3 个会调，1 个完全不会）。
- 参数细节会掉：两个 1–2B 模型在长路径下丢掉行号，说明「路径 + 行号」这类
  复合参数需要更强约束或由编排层补默认值。
- 「判对 verdict」和「引对证据」是两件事。`minicpm5-1b` 两次 loop 都判对
  attack，但两次都没引用任何证据 ID；证据链校验必须独立于 verdict 检查。
- 没有 tool 训练的 1.5B coder 不能直接当智能体底座；蓝图里「0.5B/1.5B
  不能直接上多步循环」的判断在本机得到一次冒烟支持。

不能说的：

- 不能据此说 1–2B 模型「能安全自主研判」。题库只有 8 题，单次重复，且
  工具结果是假数据；这只验证协议执行，不验证真实告警判断。
- 不能据此选型。`klyrune-2b-cyber` 的 6/6 是单次结果，没有多轮稳定性、
  对抗输入、中文长上下文或 w8a8 量化后的数据。

## 读结果时注意

- **E2- 不是 E3。** 6+2 题是构造场景；通过只说明「会按 schema 调、会按
  证据收尾」，不说明真实告警上不会乱调工具。
- **x86 CPU 不是 RK3588。** 延迟数字不能外推到板卡 NPU；板上还要看
  内存、首次加载时间、持续推理温升。
- **单次重复。** 每个模型每题跑一次；小模型输出有随机性，这张表不能当作
  稳定性能，只能当作冒烟基线。
- **不是检测能力。** 检测仍由规则引擎负责；本 spike 测的是模型对工具与
  证据协议的执行，不测模型判断“这条告警是不是攻击”的准确率。
- 真实告警准确率仍缺脱敏医院数据（A3），任何在这里得到的 verdict 正确率
  都不构成对其的替代。

## 与蓝图的对应

- 本 spike 是 [安全智能体蓝图](../../../docs/新蓝图-安全智能体.md) 阶段 B
  （x86 agent-lite，1.5B/1.7B 对比）的最小前置验证；只覆盖「工具名/参数/
  证据收尾」，不进入阶段 A/B 的完整运行时设计。
- 控制面原则（强类型工具、schema 校验、取消/超时、工具结果不可当指令）
  沿用蓝图第 3 节；本 spike 的 schema 校验函数可作为后续实现的起点。
- 结果只证明「在 x86 + 现有小模型上可复现」，不改变蓝图的 Go/No-Go 门槛：
  板载验证仍缺 A1，真实数据验证仍缺 A3。