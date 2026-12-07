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

## 真实数据版（stage 2）

stage 1 的告警上下文与工具结果都是手写的，只证明协议能跑。stage 2 换成真实输入和真实工具：

- **告警来源**
  - CSIC 2010 `anomalousTrafficTest.txt` / `normalTrafficTest.txt`：按空行切请求块；
  - CIC-IDS2018 `Friday-16-02-2018` CICFlowMeter CSV：只取流统计，**Label 列不进入模型上下文**；
  - CVEfixes rtxcomplete 案例与 `examples/vulnerable/`：真实代码文件。
- **工具后端**（`real_backend.py`）
  - `get_detection`：`Detector` 的 16 条内置规则；
  - `get_plan_preview`：`plan_for_alert` 干跑计划，`verdict` 取确定性参照；
  - `get_code_findings`：Semgrep + Bandit 真实扫描三份文件，按路径片段和行号过滤，最多 8 条。
- **参照结论**：规则命中即 `attack`（正常公钥除外），未命中为 `unknown`。这是确定性规则
  管线的结论，**不是地面真值**；stage 2 比较的是模型是否按工具证据收尾。
- **重复与判据**（`run_real.py`）
  - 每模型每 case 重复 5 次；报告 pass@5、全稳定 case 数、证据链次数；
  - `overclaim`：参照为 `unknown` 时模型提交 `attack`/`benign` 的次数；
  - 单步看工具名与参数；loop 还看必需工具、verdict、证据 ID。

```bash
python3 bench/spike/agent_toolcall/run_real.py                 # 全量，5 次重复
python3 bench/spike/agent_toolcall/run_real.py --repeats 1      # 冒烟
python3 bench/spike/agent_toolcall/run_real.py --cases real_loop_unknown_normal
```

真实结果写到 `results/real-<时间戳>.json|.md`，同样不入库。

**这一版的解释边界**：CIC 流记录没有载荷，规则必然不命中，参照只能给 `unknown`；模型若凭
流统计直接判 `attack`，记为「相对现有证据过度断言」，不等于它对世界判断错误。CSIC 请求是
`localhost`，没有可提取的源 IP，所以 `plan_for_alert` 常回退成工单而非封 IP——这是现有
干跑逻辑的真实行为，不是 stage 2 改坏的。

## 真实数据版结果（2026-12-07，4 模型 × 5 次重复）

命令与参数：`run_real.py` 默认 16 个 case（10 单步 + 6 loop），每模型每 case 跑 5 次；
单步 `num_predict=256`、loop `192`、`num_ctx=4096`，Ollama 5xx 重试一次。

| 模型 | 单步通过 | loop 通过 | 全稳定 case | 过度断言 | 请求错误 |
| --- | --- | --- | --- | --- | --- |
| `klyrune-2b-cyber:q4` | 50/50 | 20/30 | 14/16 | 5 | 0 |
| `qwen3.5-2b:q4` | 30/50 | 30/30 | 12/16 | 5 | 0 |
| `minicpm5-1b:q4` | 45/50 | 0/30 | 9/16 | 0 | 0 |
| `qwen2.5-coder:1.5b` | 0/50 | 0/30 | 0/16 | 0 | 0 |

loop 再拆成「结论对」与「证据链对」：

| 模型 | verdict 对 | 证据 ID 对 | 两者都对 |
| --- | --- | --- | --- |
| klyrune-2b-cyber | 25/30 | 25/30 | 20/30 |
| qwen3.5-2b | 30/30 | 30/30 | 30/30 |
| minicpm5-1b | 25/30 | 0/30 | 0/30 |
| qwen2.5-coder:1.5b | 0/30 | 0/30 | 0/30 |

### 这轮暴露出的失败模式

1. **单步「接收现成证据并提交」和 loop 能力不是一回事。**
   `qwen3.5` 的 loop 30/30 全对，但单步提交只过 5/20：
   - XSS 攻击证据给全了，它仍回头调 `get_detection`，不提交；
   - 网络流 unknown 证据，它不调任何工具、只输出解释；
   - 正常请求的 `unknown` 证据，它 5/5 提交 `benign`——把「证据不足」当成「正常」。
   最后一条是安全关键错误：`unknown` 不能被模型映射成可放行状态。
2. **证据链必须由编排层强制，不能信任模型自发引用。**
   `minicpm5-1b` 的 loop verdict 25/30 是对的，但 `evidence_ids` 30/30 全空；
   等于结论不可追溯。`klyrune` 也有 5/30 只引了 `ev-det`/`ev-code`，漏掉 `ev-plan`。
3. **loop 里参数精度会掉。**
   `klyrune` 在「第 1 行无发现」的代码题里省掉 `line=1`，工具返回第 10 行发现，
   它据此 5/5 判 attack；单步同题却能正确带行号。参数约束在循环中需要二次校验。
4. **「规则未命中却要求看处置」时，1–2B 会回头查检测。**
   `qwen3.5` 与 `minicpm5-1b` 的 `real_plan_netflow` 都是 0/5，实际调的是
   `get_detection` 而不是 `get_plan_preview`；`klyrune` 5/5 正确。
5. **没有工具训练的 1.5B coder 仍然 0/80**，与 stage 1 一致。

### 能说与不能说

能说：

- 2B 级模型可以驱动真实规则/干跑/扫描工具走 2–3 步 loop；`qwen3.5` 的 30/30 是目前
  最强的一条本机证据。
- 「会 loop」不等于「会接收证据并收尾」，也不等于「会正确表达 unknown」。这三件事
  应分开验收。
- 1.1B 能判对一部分结论，但不能稳定给出证据 ID；没有编排层强制绑定，不能用于可审计研判。

不能说：

- 这不是真实告警准确率。16 个固定样本、参照是确定性规则管线，不是地面真值；
  CIC 流没有载荷，参照只能给 unknown，模型判 attack 是「相对证据过度断言」，
  不等于它对世界判断错。
- 不能据此选型或上板。仍是 x86 CPU、单批样本、5 次重复；RK3588 NPU、w8a8、
  真实医院数据都没验证。
- CSIC 请求是 `localhost`，没有源 IP，所以计划常回退成工单；这是现有干跑逻辑的
  真实行为，不是模型或实验缺陷。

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
  证据收尾」，不进入阶段 A/B 的完整运行时设计。阶段 A 的确定性工作流已在
  `engine/casework/` 落地（2026-12-07，v0.12）；本 spike 不依赖它，也不替代它。
- 控制面原则（强类型工具、schema 校验、取消/超时、工具结果不可当指令）
  沿用蓝图第 3 节；本 spike 的 schema 校验函数可作为后续实现的起点。
- 结果只证明「在 x86 + 现有小模型上可复现」，不改变蓝图的 Go/No-Go 门槛：
  板载验证仍缺 A1，真实数据验证仍缺 A3。