# 人工复核

> 目的：把 `bench/real/annotations.jsonl` 的候选级自动标签变成可引用的基准，
> 至少两名独立复核者逐条判定，分歧由第三人仲裁。
> 本目录只提交这份说明；生成的 `packet-*.csv` 与 `merged.json` 含源码或判定明细，
> 已在 `.gitignore` 中排除。

## 为什么需要人工复核

- `true` 只表示“漏洞版命中 CVE 改动行附近、类型一致”，不证明命中了该 CVE 的根因；
- `review_fixed` 可能是规则误报，也可能是修复不完整；
- `unknown` 只表示“与这个 CVE 无关”，不等于误报；
- 模型判真不是确认：1.5B 在真实代码上几乎不判否。

在复核完成前，这些标签只能用于开发观察，不能写进对外基线或验收材料。

## 流程

```bash
# 1. 生成两份顺序不同的复核表（需要本地语料 bench/real/corpus）
python3 bench/real/review.py build --out bench/real/review

# 2. 两名复核者各自填写 verdict / note 列
#    判定词：real / false_positive / policy / unsure

# 3. 合并并看一致性
python3 bench/real/review.py merge \
  bench/real/review/packet-1.csv bench/real/review/packet-2.csv \
  --out bench/real/review/merged.json
```

复核表按种子打乱顺序，同一复核者复跑顺序不变，不同复核者顺序不同，避免互相抄结论。
硬编码凭证的引号内容在生成时已掩码成 `***`，复核者按变量名、上下文与调用方式判断；
需要看原值时在授权环境里直接查语料，不要把原值填回复核表。

## 判定口径

| verdict | 含义 | 后续处理 |
| --- | --- | --- |
| `real` | 确认是真实漏洞 | 可作正例；记录可利用前提 |
| `false_positive` | 规则误报 | 可作负例；考虑补静态证明或规则排除 |
| `policy` | 按项目口径仍要报（演示值、占位符、常量路径等），但不是可利用漏洞 | 单独统计，不混入精确率 |
| `unsure` | 无法判定 | 交第三人仲裁；不要猜 |

`merged.json` 只含 id、自动标签、各复核者判定与一致性，不含源码。`summary.by_auto_label`
给出每个自动标签下的一致/分歧/未完成数量，`disputes` 是待仲裁 id 列表。

## 一致性口径

- `agree`：所有复核者给出相同且有效的判定；
- `disagree`：至少两人给出不同判定；
- `incomplete`：有人留空或填了不在词表里的值。

两名复核者的一致率只是起点，不是正确率；分歧必须仲裁，仲裁结论另存，不要覆盖原始表。

## 边界

- 复核表含第三方源码片段，按敏感资料保管，不提交、不外发、不贴进工单；
- 只覆盖五类标准类型与当前规则能命中的候选，规则漏掉的漏洞不在表内；
- 复核结论绑定规则指纹与语料哈希；规则或语料变了要重新生成复核表。
