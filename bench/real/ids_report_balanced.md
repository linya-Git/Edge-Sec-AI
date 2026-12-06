# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 2026-12-05T23:17:07-0700。证据级别：E3-。
> E3-：使用真实 CIC-IDS2018 样本，但标签未经逐条人工复核，日期/攻击类型/切分覆盖有限；不能外推至生产、院内流量或未覆盖攻击类型，也不能单独作为部署/A4 通过证据。
> 只评数值 flow 特征 → attack/benign 的研判层，不喂文本检测层；不是生产效果或部署建议。

## 数据与可复现标识

| 文件 | 清洗后行数 | SHA-256 |
| --- | ---: | --- |
| `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv` | 331100 | `b0534c5d7d8b41e03df71c6966c995d116a8ed28e61f377c8b14cdf5d28f4edf` |

- 标签：{"Benign": 238037, "Infilteration": 93063}
- 非有限/缺失单元：5838（保留 NaN，不静默丢弃）

## 切分

协议：temporal 0.80/0.20；训练 264880 行、攻击 82305；测试 66220 行、攻击 10758。

- train 时间：2018-03-01T01:00:00 .. 2018-03-01T10:43:52
- test 时间：2018-03-01T10:43:52 .. 2018-03-01T12:59:59
- 切分边界：train_max=2018-03-01T10:43:52；test_min=2018-03-01T10:43:52

## 测试集实际覆盖（数据范围口径）

| 类别 | 训练行数 | 测试行数 |
| --- | ---: | ---: |
| Benign | 182575 | 55462 |
| Infilteration | 82305 | 10758 |

- 测试日期：2018-03-01 .. 2018-03-01（共 1 组）
- 测试集实际有攻击类：Infilteration
- 数据集中有、但测试集缺失的攻击类：无

> 某类测试行数为 0 时，该类 recall 不可计算；不得把整体 recall 当作该类表现。

## 模型与运行配置

`sklearn.ensemble.HistGradientBoostingClassifier`；max_iter=200；learning_rate=0.1；
random_state=42；early_stopping=False；
class_weight=balanced；headline threshold=0.5。

## 主要工作点（Recall 与 FPR 同行）

| accuracy | precision | recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: |
| 0.7516 | 0.3546 | 0.6449 | 0.4576 | 0.2277 |

## 按攻击类拆分（同一测试集，非完整 one-vs-rest）

| 攻击类 | 测试支持数 | recall | precision | FPR | 混淆（本类 TP/FN + 全部 benign FP） | class_weight | threshold | 测试集缺失 |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: | --- |
| Infilteration | 10758 | 0.6449 | 0.3546 | 0.2277 | TP=6938 FN=3820 FP_benign=12628 | balanced | 0.50 | 否 |

> FPR 用同一测试集的全部 benign 计算；其他攻击类的样本不计入本类 TP 或 FP，类间混淆不当作误报。测试集缺失的类 recall 记 N/A，不代表模型不会漏报该类。

## 延迟（x86 开发机，不代表板端）

- 模型加载前已完成；单条热路径 `predict_proba`，含 sklearn 调用、不含 CSV 清洗/模型加载；抽样 seed=7，n=2000。
- P50 13.4287 ms；P95 37.2855 ms；max 1211.4616 ms。

## 不可外推边界

- 1 个数据文件；数据集含攻击类：Infilteration；测试集实际覆盖攻击类：Infilteration；不能外推未覆盖日期或攻击类型
- 标签沿用数据集原始标注，未逐条人工复核
- 只评研判层数值 flow 特征；不代表文本检测层或生产效果

**不可省略声明**：本报告仅代表上述 SHA-256 数据文件、切分边界、模型参数、class_weight 与阈值；不代表其他日期、攻击类型、真实部署或生产效果。E3- 不因样本量增加自动升级。
