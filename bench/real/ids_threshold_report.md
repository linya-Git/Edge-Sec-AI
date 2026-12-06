# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 2026-12-05T22:52:27-0700。证据级别：E3-。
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

## 模型与运行配置

`sklearn.ensemble.HistGradientBoostingClassifier`；max_iter=200；learning_rate=0.1；
random_state=42；early_stopping=False；
class_weight=none；headline threshold=0.5。

## 主要工作点（Recall 与 FPR 同行）

| accuracy | precision | recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: |
| 0.8865 | 0.7303 | 0.4781 | 0.5779 | 0.0342 |

## 阈值扫描（相同拟合模型，仅改变判定阈值；none/balanced 相邻并列）

| threshold | class_weight | recall / FPR（同格并列） | 混淆矩阵 | 数据范围 | 等级 | 单点边界声明 |
| ---: | --- | --- | --- | --- | --- | --- |
| 0.00 | none | 1.0000 / 1.0000 | TP=10758 TN=0 FP=55462 FN=0 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.00、class_weight=none 取得 recall=1.0000 / FPR=1.0000；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.00 | balanced | 1.0000 / 1.0000 | TP=10758 TN=0 FP=55462 FN=0 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.00、class_weight=balanced 取得 recall=1.0000 / FPR=1.0000；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.05 | none | 0.9998 / 0.9834 | TP=10756 TN=918 FP=54544 FN=2 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.05、class_weight=none 取得 recall=0.9998 / FPR=0.9834；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.05 | balanced | 0.9999 / 0.9917 | TP=10757 TN=460 FP=55002 FN=1 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.05、class_weight=balanced 取得 recall=0.9999 / FPR=0.9917；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.10 | none | 0.9976 / 0.9023 | TP=10732 TN=5416 FP=50046 FN=26 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.10、class_weight=none 取得 recall=0.9976 / FPR=0.9023；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.10 | balanced | 0.9998 / 0.9799 | TP=10756 TN=1116 FP=54346 FN=2 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.10、class_weight=balanced 取得 recall=0.9998 / FPR=0.9799；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.15 | none | 0.9950 / 0.8624 | TP=10704 TN=7632 FP=47830 FN=54 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.15、class_weight=none 取得 recall=0.9950 / FPR=0.8624；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.15 | balanced | 0.9992 / 0.9526 | TP=10749 TN=2631 FP=52831 FN=9 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.15、class_weight=balanced 取得 recall=0.9992 / FPR=0.9526；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.20 | none | 0.9805 / 0.8090 | TP=10548 TN=10594 FP=44868 FN=210 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.20、class_weight=none 取得 recall=0.9805 / FPR=0.8090；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.20 | balanced | 0.9973 / 0.8951 | TP=10729 TN=5820 FP=49642 FN=29 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.20、class_weight=balanced 取得 recall=0.9973 / FPR=0.8951；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.25 | none | 0.8675 / 0.5687 | TP=9333 TN=23920 FP=31542 FN=1425 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.25、class_weight=none 取得 recall=0.8675 / FPR=0.5687；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.25 | balanced | 0.9962 / 0.8705 | TP=10717 TN=7180 FP=48282 FN=41 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.25、class_weight=balanced 取得 recall=0.9962 / FPR=0.8705；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.30 | none | 0.6558 / 0.2582 | TP=7055 TN=41140 FP=14322 FN=3703 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.30、class_weight=none 取得 recall=0.6558 / FPR=0.2582；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.30 | balanced | 0.9935 / 0.8558 | TP=10688 TN=7998 FP=47464 FN=70 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.30、class_weight=balanced 取得 recall=0.9935 / FPR=0.8558；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.35 | none | 0.5983 / 0.1604 | TP=6437 TN=46566 FP=8896 FN=4321 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.35、class_weight=none 取得 recall=0.5983 / FPR=0.1604；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.35 | balanced | 0.9830 / 0.8177 | TP=10575 TN=10108 FP=45354 FN=183 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.35、class_weight=balanced 取得 recall=0.9830 / FPR=0.8177；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.40 | none | 0.5782 / 0.1156 | TP=6220 TN=49049 FP=6413 FN=4538 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.40、class_weight=none 取得 recall=0.5782 / FPR=0.1156；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.40 | balanced | 0.9340 / 0.6906 | TP=10048 TN=17159 FP=38303 FN=710 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.40、class_weight=balanced 取得 recall=0.9340 / FPR=0.6906；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.45 | none | 0.4885 / 0.0494 | TP=5255 TN=52720 FP=2742 FN=5503 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.45、class_weight=none 取得 recall=0.4885 / FPR=0.0494；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.45 | balanced | 0.7292 / 0.3659 | TP=7845 TN=35167 FP=20295 FN=2913 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.45、class_weight=balanced 取得 recall=0.7292 / FPR=0.3659；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.50 | none | 0.4781 / 0.0342 | TP=5143 TN=53563 FP=1899 FN=5615 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.50、class_weight=none 取得 recall=0.4781 / FPR=0.0342；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.50 | balanced | 0.6449 / 0.2277 | TP=6938 TN=42834 FP=12628 FN=3820 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.50、class_weight=balanced 取得 recall=0.6449 / FPR=0.2277；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.55 | none | 0.4607 / 0.0158 | TP=4956 TN=54584 FP=878 FN=5802 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.55、class_weight=none 取得 recall=0.4607 / FPR=0.0158；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.55 | balanced | 0.5938 / 0.1456 | TP=6388 TN=47385 FP=8077 FN=4370 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.55、class_weight=balanced 取得 recall=0.5938 / FPR=0.1456；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.60 | none | 0.4553 / 0.0087 | TP=4898 TN=54978 FP=484 FN=5860 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.60、class_weight=none 取得 recall=0.4553 / FPR=0.0087；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.60 | balanced | 0.5736 / 0.1133 | TP=6171 TN=49177 FP=6285 FN=4587 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.60、class_weight=balanced 取得 recall=0.5736 / FPR=0.1133；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.65 | none | 0.4499 / 0.0050 | TP=4840 TN=55185 FP=277 FN=5918 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.65、class_weight=none 取得 recall=0.4499 / FPR=0.0050；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.65 | balanced | 0.4841 / 0.0453 | TP=5208 TN=52948 FP=2514 FN=5550 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.65、class_weight=balanced 取得 recall=0.4841 / FPR=0.0453；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.70 | none | 0.4451 / 0.0032 | TP=4788 TN=55286 FP=176 FN=5970 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.70、class_weight=none 取得 recall=0.4451 / FPR=0.0032；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.70 | balanced | 0.4628 / 0.0162 | TP=4979 TN=54562 FP=900 FN=5779 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.70、class_weight=balanced 取得 recall=0.4628 / FPR=0.0162；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.75 | none | 0.4390 / 0.0025 | TP=4723 TN=55324 FP=138 FN=6035 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.75、class_weight=none 取得 recall=0.4390 / FPR=0.0025；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.75 | balanced | 0.4528 / 0.0073 | TP=4871 TN=55058 FP=404 FN=5887 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.75、class_weight=balanced 取得 recall=0.4528 / FPR=0.0073；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.80 | none | 0.4319 / 0.0020 | TP=4646 TN=55351 FP=111 FN=6112 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.80、class_weight=none 取得 recall=0.4319 / FPR=0.0020；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.80 | balanced | 0.4475 / 0.0042 | TP=4814 TN=55229 FP=233 FN=5944 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.80、class_weight=balanced 取得 recall=0.4475 / FPR=0.0042；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.85 | none | 0.4247 / 0.0016 | TP=4569 TN=55372 FP=90 FN=6189 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.85、class_weight=none 取得 recall=0.4247 / FPR=0.0016；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.85 | balanced | 0.4393 / 0.0025 | TP=4726 TN=55321 FP=141 FN=6032 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.85、class_weight=balanced 取得 recall=0.4393 / FPR=0.0025；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.90 | none | 0.4058 / 0.0010 | TP=4366 TN=55404 FP=58 FN=6392 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.90、class_weight=none 取得 recall=0.4058 / FPR=0.0010；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.90 | balanced | 0.4277 / 0.0019 | TP=4601 TN=55359 FP=103 FN=6157 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.90、class_weight=balanced 取得 recall=0.4277 / FPR=0.0019；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.95 | none | 0.0207 / 0.0005 | TP=223 TN=55437 FP=25 FN=10535 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.95、class_weight=none 取得 recall=0.0207 / FPR=0.0005；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 0.95 | balanced | 0.4046 / 0.0011 | TP=4353 TN=55402 FP=60 FN=6405 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 0.95、class_weight=balanced 取得 recall=0.4046 / FPR=0.0011；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 1.00 | none | 0.0000 / 0.0000 | TP=0 TN=55462 FP=0 FN=10758 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 1.00、class_weight=none 取得 recall=0.0000 / FPR=0.0000；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
| 1.00 | balanced | 0.0000 / 0.0000 | TP=0 TN=55462 FP=0 FN=10758 | Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 | E3- | 在 Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv；attack labels=Infilteration；temporal 0.80/0.20 下，阈值 1.00、class_weight=balanced 取得 recall=0.0000 / FPR=0.0000；不代表其他日期或攻击类型下的表现。 标签未人工复核；本结果只涵盖报告列出的数据文件、切分边界及模型配置；不同日期/攻击类型不可外推，也不构成上线阈值建议。 |
## 按测试日分组（多日 pooled temporal 初筛；不同日期攻击类型不混算）

| 日期 | class_weight | threshold | 行数 | 攻击行 | 攻击占比 | recall / FPR | 混淆矩阵 |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| 2018-03-01 | none | 0.50 | 66220 | 10758 | 0.1625 | 0.4781 / 0.0342 | TP=5143 TN=53563 FP=1899 FN=5615 |
| 2018-03-01 | balanced | 0.50 | 66220 | 10758 | 0.1625 | 0.6449 / 0.2277 | TP=6938 TN=42834 FP=12628 FN=3820 |

| class_weight | 日期组数 | recall 跨组范围 | FPR 跨组范围 |
| --- | ---: | --- | --- |
| balanced | 1 | 0.6449 ~ 0.6449（定义 1 组） | 0.2277 ~ 0.2277（定义 1 组） |
| none | 1 | 0.4781 ~ 0.4781（定义 1 组） | 0.0342 ~ 0.0342（定义 1 组） |

> 注意：pooled 测试集只覆盖切分点之后出现的日期；某日无攻击样本时 recall 记为 N/A，不得当作模型失效，也不得用单日结果外推其他日期/攻击类型。
## 延迟（x86 开发机，不代表板端）

- 模型加载前已完成；单条热路径 `predict_proba`，含 sklearn 调用、不含 CSV 清洗/模型加载；抽样 seed=7，n=2000。
- P50 1.4896 ms；P95 2.2027 ms；max 29.6836 ms。

## 不可外推边界

- 单文件评测；攻击类：Infilteration；不能外推未覆盖日期或攻击类型
- 标签沿用数据集原始标注，未逐条人工复核
- 只评研判层数值 flow 特征；不代表文本检测层或生产效果

**不可省略声明**：本报告仅代表上述 SHA-256 数据文件、切分边界、模型参数、class_weight 与阈值；不代表其他日期、攻击类型、真实部署或生产效果。E3- 不因样本量增加自动升级。
