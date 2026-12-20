# 真实 CVE 评测集

> 目的：用真实漏洞修复对检验“规则粗筛 + 小模型判定”，补上 200 题合成集无法覆盖的真实分布。
> 本目录只是评测工具与清单，不参与产品运行；产品仍然离线、只读、不执行样本代码。

## 为什么不用现成题库

200 题回归/泛化集与规则同源，已经满分饱和；继续加题只能证明“规则能命中自己生成的写法”。
真实 CVE 修复对提供三样合成集没有的东西：

1. **真实代码**：真实项目、真实调用链、真实上下文；
2. **外部标签**：漏洞来自公开公告与修复提交，不是我们自己的模板；
3. **成对样本**：同一文件的漏洞版与修复版，可直接观察规则在“修好之后”是否还误报。

## 数据来源与许可

- 公告：OSV PyPI 全量数据（<https://osv.dev>），数据按 **CC BY 4.0** 使用；
- 代码：各仓库自身许可证（清单里逐条记录 SPDX，如 MIT / Apache-2.0 / GPL-2.0 / NOASSERTION）；
- 清单只记录仓库、提交、路径、CWE、哈希与许可证，**不含源码**；
- `corpus/`、`.cache/` 已在 `.gitignore` 中排除，不随仓库或离线包分发；
- 引用本数据集时保留 OSV 与各仓库的署名；对外交付前逐个确认许可证。

## 流程

```bash
# 1. 抓取：读 OSV 全量包，按五类 CWE 选公告，取修复提交的父/子文件
python3 bench/real/fetch_cases.py --download --per-type 15
# 产物：manifest.json（入库）+ corpus/<id>/{vulnerable,fixed}.py（不入库）

# 2. 扫描：对两侧文件跑双引擎，生成候选级标注表
python3 bench/real/scan_cases.py
# 产物：annotations.jsonl（入库，无源码）、report.md、last_run.json（不入库）

# 3. 可选：同时调用本地小模型，记录判定结果
python3 bench/real/scan_cases.py --judge

# 4. 人工复核：生成两份顺序不同的复核表，分别填写后合并
python3 bench/real/review.py build --out bench/real/review
python3 bench/real/review.py merge bench/real/review/packet-1.csv bench/real/review/packet-2.csv
```

`fetch_cases.py` 需要联网与已登录的 `gh`（读取 GitHub 提交与许可证）。这是**开发机**步骤；
院内离线环境只使用已经冻结的清单与语料，不运行抓取脚本。

## 当前结果

2026-11-30 快照，规则指纹 `1532c30295900fbd`，判定 `temperature=0`，含 1.5B / 0.5B 对比：

- 69 条案例、229 条候选；漏洞版命中 CVE 改动行的案例 **17 条（24.6%）**；
- 分类型命中：SQL注入 8/15、命令注入 2/15、代码执行 3/15、硬编码凭证 3/9、不安全反序列化 1/15；
- 候选级：`true` 41、`review_fixed` 22、`review` 2、`unknown` 154、静态排除 10；
- 1.5B 判定：219 条可判定候选 **全部判真**（`true` 41/41、`review_fixed` 22/22、
  `review` 2/2、`unknown` 154/154），0 条判假；
- 按产品口径（每侧最多 3 条）送模型 129 条：判真 129、判假 0；17 个命中 CVE 的案例
  全部保留了 `true` 候选；
- 0.5B 对比：219 条全部判假（`true` 0/41、`unknown` 154/154 全拒），top-3 也全部判假；
  零召回，不能用于真实集降噪；
- 读法：真实文件大，规则会带出大量与 CVE 无关的候选（`unknown` 占 67%）；修复版仍有
  22 条命中改动行，可能是规则误报，也可能是修复不完整，两者都必须人工复核。1.5B
  **不伤召回，但在这批真实代码上完全不降噪**：真实精确率仍取决于规则与 `MAX_FINDINGS`
  展示上限，不能把“模型判真”当成确认。完整对比见 `compare.md`。

### 判定口径变化（2026-11-30）

- 判定从 `temperature=0.1` 改为 `0.0`：旧快照里 1.5B 拒掉的 8 条（Langroid 的 SQL
  提示词 f-string、Airflow 的 SQLAlchemy statement 对象、ormar 的 SQLAlchemy 表达式）
  是采样噪声，同一条候选复跑会变；`0.0` 下两次运行 229 条判定逐条一致。
- 合成集因此回落 1 题（`case-005`：`executemany` 只有表名被 f-string 拼接、参数用
  占位符），故给 SQL 判定加了一条通用口径：外部输入的表名/列名拼进 SQL 文本属于注入面，
  占位符不能抵消。加后 200 题连续两次 2050/2050。
- 代价：这条口径把上面 8 条已知误报也推成判真。1.5B 只看 3–5 行片段，分不清
  SQLAlchemy 表达式对象与 SQL 文本；这 8 条本来就是候选级 `unknown`，不算新增误报，
  但也说明**不能指望它做真实代码的降噪**。
- 这 8 条在旧快照里“拒得对”只是结果，不是稳定能力；新快照不再把它们算作模型贡献。

这是当前快照，不是验收指标；换规则或换语料后数字会变，报告里必须同时写规则指纹与日期。

## 标签口径

| 标签 | 含义 | 可信度 |
| --- | --- | --- |
| `true` | 漏洞版中命中 CVE 改动行附近、且类型一致 | 弱正例：只说明命中改动行附近，不证明就是该 CVE 的根因 |
| `review_fixed` | 修复版仍命中改动行、类型一致 | 需人工判定：规则误报，还是修复不完整 |
| `review` | 任一侧改动行附近，但类型不一致 | 可能是另一个漏洞，需人工判定 |
| `unknown` | 不在改动行附近的候选 | 与本题无关，需人工判定 |
| `suppressed` | 被 `core/suppress.py` 静态证明排除 | 记录理由，不交模型 |

所有标签都是**候选级**的，包括 `true`：同一提交里可能改了几十行，规则命中的是附近另一条
SQL 也符合当前口径。高质量集的标准是：每条候选至少有 **两名独立复核者** 给出
`real / false_positive / policy / unsure`，分歧由第三人仲裁；复核后把 `labels.review`
改为 `done`，并把清单哈希写进报告。当前脚本只做第一遍自动标注，**不代表已完成人工复核**；
`review.py` 已提供复核表生成与合并，但尚未组织实际复核，复核结论也未入库。

## 已知边界

- CWE 标注会错配（例如把提示注入标成命令注入），脚本用摘要关键词先过滤一遍，仍可能有漏网；
- 修复提交可能是 backport 或顺手重构，行号映射用 `changed_lines` + ±N 行匹配，改动过大时跳过；
- 修复版不一定“安全”：可能只修了一处，仍保留同类问题，所以 `review_fixed` 不能自动当负例；
- 公开 CVE 可能进入过模型训练集；清单优先选较新的公告，但不能证明无污染；
- 只覆盖五类标准类型；真实项目的其它漏洞类型不在本集范围；
- 不能替代院内授权样本；正式验收仍以院内脱敏样本为准。

## 与 200 题基线的关系

- 200 题用于防回退，必须保持 2050/2050；
- 真实 CVE 集用于观察真实召回与误报，**不并入** 200 题分数，也不拿它调参后再报同一批结果；
- 任何规则/模型改动都要同时看两套结果：合成集不能回落，真实集不能明显变差。

## 文件

| 文件 | 说明 |
| --- | --- |
| `fetch_cases.py` | OSV 公告 → 修复提交 → 父子文件与清单 |
| `fetch_cvefixes.py` | CVEfixes SQLite → 同构清单与语料（Python + 五类 CWE，不联网下载） |
| `restore_cvefixes.py` | SQL dump → SQLite 的流式还原（无 sqlite3 CLI 时的标准库替代） |
| `scan_cases.py` | 双引擎扫描 → 候选级标注与统计报告 |
| `compare_models.py` | 多份标注 → 规则/模型对比表 |
| `review.py` | 生成两份乱序复核表 → 合并判定与一致性；复核表不入库 |
| `review/` | 复核说明（入库）；`packet-*.csv`、`merged.json` 含源码/判定，不入库 |
| `manifest.json` | 案例清单（仓库/提交/CWE/哈希/许可证，无源码） |
| `annotations.jsonl` | 候选级标注（位置/规则/标签/判定，无源码） |
| `report.md` | 按类型的召回与待复核统计 |
| `compare.md` | 规则层、1.5B、0.5B 的对比快照 |
| `cvefixes-manifest.json` | CVEfixes 案例清单（同构、无源码） |
| `cvefixes-annotations.jsonl` / `cvefixes-report.md` | CVEfixes 语料的候选标注与报告 |
| `csic_eval.py` / `csic_rules_eval.py` | CSIC 2010 请求解析 / 规则覆盖率对表 |
| `csic_rules_report.md` | 检测层类别命中、误报与覆盖缺口 |
| `csic_features.py` / `csic_gbdt_eval.py` | 27 维请求结构特征 / 研判层 HistGBDT 评测（含去指纹消融、跨切分稳健性、工作点、验证折选阈值协议与目标扫描） |
| `csic_miss_analysis.md` | 规则未命中攻击的失败模式分桶与可修空间 |
| `csic_gbdt_report.md` | GBDT 召回/FPR/AUC、固定 FPR 上限工作点与互补性 |
| `csic_bucket_eval.py` / `csic_bucket_report.md` | 按 14 个失败模式桶复核 GBDT 补回与误报分布 |
| `corpus/`、`.cache/` | 本地语料与缓存，不入库 |

## CVEfixes 成对文件（补充语料，2026-12-07）

> 与上面的 OSV 集互相独立。CVEfixes（DOI `10.5281/zenodo.4476563`，数据 CC BY 4.0）
> 直接提供同一文件的完整漏洞版/修复版（`file_change.code_before/after`），是补真实
> 代码对的首选公开集；但官方发布物是数 GB 的 SQL dump，**本脚本只读本地已还原的 SQLite，
> 不自动联网下载**。2026-12-07 实测用 v1.0.7（v1.0.8 体积更大，先跑通小一版）。

```bash
# 开发机：从 Zenodo 取发布包后流式还原（本仓库不代下载）
# https://zenodo.org/records/7029359/files/CVEfixes_v1.0.7.zip
unzip -p CVEfixes_v1.0.7.zip 'CVEfixes_v1.0.7/Data/CVEfixes_v1.0.7.sql.gz' \
  | gunzip -c | python3 -m bench.real.restore_cvefixes \
  --db bench/real/.cache/cvefixes/CVEfixes.db

# 按 Python + 五类 CWE + MODIFY 过滤，生成与 OSV 清单同构的案例
python3 -m bench.real.fetch_cvefixes --db bench/real/.cache/cvefixes/CVEfixes.db \
  --dataset-version v1.0.7 --per-type 15

# 复用现有扫描管线；输出必须另起文件名，不能覆盖 OSV 集的默认产物
python3 -m bench.real.scan_cases --manifest bench/real/cvefixes-manifest.json \
  --corpus bench/real/corpus-cvefixes \
  --jsonl bench/real/cvefixes-annotations.jsonl \
  --report bench/real/cvefixes-report.md \
  --run bench/real/.cache/cvefixes-last_run.json
```

- 产物：`cvefixes-manifest.json`（无源码）+ `corpus-cvefixes/<id>/{vulnerable,fixed}.py`
  （`.gitignore` 排除）；
- 过滤：`programming_language` 含 Python、`change_type` 为 MODIFY（v1.0.7 存成
  `ModificationType.MODIFY` 枚举）、五类 CWE 映射、路径排除（tests/docs/vendor）、
  关键词过滤、diff 行号可解析；
- 去重：默认按 `(repo, commit, path)` 与 `manifest.json`（OSV 集）比对；
- 许可：数据 CC BY 4.0，但 CVEfixes 未逐仓库记录源码许可，交付前仍需补核。

### v1.0.7 实测（2026-12-07）

- 库规模：7,637 CVE / 8,362 fixes / 29,309 `file_change`，其中 Python 1,208 条
  （MODIFY 1,119）；还原后 SQLite 约 20 GB，`CVEfixes.db` 与 zip 都只在 `.cache`；
- 过滤：Python 行 1,378 条，选中 38 案例；CWE 未映射 679、多类冲突 29、路径排除 472、
  关键词不符 22、非 MODIFY 137；
- 扫描（规则指纹 `1532c30295900fbd`）：**13/38 案例命中 CVE 改动行（34.2%）**，候选 61 条
  （`true` 17、`review_fixed` 2、`review` 6、`unknown` 32、`suppressed` 4）；
- 分类型命中：SQL注入 0/5、命令注入 2/7、代码执行 4/14、不安全反序列化 7/12、
  硬编码凭证 N/A（本版过滤后 0 案例）；
- 对照 OSV 集（69 案例、17 命中、229 候选）：两集语料与年份不同，只作方向对照，
  **不合并分数**；
- 读法：反序列化命中明显高于 OSV 集；SQL 0/5 经 2026-12-07 复核不是「规则全漏」
  （见下节），不能直接当规则偏科的证据。CWE 仍是分类不是根因，`cwe_unmapped` 679 条
  未进入评测，结论不能外推到未覆盖 CWE；案例均未人工复核，证据等级 E3-。

### SQL 0/5 复核（2026-12-07）

逐案例看 5 个 SQL 类 CVE 的 `vulnerable.py` 与 `fixed.py`：

| 案例 | 漏报原因 | 结论 |
| --- | --- | --- |
| boxug/trape `core/stats.py` | SQL 文本在 `db.sentences_stats()` 的实现文件里，所选文件对只有调用 | 跨文件数据流，单文件正则看不到 sink |
| boxug/trape `core/victim.py` | 同上，`db.sentences_victim()` 把参数交给库内拼接 | 跨文件数据流 |
| django `postgres/aggregates/general.py` | 漏洞在 `StringAgg.template` 类属性里用 `%` 拼 SQL，不是 `execute()` 调用 | 规则若覆盖类属性模板会非常宽，易误报 |
| django `postgres/aggregates/mixins.py` | 文件里是 ordering / F 表达式处理，没有 SQL 文本 sink | 不在单文件规则范围 |
| rtxteam/rtx `rtxcomplete.py` | 扫描器**已命中**第 112 行 `%` 格式化 `execute`；但 CVE 改动行是 106-107（参数化 INSERT），且修复版第 120 行仍保留同一条 LIKE 查询 | 0/5 是改动行窗口与标签问题，不是规则漏报；该案例标签本身需复核 |

结论：不从这 5 个案例新增 SQL 正则规则。能修的只有 rtx 案例的标签/窗口口径，
不是规则覆盖；SQL 规则在 CSIC 上的增量（2026-12-07）仍是独立证据，两者不互相外推。

## CSIC 2010 检测层覆盖对表（2026-12-05，2026-12-20 复核）

> 检测层（文本规则）的真实 request-level 数据。`csic_eval.py` 只解析请求；
> `csic_rules_eval.py` 把 **URL 解码后的 path?query + body** 喂默认 Detector，
> 统计类别命中与误报。数据来自 CSIC 2010 HTTP DATASET（Torrano-Giménez et al.）的
> `msudol` 镜像，三份原始文件约 56 MB（LF）；许可未声明，只作学术引用，语料在
> `.cache/csic-2010/`，不入库。证据等级 E3-（真实数据、单应用单年代），不可外推生产。
> 失败模式分桶见 [csic_miss_analysis.md](csic_miss_analysis.md)，研判层评测见
> [csic_gbdt_report.md](csic_gbdt_report.md)，逐桶复核见
> [csic_bucket_report.md](csic_bucket_report.md)。

| 口径 | 攻击命中 | 命中率 | 正常命中 | 误报率 |
| --- | ---: | ---: | ---: | ---: |
| 全部规则（21 条，指纹 `a0481a4f5580968b`） | 15,209/25,065 | 60.7% | 12,000/72,000 | 16.7% |
| 其中 `凭证暴露` | 6,136 | 24.5% | 12,000（两文件各 6,000） | 16.7% |
| 其余规则 | 9,073 | 36.2% | 0 | 0 |

- 攻击侧类别分布：凭证暴露 6,136、路径遍历 4,055、SQL 注入 1,858、代码执行 1,656、
  XSS 1,504；其余类别 0 命中。
- `凭证暴露` 匹配登录表单的 `pwd=` / `password=`，在 Web 请求里是正常参数而不是凭据
  外泄。**不能把 60.7% 当检测召回**：排除该规则后有效信号命中 9,073/25,065（36.2%），
  正常侧 FPR 0。
- 规则演进：初始 16 条信号命中 7.6%（2026-12-07）；2026-12-20 按失败模式分析补
  sqli 变体/SSI/CRLF、`admin_path_probe`、`path_probe_variant`、`backup_file_probe`，
  逐次复跑数字与正常侧零新增误报记在 [csic_miss_analysis.md](csic_miss_analysis.md)。
- 请求数 25,065 与镜像 README 一致（15,088 GET + 9,580 POST + 397 PUT）。
- 复现：`python3 -m bench.real.csic_rules_eval`（语料放 `.cache/csic-2010/`），
  产物 `csic_rules_report.md/.json`。

## CIC-IDS2018 研判层评测（A4 前置）

> 与上面的真实 CVE 集互相独立：这里评**研判层**对数值 flow 特征（80 列 CICFlowMeter）的
> 攻击/正常判定能力，不喂文本检测层——形态不匹配，理由见
> [docs/数据源调研.md](../../docs/数据源调研.md)。证据等级 E3-：真实样本、标签未逐条人工复核、
> 日期/攻击类覆盖有限，**不可外推到生产或未覆盖的攻击类**。

数据来自 CSE-CIC-IDS2018（AWS Open Data 匿名 HTTPS 直下）；语料不入库，只留
[ids-manifest.json](ids-manifest.json)（文件键、大小、SHA-256、标签计数、数据质量坑）。
缓存目录 `bench/real/.cache/cic-ids2018/` 已在 `.gitignore`。A4 的证据汇总与复现口径见
[docs/A4-证据汇总.md](../../docs/A4-证据汇总.md)。

| 日文件 | 攻击类 | 现有结论（E3-） |
| --- | --- | --- |
| Thursday-01-03 | Infilteration | temporal 80/20：默认召回 0.478 / FPR 0.034；balanced 0.645 / 0.228 |
| Wednesday-14-02 | FTP / SSH 暴力破解 | temporal 测试只含 FTP（78,270），recall 1.0，但 99.996% 精确重复；2dp 去重 + grouped 后 FTP 193,360→54（全训练，N/A）、SSH 187,589→94,041，测试 20,761 recall 1.0 / FPR 0（1dp 近重复 992） |
| Thursday-22-02 | Web / XSS / SQLi | temporal 测试无正例；stratified balanced 0.959（73 个正例，乐观上界）；grouped + 2dp 去重后 72 正例，balanced 0.972 / FPR 7e-6（详见下） |
| Thursday-15-02 | DoS（GoldenEye / Slowloris） | temporal 测试只含 Slowloris（0.968 / FPR 0）；stratified 双类同测但饱和 1.0，Slowloris 14% 精确重复 |
| Friday-02-03 | Botnet | temporal 80/20：默认 0.9999 / FPR 0.0000（9 FN）；grouped 0.9984 / 0.0000（93 FN）。temporal 测试攻击 37,721/75,651（49.9%）精确同形、1dp 近重复 59,342（78.4%），高召回被重复抬高；2dp 去重 + grouped 后 Bot 143,234、测试 29,067、recall 0.9968 / FPR 0，但 1dp 近重复仍有 53.7% |

脚本与产物：

| 文件 | 说明 |
| --- | --- |
| `cic_data.py` | 流式清洗与切分（temporal / stratified）；Infinity→NaN 并计数，不静默丢 |
| `cic_eval.py` | GBDT 评测：阈值扫描（同模型不重训）、按日分组、按攻击类拆分、按组切分、精确+近重复泄漏探针、去重敏感性分析、延迟 |
| `cic_llm_eval.py` | 零样本 / LoRA 微调 LLM 腿（Qwen2.5-Coder-0.5B，约束式二分类打分；`--adapter` 合并 adapter，`--short-names` 用 f1..fN 压缩 token） |
| `cic_llm_finetune.py` | LoRA 微调腿：只从 temporal 训练侧平衡抽样，prompt/答案 token 与 `cic_llm_eval` 完全一致；adapter 放 `.cache`，不入库 |
| `cic_eval_config.json` | 固定复现字段：切分、seed、模型参数、阈值网格、漂移复查提案 |
| `ids_report.md/.json`、`ids_report_balanced.*` | 主日基线与 balanced 变体（历史逐日变体见 archive） |
| `ids_threshold_report.md` | S1 阈值扫描，none/balanced 逐点相邻并列 |
| `ids_pooled_report.md` | S2 多日 pooled temporal 初筛（按日分组） |
| `ids_llm_report.md` | A4 的 LLM 零样本腿结果与同 FPR 对比 |
| `ids_llm_short_report.md` | 短名对照腿（已归档到 `archive/`，复跑命令仍在） |
| `ids_llm_lora_report.md` | LoRA 微调腿结果：AUC、同 FPR 召回、延迟与边界 |

常用命令（仓库根目录）：

```bash
# 阈值扫描 + 按攻击类拆分（默认首日文件）
python3 -m bench.real.cic_eval --scan-thresholds --scan-both-weights --by-attack-class \
  --out-json bench/real/ids_threshold_report.json --out-md bench/real/ids_threshold_report.md

# 稀有类用分层切分（结果只能当乐观上界）
python3 -m bench.real.cic_eval --csv <日文件> --split stratified --by-attack-class \
  --class-weight balanced --out-json bench/real/out.json --out-md bench/real/out.md

# 按（类别×10 分钟）组隔离切分：多类可同时进测试，但不再保持时序
python3 -m bench.real.cic_eval --csv <日文件> --split grouped --group-window 10 \
  --by-attack-class --out-json bench/real/out.json --out-md bench/real/out.md

# 去重敏感性：切分前按 log1p 2dp 签名去重（Thu-22 泄漏复核用）
python3 -m bench.real.cic_eval --csv <日文件> --split grouped --by-attack-class \
  --dedup near --dedup-decimals 2 --class-weight balanced \
  --out-json bench/real/out.json --out-md bench/real/out.md

# LLM 微调腿（x86 CPU）：训练侧平衡抽样，同格式 prompt；adapter 放 .cache
.venv-rkllm/bin/python -m bench.real.cic_llm_finetune --short-names \
  --train-attack 400 --train-benign 400 --epochs 1 \
  --out bench/real/.cache/cic-llm-adapter-thu01-short

# 微调后评测（同一测试抽样、同一约束式打分）
.venv-rkllm/bin/python -m bench.real.cic_llm_eval --short-names \
  --adapter bench/real/.cache/cic-llm-adapter-thu01-short \
  --attack-samples 200 --benign-samples 200 --seed 7 \
  --out-json bench/real/ids_llm_lora_report.json \
  --out-md bench/real/ids_llm_lora_report.md
```

口径（强制，违反就不要采信数字）：

- 召回必须和阈值、`class_weight` 同行；FPR 与召回同格呈现。
- 每个点注明数据范围（测试日期、测试集内**实际**攻击类）、证据等级、不可外推声明。
- 测试集缺失的攻击类记 N/A 并显式列出，不写 0、不静默省略。
- balanced 召回不能脱离对应 FPR 单独引用（首日 0.645 对应 FPR 0.228）。

现状：同一测试集、同 FPR 口径下 GBDT 明显强于零样本 LLM（完整特征名 AUC 0.616；微调腿用的短名对照 0.568）；
temporal 口径下五个日文件都无法让多类同时进测试（攻击类时间聚集）。新增 grouped（类别×
10 分钟组隔离）后多类可同测：Thu-15 两类 DoS 仍 1.0 饱和（组隔离后不变，说明不是随机切分的
近重复）；Thu-22 三类同测且 balanced 下 Web 0.923 / XSS 1.0 / SQLi 1.0。泄漏探针扩到近重复后：
Wed-14 满分被证实 99.996% 是精确重复，Fri-02-03 为 49.9%（1dp 78.4%）；2dp 去重后 Wed-14 的
FTP 只剩 54 条（SSH 20,761 正例仍 recall 1.0）、Fri-02-03 剩 29,067 正例 recall 0.9968
（1dp 近重复 53.7%）；Thu-22 用 2dp 签名
去重后重跑，测试仍有 72 正例，balanced 0.9722 / FPR 7e-6，精确与 2dp 近重复为 0——**是目前
唯一在去重 + 组隔离后仍站得住的多类结果**，但每类仅 17~33 正例。有信息的点还是 Infilteration
（temporal 0.478）。微调后：LLM 零样本 AUC 0.568，LoRA 微调（800 条平衡样本、1 epoch）AUC 0.690、
FPR≤0.034 召回 0.385，较零样本大幅提升，但仍低于 GBDT 的 0.478——**本预算下 GBDT 仍居首**。
