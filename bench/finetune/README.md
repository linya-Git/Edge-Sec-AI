# 微调（bench/finetune）

> 状态：**数据已扩量、链路已跑通，能力未证明**。196 对真实 CVE 修复对
> （训练 314 条 / 留出 78 条）。留出集上整文件版微调准确率反而低于基座，
> 根因是标签模糊（见下），已加窗口切分待验证。

## 数据来源（2026-12-04 扩量）

`fetch_cve_pairs.py` 从 OSV PyPI 公告自采真实 CVE 修复对：漏洞来自公开公告、
代码来自 GitHub 修复提交及其父提交。**不用现成第三方 Python 漏洞集**——查过的
maddyrucos（848 条）README 空白、标签方向无法确认，来源不明，弃用。

当前 196 对：SQL 注入 27、命令注入 53、代码执行 60、硬编码凭证 9、不安全反序列化 47。
SQL 注入和硬编码凭证偏少是抓取时触发 `--max-advisories` 上限截断，可去掉上限续抓补齐。

## 本机结果（RTX 5060，78 条留出）

| 版本 | 训练数据 | 格式服从 | 准确率 | 召回 | 假阳 | 精确率 |
| --- | --- | --- | --- | --- | --- | --- |
| 基座 0.5B | — | 78/78 | 39/78 (50%) | 0/39 (0%) | 0/39 | —（全否） |
| 整文件 + LoRA（314 条） | 整文件 | 78/78 | 37/78 (47%) | 30/39 (77%) | 32/39 | 48% |
| 窗口 + LoRA（314 条） | 变化行 ±15 行 | 78/78 | 38/78 (49%) | 35/39 (90%) | 36/39 | 49% |

**关键发现**：
- 基座是「全否」——所有漏洞版都判 False，等于什么都没学。
- 微调让模型学会认漏洞：召回从 0% 提到 77%（整文件）、90%（窗口）。
- 窗口切分（只取变化行附近）**提升了召回但没降假阳**——假阳卡在 36/39，
  精确率约 49%，即模型把可疑 API 一律判漏洞，对「看着像但实际安全」的代码分不清。
- 三版准确率都在 50% 上下，**没有可用价值**；当前价值是摸清了瓶颈在哪。

**瓶颈定位**：召回已 90%，主要缺口是假阳过高。单纯扩大漏洞样本不会解决——需要
更多「含可疑 API 但安全」的负样本，以及变化行的**行内 diff**（而不是窗口内的代码片段），
让「修了什么」对得上标签。这是下一轮的明确方向，不是继续堆数据量。

延迟是开发机 GPU 数字，不是 RK3588。标签未逐条人工复核，属弱标签。

复现注意：transformers 5.x 会从 HF 拉 `liger-kernels`，本机缺 `Python.h` 时
triton 编译失败。设 `USE_HUB_KERNELS=NO` 走标准算子即可，无需装系统包。

## 为什么是成对样本

真实数据是 CVE 修复对：漏洞版标 True、修复版标 False——同一处代码的正负对照，
比模板合成可靠。所有标签来自公开 CVE 修复提交。

## 流程

```
CVE 语料 ──build_pairs.py──→ SFT JSONL ──train_lora.py──→ adapter
                                              │
                                              └──eval_lora.py──→ 格式服从率/准确率/延迟
```

```bash
# 1. 生成成对数据（manifest 在库，corpus 本地有但不入库，见 .gitignore）
python3 bench/finetune/build_pairs.py \
  --manifest bench/finetune/manifest.json \
  --corpus bench/finetune/corpus \
  --train-out data/finetune/sft_train.jsonl \
  --holdout-out data/finetune/sft_holdout.jsonl

# 2. 装训练依赖（开发机；Blackwell 用 cu128）
python3 -m venv .venv && . .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cu128
先在 requirements.txt 里取消微调依赖注释，再 pip install -r requirements.txt

# 3. 训练（0.5B，8G 显存够）
python3 bench/finetune/train_lora.py \
  --data data/finetune/sft_train.jsonl \
  --base-model Qwen/Qwen2.5-Coder-0.5B-Instruct \
  --out data/finetune/adapter-0.5b

# 4. 评测：基线 vs 微调
python3 bench/finetune/eval_lora.py --eval data/finetune/sft_holdout.jsonl \
  --out data/finetune/eval_base.json
python3 bench/finetune/eval_lora.py --eval data/finetune/sft_holdout.jsonl \
  --adapter data/finetune/adapter-0.5b --out data/finetune/eval_tuned.json
```

## 指标怎么看

- **format_rate**：模型是否稳定只回 True/False。这是 1-token 判定的前提，
  旧 demo 里 Klyrune 就卡在这里。
- **accuracy**：留出集只有 3 个 case（6 条），**没有统计意义**，只看趋势。
- **latency_ms**：开发机 GPU 数字，不是 RK3588 数字。

## 数据边界

- 公开集里 PrimeVul 是 C/C++，与 Python 目标不匹配，未采用。
- 院内告警样本未到位；告警研判任务（triage）没有训练数据。
- 要把模型练到可用，需要 ≥1,000 条真实标注（见旧项目 `docs/微调数据管道.md` 阶段 C）。
- 语料、SFT 数据、adapter 都不入库（`.gitignore` 已排除 `data/finetune/`）。
