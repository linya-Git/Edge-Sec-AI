# bench/spike/rkllm —— LLM 转换到 RKLLM 的探针

回答一个问题：**能不能在 x86 开发机上，把真实 Qwen 权重转成 RK3588 可用的 `.rkllm`，
并证明转换图数值正确？** 能。这里放可复现的脚本与实测数字。

**不回答**：板端 NPU 延迟、板端 runtime 能否 load、真实数据上的量化精度。
这三项必须有板/有标注集，见 [docs/新蓝图.md](../../../docs/新蓝图.md) §5.5、§6.6。

## 与 RKNN 的区别

- **GBDT / 树模型**：走 RKNN 是死路（`ai.onnx.ml` 树算子不受支持），应在 CPU 上跑。
- **普通神经网络 / 视觉**：走 RKNN-Toolkit2。
- **LLM**：走 **RKLLM-Toolkit**（`airockchip/rknn-llm`），直接吃 HF 格式。
  本目录只做 LLM 这条。

## 环境（x86_64 / Python 3.12）

```bash
python3 -m venv .venv-rkllm
P=.venv-rkllm/bin/pip
$P install -U pip wheel
# CPU 版 torch，省 ~2G 且不需要 CUDA
$P install torch==2.6.0 --index-url https://download.pytorch.org/whl/cpu
$P install -r bench/spike/rkllm/requirements.txt
# 轮子不在 PyPI，从仓库取（cp312 对应 Python 3.12）
curl -sSL -o /tmp/rkllm_toolkit.whl \
  https://raw.githubusercontent.com/airockchip/rknn-llm/main/rkllm-toolkit/packages/rkllm_toolkit-1.3.1-cp312-cp312-linux_x86_64.whl
$P install --no-deps /tmp/rkllm_toolkit.whl
```

**依赖坑（实测）**：rkllm 要求 `numpy<=1.26.4`，而 `datasets` 默认拉的
`pandas 3.x / pyarrow 26 / scipy 1.18` 要求 `numpy>=2`。`requirements.txt` 已把它们
压到 `pandas 2.2.3 / pyarrow 21.0.0 / scipy 1.13.1`，三者与 numpy 1.26 共存。
`torchvision/timm/optimum/auto_gptq` 文本转换用不到，未装。

## 用法

```bash
# fp16（未量化）
.venv-rkllm/bin/python bench/spike/rkllm/convert.py \
  --model /path/to/Qwen2.5-Coder-0.5B-Instruct \
  --out /tmp/qwen-0.5b.rkllm --quant fp16

# w8a8（RK3588 唯一支持的量化族，需校准集）
.venv-rkllm/bin/python bench/spike/rkllm/convert.py \
  --model /path/to/Qwen2.5-Coder-0.5B-Instruct \
  --out /tmp/qwen-0.5b-w8a8.rkllm --quant w8a8 \
  --dataset bench/spike/rkllm/quant_data.json

# 数值对拍 + 生成冒烟（PC 模拟）
.venv-rkllm/bin/python bench/spike/rkllm/verify.py \
  --model /path/to/Qwen2.5-Coder-0.5B-Instruct --quant fp16
```

## 实测结果（2026-12-05，x86_64 / Python 3.12）

模型：`Qwen2.5-Coder-0.5B-Instruct`（qwen2，24 层，hidden 896，bf16 权重 988MB，
`tie_word_embeddings=true`）。工具链：RKLLM-Toolkit 1.3.1，torch 2.6.0+cpu，
transformers 5.8.0。目标 `rk3588`，`max_context=4096`。

| 档位 | 产物 | 耗时 | HF↔RKLLM logits（PC 模拟） |
| --- | --- | --- | --- |
| fp16（未量化） | 1232.3 MB | 66.1s | cosine **1.000000**，top-1 一致，top-5 5/5 |
| w8a8（20 条校准） | 763.4 MB | 132.5s | cosine **0.987920**，top-1 一致，top-5 5/5 |

- fp16 加载时告警 `The cpu device not support float16! switch to float32!`，
  导入退回 float32；导出仍是 fp16 图。
- **w8a8 的 0.988 不是精度结论**：单条 prompt、20 条校准、任务分布也不是安全研判。
- 两种档位 `chat_model()` 续写都连贯。
- `.rkllm` 是试验产物（GB 级），不入库。

## 结论边界

这些都是 **E2**（本机模拟对拍），不是 E3/E4。板端 load、NPU 延迟、真实集量化精度
仍未验证；不能拿 x86 CPU 模拟时间当板端性能。