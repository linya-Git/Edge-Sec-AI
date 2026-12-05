"""转换图数值对拍 + 生成冒烟（PC 模拟，非 NPU 延迟）。

同一 input_ids：
- HF 原模型（float32）logits
- RKLLM-Toolkit 模拟 `get_logits()`
比 cosine / top-1 / top-5；再跑 `chat_model()` 看续写是否连贯。
顺序加载以控内存：先 HF，释放后再建 RKLLM。

用法：
  python verify.py --model <HF目录> --quant fp16
  python verify.py --model <HF目录> --quant w8a8 --dataset bench/spike/rkllm/quant_data.json
"""
import argparse
import gc
import sys
import time

import numpy as np

DEFAULT_PROMPT = (
    "def add(a, b):\n    return a + b\n\n"
    "# explain in one sentence what this does:\n"
)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", required=True)
    p.add_argument("--quant", choices=["fp16", "w8a8"], default="fp16")
    p.add_argument("--dataset", help="w8a8 校准集 JSON")
    p.add_argument("--target", default="rk3588")
    p.add_argument("--max-context", type=int, default=4096)
    p.add_argument("--prompt", default=DEFAULT_PROMPT)
    return p.parse_args(argv)


def hf_logits(model_dir, ids):
    import torch
    from transformers import AutoModelForCausalLM

    model = AutoModelForCausalLM.from_pretrained(model_dir, dtype=torch.float32)
    model.eval()
    with torch.no_grad():
        out = model(input_ids=ids).logits
    arr = out[0].float().numpy()
    del model
    gc.collect()
    return arr


def rk_logits(model_dir, ids, args):
    from rkllm.api import RKLLM

    llm = RKLLM()
    if llm.load_huggingface(
        model=model_dir, model_lora=None, device="cpu", dtype="float32"
    ) != 0:
        return None
    if args.quant == "fp16":
        ok = llm.build(
            do_quantization=False, optimization_level=1,
            target_platform=args.target, max_context=args.max_context,
        )
    else:
        if not args.dataset:
            print("--quant w8a8 需要 --dataset", file=sys.stderr)
            return None
        ok = llm.build(
            do_quantization=True, optimization_level=1,
            quantized_dtype=args.quant, quantized_algorithm="normal",
            target_platform=args.target, num_npu_core=3,
            dataset=args.dataset, max_context=args.max_context,
        )
    if ok != 0:
        return None
    lg = llm.get_logits({"input_ids": ids, "top_k": 1})
    if lg is None:
        return None
    arr = np.asarray(lg)
    if arr.ndim == 3:
        arr = arr[0]

    args_chat = {"max_length": 48, "top_k": 1, "temperature": 0.8,
                 "do_sample": True, "repetition_penalty": 1.1}
    try:
        print("chat output:", repr(llm.chat_model(args.prompt, args_chat))[:600])
    except Exception as e:  # noqa: BLE001
        print("chat_model failed:", type(e).__name__, e)
    return arr


def main(argv=None):
    args = parse_args(argv)
    from transformers import AutoTokenizer

    tok = AutoTokenizer.from_pretrained(args.model, trust_remote_code=True)
    ids = tok(args.prompt, return_tensors="pt").input_ids

    t0 = time.time()
    hf = hf_logits(args.model, ids)
    print(f"HF logits {hf.shape} in {time.time()-t0:.1f}s")
    rk = rk_logits(args.model, ids, args)
    if rk is None:
        print(">>> NO_RK_LOGITS")
        return 21
    print(f"RK logits {rk.shape}")

    a = np.asarray(hf[-1], dtype=np.float64)
    b = np.asarray(rk[-1], dtype=np.float64).reshape(-1)
    if a.shape != b.shape:
        print(">>> SHAPE_MISMATCH", a.shape, b.shape)
        return 22
    cos = float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-12))
    same = int(np.argmax(a)) == int(np.argmax(b))
    top5 = len(set(np.argsort(a)[-5:].tolist()) & set(np.argsort(b)[-5:].tolist()))
    print(f"cosine={cos:.6f} top1_same={same} top5={top5}/5")
    print(">>> PARITY_OK" if cos > 0.999 else ">>> PARITY_DRIFT")
    return 0


if __name__ == "__main__":
    sys.exit(main())