"""Hugging Face 模型 → `.rkllm`（RKLLM-Toolkit 1.3.1）。

这是 **x86 转换**，不是板端推理；转换不需要 NPU。
- fp16：`do_quantization=False`
- w8a8：RK3588 唯一支持的量化族（不支持 w4a16），需要校准集 JSON

用法：
  python convert.py --model <HF目录> --out /tmp/m.rkllm --quant fp16
  python convert.py --model <HF目录> --out /tmp/m-w8a8.rkllm --quant w8a8 \
      --dataset bench/spike/rkllm/quant_data.json
"""
import argparse
import os
import sys
import time
import traceback


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", required=True, help="HF 模型目录（含 config.json / safetensors）")
    p.add_argument("--out", required=True, help="输出 .rkllm 路径")
    p.add_argument("--quant", choices=["fp16", "w8a8"], default="fp16")
    p.add_argument("--dataset", help="w8a8 校准集 JSON（--quant w8a8 时必填）")
    p.add_argument("--target", default="rk3588")
    p.add_argument("--max-context", type=int, default=4096)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.quant == "w8a8" and not args.dataset:
        print("--quant w8a8 需要 --dataset", file=sys.stderr)
        return 2
    from rkllm.api import RKLLM

    t0 = time.time()
    llm = RKLLM()
    try:
        # CPU 不支持 float16 加载，会告警并退回 float32；导出仍是目标精度。
        ret = llm.load_huggingface(
            model=args.model, model_lora=None, device="cpu", dtype="float32"
        )
        print(f"load_huggingface ret={ret} {time.time()-t0:.1f}s")
        if ret != 0:
            return 31

        if args.quant == "fp16":
            ret = llm.build(
                do_quantization=False,
                optimization_level=1,
                target_platform=args.target,
                max_context=args.max_context,
            )
        else:
            ret = llm.build(
                do_quantization=True,
                optimization_level=1,
                quantized_dtype=args.quant,
                quantized_algorithm="normal",
                target_platform=args.target,
                num_npu_core=3,
                dataset=args.dataset,
                max_context=args.max_context,
            )
        print(f"build({args.quant}) ret={ret} {time.time()-t0:.1f}s")
        if ret != 0:
            return 32

        ret = llm.export_rkllm(args.out)
        print(f"export_rkllm ret={ret}")
        if ret != 0:
            return 33
        print(f"SIZE_MB={os.path.getsize(args.out)/1024/1024:.1f}")
        print(f"OK total={time.time()-t0:.1f}s")
        return 0
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 40


if __name__ == "__main__":
    sys.exit(main())