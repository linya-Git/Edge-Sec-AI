"""L2：GBDT 纯 numpy 推理的延迟基准（本机 x86，约束模拟不等于板端）。

用法：
    python3 -m bench.spike.gbdt.latency_bench --model /tmp/gbdt_demo.npz --n 2000

输出 JSON：N、P50/P95/P99 单条延迟（ms）、吞吐（条/秒）。
注意：这是开发机 x86 的数字，不是 RK3588 板端；只用于判断数量级与回退。
"""
from __future__ import annotations

import argparse
import json

import numpy as np

from engine.adjudicate.gbdt_runtime import PortableGBDT
from engine.ingest.ingest import Alert

_SAMPLES = (
    "Failed password for root from 10.0.0.1 port 22 ssh2",
    "Accepted publickey for deploy from 10.0.0.9",
    "union select password from users where 1=1",
    "GET /api/health 200 OK",
    "<script>document.cookie</script>",
    "session opened for user www-data",
)


def bench(model_path: str, n: int = 2000, threshold: float = 0.5) -> dict:
    model = PortableGBDT(model_path, threshold=threshold)
    alerts = [Alert(i, "web", "medium", "2026-12-05T12:00:00",
                    _SAMPLES[i % len(_SAMPLES)], _SAMPLES[i % len(_SAMPLES)])
              for i in range(n)]
    # warmup
    for a in alerts[:10]:
        model.predict_proba(a)
    import time
    times = []
    for a in alerts:
        t0 = time.perf_counter()
        model.predict_proba(a)
        times.append((time.perf_counter() - t0) * 1000.0)
    arr = np.array(times)
    total_s = arr.sum() / 1000.0
    return {
        "n": n,
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "throughput_per_s": float(n / total_s) if total_s > 0 else None,
        "note": "x86 开发机数字，非 RK3588 板端",
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True)
    p.add_argument("--n", type=int, default=2000)
    p.add_argument("--threshold", type=float, default=0.5)
    args = p.parse_args(argv)
    print(json.dumps(bench(args.model, args.n, args.threshold), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
