"""本机适配支线：训练 + 导出 GBDT 的一键 CLI。

用途：给定带标签的告警 JSONL（或 --demo 用内置合成集），训练 GBDT，导出：
- `<out>.pkl`：sklearn 模型（开发机留存，便于再训练/对拍）；
- `<out>.npz`：纯 numpy 可移植模型（边缘推理用，engine/adjudicate/gbdt_runtime）。

用法：
    python3 -m bench.spike.gbdt.train_cli --demo --out /tmp/gbdt_demo
    python3 -m bench.spike.gbdt.train_cli --input labeled.jsonl --out /tmp/gbdt

JSONL 每行至少含：source, severity, message, label(0/1)；可选 timestamp, raw。

⚠️ 合成/弱标签训练的模型不能当真实精度依据；这是把"训练→导出→部署"链路跑通的工具。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from engine.ingest.ingest import Alert
from engine.adjudicate.gbdt_sklearn import GBDTAdjudicator
from engine.adjudicate.gbdt_runtime import export_gbdt

_DEMO_ATTACK = [
    "Failed password for root from 10.0.0.1 port 22 ssh2",
    "Invalid user admin, authentication failure, maximum authentication attempts",
    "union select password from users where 1=1",
    "../../etc/passwd traversal attempt",
    "<script>document.cookie</script>",
    "syn flood detected from 10.0.0.5",
    "port scan detected on 22,80,443",
    "brute force authentication attempts on admin",
]
_DEMO_BENIGN = [
    "Accepted publickey for deploy from 10.0.0.9 port 22 ssh2",
    "session opened for user www-data",
    "GET /api/health 200 OK",
    "connection closed gracefully",
    "304 - not modified",
    "Accepted password for ops",
    "GET /static/app.js 200 OK",
    "session closed for user www-data",
]


def _demo_alerts() -> tuple[list[Alert], list[int]]:
    alerts = [Alert(i, "web", "medium", "2026-12-05T12:00:00", m, m)
              for i, m in enumerate(_DEMO_ATTACK)]
    alerts += [Alert(100 + i, "web", "low", "2026-12-05T12:00:00", m, m)
               for i, m in enumerate(_DEMO_BENIGN)]
    labels = [1] * len(_DEMO_ATTACK) + [0] * len(_DEMO_BENIGN)
    return alerts, labels


def _load_jsonl(path: Path) -> tuple[list[Alert], list[int]]:
    alerts: list[Alert] = []
    labels: list[int] = []
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"第 {lineno} 行不是合法 JSON：{exc}")
            if "label" not in obj:
                raise SystemExit(f"第 {lineno} 行缺 label 字段")
            label = int(obj["label"])
            if label not in (0, 1):
                raise SystemExit(f"第 {lineno} 行 label 必须是 0/1，得到 {label}")
            msg = str(obj.get("message", ""))
            alerts.append(Alert(
                index=len(alerts),
                source=str(obj.get("source", "app")),
                severity=str(obj.get("severity", "medium")),
                timestamp=str(obj.get("timestamp", "")),
                message=msg,
                raw=str(obj.get("raw", msg)),
            ))
            labels.append(label)
    return alerts, labels


def run(input_path: str | None, out_base: str, demo: bool) -> dict:
    if demo:
        alerts, labels = _demo_alerts()
        source = "demo"
    elif input_path:
        alerts, labels = _load_jsonl(Path(input_path))
        source = input_path
    else:
        raise SystemExit("需要 --input <labeled.jsonl> 或 --demo")

    if len(set(labels)) < 2:
        raise SystemExit("标签只有一类，无法训练二分类；请提供 attack/benign 两类样本")

    clf = GBDTAdjudicator().fit(alerts, labels)
    base = Path(out_base)
    base.parent.mkdir(parents=True, exist_ok=True)
    pkl_path = base.with_suffix(".pkl")
    npz_path = base.with_suffix(".npz")
    clf.save(pkl_path)
    info = export_gbdt(clf, npz_path)
    return {
        "source": source,
        "n_samples": len(alerts),
        "n_attack": int(sum(labels)),
        "n_benign": int(len(labels) - sum(labels)),
        "pkl": str(pkl_path),
        "npz": str(npz_path),
        "npz_bytes": info["bytes"],
        "n_trees": info["n_trees"],
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="训练并导出 GBDT（pkl + 纯 numpy npz）")
    p.add_argument("--input", help="带标签的告警 JSONL（含 label 字段）")
    p.add_argument("--out", required=True, help="输出路径基名，生成 <out>.pkl 与 <out>.npz")
    p.add_argument("--demo", action="store_true", help="用内置合成集训练（自测用）")
    args = p.parse_args(argv)
    print(json.dumps(run(args.input, args.out, args.demo), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
