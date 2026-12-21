"""评测集改动守卫：同一变更范围同时改评测样例与评测逻辑时拒绝。

只做规则判断，不读写仓库状态；由 scripts/check_eval_change.py 与测试调用。
"""
from __future__ import annotations

EVAL_FIXTURE_PREFIXES = ("bench/agent_lite/cases_",)
EVAL_LOGIC_PREFIXES = ("engine/casework/",)
OVERRIDE_TOKEN = "Allow-Eval-Change:"
EVAL_LOGIC_FILES = (
    "bench/agent_lite/run_eval.py",
    "bench/agent_lite/ablation.py",
    "bench/agent_lite/ollama.py",
)


def _is_fixture(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in EVAL_FIXTURE_PREFIXES) \
        and path.endswith(".json")


def _is_logic(path: str) -> bool:
    if path in EVAL_LOGIC_FILES:
        return True
    return any(path.startswith(prefix) for prefix in EVAL_LOGIC_PREFIXES)


def has_override(message: str) -> bool:
    """提交信息里显式写出 Allow-Eval-Change: 说明才豁免（留可见痕迹）。"""
    return OVERRIDE_TOKEN in (message or "")


def classify(paths: list[str]) -> tuple[list[str], list[str]]:
    fixtures = sorted({p for p in paths if _is_fixture(p)})
    logic = sorted({p for p in paths if _is_logic(p)})
    return fixtures, logic


def check(paths: list[str]) -> list[str]:
    """返回违规说明；空列表表示未同时改动评测样例与评测逻辑。"""
    fixtures, logic = classify(paths)
    if not fixtures or not logic:
        return []
    return [
        "同一变更范围同时修改了评测样例与评测逻辑：",
        "  评测样例：" + ", ".join(fixtures),
        "  评测逻辑：" + ", ".join(logic),
        "请拆成两次提交/两次推送：先单独更新开发集，再改逻辑；"
        "盲测集只能按 prereg 协议一次性使用并退役。",
    ]
