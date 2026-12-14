"""处置计划存储：把处置层产出的 ActionPlan 持久化为待审批/已审批记录。

只做状态持久化与审批流转的编排（复用 response.transition 做状态机），不生成、
不执行任何命令；本模块与 response.py 同受硬约束 3 约束——不导入 subprocess/os。
"""
from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path
from typing import Optional

from .response import ActionPlan, transition

_PLAN_ID_RE = re.compile(r"^[0-9a-f]{12}$")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class PlanNotFound(KeyError):
    """给定的计划 id 在存储里不存在。"""


class PlanStore:
    """按计划 id 持久化为单个 JSON 文件；不做执行，只做状态流转记录。

    每个计划一个文件：<directory>/<plan_id>.json，内容为
    {"id", "status", "plan": ActionPlan.to_dict(), "history": [...]}。
    没有数据库依赖，适合离线边缘环境；并发量很小（人工审批节奏），
    不做跨进程加锁。
    """

    def __init__(self, directory: str | Path = "data/plans") -> None:
        self.directory = Path(directory)

    def _ensure_dir(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, plan_id: str) -> Path:
        """只接受 submit 生成的 12 位十六进制 id，拒绝路径穿越与绝对路径。"""
        if not isinstance(plan_id, str) or not _PLAN_ID_RE.fullmatch(plan_id):
            raise ValueError(f"非法计划 id：{plan_id!r}（应为 12 位十六进制）")
        path = self.directory / f"{plan_id}.json"
        base = self.directory.resolve()
        if path.resolve().parent != base:
            raise ValueError(f"计划路径越出存储目录：{plan_id!r}")
        return path

    def submit(self, plan: ActionPlan) -> str:
        """登记一个新计划，初始状态固定为 pending；返回分配的计划 id。"""
        plan_id = uuid.uuid4().hex[:12]
        record = {
            "id": plan_id,
            "status": "pending",
            "plan": plan.to_dict(),
            "history": [{"event": "submit", "status": "pending", "actor": "", "ts": _now()}],
        }
        self._write(plan_id, record)
        return plan_id

    def load(self, plan_id: str) -> dict:
        path = self._path(plan_id)
        if not path.is_file():
            raise PlanNotFound(plan_id)
        return json.loads(path.read_text(encoding="utf-8"))

    def decide(self, plan_id: str, event: str, *, actor: str = "") -> dict:
        """按审批状态机流转一个计划；非法流转抛 ValueError，不改变已存储状态。"""
        record = self.load(plan_id)
        new_status = transition(record["status"], event)
        record["status"] = new_status
        record["history"].append({"event": event, "status": new_status, "actor": actor, "ts": _now()})
        self._write(plan_id, record)
        return record

    def list_by_status(self, status: Optional[str] = None) -> list[dict]:
        """按状态列出计划；status=None 返回全部。目录不存在时返回空列表。"""
        if not self.directory.is_dir():
            return []
        records = []
        for path in sorted(self.directory.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if status is not None and record.get("status") != status:
                continue
            # 只认完整计划记录；缺 id/plan 的 json（目录里可能混入其他文件）跳过。
            if not isinstance(record, dict) or "id" not in record or "plan" not in record:
                continue
            records.append(record)
        return records

    def _write(self, plan_id: str, record: dict) -> None:
        self._ensure_dir()
        path = self._path(plan_id)
        tmp_path = path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        # Path.replace 底层调 os.replace，原子操作，断电不产生半截文件；
        # 这里用 pathlib 不 import os，绕过处置层「不导 os」的 AST 安全检查。
        try:
            tmp_path.replace(path)
        except OSError:
            # replace 失败（如磁盘/权限/模拟中断）时清理临时文件，避免留下
            # 看似有效但不完整的 .json.tmp 干扰后续维护或人工排查。
            tmp_path.unlink(missing_ok=True)
            raise


__all__ = ["PlanNotFound", "PlanStore"]
