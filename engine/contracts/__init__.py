"""V1.0 契约层：统一 Finding / Evidence / Asset / Verdict / Plan 结构。

本片只建结构、只依赖标准库，不改动任何既有管线行为；后续适配层再把
engine/ 现有输出映射进来。字段与版本号口径见 AGENTS.md「V1.0 目标分层」。
"""
from engine.contracts.adapter import (
    build_evidence,
    build_finding,
    build_plan,
    build_policy_decision,
    build_verdict,
    contract_from_alert,
    contract_from_event,
    default_asset,
)
from engine.contracts.asset import Asset
from engine.contracts.evidence import Evidence, make_evidence_id
from engine.contracts.finding import Finding, make_finding_id
from engine.contracts.plan import (
    APPROVAL_LEVELS,
    RISK_LEVELS,
    Plan,
    PlanAction,
    make_plan_id,
)
from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.policy_decision import POLICY_STATUSES, PolicyDecision
from engine.contracts.reporting import (
    render_markdown as render_findings_markdown,
    summarize_findings,
)
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.store import dump_contracts, load_contracts
from engine.contracts.verdict import (
    CONFIDENCE_LEVELS,
    CRITICALITY_LEVELS,
    SEVERITIES,
    VERDICTS,
    VERIFICATION_STATUSES,
    Verdict,
    validate_confidence,
    validate_criticality,
    validate_schema_version,
    validate_severity,
    validate_timestamp,
    validate_verification_status,
)

__all__ = [
    "SCHEMA_VERSION",
    "APPROVAL_LEVELS",
    "RISK_LEVELS",
    "Asset",
    "Evidence",
    "Finding",
    "Plan",
    "PlanAction",
    "PolicyDecision",
    "POLICY_STATUSES",
    "Verdict",
    "VERDICTS",
    "VERIFICATION_STATUSES",
    "CONFIDENCE_LEVELS",
    "SEVERITIES",
    "CRITICALITY_LEVELS",
    "make_evidence_id",
    "make_finding_id",
    "make_plan_id",
    "build_evidence",
    "build_finding",
    "build_plan",
    "build_policy_decision",
    "build_verdict",
    "contract_from_alert",
    "contract_from_event",
    "default_asset",
    "render_findings_markdown",
    "summarize_findings",
    "dump_contracts",
    "load_contracts",
    "validate_schema_version",
    "validate_verification_status",
    "validate_confidence",
    "validate_severity",
    "validate_criticality",
    "validate_timestamp",
    "to_dict",
    "from_dict",
]
