"""元数据报告层：从管线事件与契约对象生成 JSON/HTML/Markdown 报告（只读、不执行）。"""
from engine.reporting.cloud import (
    render_cloud_html,
    render_cloud_markdown,
)
from engine.reporting.falco import (
    render_falco_html,
    render_falco_markdown,
)
from engine.reporting.flows import (
    render_flow_html,
    render_flow_markdown,
)
from engine.reporting.deps import (
    render_deps_html,
    render_deps_markdown,
)
from engine.reporting.host import (
    render_host_html,
    render_host_markdown,
)
from engine.reporting.identity import (
    render_identity_html,
    render_identity_markdown,
)
from engine.reporting.inventory import (
    render_inventory_html,
    render_inventory_markdown,
)
from engine.reporting.report import build_report, render_html, render_markdown
from engine.reporting.review import (
    build_review_summary,
    render_review_markdown,
)
from engine.reporting.unified import (
    build_unified_report,
    render_unified_html,
    render_unified_markdown,
)
from engine.reporting.web import (
    render_web_html,
    render_web_markdown,
)

__all__ = [
    "build_report",
    "build_review_summary",
    "render_review_markdown",
    "build_unified_report",
    "render_cloud_html",
    "render_deps_html",
    "render_deps_markdown",
    "render_cloud_markdown",
    "render_falco_html",
    "render_falco_markdown",
    "render_flow_html",
    "render_flow_markdown",
    "render_host_html",
    "render_host_markdown",
    "render_html",
    "render_identity_html",
    "render_identity_markdown",
    "render_inventory_html",
    "render_inventory_markdown",
    "render_markdown",
    "render_unified_html",
    "render_unified_markdown",
    "render_web_html",
    "render_web_markdown",
]
