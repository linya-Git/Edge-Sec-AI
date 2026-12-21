"""元数据报告层：从管线事件与契约对象生成 JSON/HTML/Markdown 报告（只读、不执行）。"""
from engine.reporting.flows import (
    render_flow_html,
    render_flow_markdown,
)
from engine.reporting.inventory import (
    render_inventory_html,
    render_inventory_markdown,
)
from engine.reporting.report import build_report, render_html, render_markdown

__all__ = [
    "build_report",
    "render_flow_html",
    "render_flow_markdown",
    "render_html",
    "render_inventory_html",
    "render_inventory_markdown",
    "render_markdown",
]
