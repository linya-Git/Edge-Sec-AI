"""元数据报告层：从管线事件与契约对象生成 JSON/HTML 报告（只读、不执行）。"""
from engine.reporting.report import build_report, render_html

__all__ = ["build_report", "render_html"]
