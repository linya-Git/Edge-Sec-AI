"""单域报告渲染器共享主题单测：确保 9 个渲染器都注入深色 PAGE_CSS。"""
from __future__ import annotations

import unittest

from engine.reporting import (
    render_cloud_html,
    render_deps_html,
    render_falco_html,
    render_flow_html,
    render_host_html,
    render_identity_html,
    render_inventory_html,
    render_web_html,
)
from engine.reporting.report import render_html as render_verdict_html

RENDERERS = {
    "host": render_host_html,
    "web": render_web_html,
    "falco": render_falco_html,
    "deps": render_deps_html,
    "cloud": render_cloud_html,
    "identity": render_identity_html,
    "flow": render_flow_html,
    "inventory": render_inventory_html,
    "report": render_verdict_html,
}


class SharedThemeTest(unittest.TestCase):
    def test_all_renderers_use_shared_dark_theme(self) -> None:
        for name, render in RENDERERS.items():
            with self.subTest(renderer=name):
                page = render({})
                self.assertIn("#070b14", page)
                self.assertIn("var(--accent)", page)
                self.assertNotIn("#f6f8fa", page)

    def test_all_renderers_have_no_external_resources(self) -> None:
        for name, render in RENDERERS.items():
            with self.subTest(renderer=name):
                page = render({})
                self.assertNotIn("http://", page)
                self.assertNotIn("https://", page)


if __name__ == "__main__":
    unittest.main()
