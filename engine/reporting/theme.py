"""报告页共享视觉主题：与靶场操控台一致的深色控制台样式。

各单域报告（host/web/cloud/...）与统一报告的 HTML 均自包含以内联 CSS，不引外部资源。
这里集中设计令牌（调色板）、级别 pill 与通用页面样式，避免每个渲染器各写一套淡色样式、
或调色板在多个渲染器里重复而漂移。
"""

# 设计令牌：颜色只在这里定义一次，供单域报告与统一报告共用。
PALETTE_CSS = (
    ":root {"
    " --bg:#070b14; --bg2:#0b1220; --panel:#101a2e; --line:#1f2c46; --line2:#2b3b5c;"
    " --text:#e8eefb; --muted:#8ea0bd; --accent:#22d3ee; --accent2:#6366f1; }"
)

# 级别 pill 配色：单域表格与统一报告共用，避免两处各写一份。
PILL_CSS = (
    ".pill { display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px;"
    " font-weight:700; letter-spacing:.3px; border:1px solid transparent; }\n"
    ".pill-high { background:rgba(248,113,113,.16); color:#fca5a5; border-color:rgba(248,113,113,.35); }\n"
    ".pill-medium { background:rgba(251,191,36,.14); color:#fcd34d; border-color:rgba(251,191,36,.32); }\n"
    ".pill-low { background:rgba(52,211,153,.14); color:#6ee7b7; border-color:rgba(52,211,153,.3); }\n"
    ".pill-info { background:rgba(34,211,238,.13); color:#67e8f9; border-color:rgba(34,211,238,.3); }\n"
    ".pill-unknown { background:rgba(148,163,184,.14); color:#cbd5e1; border-color:rgba(148,163,184,.3); }\n"
)

_BASE_CSS = """
* { box-sizing:border-box; }
html {
  background:
    radial-gradient(900px 460px at 8% -8%, rgba(99,102,241,.20), transparent 60%),
    radial-gradient(760px 460px at 105% 4%, rgba(34,211,238,.14), transparent 55%),
    linear-gradient(180deg, var(--bg), var(--bg2));
  background-attachment:fixed;
  min-height:100%;
}
body {
  max-width:1120px; margin:0 auto; padding:34px 22px 56px;
  color:var(--text); line-height:1.5;
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",Roboto,Helvetica,Arial,sans-serif;
}
h1 { font-size:23px; margin:0 0 12px; letter-spacing:.3px; border-left:4px solid var(--accent); padding-left:14px; }
h2 { font-size:15px; letter-spacing:.5px; color:#cdd9ec; margin:28px 0 10px; }
h3 { font-size:14px; color:#cdd9ec; margin:20px 0 8px; }
.meta { color:var(--muted); font-size:12.5px; margin:3px 0; }
table { border-collapse:collapse; width:100%; font-size:12.5px; margin-top:12px; }
th, td { border-bottom:1px solid var(--line); padding:8px 10px; text-align:left; vertical-align:top; }
th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.6px; font-weight:600; background:rgba(255,255,255,.02); }
tbody tr:hover { background:rgba(99,102,241,.07); }
.summary { display:flex; flex-wrap:wrap; gap:14px; margin:16px 0 6px; }
.card { flex:1; min-width:150px; border:1px solid var(--line); border-radius:16px; padding:15px 18px; background:linear-gradient(180deg, rgba(255,255,255,.04), rgba(255,255,255,.01)); }
.card b { display:block; font-size:25px; font-weight:800; margin-top:4px; letter-spacing:.3px; }
.evidence { font-size:13px; line-height:1.75; padding-left:20px; margin:8px 0; }
.evidence li { margin:3px 0; }
ul.findings { margin:0; padding-left:18px; font-size:13px; line-height:1.7; }
.v-attack { color:#fca5a5; font-weight:600; }
.v-benign { color:#6ee7b7; }
.v-unknown { color:#fcd34d; }
.note { color:var(--muted); font-size:12px; margin-top:22px; border-top:1px solid var(--line); padding-top:16px; }
details { margin:10px 0; border:1px solid var(--line); border-radius:14px; background:rgba(255,255,255,.02); overflow:hidden; }
details > summary { cursor:pointer; padding:13px 16px; }
@media (max-width:720px) { .card { min-width:120px; } }
"""

# 单域报告使用的完整页面样式（调色板 + 基础样式 + pill）。
PAGE_CSS = PALETTE_CSS + "\n" + _BASE_CSS + "\n" + PILL_CSS

__all__ = ["PALETTE_CSS", "PILL_CSS", "PAGE_CSS"]
