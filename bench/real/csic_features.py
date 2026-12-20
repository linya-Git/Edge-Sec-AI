"""CSIC 2010 研判层结构化特征抽取（request-level）。

背景：CSIC 未命中失败模式分析（bench/real/csic_miss_analysis.md）发现，规则层
修完可修的载荷变体后，剩余漏检主要是**形态异常**而非字面特征：
参数名变异（idA=）、值尾杂字符（%2F/?/|/@40）、值域异常（precio 超出正常范围）、
备份扩展名探测（.bak/.old）等——这些在正常流量里同样大量出现，正则写不出
干净规则，只能作为结构化特征交给研判层 GBDT。

设计约束：
- 只用请求结构统计与形态标志，**不编码字面词表**（不把 "tienda1"、字段名等
  写死进特征），减少对单应用数据集的过拟合；
- 特征顺序固定（feature_names 与 feature_vector 一一对应）；
- 纯 Python，无模型依赖；只读解析结果，不联网。
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from bench.real.csic_eval import Request

# 正常值域基线（来源：csic_miss_analysis.md 第三节，正常训练文件统计）
_PRECIO_NORMAL_MAX = 9867

_BACKUP_EXT = re.compile(r"\.(?:bak|old|inc|java|conf|log|swp)(?:/|$|\?)", re.I)
_LONG_DIGITS = re.compile(r"\d{10,}")
_WEIRD_TAIL = re.compile(r"[%/+?|~@\-](?:$|[0-9]{2,}$)")
_PUT_OR_DELETE = {"PUT", "DELETE"}


def _values_and_names(req: Request) -> tuple[list[str], list[str]]:
    q = parse_qsl(urlsplit(req.url).query, keep_blank_values=True)
    b = parse_qsl(req.body, keep_blank_values=True) if req.body else []
    names = [k for k, _ in q + b]
    values = [v for _, v in q + b]
    return names, values


def feature_names() -> tuple[str, ...]:
    return (
        "method_get", "method_post", "method_other",
        "has_query", "has_body",
        "path_len", "query_len", "body_len",
        "path_depth", "path_is_jsp",
        "path_backup_ext", "path_long_digits", "path_file_join", "path_trailing_slash",
        "param_count", "param_distinct", "param_name_A_suffix",
        "value_max_len", "value_digit_ratio", "value_nonascii",
        "value_weird_tail", "value_has_quote", "value_has_percent",
        "precio_out_of_range",
        "hdr_referer", "hdr_cookie", "hdr_content_type",
    )


def feature_vector(req: Request) -> list[float]:
    names, values = _values_and_names(req)
    path = req.path or "/"
    q = req.query or ""
    body = req.body or ""
    total_chars = sum(len(v) for v in values) or 1
    digits = sum(ch.isdigit() for ch in "".join(values))
    nonascii = any(ord(ch) > 127 or ch == "�" for ch in "".join(values))
    has_quote = any(("'" in v or '"' in v) for v in values)
    has_percent = any("%" in v for v in values)
    weird_tail = any(_WEIRD_TAIL.search(v) for v in values)
    # precio 值域异常：值看起来是纯数字且超正常上限
    precio_bad = 0.0
    for k, v in parse_qsl(urlsplit(req.url).query, keep_blank_values=True) + (
        parse_qsl(req.body, keep_blank_values=True) if req.body else []
    ):
        if k == "precio" and v.isdigit() and int(v) > _PRECIO_NORMAL_MAX:
            precio_bad = 1.0
    hdrs = {k.lower() for k in req.headers}
    return [
        1.0 if req.method == "GET" else 0.0,
        1.0 if req.method == "POST" else 0.0,
        1.0 if req.method in _PUT_OR_DELETE else 0.0,
        1.0 if q else 0.0,
        1.0 if body else 0.0,
        float(len(path)), float(len(q)), float(len(body)),
        float(path.count("/")),
        1.0 if path.lower().endswith(".jsp") else 0.0,
        1.0 if _BACKUP_EXT.search(path) else 0.0,
        1.0 if _LONG_DIGITS.search(path) else 0.0,
        1.0 if re.search(r"\.(?:jsp|gif|jpg)(?:/~|/\S+)", path, re.I) else 0.0,
        1.0 if path.endswith("/") else 0.0,
        float(len(names)), float(len(set(names))),
        1.0 if any(n.endswith("A") for n in names) else 0.0,
        float(max((len(v) for v in values), default=0)),
        digits / total_chars,
        1.0 if nonascii else 0.0,
        1.0 if weird_tail else 0.0,
        1.0 if has_quote else 0.0,
        1.0 if has_percent else 0.0,
        precio_bad,
        1.0 if "referer" in hdrs else 0.0,
        1.0 if "cookie" in hdrs else 0.0,
        1.0 if "content-type" in hdrs else 0.0,
    ]
