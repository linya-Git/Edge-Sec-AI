"""合规参考映射：把检测类别映射到等保 2.0 三级通用要求控制项。

口径：
- 只是**参考映射**，帮助把研判结果对到控制项，不构成合规结论；
- 只按事件行的 `verdict` 与 `category` 元数据统计，不读告警原文；
- 只统计 attack 判定事件；未知类别进入 `unmapped_categories`，不猜测。
"""
from __future__ import annotations

STANDARD = "GB/T 22239-2019 等保 2.0 三级通用要求（参考映射，非合规结论）"
NOTE = "参考映射，不构成合规结论；仅统计 attack 判定事件，结论仍需人工复核。"

# 控制项编号与名称（安全通用要求 8.1.4）。
CONTROL_TITLES: dict[str, str] = {
    "8.1.4.1": "身份鉴别",
    "8.1.4.2": "访问控制",
    "8.1.4.3": "安全审计",
    "8.1.4.4": "入侵防范",
    "8.1.4.5": "恶意代码防范",
    "8.1.4.7": "数据完整性",
    "8.1.4.8": "数据保密性",
}

# 检测类别（engine/detect/detector.py 的 category）→ 控制项编号。
CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "暴力破解": ("8.1.4.1", "8.1.4.3", "8.1.4.4"),
    "SQL 注入": ("8.1.4.4",),
    "代码执行": ("8.1.4.4",),
    "路径遍历": ("8.1.4.4",),
    "WebShell": ("8.1.4.4", "8.1.4.5"),
    "XXE": ("8.1.4.4",),
    "文件包含": ("8.1.4.4",),
    "XSS": ("8.1.4.4",),
    "SSRF": ("8.1.4.4",),
    "端口扫描": ("8.1.4.4",),
    "恶意软件": ("8.1.4.4", "8.1.4.5"),
    "持久化/提权": ("8.1.4.2", "8.1.4.4"),
    "数据外传": ("8.1.4.3", "8.1.4.7", "8.1.4.8"),
    "凭证暴露": ("8.1.4.1", "8.1.4.8"),
    "横向移动": ("8.1.4.3", "8.1.4.4"),
    "正常公钥登录": (),  # 正常事件，不对应风险控制项
}

# 被动设备快照规则类别 → 控制项编号（与日志类别分开，避免混用）。
INVENTORY_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "不安全管理服务": ("8.1.4.1", "8.1.4.4"),
    "明文医疗协议": ("8.1.4.4", "8.1.4.8"),
    "明文工控协议": ("8.1.4.4", "8.1.4.8"),
    "基线漂移": ("8.1.4.3", "8.1.4.4"),
}


# 网络流规则类别 → 控制项编号（与日志/被动快照类别分开，避免混用）。
FLOW_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "明文管理服务": ("8.1.4.1", "8.1.4.4"),
    "明文医疗协议": ("8.1.4.4", "8.1.4.8"),
    "明文工控协议": ("8.1.4.4", "8.1.4.8"),
    "异常流量特征": ("8.1.4.3", "8.1.4.4"),
    "端口探测": ("8.1.4.4",),
}


# 云配置规则类别 → 控制项编号（与日志/被动快照/网络流类别分开，避免混用）。
CLOUD_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "公共存储暴露": ("8.1.4.2", "8.1.4.8"),
    "存储未加密": ("8.1.4.8",),
    "数据库公网暴露": ("8.1.4.2", "8.1.4.4"),
    "管理端口暴露": ("8.1.4.1", "8.1.4.4"),
    "数据库端口暴露": ("8.1.4.2", "8.1.4.4"),
    "容器/K8s 暴露": ("8.1.4.2", "8.1.4.4"),
    "公网实例暴露": ("8.1.4.4",),
}


# Web 访问日志规则类别 → 控制项编号（与其它域分开，避免混用）。
WEB_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "Web 注入特征": ("8.1.4.4",),
    "路径穿越": ("8.1.4.4",),
    "跨站脚本特征": ("8.1.4.4",),
    "敏感路径探测": ("8.1.4.2", "8.1.4.4"),
    "扫描器特征": ("8.1.4.4",),
    "异常访问聚合": ("8.1.4.3", "8.1.4.4"),
}


# 主机快照规则类别 → 控制项编号（与其它域分开，避免混用）。
HOST_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "明文管理端口": ("8.1.4.1", "8.1.4.4"),
    "远程桌面暴露": ("8.1.4.1", "8.1.4.4"),
    "数据库端口暴露": ("8.1.4.2", "8.1.4.4"),
    "文件共享端口暴露": ("8.1.4.2", "8.1.4.4"),
    "高危服务运行": ("8.1.4.4",),
}


# 身份/账号快照规则类别 → 控制项编号。
IDENTITY_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "弱口令策略": ("8.1.4.1",),
    "登录锁定策略": ("8.1.4.1",),
    "管理员未启用双因素": ("8.1.4.1",),
    "通用/默认账号启用": ("8.1.4.1", "8.1.4.2"),
    "口令长期未更换": ("8.1.4.1",),
    "特权账号长期未登录": ("8.1.4.2",),
}


# 依赖清单规则类别 → 控制项编号。
DEPS_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "明文依赖源": ("8.1.4.4",),
    "依赖版本通配": ("8.1.4.4",),
    "依赖版本未锁定": ("8.1.4.4",),
    "同一依赖多版本声明": ("8.1.4.4",),
    "已知漏洞通告命中": ("8.1.4.4",),
}


# Falco 运行时告警归类类别 → 控制项编号（与其它域分开，避免混用）。
FALCO_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "凭证访问": ("8.1.4.1", "8.1.4.8"),
    "命令执行": ("8.1.4.4",),
    "系统文件篡改": ("8.1.4.4", "8.1.4.7"),
    "异常网络连接": ("8.1.4.3", "8.1.4.4"),
    "提权行为": ("8.1.4.2", "8.1.4.4"),
    "持久化行为": ("8.1.4.2", "8.1.4.4"),
    "运行时告警": ("8.1.4.4",),
}


# 代码扫描规则类别（codescan vuln_type）→ 控制项编号（与其它域分开，避免混用）。
CODE_CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "SQL注入": ("8.1.4.4",),
    "命令注入": ("8.1.4.4",),
    "代码执行": ("8.1.4.4",),
    "硬编码凭证": ("8.1.4.1", "8.1.4.8"),
    "不安全反序列化": ("8.1.4.4",),
}


def control_title(control_id: str) -> str:
    name = CONTROL_TITLES.get(control_id)
    return f"{control_id} {name}" if name else control_id


def category_controls(category: str) -> tuple[str, ...]:
    """返回类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return CATEGORY_CONTROLS.get(category, ())


def inventory_category_controls(category: str) -> tuple[str, ...]:
    """被动快照类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return INVENTORY_CATEGORY_CONTROLS.get(category, ())


def flow_category_controls(category: str) -> tuple[str, ...]:
    """网络流类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return FLOW_CATEGORY_CONTROLS.get(category, ())


def cloud_category_controls(category: str) -> tuple[str, ...]:
    """云配置类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return CLOUD_CATEGORY_CONTROLS.get(category, ())


def web_category_controls(category: str) -> tuple[str, ...]:
    """Web 访问日志类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return WEB_CATEGORY_CONTROLS.get(category, ())


def host_category_controls(category: str) -> tuple[str, ...]:
    """主机快照类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return HOST_CATEGORY_CONTROLS.get(category, ())


def identity_category_controls(category: str) -> tuple[str, ...]:
    """身份/账号快照类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return IDENTITY_CATEGORY_CONTROLS.get(category, ())


def deps_category_controls(category: str) -> tuple[str, ...]:
    """依赖清单类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return DEPS_CATEGORY_CONTROLS.get(category, ())


def falco_category_controls(category: str) -> tuple[str, ...]:
    """Falco 运行时告警类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return FALCO_CATEGORY_CONTROLS.get(category, ())


def code_category_controls(category: str) -> tuple[str, ...]:
    """代码扫描类别对应的控制项编号；未知类别返回空元组（不猜测）。"""
    return CODE_CATEGORY_CONTROLS.get(category, ())


def build_compliance(rows: list[dict]) -> dict:
    """按报告事件行统计控制项命中（只统计 attack 判定事件）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for row in rows:
        verdict = row.get("verdict") or {}
        if verdict.get("verdict") != "attack":
            continue
        category = verdict.get("category") or "unknown"
        refs = category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": NOTE,
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_inventory_compliance(devices: list[dict]) -> dict:
    """按被动快照规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for device in devices or []:
        for finding in device.get("findings") or []:
            category = finding.get("category") or "unknown"
            refs = inventory_category_controls(category)
            if not refs:
                unmapped.add(category)
                continue
            for ref in refs:
                entry = controls.setdefault(ref, {"count": 0, "categories": set()})
                entry["count"] += 1
                entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计被动发现规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_flow_compliance(findings: list[dict]) -> dict:
    """按网络流规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = flow_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计网络流规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_cloud_compliance(findings: list[dict]) -> dict:
    """按云配置规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = cloud_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计云配置规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_web_compliance(findings: list[dict]) -> dict:
    """按 Web 访问日志规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = web_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计 Web 访问日志规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_host_compliance(findings: list[dict]) -> dict:
    """按主机快照规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = host_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计主机快照规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_identity_compliance(findings: list[dict]) -> dict:
    """按身份/账号快照规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = identity_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计身份/账号快照规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_deps_compliance(findings: list[dict]) -> dict:
    """按依赖清单规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = deps_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；统计依赖清单规则命中与离线通告版本区间匹配，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_falco_compliance(findings: list[dict]) -> dict:
    """按 Falco 运行时告警归类统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = falco_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计 Falco 离线告警归类命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_code_compliance(findings: list[dict]) -> dict:
    """按代码扫描规则命中统计控制项（只看 findings 的类别元数据）。"""
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for finding in findings or []:
        category = finding.get("category") or "unknown"
        refs = code_category_controls(category)
        if not refs:
            unmapped.add(category)
            continue
        for ref in refs:
            entry = controls.setdefault(ref, {"count": 0, "categories": set()})
            entry["count"] += 1
            entry["categories"].add(category)
    ordered = {
        control_title(ref): {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for ref, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；仅统计代码扫描规则命中，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


__all__ = [
    "CATEGORY_CONTROLS",
    "CODE_CATEGORY_CONTROLS",
    "CLOUD_CATEGORY_CONTROLS",
    "CONTROL_TITLES",
    "DEPS_CATEGORY_CONTROLS",
    "FALCO_CATEGORY_CONTROLS",
    "FLOW_CATEGORY_CONTROLS",
    "HOST_CATEGORY_CONTROLS",
    "IDENTITY_CATEGORY_CONTROLS",
    "WEB_CATEGORY_CONTROLS",
    "INVENTORY_CATEGORY_CONTROLS",
    "NOTE",
    "STANDARD",
    "build_cloud_compliance",
    "build_code_compliance",
    "build_deps_compliance",
    "build_compliance",
    "build_falco_compliance",
    "build_flow_compliance",
    "build_host_compliance",
    "build_identity_compliance",
    "build_inventory_compliance",
    "build_web_compliance",
    "category_controls",
    "cloud_category_controls",
    "code_category_controls",
    "deps_category_controls",
    "control_title",
    "falco_category_controls",
    "flow_category_controls",
    "host_category_controls",
    "identity_category_controls",
    "inventory_category_controls",
    "web_category_controls",
]
