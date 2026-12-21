"""离线依赖清单（SCA 首片）解析与确定性规则：纯 CPU，不联网、不执行。

口径：
- 只读扫描目录内的 `requirements*.txt`、`package.json`、`pyproject.toml`（PEP 621
  `project.dependencies`、`project.optional-dependencies`、PEP 735
  `dependency-groups` 与 `tool.poetry` 依赖表）、`package-lock.json` 与 `poetry.lock`（锁定文件按锁定版本
  转成精确版本声明，供离线通告快照匹配使用）、`go.mod`（require 块/单行）、
  `Cargo.toml`（dependencies/dev-dependencies/build-dependencies 及 target 表）、
  `Cargo.lock`（[[package]] 外部依赖锁定版本）与 CycloneDX SBOM JSON（自动发现
  `*.cdx.json` / `bom.json` / `sbom.json`，或 `--sbom PATH` 显式指定任意文件名），
  只提取依赖名、版本声明、源文件相对路径与行号（元数据；TOML/JSON 清单无稳定行号
  记为 0），不保存依赖清单原文；
- 配置卫生规则（明文依赖源 / 版本通配 / 版本未锁定 / 同一依赖多版本声明）之外，
  可选接离线通告快照做版本区间匹配；命中只是候选，证据须带通告 ID/来源/区间，
  仍标 UNCONFIRMED——版本字符串不等于漏洞存在，且只匹配精确锁定的版本声明，
  未锁定/通配声明一律不猜测、不匹配；
- 依赖名统一小写（PyPI 把 `_`/`.` 归一为 `-`），同一清单内按名称排序；
- 引用类选项（`-r`/`-c`）不展开，避免越界读取。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

from engine.connectors.advisories import Advisory, version_matches

MAX_MANIFEST_FILES = 200
MAX_MANIFEST_BYTES = 1_000_000
_MAX_MANIFEST_LINE_CHARS = 4096
_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache",
})
_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$")
_PYPI_EXACT_RE = re.compile(r"^==\s*[0-9][A-Za-z0-9.+!-]*$")
_NPM_EXACT_RE = re.compile(
    r"^v?\d+(\.\d+){1,2}([-+][0-9A-Za-z.-]+)?$")
_WILDCARD_RE = re.compile(r"(^|[^A-Za-z0-9])[xX*]([^A-Za-z0-9]|$)")
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


class ManifestError(ValueError):
    """依赖清单解析失败（错误只带文件名/字段名，不带原文）。"""


@dataclass(frozen=True)
class DependencyEntry:
    ecosystem: str
    name: str
    spec: str
    source: str
    line: int
    kind: str = "package"  # package | index

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "spec": self.spec,
            "source": self.source,
            "line": self.line,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class ManifestScan:
    entries: tuple[DependencyEntry, ...]
    manifest_count: int
    skipped: int = 0


def _normalize_name(name: str, ecosystem: str) -> str:
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", lowered)
    return lowered


def parse_requirements(text: str, relative: str) -> tuple[DependencyEntry, ...]:
    entries: list[DependencyEntry] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or len(line) > _MAX_MANIFEST_LINE_CHARS:
            continue
        if line.startswith("#"):
            continue
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            tokens = line.split()
            option = tokens[0]
            if option in ("--index-url", "-i", "--extra-index-url"):
                for token in tokens[1:]:
                    if token.lower().startswith("http://"):
                        host = (urlparse(token).hostname or "unknown").lower()
                        entries.append(DependencyEntry(
                            ecosystem="pypi", name=host, spec="",
                            source=relative, line=lineno, kind="index",
                        ))
            continue
        entry = _requirement_entry(line, relative, line=lineno)
        if entry is not None:
            entries.append(entry)
    return tuple(entries)


def parse_package_json(text: str, relative: str) -> tuple[DependencyEntry, ...]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{relative}：JSON 无法解析（line {exc.lineno}）") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是对象")
    entries: list[DependencyEntry] = []
    for section in _NPM_SECTIONS:
        if section not in data:
            continue
        block = data[section]
        if not isinstance(block, dict):
            raise ManifestError(f"{relative}：字段 {section} 必须是对象")
        for raw_name in sorted(block):
            spec = block[raw_name]
            if not isinstance(spec, str):
                raise ManifestError(f"{relative}：字段 {section} 版本声明必须是字符串")
            if len(spec) > 256:
                raise ManifestError(f"{relative}：字段 {section} 版本声明过长")
            name = _normalize_name(raw_name, "npm")
            if not name or len(name) > 214:
                raise ManifestError(f"{relative}：字段 {section} 依赖名非法")
            entries.append(DependencyEntry(
                ecosystem="npm", name=name,
                spec=re.sub(r"\s+", " ", spec).strip(),
                source=relative, line=0,
            ))
    return tuple(entries)


def _requirement_entry(text: str, relative: str, *, line: int = 0
                       ) -> DependencyEntry | None:
    """把单条 PEP 508 依赖声明归一成 DependencyEntry；无法解析返回 None。"""
    req = text.strip().split(";", 1)[0].strip()
    if not req or len(req) > _MAX_MANIFEST_LINE_CHARS:
        return None
    match = _REQ_RE.match(req)
    if not match:
        return None
    name = _normalize_name(match.group(1), "pypi")
    spec = re.sub(r"\s+", " ", match.group(3)).strip()
    spec = re.sub(r"^(==|>=|<=|!=|~=|===|>|<)\s+", r"\1", spec)
    return DependencyEntry(
        ecosystem="pypi", name=name, spec=spec, source=relative, line=line,
    )


def _string_list(value, relative: str, field: str) -> list[str]:
    if not isinstance(value, list):
        raise ManifestError(f"{relative}：字段 {field} 必须是数组")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ManifestError(f"{relative}：字段 {field} 元素必须是字符串")
        if len(item) > 256:
            raise ManifestError(f"{relative}：字段 {field} 版本声明过长")
        items.append(item)
    return items


_POETRY_BARE_RE = re.compile(
    r"^\d+(?:\.\d+)*(?:[-+]?[A-Za-z0-9.-]+)?$")


def _poetry_spec(spec: str) -> str:
    text = re.sub(r"\s+", " ", spec).strip()
    text = re.sub(r"(>=|<=|!=|~=|===|==|>|<)\s+", r"\1", text)
    if _POETRY_BARE_RE.match(text):
        return f"=={text}"
    return text


def _poetry_table(block, relative: str, field: str,
                  entries: list[DependencyEntry]) -> None:
    """解析 tool.poetry 依赖表：字符串或带 version 的表；跳过 python 约束。"""
    if not isinstance(block, dict):
        raise ManifestError(f"{relative}：字段 {field} 必须是表")
    for raw_name in sorted(block):
        value = block[raw_name]
        if raw_name.lower() == "python":
            continue
        if isinstance(value, str):
            spec_text = value
        elif isinstance(value, dict):
            version = value.get("version", "")
            if not isinstance(version, str):
                raise ManifestError(
                    f"{relative}：字段 {field}.{raw_name}.version 必须是字符串")
            spec_text = version
        else:
            raise ManifestError(
                f"{relative}：字段 {field}.{raw_name} 必须是字符串或表")
        if len(spec_text) > 256:
            raise ManifestError(
                f"{relative}：字段 {field}.{raw_name} 版本声明过长")
        name = _normalize_name(raw_name, "pypi")
        if not name or len(name) > 214:
            raise ManifestError(f"{relative}：字段 {field} 依赖名非法")
        entries.append(DependencyEntry(
            ecosystem="pypi", name=name, spec=_poetry_spec(spec_text),
            source=relative, line=0,
        ))


def parse_pyproject_toml(text: str, relative: str
                         ) -> tuple[DependencyEntry, ...]:
    """解析 pyproject.toml 的 PEP 621 依赖与 PEP 735 依赖组（只读、不执行）。"""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ManifestError(f"{relative}：TOML 无法解析") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是表")
    entries: list[DependencyEntry] = []
    project = data.get("project")
    if project is not None:
        if not isinstance(project, dict):
            raise ManifestError(f"{relative}：字段 project 必须是表")
        if "dependencies" in project:
            for item in _string_list(
                    project["dependencies"], relative, "project.dependencies"):
                entry = _requirement_entry(item, relative)
                if entry is not None:
                    entries.append(entry)
        optional = project.get("optional-dependencies")
        if optional is not None:
            if not isinstance(optional, dict):
                raise ManifestError(
                    f"{relative}：字段 project.optional-dependencies 必须是表")
            for group in sorted(optional):
                field = f"project.optional-dependencies.{group}"
                for item in _string_list(optional[group], relative, field):
                    entry = _requirement_entry(item, relative)
                    if entry is not None:
                        entries.append(entry)
    tool = data.get("tool")
    if tool is not None and not isinstance(tool, dict):
        raise ManifestError(f"{relative}：字段 tool 必须是表")
    poetry = tool.get("poetry") if tool else None
    if poetry is not None:
        if not isinstance(poetry, dict):
            raise ManifestError(f"{relative}：字段 tool.poetry 必须是表")
        if "dependencies" in poetry:
            _poetry_table(poetry["dependencies"], relative,
                          "tool.poetry.dependencies", entries)
        if "dev-dependencies" in poetry:
            _poetry_table(poetry["dev-dependencies"], relative,
                          "tool.poetry.dev-dependencies", entries)
        poetry_groups = poetry.get("group")
        if poetry_groups is not None:
            if not isinstance(poetry_groups, dict):
                raise ManifestError(
                    f"{relative}：字段 tool.poetry.group 必须是表")
            for group in sorted(poetry_groups):
                block = poetry_groups[group]
                if not isinstance(block, dict):
                    raise ManifestError(
                        f"{relative}：字段 tool.poetry.group.{group} 必须是表")
                if "dependencies" in block:
                    _poetry_table(
                        block["dependencies"], relative,
                        f"tool.poetry.group.{group}.dependencies", entries)
    groups = data.get("dependency-groups")
    if groups is not None:
        if not isinstance(groups, dict):
            raise ManifestError(
                f"{relative}：字段 dependency-groups 必须是表")
        for group in sorted(groups):
            if not isinstance(groups[group], list):
                raise ManifestError(
                    f"{relative}：字段 dependency-groups.{group} 必须是数组")
            for item in groups[group]:
                # PEP 735 允许 {include-group = "..."} 引用项，不是具体依赖，跳过。
                if not isinstance(item, str):
                    continue
                entry = _requirement_entry(item, relative)
                if entry is not None:
                    entries.append(entry)
    return tuple(entries)


def _npm_lock_version(version, relative: str, field: str) -> str:
    if not isinstance(version, str) or len(version) > 256:
        raise ManifestError(f"{relative}：字段 {field} 版本必须是字符串")
    spec = re.sub(r"\s+", " ", version).strip()
    if not _NPM_EXACT_RE.match(spec):
        raise ManifestError(f"{relative}：字段 {field} 版本格式不支持")
    return spec


def parse_package_lock(text: str, relative: str
                       ) -> tuple[DependencyEntry, ...]:
    """解析 package-lock.json（v2/v3 packages 优先，回退 v1 dependencies）。"""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(
            f"{relative}：JSON 无法解析（line {exc.lineno}）") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是对象")
    entries: list[DependencyEntry] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key in sorted(packages):
            block = packages[key]
            if not isinstance(block, dict):
                raise ManifestError(f"{relative}：字段 packages 条目必须是对象")
            if not key:
                continue
            marker = "node_modules/"
            index = key.rfind(marker)
            if index < 0:
                continue
            raw_name = key[index + len(marker):]
            if not raw_name or "/node_modules/" in raw_name:
                continue
            if block.get("link") is True or "version" not in block:
                continue
            spec = _npm_lock_version(
                block["version"], relative, f"packages.{key}.version")
            entries.append(DependencyEntry(
                ecosystem="npm",
                name=_normalize_name(raw_name, "npm"),
                spec=spec, source=relative, line=0,
            ))
        return tuple(entries)
    dependencies = data.get("dependencies")
    if dependencies is None:
        return ()
    if not isinstance(dependencies, dict):
        raise ManifestError(f"{relative}：字段 dependencies 必须是对象")

    def walk(block: dict, depth: int) -> None:
        if depth > 20:
            raise ManifestError(f"{relative}：字段 dependencies 嵌套过深")
        for raw_name in sorted(block):
            item = block[raw_name]
            if not isinstance(item, dict):
                raise ManifestError(
                    f"{relative}：字段 dependencies 条目必须是对象")
            if "version" not in item:
                raise ManifestError(
                    f"{relative}：字段 dependencies.{raw_name} 缺少 version")
            spec = _npm_lock_version(
                item["version"], relative, f"dependencies.{raw_name}.version")
            name = _normalize_name(raw_name, "npm")
            if not name or len(name) > 214:
                raise ManifestError(f"{relative}：字段 dependencies 依赖名非法")
            entries.append(DependencyEntry(
                ecosystem="npm", name=name, spec=spec,
                source=relative, line=0,
            ))
            nested = item.get("dependencies")
            if isinstance(nested, dict):
                walk(nested, depth + 1)
            elif nested is not None:
                raise ManifestError(
                    f"{relative}：字段 dependencies.{raw_name}.dependencies 必须是对象")

    walk(dependencies, 0)
    return tuple(entries)


def parse_poetry_lock(text: str, relative: str
                      ) -> tuple[DependencyEntry, ...]:
    """解析 poetry.lock 的 [[package]] 锁定版本（只读、不执行）。"""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ManifestError(f"{relative}：TOML 无法解析") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是表")
    packages = data.get("package")
    if packages is None:
        return ()
    if not isinstance(packages, list):
        raise ManifestError(f"{relative}：字段 package 必须是数组")
    entries: list[DependencyEntry] = []
    for item in packages:
        if not isinstance(item, dict):
            raise ManifestError(f"{relative}：字段 package 元素必须是表")
        raw_name = item.get("name")
        version = item.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ManifestError(f"{relative}：字段 package.name 必须是字符串")
        if len(raw_name) > 214:
            raise ManifestError(f"{relative}：字段 package.name 过长")
        if not isinstance(version, str) or len(version) > 256:
            raise ManifestError(f"{relative}：字段 package.version 必须是字符串")
        version = version.strip()
        if version.startswith("v") or version.startswith("V"):
            version = version[1:]
        spec = f"=={version}"
        if not _PYPI_EXACT_RE.match(spec) or ".*" in spec:
            raise ManifestError(
                f"{relative}：字段 package.version 版本格式不支持")
        entries.append(DependencyEntry(
            ecosystem="pypi",
            name=_normalize_name(raw_name, "pypi"),
            spec=spec, source=relative, line=0,
        ))
    return tuple(entries)


_CARGO_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_CARGO_BARE_SPEC_RE = re.compile(r"^\d+(?:\.\d+){0,2}(?:[-+][A-Za-z0-9.-]+)?$")
_CARGO_EXACT_EQ_RE = re.compile(
    r"^=(?!=)\s*(\d+(?:\.\d+){0,2}(?:[-+][A-Za-z0-9.-]+)?)$")
_GO_VERSION_RE = re.compile(r"^v\d+(?:\.\d+){1,2}(?:[-+][0-9A-Za-z.-]+)?$")
_GO_BLOCK_RE = re.compile(r"^(require|replace|exclude|retract)\s*\(\s*$")


def _cargo_spec(spec: str) -> str:
    """Cargo 版本声明归一：裸版本按 Cargo 语义是 caret 范围；`=x.y.z` 才是精确。"""
    text = re.sub(r"\s+", " ", spec).strip()
    text = re.sub(r"(>=|<=|!=|===|==|~=|\^|~|>|<|=)\s+", r"\1", text)
    match = _CARGO_EXACT_EQ_RE.match(text)
    if match:
        return match.group(1)
    if _CARGO_BARE_SPEC_RE.match(text):
        return "^" + text
    return text


def _cargo_table(block, relative: str, field: str,
                 entries: list[DependencyEntry]) -> None:
    """解析 Cargo.toml 依赖表：字符串或带 version 的表；无 version 记空声明。"""
    if not isinstance(block, dict):
        raise ManifestError(f"{relative}：字段 {field} 必须是表")
    for raw_name in sorted(block):
        value = block[raw_name]
        if isinstance(value, str):
            spec_text = value
        elif isinstance(value, dict):
            version = value.get("version", "")
            if not isinstance(version, str):
                raise ManifestError(
                    f"{relative}：字段 {field}.{raw_name}.version 必须是字符串")
            spec_text = version
        else:
            raise ManifestError(
                f"{relative}：字段 {field}.{raw_name} 必须是字符串或表")
        if len(spec_text) > 256:
            raise ManifestError(
                f"{relative}：字段 {field}.{raw_name} 版本声明过长")
        name = _normalize_name(raw_name, "cargo")
        if not name or len(name) > 214:
            raise ManifestError(f"{relative}：字段 {field} 依赖名非法")
        entries.append(DependencyEntry(
            ecosystem="cargo", name=name, spec=_cargo_spec(spec_text),
            source=relative, line=0,
        ))


def parse_cargo_toml(text: str, relative: str
                     ) -> tuple[DependencyEntry, ...]:
    """解析 Cargo.toml 的 dependencies / dev-dependencies / build-dependencies。

    target.<cfg> 下的同名依赖表一并读取；`{path=...}` / `{git=...}` 无 version
    时记空声明（走通配/未锁定规则口径），不展开 workspace 继承。
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ManifestError(f"{relative}：TOML 无法解析") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是表")
    entries: list[DependencyEntry] = []
    for section in _CARGO_SECTIONS:
        if section in data:
            _cargo_table(data[section], relative, section, entries)
    target = data.get("target")
    if target is not None:
        if not isinstance(target, dict):
            raise ManifestError(f"{relative}：字段 target 必须是表")
        for cfg in sorted(target):
            block = target[cfg]
            if not isinstance(block, dict):
                raise ManifestError(
                    f"{relative}：字段 target.{cfg} 必须是表")
            for section in _CARGO_SECTIONS:
                if section in block:
                    _cargo_table(block[section], relative,
                                 f"target.{cfg}.{section}", entries)
    return tuple(entries)


def _go_require_entry(fields: list[str], relative: str, line: int
                      ) -> DependencyEntry:
    if len(fields) != 2:
        raise ManifestError(
            f"{relative}：第 {line} 行 require 条目格式不支持")
    raw_name, version = fields
    if len(version) > 256 or not _GO_VERSION_RE.match(version):
        raise ManifestError(
            f"{relative}：第 {line} 行 require 版本格式不支持")
    name = _normalize_name(raw_name, "golang")
    if not name or len(name) > 214:
        raise ManifestError(
            f"{relative}：第 {line} 行 require 依赖名非法")
    return DependencyEntry(
        ecosystem="golang", name=name, spec=version,
        source=relative, line=line,
    )


def parse_go_mod(text: str, relative: str
                 ) -> tuple[DependencyEntry, ...]:
    """解析 go.mod 的 require 块与单行 require（只读、不执行）。

    `replace`/`exclude`/`retract` 块与 `module`/`go`/`toolchain` 指令跳过；
    行内 `//` 注释剥离；模块路径统一小写（与通告口径一致）。
    """
    entries: list[DependencyEntry] = []
    block = ""
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if len(line) > _MAX_MANIFEST_LINE_CHARS:
            if block:
                raise ManifestError(f"{relative}：第 {lineno} 行过长")
            continue
        if block:
            if line == ")":
                block = ""
                continue
            if block == "require":
                entries.append(_go_require_entry(
                    line.split(), relative, lineno))
            continue
        match = _GO_BLOCK_RE.match(line)
        if match:
            block = match.group(1)
            continue
        if line.startswith("require "):
            entries.append(_go_require_entry(
                line.split()[1:], relative, lineno))
    return tuple(entries)


_CARGO_LOCK_VERSION_RE = re.compile(
    r"^\d+(?:\.\d+){1,2}(?:[-+][A-Za-z0-9.-]+)?$")


def parse_cargo_lock(text: str, relative: str
                     ) -> tuple[DependencyEntry, ...]:
    """解析 Cargo.lock 的 [[package]] 锁定版本（只读、不执行）。

    跳过无 `source` 的本地工作区包（根包/成员包），只保留外部依赖；
    锁定版本须为精确版本号（不含范围/通配）。
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ManifestError(f"{relative}：TOML 无法解析") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是表")
    packages = data.get("package")
    if packages is None:
        return ()
    if not isinstance(packages, list):
        raise ManifestError(f"{relative}：字段 package 必须是数组")
    entries: list[DependencyEntry] = []
    for item in packages:
        if not isinstance(item, dict):
            raise ManifestError(f"{relative}：字段 package 元素必须是表")
        if "source" not in item:
            continue
        raw_name = item.get("name")
        version = item.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ManifestError(f"{relative}：字段 package.name 必须是字符串")
        if len(raw_name) > 214:
            raise ManifestError(f"{relative}：字段 package.name 过长")
        if not isinstance(version, str) or len(version) > 256:
            raise ManifestError(f"{relative}：字段 package.version 必须是字符串")
        spec = re.sub(r"\s+", " ", version).strip()
        if not _CARGO_LOCK_VERSION_RE.match(spec):
            raise ManifestError(
                f"{relative}：字段 package.version 版本格式不支持")
        name = _normalize_name(raw_name, "cargo")
        if not name:
            raise ManifestError(f"{relative}：字段 package.name 依赖名非法")
        entries.append(DependencyEntry(
            ecosystem="cargo", name=name, spec=spec,
            source=relative, line=0,
        ))
    return tuple(entries)


MAX_SBOM_COMPONENTS = 2000
MAX_SBOM_DEPTH = 20
_CYCLONEDX_SPEC_RE = re.compile(r"^1\.[456]$")
_SBOM_PURL_TYPE_RE = re.compile(r"^[a-z][a-z0-9._-]{0,31}$")
_MAX_SBOM_PURL_CHARS = 512
_MAX_SBOM_NAME_CHARS = 214
_MAX_SBOM_VERSION_CHARS = 128
_CYCLONEDX_ECOSYSTEMS = {
    "pypi": "pypi",
    "npm": "npm",
    "golang": "golang",
    "go": "golang",
    "cargo": "cargo",
    "crates.io": "cargo",
}


def _parse_purl(purl: str) -> tuple[str, str, str] | None:
    """解析 purl 的 type/name/version；格式不合法返回 None（不猜测）。"""
    if not isinstance(purl, str):
        return None
    text = purl.strip()
    if not text or len(text) > _MAX_SBOM_PURL_CHARS:
        return None
    if not text.startswith("pkg:"):
        return None
    body = text[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    raw_type, rest = body.split("/", 1)
    ptype = unquote(raw_type).strip().lower()
    if not _SBOM_PURL_TYPE_RE.match(ptype):
        return None
    slash = rest.rfind("/")
    at = rest.rfind("@")
    if at > slash:
        path_part, version = rest[:at], rest[at + 1:]
        has_version = True
    else:
        path_part, version = rest, ""
        has_version = False
    path_part = path_part.strip("/")
    if not path_part:
        return None
    name = unquote(path_part).strip()
    version = unquote(version).strip()
    if has_version and not version:
        return None
    if not name or len(name) > _MAX_SBOM_NAME_CHARS:
        return None
    if len(version) > _MAX_SBOM_VERSION_CHARS:
        return None
    ecosystem = _CYCLONEDX_ECOSYSTEMS.get(ptype, ptype)
    return ecosystem, name, version


def _cyclonedx_entry(component: dict, relative: str
                     ) -> DependencyEntry | None:
    """单个 CycloneDX 组件 → DependencyEntry；无法可靠识别返回 None。"""
    parsed = _parse_purl(component.get("purl"))
    if parsed is None:
        return None
    ecosystem, raw_name, version = parsed
    if not version:
        fallback = component.get("version")
        if isinstance(fallback, str):
            version = fallback.strip()
    if not version or len(version) > _MAX_SBOM_VERSION_CHARS:
        return None
    name = raw_name
    if any(ch.isspace() or ord(ch) < 32 for ch in name):
        return None
    name = _normalize_name(name, ecosystem)
    if not name or len(name) > _MAX_SBOM_NAME_CHARS:
        return None
    if ecosystem == "pypi":
        if version.startswith(("==", ">", "<", "!", "~", "^", "*")) or \
                any(ch.isspace() for ch in version):
            return None
        spec = f"=={version}"
        if not _is_exact("pypi", spec):
            return None
    else:
        spec = version
        if not _is_exact(ecosystem, spec):
            return None
    return DependencyEntry(
        ecosystem=ecosystem, name=name, spec=spec,
        source=relative, line=0, kind="package",
    )


def parse_cyclonedx(text: str, relative: str) -> tuple[DependencyEntry, ...]:
    """解析 CycloneDX JSON（1.4/1.5/1.6）组件为精确版本依赖声明。

    口径：只读 `components`（含嵌套组件，深度/数量上限）；`purl` 优先，purl 缺
    版本时回退组件 `version`；无 purl 或版本无法归一为精确声明时跳过，不猜测；
    忽略 `metadata.component`（被描述对象自身）与依赖关系图；结构错误失败关闭，
    错误只带文件名/字段名，不回显原文。同一 SBOM 与锁文件并存时各自作为独立
    来源参与检测（finding_id 含 source）。
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(
            f"{relative}：JSON 无法解析（line {exc.lineno}）") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{relative}：顶层必须是对象")
    if data.get("bomFormat") != "CycloneDX":
        raise ManifestError(f"{relative}：字段 bomFormat 不是 CycloneDX")
    spec_version = data.get("specVersion")
    if not isinstance(spec_version, str) or not _CYCLONEDX_SPEC_RE.match(
            spec_version.strip()):
        raise ManifestError(f"{relative}：字段 specVersion 缺失或不受支持")
    components = data.get("components", [])
    if components is None:
        components = []
    if not isinstance(components, list):
        raise ManifestError(f"{relative}：字段 components 必须是数组")
    entries: list[DependencyEntry] = []
    count = 0
    stack: list[tuple[object, int]] = [
        (item, 1) for item in reversed(components)]
    while stack:
        component, depth = stack.pop()
        if depth > MAX_SBOM_DEPTH:
            raise ManifestError(
                f"{relative}：components 嵌套超过上限 {MAX_SBOM_DEPTH}")
        count += 1
        if count > MAX_SBOM_COMPONENTS:
            raise ManifestError(
                f"{relative}：组件数量超过上限 {MAX_SBOM_COMPONENTS}")
        if not isinstance(component, dict):
            raise ManifestError(f"{relative}：字段 components 元素必须是对象")
        nested = component.get("components")
        if nested is not None:
            if not isinstance(nested, list):
                raise ManifestError(
                    f"{relative}：字段 components.components 必须是数组")
            stack.extend(
                (child, depth + 1) for child in reversed(nested))
        entry = _cyclonedx_entry(component, relative)
        if entry is not None:
            entries.append(entry)
    entries.sort(key=lambda item: (item.ecosystem, item.name, item.spec))
    return tuple(entries)


def load_sbom(path: str | Path, relative: str | None = None
              ) -> tuple[DependencyEntry, ...]:
    """读取显式指定的 SBOM 文件（任意文件名，按 CycloneDX 解析）。"""
    target = Path(path)
    label = relative or target.name
    try:
        size = target.stat().st_size
    except OSError:
        raise ManifestError(f"SBOM 不可读：{label}") from None
    if size > MAX_MANIFEST_BYTES:
        raise ManifestError(
            f"{label}：SBOM 超过大小上限 {MAX_MANIFEST_BYTES} 字节")
    try:
        text = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ManifestError(f"{label}：SBOM 不是 UTF-8 文本") from None
    except OSError:
        raise ManifestError(f"SBOM 不可读：{label}") from None
    return parse_cyclonedx(text, label)


def _is_manifest_name(filename: str, relative: str) -> bool:
    if filename in ("package.json", "pyproject.toml",
                    "package-lock.json", "poetry.lock",
                    "go.mod", "Cargo.toml", "Cargo.lock",
                    "bom.json", "sbom.json"):
        return True
    if filename.endswith(".cdx.json"):
        return True
    return filename.startswith("requirements") and filename.endswith(".txt")


def discover_manifests(root: str | Path,
                       max_files: int = MAX_MANIFEST_FILES
                       ) -> tuple[list[tuple[str, Path]], bool]:
    base = Path(root)
    if not base.exists():
        raise ManifestError(f"目录不可用：{base}")
    if not base.is_dir():
        raise ManifestError(f"不是目录：{base}")
    found: list[tuple[str, Path]] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in _SKIP_DIRS and not name.startswith(".")
        )
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if not _is_manifest_name(filename, filename):
                continue
            relative = path.relative_to(base).as_posix()
            if len(found) >= max_files:
                truncated = True
                return found, truncated
            found.append((relative, path))
    found.sort(key=lambda item: item[0])
    return found, truncated


def parse_manifest(relative: str, text: str) -> tuple[DependencyEntry, ...]:
    filename = relative.rsplit("/", 1)[-1]
    if filename == "package.json":
        return parse_package_json(text, relative)
    if filename == "pyproject.toml":
        return parse_pyproject_toml(text, relative)
    if filename == "package-lock.json":
        return parse_package_lock(text, relative)
    if filename == "poetry.lock":
        return parse_poetry_lock(text, relative)
    if filename == "go.mod":
        return parse_go_mod(text, relative)
    if filename == "Cargo.toml":
        return parse_cargo_toml(text, relative)
    if filename == "Cargo.lock":
        return parse_cargo_lock(text, relative)
    if filename.endswith(".cdx.json"):
        return parse_cyclonedx(text, relative)
    if filename in ("bom.json", "sbom.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ManifestError(
                f"{relative}：JSON 无法解析（line {exc.lineno}）") from None
        if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
            return parse_cyclonedx(text, relative)
        return ()
    return parse_requirements(text, relative)


def scan_manifests(root: str | Path,
                   max_files: int = MAX_MANIFEST_FILES) -> ManifestScan:
    found, _ = discover_manifests(root, max_files=max_files)
    entries: list[DependencyEntry] = []
    skipped = 0
    for relative, path in found:
        try:
            size = path.stat().st_size
            if size > MAX_MANIFEST_BYTES:
                skipped += 1
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            skipped += 1
            continue
        entries.extend(parse_manifest(relative, text))
    return ManifestScan(
        entries=tuple(entries),
        manifest_count=len(found) - skipped,
        skipped=skipped,
    )


@dataclass(frozen=True)
class DependencyRule:
    rule_id: str
    category: str
    severity: str
    reason: str
    recommendation: str


DEPENDENCY_RULES: tuple[DependencyRule, ...] = (
    DependencyRule(
        rule_id="plaintext_source",
        category="明文依赖源",
        severity="high",
        reason="依赖清单引用明文 HTTP 依赖源",
        recommendation="人工核对依赖源与完整性校验；确认是否改用受信任的 HTTPS 源。",
    ),
    DependencyRule(
        rule_id="wildcard_dependency",
        category="依赖版本通配",
        severity="high",
        reason="依赖版本声明为通配或空值，无法复现构建",
        recommendation="人工核对依赖声明；确认是否固定到具体版本。",
    ),
    DependencyRule(
        rule_id="unpinned_dependency",
        category="依赖版本未锁定",
        severity="medium",
        reason="依赖版本声明未锁定到精确版本",
        recommendation="人工核对版本声明与锁定文件；确认是否锁定到精确版本。",
    ),
    DependencyRule(
        rule_id="duplicate_dependency",
        category="同一依赖多版本声明",
        severity="medium",
        reason="同一清单内同一依赖出现多个不同版本声明",
        recommendation="人工核对重复声明；确认保留唯一版本并清理清单。",
    ),
)


@dataclass(frozen=True)
class DependencyFinding:
    finding_id: str
    ecosystem: str
    name: str
    rule_id: str
    category: str
    severity: str
    reason: str
    evidence: str
    source: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "source": self.source,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _finding_id(rule_id: str, ecosystem: str, name: str, source: str) -> str:
    digest = hashlib.sha256(
        f"{rule_id}|{ecosystem}|{name}|{source}".encode("utf-8"))
    return "df-" + digest.hexdigest()[:16]


def _is_wildcard(ecosystem: str, spec: str) -> bool:
    if spec in ("", "*", "latest", ">=0", ">=0.0", ">=0.0.0"):
        return True
    if _WILDCARD_RE.search(spec):
        return True
    return ecosystem == "npm" and spec in ("^", "~")


def _is_exact(ecosystem: str, spec: str) -> bool:
    if ecosystem == "pypi":
        return bool(_PYPI_EXACT_RE.match(spec)) and ".*" not in spec \
            and "," not in spec
    return bool(_NPM_EXACT_RE.match(spec))


def _loc(source: str, line: int) -> str:
    return f"{source}:{line}" if line else source


def dependency_rules_fingerprint(
    rules: tuple[DependencyRule, ...] | None = None,
) -> str:
    rules = DEPENDENCY_RULES if rules is None else tuple(rules)
    lines = [f"{rule.rule_id}|{rule.category}|{rule.severity}\n"
             for rule in rules]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()[:16]


class DepsDetector:
    """对依赖清单条目跑确定性配置卫生规则（不判定已知漏洞）。"""

    def __init__(self, rules: tuple[DependencyRule, ...] | None = None) -> None:
        self.rules = DEPENDENCY_RULES if rules is None else tuple(rules)

    @property
    def count(self) -> int:
        return len(self.rules)

    @property
    def fingerprint(self) -> str:
        return dependency_rules_fingerprint(self.rules)

    def detect(self, entries) -> tuple[DependencyFinding, ...]:
        entries = tuple(entries)
        by_rule = {rule.rule_id: rule for rule in self.rules}
        findings: list[DependencyFinding] = []

        def add(rule: DependencyRule, *, ecosystem: str, name: str,
                evidence: str, source: str) -> None:
            findings.append(DependencyFinding(
                finding_id=_finding_id(rule.rule_id, ecosystem, name, source),
                ecosystem=ecosystem, name=name, rule_id=rule.rule_id,
                category=rule.category, severity=rule.severity,
                reason=rule.reason, evidence=evidence, source=source,
                recommendation=rule.recommendation,
            ))

        sources = []
        for entry in entries:
            if entry.source not in sources:
                sources.append(entry.source)

        for source in sources:
            file_entries = [e for e in entries if e.source == source]
            if "plaintext_source" in by_rule:
                hosts = []
                first_line = 0
                for entry in file_entries:
                    if entry.kind != "index":
                        continue
                    if entry.name not in hosts:
                        hosts.append(entry.name)
                    if not first_line:
                        first_line = entry.line
                if hosts:
                    add(by_rule["plaintext_source"], ecosystem="",
                        name="、".join(hosts),
                        evidence=(f"明文依赖源 {'、'.join(hosts)}"
                                  f"（{_loc(source, first_line)}）"),
                        source=source)
            packages = [e for e in file_entries if e.kind == "package"]
            if "wildcard_dependency" in by_rule:
                for entry in packages:
                    if not _is_wildcard(entry.ecosystem, entry.spec):
                        continue
                    if entry.spec:
                        evidence = (f"{entry.name} 版本声明 {entry.spec}"
                                    f"（{_loc(source, entry.line)}）")
                    else:
                        evidence = (f"{entry.name} 版本声明为空"
                                    f"（{_loc(source, entry.line)}）")
                    add(by_rule["wildcard_dependency"],
                        ecosystem=entry.ecosystem, name=entry.name,
                        evidence=evidence, source=source)
            if "unpinned_dependency" in by_rule:
                for entry in packages:
                    if _is_wildcard(entry.ecosystem, entry.spec) \
                            or _is_exact(entry.ecosystem, entry.spec):
                        continue
                    add(by_rule["unpinned_dependency"],
                        ecosystem=entry.ecosystem, name=entry.name,
                        evidence=(f"{entry.name} 版本声明 {entry.spec}"
                                  f"（{_loc(source, entry.line)}）"),
                        source=source)
            if "duplicate_dependency" in by_rule:
                grouped: dict[tuple[str, str], list[str]] = {}
                order: list[tuple[str, str]] = []
                for entry in packages:
                    key = (entry.ecosystem, entry.name)
                    if key not in grouped:
                        grouped[key] = []
                        order.append(key)
                    if entry.spec not in grouped[key]:
                        grouped[key].append(entry.spec)
                for ecosystem, name in order:
                    specs = grouped[(ecosystem, name)]
                    if len(specs) < 2:
                        continue
                    shown = "、".join(spec or "（空）" for spec in specs)
                    add(by_rule["duplicate_dependency"],
                        ecosystem=ecosystem, name=name,
                        evidence=f"{name}：{shown}（{source}）",
                        source=source)
        return tuple(findings)


@dataclass(frozen=True)
class AdvisoryFinding:
    """离线通告快照命中候选：保留通告证据，不宣称漏洞已确认。"""
    finding_id: str
    ecosystem: str
    name: str
    version: str
    advisory_id: str
    rule_id: str
    category: str
    severity: str
    affected: str
    fixed_version: str
    advisory_source: str
    observed_at: str
    reason: str
    evidence: str
    source: str
    recommendation: str
    verification_status: str = "UNCONFIRMED"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "advisory_id": self.advisory_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "affected": self.affected,
            "fixed_version": self.fixed_version,
            "advisory_source": self.advisory_source,
            "observed_at": self.observed_at,
            "reason": self.reason,
            "evidence": self.evidence,
            "source": self.source,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
        }


def _pinned_version(ecosystem: str, spec: str) -> str:
    """只从精确锁定的版本声明取出可比较版本；非精确声明返回空串。"""
    if not _is_exact(ecosystem, spec):
        return ""
    if ecosystem == "pypi":
        return spec.lstrip("=").strip()
    return spec.strip().lstrip("vV")


def _advisory_finding_id(advisory_id: str, ecosystem: str, name: str,
                        version: str, source: str) -> str:
    digest = hashlib.sha256(
        f"{advisory_id}|{ecosystem}|{name}|{version}|{source}".encode("utf-8"))
    return "af-" + digest.hexdigest()[:16]


def match_advisories(entries, advisories) -> tuple[AdvisoryFinding, ...]:
    """把已校验通告与精确锁定的依赖声明做确定性版本区间匹配。

    只做版本区间比对：未锁定/通配声明跳过，不猜测安装版本；命中结果
    仍为 UNCONFIRMED 候选，证据引用通告 ID、来源、观测时间与受影响区间。
    """
    entries = tuple(entries)
    ordered_entries = sorted(
        (e for e in entries if e.kind == "package"),
        key=lambda e: (e.source, e.line, e.ecosystem, e.name),
    )
    ordered_advisories = sorted(
        tuple(advisories),
        key=lambda a: (a.advisory_id, a.ecosystem, a.package),
    )
    findings: list[AdvisoryFinding] = []
    for advisory in ordered_advisories:
        for entry in ordered_entries:
            if entry.ecosystem != advisory.ecosystem:
                continue
            if entry.name != advisory.package:
                continue
            version = _pinned_version(entry.ecosystem, entry.spec)
            if not version:
                continue
            if not version_matches(version, advisory.affected):
                continue
            target = f"{entry.ecosystem}/{entry.name} {version}"
            evidence = (
                f"{advisory.advisory_id} 命中 {target}"
                f"（{_loc(entry.source, entry.line)}）；受影响区间 "
                f"{advisory.affected}；通告来源 {advisory.source} "
                f"@ {advisory.observed_at}"
            )
            if advisory.fixed_version:
                recommendation = (
                    f"人工核对通告与版本证据；确认是否升级至修复版本 "
                    f"{advisory.fixed_version} 或替换依赖（离线版本匹配不等于漏洞已复现）。")
            else:
                recommendation = (
                    "人工核对通告与版本证据；确认是否升级或替换依赖"
                    "（离线版本匹配不等于漏洞已复现）。")
            findings.append(AdvisoryFinding(
                finding_id=_advisory_finding_id(
                    advisory.advisory_id, entry.ecosystem, entry.name,
                    version, entry.source),
                ecosystem=entry.ecosystem,
                name=entry.name,
                version=version,
                advisory_id=advisory.advisory_id,
                rule_id="advisory_match",
                category="已知漏洞通告命中",
                severity=advisory.severity,
                affected=advisory.affected,
                fixed_version=advisory.fixed_version,
                advisory_source=advisory.source,
                observed_at=advisory.observed_at,
                reason="离线通告快照的受影响区间包含当前精确锁定版本",
                evidence=evidence,
                source=entry.source,
                recommendation=recommendation,
            ))
    return tuple(findings)


__all__ = [
    "AdvisoryFinding",
    "DEPENDENCY_RULES",
    "DependencyEntry",
    "DependencyFinding",
    "DependencyRule",
    "DepsDetector",
    "ManifestError",
    "ManifestScan",
    "dependency_rules_fingerprint",
    "discover_manifests",
    "match_advisories",
    "parse_cargo_lock",
    "parse_cargo_toml",
    "parse_go_mod",
    "parse_manifest",
    "parse_package_json",
    "parse_package_lock",
    "parse_poetry_lock",
    "parse_pyproject_toml",
    "parse_requirements",
    "scan_manifests",
]
