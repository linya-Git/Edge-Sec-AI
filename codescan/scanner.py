"""扫描层：本地 Semgrep + Bandit 双引擎并行交叉扫描。

设计要点：
- 不再启动 Semgrep 容器：`semgrep scan` 以本机进程直接执行，省掉容器启动开销；
- Bandit 作为第二引擎补漏，只保留能映射到 5 类标准漏洞的测试项，避免噪声；
- 两个引擎并行，各自独立超时（默认 2 秒）；单个引擎失败/超时不影响另一个；
- 结果合并去重：同一行只保留一条「同类型或更明确类型」的告警，不同标准类型
  （例如同一行的 SQL 注入与命令注入）各自保留，避免合并吃掉召回；
- 告警上下文严格截断为告警行前后各 2 行、总长 < 500 字符；
- 所有扫描都由本机进程完成，不执行被扫描代码。
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import logging
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

from codescan.suppress import _is_literal

log = logging.getLogger("secai.scanner")

# Bandit 进程内分析：省掉每次 ~250ms 的解释器启动。Bandit 的插件加载是全局
# 惰性缓存，并发扫描时用一把锁串行化；代码过大或进程内失败时回退 CLI（保留超时）。
_BANDIT_LOCK = threading.Lock()
_BANDIT_CONF = None
BANDIT_INPROC_MAX_BYTES = 500_000


def _bandit_config():
    """Bandit 配置对象只建一次；首次调用会加载测试插件（预热会提前付掉）。"""
    global _BANDIT_CONF
    if _BANDIT_CONF is None:
        from bandit.core import config as bandit_config

        _BANDIT_CONF = bandit_config.BanditConfig()
    return _BANDIT_CONF

MAX_SNIPPET_CHARS = 480
CONTEXT_LINES = 2
SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}
LANG_EXT = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "java": ".java",
    "go": ".go",
    "php": ".php",
}

CANONICAL_TYPES = ("SQL注入", "命令注入", "代码执行", "硬编码凭证", "不安全反序列化")

# Bandit 测试项 → 5 类标准漏洞。未列出的测试项（assert、random、import subprocess 等）
# 不进入结果，避免把风格/依赖类告警交给判定模型。
BANDIT_TYPE_MAP = {
    "B608": "SQL注入",       # hardcoded_sql_expressions
    "B611": "SQL注入",       # django_rawsql_used
    "B602": "命令注入",      # subprocess_popen_with_shell_equals_true
    "B604": "命令注入",      # any_other_function_with_shell_equals_true
    "B605": "命令注入",      # start_process_with_a_shell
    "B102": "代码执行",      # exec_used
    "B307": "代码执行",      # eval
    "B105": "硬编码凭证",    # hardcoded_password_string
    "B106": "硬编码凭证",    # hardcoded_password_funcarg
    "B107": "硬编码凭证",    # hardcoded_password_default
    "B301": "不安全反序列化",  # pickle
    "B302": "不安全反序列化",  # marshal
    "B506": "不安全反序列化",  # yaml_load
    "B614": "不安全反序列化",  # pytorch_load
}

BANDIT_SEVERITY = {"HIGH": "ERROR", "MEDIUM": "WARNING", "LOW": "INFO"}

# 纯字面量参数不构成注入/代码执行（与 Semgrep 规则的 pattern-not 保持一致）。
# 用 AST 判断该行所有 sink 调用的第一个参数都是常量；同一行还有动态调用时不抑制。
_LITERAL_SINKS = {
    "B605": frozenset({"os.system", "os.popen"}),
    "B307": frozenset({"eval", "builtins.eval"}),
    "B102": frozenset({"exec", "builtins.exec"}),
}
# eval/exec 的常量参数本身就是代码，需再判定是否为「纯数据」字面量才可抑制。
_EVAL_SINK_IDS = frozenset({"B307", "B102"})


def _callee_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _callee_name(func.value)
        return f"{base}.{func.attr}" if base else func.attr
    return ""


def _sink_calls_by_line(tree: ast.AST) -> dict[int, list[ast.Call]]:
    """一次遍历收集所有字面量相关 sink 调用，按行分组（避免逐条告警全树扫描）。"""
    sinks = set().union(*_LITERAL_SINKS.values())
    table: dict[int, list[ast.Call]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _callee_name(node.func) in sinks:
            table.setdefault(node.lineno, []).append(node)
    return table


def _literal_only_line(calls: list[ast.Call], test_id: str) -> bool:
    sinks = _LITERAL_SINKS.get(test_id)
    if not sinks:
        return False
    matching = [call for call in calls if _callee_name(call.func) in sinks]
    if not matching:
        return False
    for call in matching:
        if not call.args:
            return False
        arg = call.args[0]
        if not isinstance(arg, ast.Constant) or not isinstance(arg.value, (str, bytes)):
            return False
        # eval/exec 的常量字符串本身就是待执行的代码：只有可证明「纯数据」的字面量才
        # 放行，否则 eval("__import__('os').system('id')") 这类后门会被当普通字面量丢掉。
        if test_id in _EVAL_SINK_IDS:
            text = arg.value.decode("utf-8", "replace") if isinstance(arg.value, bytes) else arg.value
            if not _is_literal(text):
                return False
    return True


class ScannerError(RuntimeError):
    """扫描层可预期的失败（引擎不可用、规则为空、输出异常等）。"""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    vuln_type: str
    severity: str
    message: str
    line: int
    end_line: int
    snippet: str
    cwe: str = ""
    engine: str = "semgrep"

    def to_dict(self) -> dict:
        return asdict(self)


def build_snippet(
    source: str,
    start_line: int,
    end_line: int,
    context: int = CONTEXT_LINES,
    max_chars: int = MAX_SNIPPET_CHARS,
) -> str:
    """截取告警行前后各 context 行，并硬截断到 max_chars 字符以内。"""
    lines = source.splitlines()
    if not lines:
        return ""

    start_line = max(1, int(start_line or 1))
    end_line = max(start_line, int(end_line or start_line))
    lo = max(1, start_line - context)
    hi = min(len(lines), end_line + context)

    body = "\n".join(f"{i:>4} | {lines[i - 1]}" for i in range(lo, hi + 1))
    if len(body) > max_chars:
        body = body[: max_chars - 3].rstrip() + "..."
    return body


def _normalize_rule_id(rule_id: str) -> str:
    """把本地规则目录产生的前缀（如 data.rules.py-sql-injection）还原成规则 ID。"""
    tail = rule_id.rsplit(".", 1)[-1]
    return tail if tail.startswith("py-") else rule_id


def parse_semgrep_json(
    payload: dict, source: str, fallback_type: str = "安全风险"
) -> list[Finding]:
    """把 semgrep --json 输出转换成 Finding 列表（去重 + 按严重度排序）。"""
    results = payload.get("results")
    if results is None:
        errors = payload.get("errors") or []
        message = "Semgrep 输出缺少 results 字段"
        if errors and isinstance(errors[0], dict):
            message = str(errors[0].get("message") or message)
        raise ScannerError(message)

    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()

    for item in results:
        rule_id = _normalize_rule_id(str(item.get("check_id") or "unknown"))
        start = item.get("start") or {}
        end = item.get("end") or {}
        line = int(start.get("line") or 0)
        end_line = int(end.get("line") or line)
        if line <= 0:
            continue

        key = (rule_id, line, end_line)
        if key in seen:
            continue
        seen.add(key)

        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        vuln_type = str(meta.get("vuln_type") or fallback_type)

        cwe = meta.get("cwe") or ""
        if isinstance(cwe, (list, tuple)):
            cwe = ", ".join(str(x) for x in cwe)

        message = str(extra.get("message") or rule_id)
        if len(message) > 300:
            message = message[:297] + "..."

        findings.append(
            Finding(
                rule_id=rule_id,
                vuln_type=vuln_type,
                severity=str(extra.get("severity") or "WARNING").upper(),
                message=message,
                line=line,
                end_line=end_line,
                snippet=build_snippet(source, line, end_line),
                cwe=str(cwe),
                engine="semgrep",
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))
    return findings


def parse_bandit_json(payload: dict, source: str) -> list[Finding]:
    """把 bandit -f json 输出转换成 Finding 列表（只保留映射到标准类型的测试项）。"""
    results = payload.get("results")
    if results is None:
        raise ScannerError("Bandit 输出缺少 results 字段")

    lines = source.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()
    calls_by_line: dict[int, list[ast.Call]] | None = None

    for item in results:
        test_id = str(item.get("test_id") or "").upper()
        vuln_type = BANDIT_TYPE_MAP.get(test_id)
        if not vuln_type:
            continue

        line = int(item.get("line_number") or 0)
        if line <= 0:
            continue

        line_range = item.get("line_range") or []
        end_line = line
        if isinstance(line_range, list) and line_range:
            try:
                end_line = int(line_range[-1])
            except (TypeError, ValueError):
                end_line = line
        end_line = max(line, end_line)

        # os.system("常量")、eval("常量") 这类纯字面量调用不算漏洞，交给合法用途。
        if test_id in _LITERAL_SINKS and 0 < line <= len(lines):
            if calls_by_line is None:
                try:
                    calls_by_line = _sink_calls_by_line(ast.parse(source))
                except (SyntaxError, ValueError):
                    calls_by_line = {}
            if _literal_only_line(calls_by_line.get(line, []), test_id):
                continue

        key = (test_id, line, end_line)
        if key in seen:
            continue
        seen.add(key)

        cwe = ""
        cwe_info = item.get("issue_cwe")
        if isinstance(cwe_info, dict) and cwe_info.get("id"):
            cwe = f"CWE-{cwe_info['id']}"

        raw_severity = str(item.get("issue_severity") or "MEDIUM").upper()
        message = str(item.get("issue_text") or test_id)
        if len(message) > 300:
            message = message[:297] + "..."

        findings.append(
            Finding(
                rule_id=test_id,
                vuln_type=vuln_type,
                severity=BANDIT_SEVERITY.get(raw_severity, "WARNING"),
                message=message,
                line=line,
                end_line=end_line,
                snippet=build_snippet(source, line, end_line),
                cwe=cwe,
                engine="bandit",
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))
    return findings


def _specificity(finding: Finding) -> tuple:
    """越大越优先：标准类型 > 兜底类型；严重度高优先；同分时 Semgrep 规则优先。"""
    canonical = 1 if finding.vuln_type in CANONICAL_TYPES else 0
    severity = -SEVERITY_ORDER.get(finding.severity, 9)
    engine = 1 if finding.engine == "semgrep" else 0
    return (canonical, severity, engine)


def _mergeable(left: Finding, right: Finding) -> bool:
    """两条告警是否描述同一处问题（类型相同，或一条只是宽泛的兜底类型）。"""
    if left.vuln_type == right.vuln_type:
        return True
    left_generic = left.vuln_type not in CANONICAL_TYPES
    right_generic = right.vuln_type not in CANONICAL_TYPES
    return left_generic != right_generic


def merge_findings(*groups: list[Finding]) -> list[Finding]:
    """合并双引擎结果，按优先级去重后排序。

    去重规则：
    1. 同一行、类型相同（或一方是兜底类型）只保留更明确的一条；
    2. 同一漏洞类型、不同引擎、行号相差 ≤1 视为同一处
       （例如 Bandit 报在 SQL 字符串行、Semgrep 报在 execute 行）；
    3. 同一行但属于不同标准类型时都保留，交给后续判定逐条处理。
    """
    candidates = sorted(
        (finding for group in groups for finding in group),
        key=_specificity,
        reverse=True,
    )

    kept: list[Finding] = []
    for finding in candidates:
        duplicate = any(
            (other.line == finding.line and _mergeable(other, finding))
            or (
                other.engine != finding.engine
                and other.vuln_type == finding.vuln_type
                and abs(other.line - finding.line) <= 1
            )
            for other in kept
        )
        if not duplicate:
            kept.append(finding)

    return sorted(kept, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))


def rules_digest(paths) -> str:
    """规则集内容指纹（文件名 + 内容，前 16 位）：审计与报告用它区分规则批次。"""
    digest = hashlib.sha256()
    for path in sorted(Path(item) for item in paths):
        digest.update(path.name.encode("utf-8"))
        try:
            digest.update(path.read_bytes())
        except OSError:
            continue
    return digest.hexdigest()[:16]


def default_rules_dir() -> str:
    """返回包内置 Semgrep 规则目录的绝对路径。

    锚在 codescan/rules/（相对本文件的父目录），不依赖当前工作目录，
    确保从任何位置 `python -m engine.main scan` 都能找到内置规则。
    可通过 `RULES_DIR` 环境变量或 Scanner(rules_dir=...) 显式覆盖。
    """
    return str(Path(__file__).resolve().parent / "rules")


def default_scan_dir() -> str:
    """返回扫描临时目录的根路径（系统 temp，避免默认 /scan 的 PermissionError）。

    与旧默认 /scan 行为一致：prepare() 会按需在这里建子目录。可经
    SCAN_TMP_DIR 环境变量或 Scanner(scan_dir=...) 覆盖。
    """
    return tempfile.gettempdir()


class Scanner:
    """本地双引擎扫描器：Semgrep（规则召回）+ Bandit（广度补漏）。"""

    # 规则目录解析顺序：显式参数 > RULES_DIR 环境变量 > 包内置 codescan/rules
    def __init__(
        self,
        rules_dir: str | None = None,
        scan_dir: str | None = None,
        semgrep_timeout: float = 3.0,
        bandit_timeout: float = 2.0,
        semgrep_bin: str = "semgrep",
        bandit_bin: str = "bandit",
    ) -> None:
        self.rules_dir = Path(rules_dir or os.environ.get("RULES_DIR") or default_rules_dir())
        self.scan_dir = Path(scan_dir or os.environ.get("SCAN_TMP_DIR") or default_scan_dir())
        self.semgrep_timeout = float(semgrep_timeout)
        self.bandit_timeout = float(bandit_timeout)
        self.semgrep_bin = semgrep_bin
        self.bandit_bin = bandit_bin
        self.semgrep_core = _find_semgrep_core()
        self._combined_rules: Path | None = None
        self._ready = False
        self._prepare_lock = threading.Lock()

    # ---------- 状态 ----------

    def rule_files(self) -> list[Path]:
        if not self.rules_dir.exists():
            return []
        return sorted(
            p for p in self.rules_dir.rglob("*") if p.suffix in {".yml", ".yaml"}
        )

    def rule_count(self) -> int:
        """规则条数（按 `- id:` 计），而不是 YAML 文件数。"""
        total = 0
        for path in self.rule_files():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            total += sum(
                1 for line in text.splitlines() if line.lstrip().startswith("- id:")
            )
        return total

    def engine_status(self) -> dict[str, str]:
        if self.semgrep_core:
            semgrep = "core"
        elif shutil.which(self.semgrep_bin):
            semgrep = "cli"
        else:
            semgrep = "missing"
        # 优先用进程内 Bandit；没有 Python 包时仍可用 CLI。
        try:
            has_module = importlib.util.find_spec("bandit") is not None
        except (ImportError, ValueError):
            has_module = False
        bandit = "ok" if has_module or shutil.which(self.bandit_bin) else "missing"
        return {"semgrep": semgrep, "bandit": bandit}

    def status(self) -> dict:
        return {
            "backend": "local",
            "rules_dir": str(self.rules_dir),
            "scan_dir": str(self.scan_dir),
            "rules": self.rule_count(),
            "engines": self.engine_status(),
        }

    # ---------- 准备 ----------

    def prepare(self) -> None:
        """幂等初始化：检查规则目录与两个引擎是否可用。"""
        if self._ready:
            return
        # 并发首次扫描时只让一个线程准备，避免同时写 rules.combined.json。
        with self._prepare_lock:
            if self._ready:
                return
            self._prepare_locked()

    def _prepare_locked(self) -> None:
        if not self.rule_files():
            log.warning("规则目录为空：%s（Semgrep 引擎将不可用）", self.rules_dir)

        engines = self.engine_status()
        if engines["semgrep"] == "missing" and engines["bandit"] == "missing":
            raise ScannerError(
                "Semgrep 与 Bandit 均不可用：请执行 pip install semgrep bandit，"
                "或把两个命令加入 PATH。"
            )
        for name, state in engines.items():
            if state == "missing":
                log.warning("%s 未安装，本次扫描只用另一个引擎", name)

        self.scan_dir.mkdir(parents=True, exist_ok=True)
        if self.semgrep_core:
            self._combined_rules = self._build_combined_rules()
        if engines["bandit"] != "missing":
            self._warm_bandit()
        self._ready = True
        log.info(
            "双引擎就绪：semgrep=%s bandit=%s rules=%d scan_dir=%s",
            engines["semgrep"],
            engines["bandit"],
            self.rule_count(),
            self.scan_dir,
        )

    def _warm_bandit(self) -> None:
        """加载 Bandit 插件并跑一次最小分析，避免首个请求承担初始化开销。"""
        try:
            fd, name = tempfile.mkstemp(
                prefix=".bandit-warm-", suffix=".py", dir=str(self.scan_dir)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write("x = 1\n")
                self._run_bandit_inproc(Path(name), "x = 1\n")
            finally:
                try:
                    os.unlink(name)
                except OSError:
                    pass
        except Exception as exc:
            log.warning("Bandit 预热失败（首次扫描会回退 CLI）：%s", exc)

    # ---------- 扫描 ----------

    def scan(self, code: str, language: str = "python") -> tuple[list[Finding], float]:
        self.prepare()
        if not code or not code.strip():
            return [], 0.0

        ext = LANG_EXT.get(language.lower())
        if ext is None:
            raise ScannerError(f"暂不支持的语言：{language}")

        # mkstemp：O_EXCL 防符号链接抢占，权限 0600；代码内容不落可被他人读取的文件。
        run_id = uuid.uuid4().hex[:10]
        fd, name = tempfile.mkstemp(
            prefix=f"input_{run_id}_", suffix=ext, dir=str(self.scan_dir)
        )
        target = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(code)
            os.chmod(target, 0o600)
        except Exception:
            try:
                target.unlink()
            except OSError:
                pass
            raise

        started = time.perf_counter()
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                semgrep_future = pool.submit(self._run_semgrep, target, code, language)
                bandit_future = (
                    pool.submit(self._run_bandit, target, code)
                    if language.lower() == "python"
                    else None
                )
                sem_findings, sem_error = semgrep_future.result()
                if bandit_future is not None:
                    bandit_findings, bandit_error = bandit_future.result()
                else:
                    bandit_findings, bandit_error = [], None
        finally:
            try:
                target.unlink()
            except OSError:
                pass

        for name, error in (("Semgrep", sem_error), ("Bandit", bandit_error)):
            if error:
                log.warning("%s 引擎失败：%s", name, error)

        both_failed = bool(sem_error) and bool(bandit_error)
        if both_failed:
            raise ScannerError(f"双引擎均失败：Semgrep={sem_error}；Bandit={bandit_error}")

        elapsed_ms = (time.perf_counter() - started) * 1000
        return merge_findings(sem_findings, bandit_findings), elapsed_ms

    def _build_combined_rules(self) -> Path | None:
        """把多个规则文件合并成 core 可读的单个 JSON；单文件直接复用 YAML。"""
        files = self.rule_files()
        if not files:
            return None
        if len(files) == 1:
            return files[0]

        try:
            from ruamel.yaml import YAML

            yaml = YAML(typ="safe")
            rules: list[dict] = []
            for path in files:
                data = yaml.load(path.read_text(encoding="utf-8")) or {}
                rules.extend(data.get("rules") or [])
            target = self.scan_dir / "rules.combined.json"
            fd, tmp = tempfile.mkstemp(
                prefix=".rules-", suffix=".json", dir=str(self.scan_dir)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps({"rules": rules}, ensure_ascii=False))
                os.replace(tmp, target)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            return target
        except Exception as exc:  # 合并失败时退回 CLI 目录模式
            log.warning("规则合并失败，Semgrep 退回 CLI 模式：%s", exc)
            return None

    def _run_engine(
        self, cmd: list[str], timeout: float, env: dict | None = None
    ) -> tuple[int, str, str]:
        """执行引擎子进程；超时后杀掉整个进程组，避免孙进程残留。"""
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            return proc.returncode, stdout, stderr
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            try:
                proc.communicate(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            raise

    def _run_semgrep(
        self, target: Path, source: str, language: str = "python"
    ) -> tuple[list[Finding], str | None]:
        """优先用 semgrep-core 直接匹配（毫秒级），失败时退回 semgrep CLI。"""
        if not self.rule_files():
            return [], f"规则目录为空：{self.rules_dir}"

        if self.semgrep_core and self._combined_rules:
            findings, error = self._run_semgrep_core(target, source, language)
            if error is None:
                return findings, None
            log.warning("semgrep-core 失败，尝试 CLI：%s", error)

        if not shutil.which(self.semgrep_bin):
            return [], "未安装 semgrep（pip install semgrep）"

        env = os.environ.copy()
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        cmd = [
            self.semgrep_bin,
            "scan",
            "--config",
            str(self.rules_dir),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--jobs",
            "1",
            str(target),
        ]
        try:
            returncode, stdout, stderr = self._run_engine(
                cmd, self.semgrep_timeout + 2.0, env=env
            )
        except subprocess.TimeoutExpired:
            return [], f"Semgrep CLI 超过 {self.semgrep_timeout + 2.0:.1f}s 未返回"
        except OSError as exc:
            return [], f"Semgrep 执行失败：{exc}"

        return self._parse_semgrep_stdout(stdout, stderr, returncode, source)

    def _run_semgrep_core(
        self, target: Path, source: str, language: str = "python"
    ) -> tuple[list[Finding], str | None]:
        lang = language
        cmd = [
            self.semgrep_core,
            "-rules",
            str(self._combined_rules),
            "-json",
            "-lang",
            lang,
            str(target),
        ]
        try:
            returncode, stdout, stderr = self._run_engine(cmd, self.semgrep_timeout)
        except subprocess.TimeoutExpired:
            return [], f"semgrep-core 超过 {self.semgrep_timeout:.1f}s 未返回"
        except OSError as exc:
            return [], f"semgrep-core 执行失败：{exc}"
        return self._parse_semgrep_stdout(stdout, stderr, returncode, source)

    def _parse_semgrep_stdout(
        self, stdout: str, stderr: str, returncode: int, source: str
    ) -> tuple[list[Finding], str | None]:
        text = (stdout or "").strip()
        if not text:
            detail = (stderr or "").strip()[:300] or f"退出码 {returncode}"
            return [], f"Semgrep 无输出：{detail}"
        # semgrep-core 可能先在 stdout 打一个进度点，取第一个 JSON 对象。
        start = text.find("{")
        if start > 0:
            text = text[start:]
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            return [], f"Semgrep 输出不是合法 JSON：{exc}"

        try:
            return parse_semgrep_json(payload, source), None
        except ScannerError as exc:
            return [], str(exc)

    def _run_bandit(self, target: Path, source: str) -> tuple[list[Finding], str | None]:
        """优先进程内分析；失败时回退 CLI（保留独立超时与进程隔离）。"""
        try:
            return self._run_bandit_inproc(target, source)
        except Exception as exc:
            log.warning("Bandit 进程内分析失败，回退 CLI：%s", exc)
        return self._run_bandit_cli(target, source)

    def _run_bandit_inproc(
        self, target: Path, source: str
    ) -> tuple[list[Finding], str | None]:
        if len(source.encode("utf-8")) > BANDIT_INPROC_MAX_BYTES:
            raise ScannerError("代码过大，改用 CLI 扫描")
        from bandit.core import manager as bandit_manager

        with _BANDIT_LOCK:
            manager = bandit_manager.BanditManager(_bandit_config(), "file")
            manager.discover_files([str(target)], recursive=False)
            manager.run_tests()
            skipped = manager.get_skipped()
            if skipped:
                return [], f"Bandit 跳过文件：{skipped[0][1]}"
            payload = {
                "results": [
                    issue.as_dict(max_lines=-1) for issue in manager.get_issue_list()
                ]
            }
        try:
            return parse_bandit_json(payload, source), None
        except ScannerError as exc:
            return [], str(exc)

    def _run_bandit_cli(
        self, target: Path, source: str
    ) -> tuple[list[Finding], str | None]:
        if not shutil.which(self.bandit_bin):
            return [], "未安装 bandit（pip install bandit）"

        cmd = [self.bandit_bin, "-f", "json", "-q", str(target)]
        try:
            returncode, stdout, stderr = self._run_engine(cmd, self.bandit_timeout)
        except subprocess.TimeoutExpired:
            return [], f"Bandit 超过 {self.bandit_timeout:.1f}s 未返回"
        except OSError as exc:
            return [], f"Bandit 执行失败：{exc}"

        # 有告警时 Bandit 退出码为 1，属于正常结果。
        if returncode not in (0, 1):
            detail = (stderr or "").strip()[:300] or f"退出码 {returncode}"
            return [], f"Bandit 执行异常：{detail}"
        if not (stdout or "").strip():
            return [], "Bandit 无输出"
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return [], f"Bandit 输出不是合法 JSON：{exc}"

        try:
            return parse_bandit_json(payload, source), None
        except ScannerError as exc:
            return [], str(exc)


def _find_semgrep_core() -> str | None:
    """定位 semgrep-core 原生二进制：环境变量 > PATH > semgrep 包内。"""
    env = os.getenv("SEMGREP_CORE_BIN")
    if env and Path(env).exists():
        return env

    found = shutil.which("semgrep-core")
    if found:
        return found

    try:
        from importlib.util import find_spec

        spec = find_spec("semgrep")
        if spec and spec.origin:
            candidate = Path(spec.origin).parent / "bin" / "semgrep-core"
            if candidate.exists():
                return str(candidate)
    except Exception:
        pass
    return None


# 兼容旧调用名（app.py 曾使用 SemgrepScanner）。
SemgrepScanner = Scanner
