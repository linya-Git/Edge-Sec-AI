"""静态安全判定：把「看着危险、其实可证明安全」的候选挡在小模型之前。

只覆盖能用 AST 证明的几种写法：

- 命令注入：`shell=True` 但命令参数是常量（含常量拼接、常量 f-string），
  或动态部分只经过 `shlex.quote` / `ipaddress` 解析 / `int()` 转换
- 代码执行：`eval` / `exec` 的参数是常量，或只来自 `int()` 转换
- SQL 注入：SQL 由常量构成、动态部分只来自 `int()` / UUID 解析、或来自白名单
  校验过的名字、或只是 `?` / `%s` 占位符拼接且带参数绑定（execute / executemany /
  executescript / exec_driver_sql / read_sql / read_sql_query / objects.raw）
- 硬编码凭证：`os.getenv("X", "")` 这类空默认值

原则是**只证明、不猜测**：同一行有任何一个可疑调用拿不准，就返回 None，继续交给模型。
所有函数都是纯函数，不依赖 Docker / Ollama。
"""
from __future__ import annotations

import ast
import re
import threading

SQL_SINKS = frozenset(
    {
        "execute",
        "executemany",
        "executescript",
        "exec_driver_sql",
        "read_sql",
        "read_sql_query",
    }
)
SQL_ORM_RAW = "objects.raw"
# pandas 的 read_sql(sql, con, index_col, coerce_float, params)：
# 第 2 个位置参数是连接、第 3/4 个是 index_col/coerce_float，第 5 个才是 params。
SQL_CONN_SECOND_SINKS = frozenset({"read_sql", "read_sql_query"})
SQL_PARAM_KWARGS = frozenset({"params", "parameters", "vars", "args"})

_COMMAND_SINKS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "commands.getoutput",
    }
)
_SHELL_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_EVAL_SINKS = frozenset({"eval", "exec", "builtins.eval", "builtins.exec"})

# 这些调用会把外部输入转成不可注入的形态：shell 元字符转义、IP 解析。
_SHELL_SAFE_CALLS = frozenset(
    {
        "shlex.quote",
        "ipaddress.ip_address",
        "ipaddress.IPv4Address",
        "ipaddress.IPv6Address",
    }
)
_UUID_CALLS = frozenset({"uuid.UUID"})

_PLACEHOLDER_TEXTS = frozenset({"?", "%s", "{}", "%(value)s"})

# `TOKEN_ENV = "SECAI_AUTH_TOKEN_SHA256"` / `TOKEN_HEADER = "X-SecAI-Token"`：
# 变量名明确表示“名字”，值是环境变量名或 HTTP 头名，不是凭证本身。
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$")
_METADATA_NAME_SUFFIXES = ("_env", "_header", "_hdr")

_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)

_CREDENTIAL_WORDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "credential",
        "credentials",
    }
)
_COMPOUND_CREDENTIALS = ("api_key", "access_key", "private_key")
# 复合凭证词根：被拼进更长标识符（authtoken / apikey / dbpassword / clientsecret …）
# 时仍是凭证，不能当“普通配置词”。按「词尾」匹配，避免 tokenizers 被 token 误伤。
_CREDENTIAL_ROOTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "credentials",
    "pwd",
    "key",
)
_ENV_NAME_CALLS = frozenset({"os.environ.setdefault", "os.getenv", "os.environ.get"})
_COMPONENT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


_ANALYSIS_LOCK = threading.Lock()
_ANALYSIS_CACHE: tuple[str, "_Analysis"] | None = None


class _Analysis:
    """同一份源码的公共分析结果：解析、导入别名、模块级赋值、行号→作用域。

    一次扫描会有多条候选落在同一份代码上；把这些与具体告警行无关的结果
    缓存下来，避免逐条候选都做一次全树遍历（大文件会退化成平方级耗时）。
    只保留最近一份代码，边缘设备内存有限。
    """

    def __init__(self, code: str, tree: ast.Module) -> None:
        self.tree = tree
        self.aliases = _import_aliases(tree)
        module_env = _collect_assignments(tree.body)
        # 任何函数里的 `global X` 都能改写模块级同名常量，此后不能再把它当常量。
        globals_declared = _global_declared_names(tree)
        self.module_env = {
            name: node for name, node in module_env.items() if name not in globals_declared
        }
        # 模块级绑定名（含 def/class/import），用于识别被全局覆盖的内建名（int/str）。
        self.module_bound = _bound_names(tree)
        # 不含 import 的绑定名：导入的 `os`/`uuid`/`shlex` 可信，但被参数或赋值
        # 重绑定后就不再指向该模块，不能按别名证明安全。
        self.module_rebound = _bound_names(tree, include_imports=False)
        self._scope_by_line: list[ast.AST] = [tree] * (len(code.splitlines()) + 2)
        self._env_cache: dict[ast.AST, dict[str, ast.expr]] = {}
        self._bound_cache: dict[ast.AST, frozenset[str]] = {}
        self._rebound_cache: dict[ast.AST, frozenset[str]] = {}
        # 作用域 → 外层函数作用域（闭包捕获的名字也要算进“已重绑定”）。
        self._enclosing = _scope_enclosing(tree)
        for node in ast.walk(tree):
            if not isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                continue
            start, end = node.lineno, node.end_lineno or node.lineno
            span = end - start
            for line in range(start, min(end + 1, len(self._scope_by_line))):
                current = self._scope_by_line[line]
                if current is tree or span <= (
                    (current.end_lineno or current.lineno) - current.lineno
                ):
                    self._scope_by_line[line] = node

    def scope_at(self, line: int) -> ast.AST:
        if 0 < line < len(self._scope_by_line):
            return self._scope_by_line[line]
        return self.tree

    def env_for(self, scope: ast.AST) -> dict[str, ast.expr]:
        cached = self._env_cache.get(scope)
        if cached is not None:
            return cached

        # 只收「整个作用域里唯一一次赋值」的简单名字。
        # `+=`、for/with 目标、海象、重复赋值都会把名字标成非常量；
        # 函数参数永远不算常量，包括模块级同名变量的兜底。
        env: dict[str, ast.expr] = {}
        params: set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            params = _scope_args(scope)
            env.update(_collect_assignments(_scope_body(scope)))

        for name, node in self.module_env.items():
            if name not in params:
                env.setdefault(name, node)
        env = {name: node for name, node in env.items() if name not in params}
        self._env_cache[scope] = env
        return env

    def bound_for(self, scope: ast.AST) -> frozenset[str]:
        """作用域内绑定名（本地 ∪ 外层闭包 ∪ 模块级），缓存避免重复遍历。"""
        cached = self._bound_cache.get(scope)
        if cached is None:
            names = _bound_names(scope)
            for outer in self._enclosing.get(scope, ()):
                names |= _bound_names(outer)
            cached = frozenset(names | self.module_bound)
            self._bound_cache[scope] = cached
        return cached

    def rebound_for(self, scope: ast.AST) -> frozenset[str]:
        """本地 ∪ 外层闭包 ∪ 模块级被非 import 语句绑定的名字，缓存同上。"""
        cached = self._rebound_cache.get(scope)
        if cached is None:
            names = _bound_names(scope, include_imports=False)
            for outer in self._enclosing.get(scope, ()):
                names |= _bound_names(outer, include_imports=False)
            cached = frozenset(names | self.module_rebound)
            self._rebound_cache[scope] = cached
        return cached


def _analysis(code: str) -> _Analysis:
    global _ANALYSIS_CACHE
    with _ANALYSIS_LOCK:
        cached = _ANALYSIS_CACHE
    if cached is not None and cached[0] == code:
        return cached[1]
    result = _Analysis(code, ast.parse(code))
    with _ANALYSIS_LOCK:
        _ANALYSIS_CACHE = (code, result)
    return result


def explain_safe(code: str, vuln_type: str, line: int) -> str | None:
    """返回「可证明安全」的中文理由；无法证明时返回 None。"""
    if not code or not vuln_type:
        return None
    try:
        analysis = _analysis(code)
    except (SyntaxError, ValueError):
        return None

    ctx = _Context(analysis, line)
    if vuln_type == "命令注入":
        return ctx.explain_command()
    if vuln_type == "代码执行":
        return ctx.explain_eval()
    if vuln_type == "SQL注入":
        return ctx.explain_sql()
    if vuln_type == "硬编码凭证":
        return ctx.explain_credential()
    if vuln_type == "不安全反序列化":
        return ctx.explain_deserialization()
    return None


class _Context:
    def __init__(self, analysis: _Analysis, line: int) -> None:
        self.tree = analysis.tree
        self.line = line
        self.aliases = analysis.aliases
        self.scope = analysis.scope_at(line)
        self.env = analysis.env_for(self.scope)
        # 名字在函数体内解析到本地→全局(模块)→内建；本地或模块绑定了 int/str 就覆盖了内建。
        self.shadowed = analysis.bound_for(self.scope)
        # 被参数/赋值/def/class 重绑定的名字；import 本身不算，避免误伤正常导入。
        self.rebound = analysis.rebound_for(self.scope)

    def _reassigned(self, name: str, after_line: int) -> bool:
        """白名单校验之后、sink 之前，名字是否被重新绑定。"""
        for node in ast.walk(self.scope):
            if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Store):
                continue
            if node.id == name and after_line < node.lineno <= self.line:
                return True
        return False

    def _calls_at(self) -> list[ast.Call]:
        return [
            call
            for call in _calls_in(self.scope)
            if call.lineno <= self.line <= (call.end_lineno or call.lineno)
        ]

    # ---------- 命令注入 ----------

    def explain_command(self) -> str | None:
        reasons: list[str] = []
        for call in self._calls_at():
            name = _qualname(call.func, self.aliases)
            if name in _COMMAND_SINKS:
                if not call.args:
                    return None
                reason = _shell_expr_safe(
                    call.args[0], self.env, self.aliases, self.shadowed, self.rebound
                )
                if reason is None:
                    return None
                reasons.append(reason)
            elif name in _SHELL_SINKS:
                if not _kw_true(call, "shell"):
                    continue
                if not call.args:
                    return None
                reason = _shell_expr_safe(
                    call.args[0], self.env, self.aliases, self.shadowed, self.rebound
                )
                if reason is None:
                    return None
                reasons.append(f"shell=True，但{reason}")
        return reasons[0] if reasons else None

    # ---------- 不安全反序列化 ----------

    def explain_deserialization(self) -> str | None:
        """ruamel.yaml 显式 typ="safe" 的 load 可证明安全；其它反序列化不放行。"""
        reasons: list[str] = []
        for call in self._calls_at():
            if not isinstance(call.func, ast.Attribute):
                continue
            if call.func.attr not in {"load", "load_all"}:
                continue
            receiver = call.func.value
            safe = False
            if isinstance(receiver, ast.Call):
                safe = _safe_yaml_ctor(receiver, self.aliases, self.rebound)
            elif isinstance(receiver, ast.Name):
                bound = self.env.get(receiver.id)
                safe = isinstance(bound, ast.Call) and _safe_yaml_ctor(
                    bound, self.aliases, self.rebound
                )
            if not safe:
                return None
            reasons.append('ruamel.yaml 使用 typ="safe" 加载，不构造任意对象')
        return reasons[0] if reasons else None

    # ---------- 代码执行 ----------

    def explain_eval(self) -> str | None:
        hit = False
        for call in self._calls_at():
            if _qualname(call.func, self.aliases) not in _EVAL_SINKS:
                continue
            hit = True
            if not call.args:
                return None
            text = _const_str(call.args[0], self.env, shadowed=self.shadowed)
            if text is not None and _is_literal(text):
                continue
            # eval(str(int(x))) 只可能是数字，无法构成可执行代码。
            # 只认显式调用表达式；常量名字（可能是后门字符串）仍走上面的字面量检查。
            if isinstance(call.args[0], ast.Call) and _int_only(
                call.args[0], self.env, self.shadowed
            ):
                continue
            # 常量不等于安全：`code = "__import__('os')..."; eval(code)` 是后门。
            return None
        return (
            "eval/exec 的参数是纯字面量或只来自 int() 转换，不含可执行代码"
            if hit
            else None
        )

    # ---------- SQL 注入 ----------

    def explain_sql(self) -> str | None:
        direct = False
        for call in self._calls_at():
            sink = _sql_sink(call, self.aliases)
            if sink is None:
                continue
            direct = True
            if not call.args:
                return None
            reason = self._sql_expr_safe(call.args[0], _has_params(call, sink))
            if reason is None:
                return None
        if direct:
            first = next(
                call
                for call in self._calls_at()
                if _sql_sink(call, self.aliases) and call.args
            )
            return self._sql_expr_safe(
                first.args[0],
                _has_params(first, _sql_sink(first, self.aliases) or ""),
            )

        # 告警落在 SQL 变量赋值行：确认它确实被 execute 使用，再证明
        for stmt in _statements(self.scope):
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                continue
            if stmt.lineno != self.line:
                continue
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            value = stmt.value
            if value is None or len(targets) != 1 or not isinstance(targets[0], ast.Name):
                return None
            name = targets[0].id
            for call in _calls_in(self.scope):
                sink = _sql_sink(call, self.aliases)
                if sink is None:
                    continue
                if not call.args or not _name_is(call.args[0], name):
                    continue
                reason = self._sql_expr_safe(value, _has_params(call, sink))
                if reason:
                    return reason
            return None
        return None

    def _sql_expr_safe(self, expr: ast.expr, has_params: bool) -> str | None:
        if _const_str(expr, self.env, shadowed=self.shadowed) is not None:
            return "SQL 语句由常量构成，不含外部输入"
        if _int_only(expr, self.env, self.shadowed):
            return "动态部分只来自 int() 转换，无法注入 SQL 语法"
        if _uuid_only(
            expr, self.env, self.aliases, shadowed=self.shadowed, rebound=self.rebound
        ):
            return "动态部分只来自 UUID 解析后的十六进制，无法注入 SQL 语法"
        if _only_guarded(
            expr,
            self._guarded_names(),
            self.env,
            self._reassigned,
            self.shadowed,
        ):
            return "动态部分来自白名单校验过的名字"
        if has_params and _placeholder_only(expr, self.env, shadowed=self.shadowed):
            return "动态部分只是占位符拼接，值走参数绑定"
        return None

    def _guarded_names(self) -> dict[str, int]:
        """本函数体内、调用之前执行过的 `if name not in {...}: raise` 白名单。

        返回值是 名字 -> 校验所在行；使用前还要确认名字没有被重新赋值。
        """
        guarded: dict[str, int] = {}
        if not isinstance(self.scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return guarded
        for stmt in self.scope.body:
            if not isinstance(stmt, ast.If) or stmt.lineno >= self.line:
                continue
            if not _raises(stmt.body):
                continue
            test = stmt.test
            if not isinstance(test, ast.Compare) or len(test.ops) != 1:
                continue
            op = test.ops[0]
            if not isinstance(op, (ast.NotIn, ast.In)):
                continue
            if not isinstance(test.left, ast.Name):
                continue
            allowed = _const_set(test.comparators[0], self.env, self.shadowed)
            if not allowed:
                continue
            if isinstance(op, ast.NotIn):
                guarded[test.left.id] = stmt.lineno
            elif _raises(stmt.orelse):
                guarded[test.left.id] = stmt.lineno
        return guarded

    # ---------- 硬编码凭证 ----------

    def explain_credential(self) -> str | None:
        for stmt in _statements(self.scope):
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                continue
            if stmt.lineno != self.line or stmt.value is None:
                continue
            value = stmt.value
            if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or):
                # `getenv("PW", "") or "hunter2"` 不是安全兜底：每个分支都必须是空
                if all(
                    _empty_getenv(item, self.aliases, self.rebound, self.shadowed)
                    or _const_str(item, self.env, shadowed=self.shadowed) == ""
                    for item in value.values
                ):
                    return "凭证来自 os.getenv，缺省为空字符串"
                return None
            if _empty_getenv(value, self.aliases, self.rebound, self.shadowed):
                return "凭证来自 os.getenv，缺省为空字符串"
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = [name for target in targets for name in _store_names(target)]
            if names and all(_plain_config_name(name) for name in names):
                return "变量名由普通配置词组成，不含凭证词"
            text = _const_str(value, self.env, shadowed=self.shadowed)
            if (
                text is not None
                and names
                and all(
                    name.lower().endswith(_METADATA_NAME_SUFFIXES) for name in names
                )
                and (_ENV_NAME_RE.fullmatch(text) or _HEADER_NAME_RE.fullmatch(text))
            ):
                return "变量名表明这是环境变量/请求头名称，不是凭证值"
            return None
        for call in self._calls_at():
            if _qualname(call.func, self.aliases) not in _ENV_NAME_CALLS:
                continue
            if not _call_root_trusted(call.func, self.rebound):
                continue
            if not call.args:
                continue
            key = _const_str(call.args[0], self.env, shadowed=self.shadowed)
            if key is not None and _plain_config_name(key):
                return "环境变量名由普通配置词组成，不含凭证词"
        return None


# ---------- 表达式工具 ----------


def _const_str(
    node: ast.expr | None,
    env: dict[str, ast.expr],
    depth: int = 0,
    shadowed: frozenset[str] = frozenset(),
) -> str | None:
    if node is None or depth > 24:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return str(node.value)
        return None
    if isinstance(node, ast.Name):
        target = env.get(node.id)
        return None if target is None else _const_str(target, env, depth + 1, shadowed)
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for item in node.values:
            if isinstance(item, ast.Constant) and isinstance(item.value, str):
                parts.append(item.value)
                continue
            if isinstance(item, ast.FormattedValue):
                inner = _const_str(item.value, env, depth + 1, shadowed)
                if inner is None:
                    return None
                spec = ""
                if item.format_spec is not None:
                    spec = _const_str(item.format_spec, env, depth + 1, shadowed)
                    if spec is None:
                        return None
                try:
                    parts.append(format(inner, spec))
                except (ValueError, TypeError):
                    return None
                continue
            return None
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, env, depth + 1, shadowed)
        right = _const_str(node.right, env, depth + 1, shadowed)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template = _const_str(node.left, env, depth + 1, shadowed)
        if template is None or "%" not in template:
            return None
        items = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        values = [_const_str(item, env, depth + 1, shadowed) for item in items]
        if any(value is None for value in values):
            return None
        try:
            return template % tuple(values)
        except (TypeError, ValueError):
            return None
    if isinstance(node, ast.Call):
        if node.keywords:
            return None
        name = _qualname(node.func, {})
        # 本地覆盖 str()/repr() 后不再等价于内建转换，不能折叠成常量。
        if name in ("str", "repr") and len(node.args) == 1 and name not in shadowed:
            return _const_str(node.args[0], env, depth + 1, shadowed)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            base = _const_str(node.func.value, env, depth + 1, shadowed)
            if base is None:
                return None
            values = [
                _const_str(arg, env, depth + 1, shadowed) for arg in node.args
            ]
            if any(value is None for value in values):
                return None
            try:
                return base.format(*values)
            except (IndexError, KeyError, ValueError):
                return None
    return None


def _int_only(
    node: ast.expr, env: dict[str, ast.expr], shadowed: frozenset[str] = frozenset()
) -> bool:
    """表达式里的所有动态部分都包在 int() 里：拼出来只能是数字。

    `shadowed` 是本作用域内被重新绑定的名字；若 `int`/`str` 被本地定义覆盖，
    就不能再按内建语义证明安全（`def int(x): return x` 会让 eval(int(u)) 变成 eval(u)）。
    """
    if _const_str(node, env, shadowed=shadowed) is not None:
        return True
    if isinstance(node, ast.Call):
        name = _qualname(node.func, {})
        if name == "int" and node.args:
            return "int" not in shadowed
        if name == "str" and len(node.args) == 1:
            return "str" not in shadowed and _int_only(node.args[0], env, shadowed)
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _int_only(node.left, env, shadowed) and _int_only(node.right, env, shadowed)
    if isinstance(node, ast.JoinedStr):
        for item in node.values:
            if isinstance(item, ast.Constant):
                continue
            if isinstance(item, ast.FormattedValue) and _int_only(item.value, env, shadowed):
                continue
            return False
        return True
    return False


def _shell_expr_safe(
    node: ast.expr,
    env: dict[str, ast.expr],
    aliases: dict[str, str],
    shadowed: frozenset[str] = frozenset(),
    rebound: frozenset[str] = frozenset(),
) -> str | None:
    """命令参数是否只由常量、int()、shlex.quote 或 IP 解析构成。"""
    if _const_str(node, env, shadowed=shadowed) is not None:
        return "命令参数是常量字符串，不含外部输入"
    if _int_only(node, env, shadowed):
        return "命令参数中的动态部分只来自 int() 转换"
    if _shell_safe_part(node, env, aliases, shadowed=shadowed, rebound=rebound):
        return "命令参数中的动态部分都经过 shlex.quote 或 IP 解析"
    return None


def _shell_safe_part(
    node: ast.expr,
    env: dict[str, ast.expr],
    aliases: dict[str, str],
    depth: int = 0,
    shadowed: frozenset[str] = frozenset(),
    rebound: frozenset[str] = frozenset(),
) -> bool:
    if depth > 12:
        return False
    if _const_str(node, env, shadowed=shadowed) is not None or _int_only(
        node, env, shadowed
    ):
        return True
    if isinstance(node, ast.Name):
        target = env.get(node.id)
        return target is not None and _shell_safe_part(
            target, env, aliases, depth + 1, shadowed, rebound
        )
    if isinstance(node, ast.Call):
        name = _qualname(node.func, aliases)
        # 导入的 shlex/ipaddress 可信；被参数或赋值重绑定后就不再是那个模块。
        if name in _SHELL_SAFE_CALLS and _call_root_trusted(node.func, rebound):
            return True
        if name == "str" and len(node.args) == 1:
            return "str" not in shadowed and _shell_safe_part(
                node.args[0], env, aliases, depth + 1, shadowed, rebound
            )
        return False
    if _uuid_hex(node, aliases, rebound):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _shell_safe_part(
            node.left, env, aliases, depth + 1, shadowed, rebound
        ) and _shell_safe_part(node.right, env, aliases, depth + 1, shadowed, rebound)
    if isinstance(node, ast.JoinedStr):
        for item in node.values:
            if isinstance(item, ast.Constant):
                continue
            if isinstance(item, ast.FormattedValue) and _shell_safe_part(
                item.value, env, aliases, depth + 1, shadowed, rebound
            ):
                continue
            return False
        return True
    return False


def _uuid_hex(
    node: ast.expr, aliases: dict[str, str], rebound: frozenset[str] = frozenset()
) -> bool:
    """`uuid.UUID(x).hex`：解析失败会抛异常，成功时只含十六进制字符。"""
    if not isinstance(node, ast.Attribute) or node.attr != "hex":
        return False
    call = node.value
    return (
        isinstance(call, ast.Call)
        and len(call.args) == 1
        and _qualname(call.func, aliases) in _UUID_CALLS
        and _call_root_trusted(call.func, rebound)
    )


def _uuid_only(
    node: ast.expr,
    env: dict[str, ast.expr],
    aliases: dict[str, str],
    depth: int = 0,
    shadowed: frozenset[str] = frozenset(),
    rebound: frozenset[str] = frozenset(),
) -> bool:
    """表达式里的动态部分都来自 UUID 解析后的十六进制。"""
    if depth > 12:
        return False
    if (
        _const_str(node, env, shadowed=shadowed) is not None
        or _uuid_hex(node, aliases, rebound)
    ):
        return True
    if isinstance(node, ast.Name):
        target = env.get(node.id)
        return target is not None and _uuid_only(
            target, env, aliases, depth + 1, shadowed, rebound
        )
    if (
        isinstance(node, ast.Call)
        and _qualname(node.func, aliases) == "str"
        and len(node.args) == 1
        and "str" not in shadowed
    ):
        return _uuid_only(node.args[0], env, aliases, depth + 1, shadowed, rebound)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _uuid_only(
            node.left, env, aliases, depth + 1, shadowed, rebound
        ) and _uuid_only(node.right, env, aliases, depth + 1, shadowed, rebound)
    if isinstance(node, ast.JoinedStr):
        for item in node.values:
            if isinstance(item, ast.Constant):
                continue
            if isinstance(item, ast.FormattedValue) and _uuid_only(
                item.value, env, aliases, depth + 1, shadowed, rebound
            ):
                continue
            return False
        return True
    return False


def _placeholder_only(
    node: ast.expr,
    env: dict[str, ast.expr],
    depth: int = 0,
    shadowed: frozenset[str] = frozenset(),
) -> bool:
    if depth > 12:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.Name):
        target = env.get(node.id)
        if target is None:
            return False
        return _placeholder_only(target, env, depth + 1, shadowed) or _placeholder_name(
            target, env, depth + 1, shadowed
        )
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(item, ast.Constant)
            or (
                isinstance(item, ast.FormattedValue)
                and _placeholder_only(item.value, env, depth + 1, shadowed)
            )
            for item in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _placeholder_only(
            node.left, env, depth + 1, shadowed
        ) and _placeholder_only(node.right, env, depth + 1, shadowed)
    return False


def _placeholder_name(
    node: ast.expr,
    env: dict[str, ast.expr],
    depth: int,
    shadowed: frozenset[str] = frozenset(),
) -> bool:
    """`,`.join(`?` for ...) / `,`.join([...])：只会生成占位符序列。"""
    if not isinstance(node, ast.Call) or len(node.args) != 1:
        return False
    func = node.func
    if not isinstance(func, ast.Attribute) or func.attr != "join":
        return False
    if _const_str(func.value, env, shadowed=shadowed) is None:
        return False
    iterable = node.args[0]
    if isinstance(iterable, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
        return _placeholder_literal(iterable.elt, env, shadowed)
    if isinstance(iterable, (ast.List, ast.Tuple)):
        return all(_placeholder_literal(item, env, shadowed) for item in iterable.elts)
    return False


def _placeholder_literal(
    node: ast.expr, env: dict[str, ast.expr], shadowed: frozenset[str] = frozenset()
) -> bool:
    value = _const_str(node, env, shadowed=shadowed)
    return value is not None and value in _PLACEHOLDER_TEXTS


def _only_guarded(
    node: ast.expr,
    guarded: dict[str, int],
    env: dict[str, ast.expr],
    reassigned,
    shadowed: frozenset[str] = frozenset(),
) -> bool:
    if not guarded:
        return False
    if _const_str(node, env, shadowed=shadowed) is not None:
        return True
    if isinstance(node, ast.Name):
        guard_line = guarded.get(node.id)
        return guard_line is not None and not reassigned(node.id, guard_line)
    if isinstance(node, ast.JoinedStr):
        for item in node.values:
            if isinstance(item, ast.Constant):
                continue
            if isinstance(item, ast.FormattedValue) and _only_guarded(
                item.value, guarded, env, reassigned, shadowed
            ):
                continue
            return False
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _only_guarded(
            node.left, guarded, env, reassigned, shadowed
        ) and _only_guarded(node.right, guarded, env, reassigned, shadowed)
    return False


# ---------- AST 工具 ----------


def _collect_assignments(stmts: list[ast.stmt | ast.expr]) -> dict[str, ast.expr]:
    """收集单层作用域里的简单赋值。

    任何非常量写法的绑定（`+=`、for/with 目标、海象、except、重复赋值、
    解构赋值）都会让这个名字失去“常量”资格。嵌套函数/类/lambda 整体跳过，
    避免别的函数的局部变量泄漏进来。
    """
    stores: dict[str, int] = {}
    simple: dict[str, ast.expr] = {}

    def count(target: ast.expr | None) -> None:
        for name in _store_names(target):
            stores[name] = stores.get(name, 0) + 1

    def visit(node: ast.AST) -> None:
        if isinstance(node, _SCOPE_NODES):
            return
        if isinstance(node, ast.Assign):
            for target in node.targets:
                count(target)
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                simple.setdefault(node.targets[0].id, node.value)
        elif isinstance(node, ast.AnnAssign):
            count(node.target)
            if node.value is not None and isinstance(node.target, ast.Name):
                simple.setdefault(node.target.id, node.value)
        elif isinstance(node, ast.AugAssign):
            count(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            count(node.target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                count(item.optional_vars)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            stores[node.name] = stores.get(node.name, 0) + 1
        elif isinstance(node, ast.NamedExpr):
            count(node.target)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            # 作用域里声明过 global/nonlocal 的名字，赋值改的是外层变量，不是本地常量。
            for name in node.names:
                stores[name] = stores.get(name, 0) + 1
        elif isinstance(node, ast.comprehension):
            count(node.target)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for stmt in stmts:
        visit(stmt)
    return {name: value for name, value in simple.items() if stores.get(name) == 1}


def _statements(scope: ast.AST) -> list[ast.stmt]:
    return [node for node in ast.walk(scope) if isinstance(node, ast.stmt)]


def _bound_names(scope: ast.AST, include_imports: bool = True) -> set[str]:
    """本作用域内绑定过的所有名字（参数、赋值、def/class、import、for/with/except、
    match 捕获、walrus、global/nonlocal），用于识别被本地覆盖的内建名（int/str）。

    include_imports=False 时不计 import 绑定：导入的 os/uuid/shlex 本身可信，
    只有被参数/赋值等重绑定后才不能再按导入别名证明安全。

    不深入嵌套函数/类/lambda 的函数体，避免内部同名局部变量污染外层判断。
    """
    names: set[str] = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        names |= _scope_args(scope)

    def visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if node is not scope:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(node.name)
                return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.alias):
            if include_imports:
                names.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names.update(node.names)
        elif isinstance(node, ast.MatchAs) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchStar) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        for child in ast.iter_child_nodes(node):
            visit(child)

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        for stmt in _scope_body(scope):
            visit(stmt)
    else:
        visit(scope)
    return names


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    """把 `import os as o` / `from os import system as sh` 还原成完整名字。"""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _plain_config_name(name: str) -> bool:
    """名字由至少两个普通词组成、且不含凭证词：如 TOKENIZERS_PARALLELISM。

    只处理能拆出多个词的名字；单个词（如 dbpassword）无法证明，继续交给模型。
    复合凭证词（authtoken / apikey / dbpassword / clientsecret …）即使被拆成多个
    “普通词”也必须拒绝，否则 `AUTHTOKEN_VALUE = "..."` 会被误放行。
    """
    parts: list[str] = []
    for chunk in re.split(r"[_\-.]+", name):
        parts.extend(part.lower() for part in _COMPONENT_RE.findall(chunk))
    if len(parts) < 2:
        return False
    if any(part in _CREDENTIAL_WORDS for part in parts):
        return False
    joined = "_".join(parts)
    if any(word in joined for word in _COMPOUND_CREDENTIALS):
        return False
    # 词尾命中凭证词根：authtoken→token、apikey/secretkey→key、dbpassword→password…
    for part in parts:
        if any(len(part) > len(root) and part.endswith(root) for root in _CREDENTIAL_ROOTS):
            return False
    return True


def _safe_yaml_ctor(
    call: ast.Call,
    aliases: dict[str, str],
    rebound: frozenset[str] = frozenset(),
) -> bool:
    """判断调用是不是 ruamel.yaml 的 YAML(typ="safe")。

    只认真正的 yaml 模块；本地 `class YAML` 或 `from 自定义模块 import YAML`
    同名冒充时不能证明安全（它的 load 可能仍会执行任意代码）。
    """
    name = _qualname(call.func, aliases)
    if not name.endswith(".YAML"):
        return False
    module = name.rsplit(".", 1)[0]
    if module != "yaml" and module != "ruamel.yaml" and not module.startswith("ruamel.yaml."):
        return False
    if not _call_root_trusted(call.func, rebound):
        return False
    for keyword in call.keywords:
        if keyword.arg == "typ":
            return (
                isinstance(keyword.value, ast.Constant)
                and keyword.value.value == "safe"
            )
    return False


def _root_name(func: ast.expr) -> str:
    """调用表达式的根标识符：`uuid.UUID` → `uuid`，`quote` → `quote`。"""
    node = func
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _call_root_trusted(func: ast.expr, rebound: frozenset[str]) -> bool:
    """根名字没有被参数/赋值/def/class 重绑定，才可继续按导入别名判断。"""
    root = _root_name(func)
    return bool(root) and root not in rebound


def _scope_enclosing(tree: ast.AST) -> dict[ast.AST, tuple[ast.AST, ...]]:
    """每个作用域节点 → 外层**函数**作用域链。

    类体不构成闭包作用域（内层函数看不到类属性），所以 ClassDef 只作为自身
    作用域记录，不加入外层链；但它自己仍能读外层函数的局部变量。
    """
    result: dict[ast.AST, tuple[ast.AST, ...]] = {}

    def walk(node: ast.AST, funcs: tuple[ast.AST, ...]) -> None:
        child_funcs = funcs
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            result[node] = funcs
            child_funcs = funcs + (node,)
        elif isinstance(node, ast.ClassDef):
            result[node] = funcs
        for child in ast.iter_child_nodes(node):
            walk(child, child_funcs)

    walk(tree, ())
    return result


def _global_declared_names(tree: ast.AST) -> set[str]:
    """整棵树里所有 `global X` 声明的名字（含嵌套函数），用于作废模块级常量。"""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            names.update(node.names)
    return names


def _qualname(func: ast.expr, aliases: dict[str, str]) -> str:
    parts: list[str] = []
    node = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
        return ".".join(reversed(parts))
    return ""


def _sql_sink(call: ast.Call, aliases: dict[str, str]) -> str | None:
    """返回 SQL 执行入口的短名；`raw` 只认 `X.objects.raw`（Django ORM）。"""
    name = _qualname(call.func, aliases)
    if name == SQL_ORM_RAW or name.endswith("." + SQL_ORM_RAW):
        return "raw"
    short = name.rsplit(".", 1)[-1]
    return short if short in SQL_SINKS else None


def _scope_args(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    args = node.args
    names = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _scope_body(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> list:
    return list(node.body) if isinstance(node.body, list) else [node.body]


def _store_names(target: ast.expr | None) -> list[str]:
    if target is None:
        return []
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for item in target.elts:
            names.extend(_store_names(item))
        return names
    if isinstance(target, ast.Starred):
        return _store_names(target.value)
    return []


def _calls_in(scope: ast.AST) -> list[ast.Call]:
    return [node for node in ast.walk(scope) if isinstance(node, ast.Call)]


def _kw_true(call: ast.Call, name: str) -> bool:
    for keyword in call.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value is True
    return False


def _has_params(call: ast.Call, sink: str) -> bool:
    if any(kw.arg in SQL_PARAM_KWARGS for kw in call.keywords):
        return True
    # read_sql(sql, con, index_col, coerce_float, params)：参数要到第 5 个位置
    needed = 5 if sink in SQL_CONN_SECOND_SINKS else 2
    return len(call.args) >= needed


def _name_is(node: ast.expr, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _raises(body: list[ast.stmt]) -> bool:
    return any(isinstance(stmt, ast.Raise) for stmt in body)


def _const_set(
    node: ast.expr, env: dict[str, ast.expr], shadowed: frozenset[str] = frozenset()
) -> set[str] | None:
    if isinstance(node, ast.Name):
        target = env.get(node.id)
        return None if target is None else _const_set(target, env, shadowed)
    if isinstance(node, (ast.Set, ast.Tuple, ast.List)):
        values: set[str] = set()
        for item in node.elts:
            text = _const_str(item, env, shadowed=shadowed)
            if text is None:
                return None
            values.add(text)
        return values or None
    return None


_INERT_NODES = (
    ast.Expression,
    ast.Constant,
    ast.BinOp,
    ast.UnaryOp,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.USub,
    ast.UAdd,
)


def _is_literal(text: str) -> bool:
    """常量 `eval` 只有「纯数据」才安全：不含调用、属性、名字、下标等节点。

    `eval("1 + 1")` 可以排除；`eval("__import__('os').system('id')")` 不行。
    """
    try:
        tree = ast.parse(text, mode="eval")
    except (SyntaxError, ValueError):
        return False
    return all(isinstance(node, _INERT_NODES) for node in ast.walk(tree))


def _empty_getenv(
    node: ast.expr,
    aliases: dict[str, str],
    rebound: frozenset[str] = frozenset(),
    shadowed: frozenset[str] = frozenset(),
) -> bool:
    if not isinstance(node, ast.Call) or len(node.args) < 2:
        return False
    name = _qualname(node.func, aliases)
    if name not in ("os.getenv", "getenv", "os.environ.get", "environ.get"):
        return False
    if not _call_root_trusted(node.func, rebound):
        return False
    default = _const_str(node.args[1], {}, shadowed=shadowed)
    return default == ""
