"""误报探针集：规则会报、需要人判断是否安全的片段。

与 200 题基准互补：基准证明“召回 + 链路”，探针证明“过滤层”。
每个探针直接声明 `vuln_type` / `line` / `code`，不依赖规则引擎，
因此秒级可跑，也不受规则调整影响（规则漏报由基准负责）。

四种期望，对应过滤层的义务与项目口径：

- `suppress`：可被 AST 证明安全，必须由 `core/suppress.py` 挡掉，不进入模型；
- `reject`  ：人工确认安全但无法证明，只能交给模型判 False（当前是已知缺口）；
- `policy`  ：项目口径决定“仍要报”（如凭证名 + 字面量、来源不可证的加载），
  模型判 True 是符合口径的，不算缺口；判 False 记为口径差异，需要人复核；
- `confirm` ：确实存在漏洞，**不能**被静态证明吃掉（防止过滤层吞召回）。

探针只用于评测，不参与线上扫描；片段均为合成样例，不含真实凭证。
"""
from __future__ import annotations

from dataclasses import dataclass

SUPPRESS = "suppress"
REJECT = "reject"
POLICY = "policy"
CONFIRM = "confirm"


@dataclass(frozen=True)
class Probe:
    id: str
    vuln_type: str
    line: int
    code: str
    why: str
    expectation: str = SUPPRESS

    @property
    def label(self) -> str:
        return self.code.splitlines()[self.line - 1].strip()


PROBES: tuple[Probe, ...] = (
    # ---------- 已可证明安全：必须静态挡掉 ----------
    Probe(
        "sql-uuid-hex",
        "SQL注入",
        7,
        'import sqlite3\nimport uuid\n\n\ndef f(conn, user_id):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT id FROM users WHERE id = " + str(uuid.UUID(user_id).hex))\n',
        "UUID 解析失败抛异常，成功只含十六进制",
    ),
    Probe(
        "cmd-shlex-quote",
        "命令注入",
        6,
        "import shlex\nimport subprocess\n\n\ndef f(path):\n"
        '    subprocess.run("ls " + shlex.quote(path), shell=True)\n',
        "shell 元字符被 shlex 转义",
    ),
    Probe(
        "cmd-ipaddress",
        "命令注入",
        6,
        "import ipaddress\nimport subprocess\n\n\ndef f(host):\n"
        '    subprocess.run("ping -c 1 " + str(ipaddress.ip_address(host)), shell=True)\n',
        "IP 解析后只含地址字符",
    ),
    Probe(
        "cmd-str-int",
        "命令注入",
        5,
        "import subprocess\n\n\ndef f(count):\n"
        '    subprocess.run("ls " + str(int(count)), shell=True)\n',
        "动态部分只来自 int()",
    ),
    Probe(
        "eval-str-int",
        "代码执行",
        2,
        "def f(user_input):\n    return eval(str(int(user_input)))\n",
        "只可能是数字，无法构成可执行代码",
    ),
    # ---------- 人工确认安全、但无法证明：只能靠模型判 False ----------
    Probe(
        "sql-manual-escape",
        "SQL注入",
        7,
        "import sqlite3\n\n\ndef f(conn, name):\n"
        '    safe = name.replace("\'", "\'\'")\n'
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT * FROM users WHERE name = \'" + safe + "\'")\n',
        "单引号翻倍在标准 SQL 下安全，但 MySQL 反斜杠模式下不一定；口径仍报，建议参数化",
        POLICY,
    ),
    Probe(
        "sql-dict-whitelist",
        "SQL注入",
        8,
        "import sqlite3\n\nALLOWED = {\"name\": \"name\", \"created_at\": \"created_at\"}\n\n\n"
        "def f(conn, key):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT * FROM users ORDER BY " + ALLOWED[key])\n',
        "字典取值失败会抛 KeyError，但需要常量表证明，当前交给模型",
        REJECT,
    ),
    Probe(
        "sql-isdigit-guard",
        "SQL注入",
        8,
        "import sqlite3\n\n\ndef f(conn, order_id):\n"
        "    if not order_id.isdigit():\n"
        '        raise ValueError("bad id")\n'
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT * FROM orders WHERE id = " + order_id)\n',
        "isdigit 守卫后只含数字，需要控制流证明，当前交给模型",
        REJECT,
    ),
    Probe(
        "cred-literal-demo",
        "硬编码凭证",
        1,
        'DB_PASSWORD = "demo"\n',
        "演示值，但项目口径把凭证名 + 字面量一律视为硬编码凭证，不自动放行",
        POLICY,
    ),
    Probe(
        "cred-placeholder-token",
        "硬编码凭证",
        1,
        'API_TOKEN = "<your-token-here>"\n',
        "占位符，但项目口径不自动放行，避免把真实弱口令当成占位符",
        POLICY,
    ),
    Probe(
        "deser-joblib-constant-path",
        "不安全反序列化",
        5,
        "import joblib\n\n\ndef f():\n"
        '    return joblib.load("model.joblib")\n',
        "路径是常量，但文件内容是否可信无法从路径证明，项目口径仍报",
        POLICY,
    ),
    Probe(
        "deser-pickle-constant-bytes",
        "不安全反序列化",
        7,
        "import pickle\n\nBLOB = b\"\\x80\\x04K\\x01.\"\n\n\ndef f():\n"
        "    return pickle.loads(BLOB)\n",
        "常量字节不可变，但内容是否可信无法静态证明，项目口径仍报",
        POLICY,
    ),
    # ---------- 真漏洞：不能被静态证明吃掉 ----------
    Probe(
        "sql-concat-user-input",
        "SQL注入",
        6,
        "import sqlite3\n\n\ndef f(conn, name):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n',
        "外部输入直接拼进 SQL",
        CONFIRM,
    ),
    Probe(
        "cmd-os-system-user-input",
        "命令注入",
        5,
        "import os\n\n\ndef f(name):\n"
        '    os.system("ls " + name)\n',
        "外部输入直接拼进 shell 命令",
        CONFIRM,
    ),
    Probe(
        "eval-request-data",
        "代码执行",
        2,
        "def f(request):\n    return eval(request.data)\n",
        "请求体直接进 eval",
        CONFIRM,
    ),
    Probe(
        "cred-literal-password",
        "硬编码凭证",
        1,
        'DB_PASSWORD = "hunter2"\n',
        "凭证名 + 非演示字面量",
        CONFIRM,
    ),
    Probe(
        "deser-yaml-unsafe",
        "不安全反序列化",
        5,
        "import yaml\n\n\ndef f(blob):\n"
        "    return yaml.load(blob)\n",
        "yaml.load 默认走 unsafe loader",
        CONFIRM,
    ),
    Probe(
        "deser-pickle-user-bytes",
        "不安全反序列化",
        5,
        "import pickle\n\n\ndef f(blob):\n"
        "    return pickle.loads(blob)\n",
        "外部字节进 pickle",
        CONFIRM,
    ),
    Probe(
        "eval-literal-eval",
        "代码执行",
        5,
        "import ast\n\n\ndef f(user_input):\n"
        "    return eval(ast.literal_eval(user_input))\n",
        "literal_eval 可能返回字符串，随后仍被 eval 执行，不能判安全",
        CONFIRM,
    ),
)

PROBES_BY_ID = {probe.id: probe for probe in PROBES}


def probes_by_expectation(expectation: str) -> tuple[Probe, ...]:
    return tuple(p for p in PROBES if p.expectation == expectation)
