"""静态安全判定（core/suppress.py）单测。

两类断言：
1. 一批「看着危险、实际安全」的写法必须被静态排除；
2. 任何真正把外部输入送进危险函数的写法都不能被排除——包括题库里 150 道
   漏洞题的标准答案行，防止过滤层吃掉召回。
"""
from __future__ import annotations

import json
import unittest

from codescan.suppress import explain_safe

CASES_PATH = "bench/cases.json"

SAFE_SNIPPETS = [
    ("命令注入", 5, 'import subprocess\n\n\ndef f():\n    subprocess.run("ls -la", shell=True)\n'),
    (
        "命令注入",
        6,
        'import subprocess\n\n\ndef f():\n    cmd = "date" + " +%s"\n    subprocess.run(cmd, shell=True)\n',
    ),
    ("代码执行", 3, 'def f():\n    expr = "1 + 1"\n    return eval(expr)\n'),
    (
        "SQL注入",
        6,
        'import sqlite3\n\n\ndef f(conn, order_id):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT * FROM orders WHERE id = " + str(int(order_id)))\n',
    ),
    (
        "SQL注入",
        7,
        'import sqlite3\n\n\ndef f(conn):\n'
        '    table = "users"\n    cur = conn.cursor()\n'
        '    cur.execute("SELECT COUNT(*) FROM " + table)\n',
    ),
    (
        "SQL注入",
        8,
        'import sqlite3\n\n\ndef f(conn, column):\n'
        '    if column not in {"name", "created_at"}:\n'
        '        raise ValueError("bad column")\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(f"SELECT * FROM users ORDER BY {column}")\n',
    ),
    ("硬编码凭证", 4, 'import os\n\n\nDB_PASSWORD = os.getenv("DB_PASSWORD", "")\n'),
    (
        "SQL注入",
        6,
        'import sqlite3\n\n\ndef f(conn, ids):\n'
        '    placeholders = ",".join("?" for _ in ids)\n'
        '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(query, ids)\n',
    ),
    (
        "SQL注入",
        6,
        'import sqlite3\n\n\ndef f(conn):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT * FROM orders WHERE status = \'{}\'".format("open"))\n',
    ),
    (
        "命令注入",
        6,
        'import shlex\nimport subprocess\n\n\ndef f(path):\n'
        '    subprocess.run("ls " + shlex.quote(path), shell=True)\n',
    ),
    (
        "命令注入",
        6,
        'import ipaddress\nimport subprocess\n\n\ndef f(host):\n'
        '    subprocess.run("ping -c 1 " + str(ipaddress.ip_address(host)), shell=True)\n',
    ),
    (
        "命令注入",
        5,
        'import subprocess\n\n\ndef f(count):\n'
        '    subprocess.run("ls " + str(int(count)), shell=True)\n',
    ),
    (
        "SQL注入",
        7,
        'import sqlite3\nimport uuid\n\n\ndef f(conn, user_id):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT id FROM users WHERE id = " + str(uuid.UUID(user_id).hex))\n',
    ),
    ("代码执行", 2, 'def f(user_input):\n    return eval(str(int(user_input)))\n'),
    # 新增 sink：常量 SQL 交给 read_sql / exec_driver_sql / objects.raw / executescript
    (
        "SQL注入",
        6,
        'import pandas as pd\n\n\ndef f(conn):\n    q = "SELECT * FROM users"\n'
        '    return pd.read_sql(q, conn)\n',
    ),
    (
        "SQL注入",
        5,
        'import pandas as pd\n\n\ndef f(conn, uid):\n'
        '    return pd.read_sql("SELECT * FROM users WHERE id = " + str(int(uid)), conn)\n',
    ),
    (
        "SQL注入",
        2,
        'def f(conn):\n    return conn.exec_driver_sql("SELECT 1")\n',
    ),
    (
        "SQL注入",
        2,
        'def f():\n    return Record.objects.raw("SELECT * FROM users")\n',
    ),
    (
        "SQL注入",
        2,
        'def f(cur):\n    cur.executescript("CREATE TABLE t (id INTEGER)")\n',
    ),
]

UNSAFE_SNIPPETS = [
    ("代码执行", 2, "def f(request):\n    return eval(request.data)\n"),
    (
        "命令注入",
        3,
        'import os\n\n\ndef f(name):\n    os.system("ls " + name)\n',
    ),
    (
        "命令注入",
        3,
        'import subprocess\n\n\ndef f(cmd):\n    subprocess.run(cmd, shell=True)\n',
    ),
    (
        "SQL注入",
        4,
        'import sqlite3\n\n\ndef f(conn, column):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(f"SELECT * FROM users ORDER BY {column}")\n',
    ),
    ("硬编码凭证", 4, 'import os\n\n\nDB_PASSWORD = os.getenv("DB_PASSWORD", "demo-pass")\n'),
    (
        "SQL注入",
        6,
        'import sqlite3\n\n\ndef f(conn, order_id, suffix):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT * FROM orders WHERE id = " + str(int(order_id)) + suffix)\n',
    ),
    (
        "SQL注入",
        8,
        'import sqlite3\n\n\ndef f(conn, column, flag):\n'
        '    if flag:\n'
        '        if column not in {"name"}:\n'
        '            raise ValueError("bad column")\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(f"SELECT * FROM users ORDER BY {column}")\n',
    ),
    (
        "SQL注入",
        6,
        'import sqlite3\n\n\ndef f(conn, ids):\n'
        '    placeholders = ",".join("?" for _ in ids)\n'
        '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(query)\n',
    ),
    (
        "命令注入",
        3,
        'import subprocess\n\n\ndef cmd():\n    return "ls"\n\n\ndef f():\n'
        '    subprocess.run(cmd(), shell=True)\n',
    ),
    (
        "命令注入",
        4,
        'import subprocess\n\n\ndef f(value):\n'
        '    command = "ls"\n    command = value\n'
        '    subprocess.run(command, shell=True)\n',
    ),
    # 审计反例：+= 重新绑定后仍被当成常量
    (
        "命令注入",
        7,
        'import os\n\n\ndef f(user):\n'
        '    cmd = "ls "\n    cmd += user\n    os.system(cmd)\n',
    ),
    # 审计反例：for 目标覆盖了常量
    (
        "命令注入",
        7,
        'import os\n\n\ndef f(items):\n'
        '    cmd = "ls"\n    for cmd in items:\n        os.system(cmd)\n',
    ),
    # 审计反例：with ... as 重新绑定
    (
        "命令注入",
        6,
        'import os\n\n\ndef f(handle):\n'
        '    with handle as cmd:\n        os.system(cmd)\n',
    ),
    # 审计反例：另一个函数里的局部常量给参数“洗白”
    (
        "命令注入",
        9,
        'import os\n\n\ndef config():\n    cmd = "ls"\n\n\n'
        'def run(cmd):\n    os.system(cmd)\n',
    ),
    # 审计反例：白名单之后又被重新赋值
    (
        "SQL注入",
        9,
        'import sqlite3\n\n\ndef f(conn, column, request):\n'
        '    if column not in {"name"}:\n        raise ValueError("bad")\n'
        '    column = request.args["column"]\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(f"SELECT * FROM users ORDER BY {column}")\n',
    ),
    # 审计反例：空 getenv 后还有硬编码兜底口令
    ("硬编码凭证", 4, 'import os\n\n\nPASSWORD = os.getenv("PW", "") or "hunter2"\n'),
    # 审计反例：常量是后门代码而不是数据
    (
        "代码执行",
        3,
        "def f():\n    code = \"__import__('os').system('id')\"\n"
        "    return eval(code)\n",
    ),
    # 审计反例：lambda 参数不是常量
    ("命令注入", 4, 'import os\n\n\nrun = lambda cmd: os.system(cmd)\n'),
    # 审计反例：转义/校验只包住了一部分，后面仍拼接外部输入
    (
        "命令注入",
        5,
        'import shlex\nimport subprocess\n\n\ndef f(path, suffix):\n'
        '    subprocess.run("ls " + shlex.quote(path) + suffix, shell=True)\n',
    ),
    (
        "命令注入",
        5,
        'import subprocess\n\n\ndef f(count, suffix):\n'
        '    subprocess.run("ls " + str(int(count)) + suffix, shell=True)\n',
    ),
    (
        "SQL注入",
        6,
        'import sqlite3\nimport uuid\n\n\ndef f(conn, user_id, suffix):\n'
        '    cur = conn.cursor()\n'
        '    cur.execute("SELECT id FROM users WHERE id = " + str(uuid.UUID(user_id).hex) + suffix)\n',
    ),
    (
        "代码执行",
        2,
        'def f(user_input, suffix):\n    return eval(str(int(user_input)) + suffix)\n',
    ),
    # ast.literal_eval 返回的字符串仍可能被 eval 执行，不能证明安全
    (
        "代码执行",
        4,
        'import ast\n\n\ndef f(user_input):\n    return eval(ast.literal_eval(user_input))\n',
    ),
    # 新增 sink：外部输入进入 read_sql / exec_driver_sql / objects.raw / executescript
    (
        "SQL注入",
        5,
        'import pandas as pd\n\n\ndef f(conn, name):\n'
        '    return pd.read_sql(f"SELECT * FROM users WHERE name = \'{name}\'", conn)\n',
    ),
    (
        "SQL注入",
        2,
        'def f(conn, table):\n    return conn.exec_driver_sql("SELECT * FROM " + table)\n',
    ),
    (
        "SQL注入",
        2,
        'def f(request):\n'
        '    return Record.objects.raw("SELECT * FROM users WHERE name = \'"'
        ' + request.GET["n"] + "\'")\n',
    ),
    (
        "SQL注入",
        2,
        'def f(cur, name):\n    cur.executescript(f"DROP TABLE {name}")\n',
    ),
    # 其它对象上的 raw() 不是 SQL 入口：常量 SQL 也不能被当成“可证明安全”的 SQL
    ("SQL注入", 2, 'def f(resp):\n    return resp.raw("SELECT * FROM users")\n'),
]


class SuppressionTest(unittest.TestCase):
    def test_known_safe_patterns_are_suppressed(self):
        for vuln_type, line, code in SAFE_SNIPPETS:
            with self.subTest(vuln_type=vuln_type, code=code.splitlines()[line - 1].strip()):
                self.assertIsNotNone(
                    explain_safe(code, vuln_type, line),
                    f"应判为安全：{code.splitlines()[line - 1].strip()}",
                )

    def test_external_input_is_never_suppressed(self):
        for vuln_type, line, code in UNSAFE_SNIPPETS:
            with self.subTest(vuln_type=vuln_type, code=code.splitlines()[line - 1].strip()):
                self.assertIsNone(
                    explain_safe(code, vuln_type, line),
                    f"不应判为安全：{code.splitlines()[line - 1].strip()}",
                )

    def test_benchmark_vulnerable_lines_are_not_suppressed(self):
        """过滤层不能碰题库里任何一道漏洞题的标准答案行。"""
        with open(CASES_PATH, encoding="utf-8") as handle:
            cases = json.load(handle)["cases"]
        for case in cases:
            expected = case["expected"]
            if not expected.get("vulnerable"):
                continue
            with self.subTest(case=case["id"]):
                self.assertIsNone(
                    explain_safe(case["code"], expected["vuln_type"], expected["line"]),
                    f"{case['id']} 的漏洞行被误判为安全",
                )

    def test_read_sql_positional_arguments_are_not_params(self):
        """read_sql(sql, con, index_col, coerce_float, params)：只有第 5 个位置才是参数。"""
        read_sql = (
            'import pandas as pd\n\n\ndef f(conn, ids):\n'
            '    placeholders = ",".join("?" for _ in ids)\n'
            '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
            '    return pd.read_sql(query, conn)\n'
        )
        self.assertIsNone(explain_safe(read_sql, "SQL注入", 6))

        # 第 3 个位置参数是 index_col，不是 params
        index_col = (
            'import pandas as pd\n\n\ndef f(conn, ids):\n'
            '    placeholders = ",".join("?" for _ in ids)\n'
            '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
            '    return pd.read_sql(query, conn, ids)\n'
        )
        self.assertIsNone(explain_safe(index_col, "SQL注入", 6))

        # 第 5 个位置参数才是 params：显式绑定后才是可证明安全的占位符拼接
        with_params = (
            'import pandas as pd\n\n\ndef f(conn, ids):\n'
            '    placeholders = ",".join("?" for _ in ids)\n'
            '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
            '    return pd.read_sql(query, conn, None, True, ids)\n'
        )
        self.assertIsNotNone(explain_safe(with_params, "SQL注入", 6))

        # 同一个 query 交给 execute 并显式绑定参数，才是可证明安全的占位符拼接
        execute = (
            'import sqlite3\n\n\ndef f(conn, ids):\n'
            '    placeholders = ",".join("?" for _ in ids)\n'
            '    query = f"SELECT * FROM users WHERE id IN ({placeholders})"\n'
            '    cur = conn.cursor()\n'
            '    cur.execute(query, ids)\n'
        )
        self.assertIsNotNone(explain_safe(execute, "SQL注入", 8))

    def test_ruamel_safe_loader_is_proven(self):
        snippets = [
            (
                6,
                'from ruamel.yaml import YAML\n\n\ndef f(path):\n'
                '    yaml = YAML(typ="safe")\n'
                '    data = yaml.load(path.read_text())\n'
                '    return data\n',
            ),
            (
                3,
                'from ruamel.yaml import YAML\n\n'
                'data = YAML(typ="safe").load(open("x").read())\n',
            ),
        ]
        for line, code in snippets:
            with self.subTest(line=line):
                self.assertIsNotNone(explain_safe(code, "不安全反序列化", line))

    def test_plain_config_names_are_not_credentials(self):
        snippets = [
            (
                3,
                'import os\n\nos.environ.setdefault("TOKENIZERS_PARALLELISM", "false")\n',
            ),
            (1, 'TOKENIZERS_PARALLELISM = "false"\n'),
        ]
        for line, code in snippets:
            with self.subTest(code=code.strip()):
                self.assertIsNotNone(explain_safe(code, "硬编码凭证", line))

    def test_env_and_header_names_are_not_credentials(self):
        snippets = [
            (1, 'TOKEN_ENV = "SECAI_AUTH_TOKEN_SHA256"\n'),
            (1, 'TOKEN_HEADER = "X-SecAI-Token"\n'),
        ]
        for line, code in snippets:
            with self.subTest(code=code.strip()):
                self.assertIsNotNone(explain_safe(code, "硬编码凭证", line))

    def test_credential_names_are_never_suppressed(self):
        snippets = [
            (1, 'DB_PASSWORD = "hunter2"\n'),
            (1, 'authToken = "abc123"\n'),
            (1, 'dbpassword = "abc123"\n'),
            # 变量名像“名字”，但值不是环境变量/头名，仍交给模型。
            (1, 'TOKEN_ENV = "hunter2"\n'),
            (1, 'TOKEN_HEADER = "hunter2"\n'),
            # 普通变量名 + 头名形状的值：不能凭值就排除。
            (1, 'TOKEN = "X-SecAI-Token"\n'),
        ]
        for line, code in snippets:
            with self.subTest(code=code.strip()):
                self.assertIsNone(explain_safe(code, "硬编码凭证", line))

    def test_compound_credential_names_are_never_suppressed(self):
        """凭证词被拼进更长名字（无分隔符）时仍是凭证，不能被当普通配置名放行。"""
        snippets = [
            (1, 'AUTHTOKEN_VALUE = "hunter2"\n'),
            (1, 'APIKEY_PROD = "hunter2"\n'),
            (1, 'SECRETKEY_MAIN = "hunter2"\n'),
            (1, 'DBPASSWORD_PROD = "hunter2"\n'),
            (1, 'SESSIONTOKEN_VALUE = "hunter2"\n'),
            (1, 'CLIENTSECRET_PROD = "hunter2"\n'),
            (1, 'PRIVATEKEY_MAIN = "hunter2"\n'),
            (1, 'ACCESSKEY_ID = "hunter2"\n'),
        ]
        for line, code in snippets:
            with self.subTest(code=code.strip()):
                self.assertIsNone(explain_safe(code, "硬编码凭证", line))

    def test_shadowed_builtins_cannot_prove_safety(self):
        """本地覆盖 int() 后，eval(int(x)) / "..."+str(int(x)) 不再等价于内建转换，不能判安全。"""
        snippets = [
            (
                "代码执行",
                6,
                'def int(x):\n    return x\n\n\ndef f(u):\n    return eval(int(u))\n',
            ),
            (
                "命令注入",
                7,
                'def int(x):\n    return x\n\n\ndef f(u):\n    import subprocess\n'
                '    subprocess.run("ls " + str(int(u)), shell=True)\n',
            ),
        ]
        for vuln_type, line, code in snippets:
            with self.subTest(code=code.splitlines()[line - 1].strip()):
                self.assertIsNone(explain_safe(code, vuln_type, line))

    def test_rebound_names_cannot_prove_safety(self):
        """导入名/内建名被参数、局部定义或闭包外层重绑定后，不能再按别名判定安全。"""
        snippets = [
            # 覆盖 str()：常量折叠不能把 eval(str(...)) 当成字面量
            (
                "代码执行",
                5,
                'def str(x):\n    return "__import__(\'os\').system(\'id\')"\n\n'
                'def f():\n    return eval(str("1 + 1"))\n',
            ),
            # 覆盖 repr()
            (
                "代码执行",
                5,
                'def repr(x):\n    return "__import__(\'os\').system(\'id\')"\n\n'
                'def f():\n    return eval(repr("1 + 1"))\n',
            ),
            # shlex 被参数覆盖
            (
                "命令注入",
                4,
                'import subprocess\n\n\ndef f(shlex, path):\n'
                '    subprocess.run("ls " + shlex.quote(path), shell=True)\n',
            ),
            # uuid 被参数覆盖
            (
                "命令注入",
                5,
                'import subprocess\nimport uuid\n\n\ndef f(uuid, user_id):\n'
                '    subprocess.run("ls " + str(uuid.UUID(user_id).hex), shell=True)\n',
            ),
            # 闭包捕获外层参数覆盖 shlex
            (
                "命令注入",
                5,
                'import subprocess\n\n\ndef outer(shlex):\n'
                '    def inner(path):\n'
                '        subprocess.run("ls " + shlex.quote(path), shell=True)\n'
                '    return inner\n',
            ),
            # 闭包捕获外层参数覆盖 int
            (
                "代码执行",
                4,
                'def outer(int):\n    def inner(u):\n        return eval(int(u))\n'
                '    return inner\n',
            ),
            # 本地 class YAML 冒充 ruamel.yaml
            (
                "不安全反序列化",
                5,
                'class YAML:\n'
                '    def __init__(self, **kw): pass\n'
                '    def load(self, data): return eval(data)\n\n'
                'YAML(typ="safe").load(open("x").read())\n',
            ),
            # 模块常量被其它函数的 global 赋值改写
            (
                "命令注入",
                8,
                'import os\ncmd = "ls"\ndef set_cmd(v):\n    global cmd\n    cmd = v\n\n'
                'def f():\n    os.system(cmd)\n',
            ),
            # os 被参数覆盖后 os.getenv 的空默认值不能证明凭证安全
            (
                "硬编码凭证",
                3,
                'import os\ndef f(os):\n    DB_PASSWORD = os.getenv("DB_PASSWORD", "")\n',
            ),
        ]
        for vuln_type, line, code in snippets:
            with self.subTest(vuln_type=vuln_type, code=code.splitlines()[line - 1].strip()):
                self.assertIsNone(explain_safe(code, vuln_type, line))

    def test_unsafe_deserialization_is_never_suppressed(self):
        snippets = [
            (
                3,
                'import yaml\n\ndata = yaml.load(open("x").read())\n',
            ),
            (
                3,
                'import pickle\n\ndata = pickle.loads(blob)\n',
            ),
            (
                6,
                'from ruamel.yaml import YAML\n\n\ndef f(path):\n'
                '    yaml = YAML(typ="safe")\n'
                '    yaml = object()\n'
                '    return yaml.load(path)\n',
            ),
            (
                6,
                'from ruamel.yaml import YAML\n\n\ndef f(path):\n'
                '    yaml = YAML(typ="unsafe")\n'
                '    return yaml.load(path.read_text())\n',
            ),
        ]
        for line, code in snippets:
            with self.subTest(line=line):
                self.assertIsNone(explain_safe(code, "不安全反序列化", line))

    def test_invalid_inputs(self):
        self.assertIsNone(explain_safe("def broken(:", "SQL注入", 1))
        self.assertIsNone(explain_safe("", "SQL注入", 1))
        self.assertIsNone(explain_safe("x = 1\n", "", 1))
        self.assertIsNone(explain_safe("x = 1\n", "不安全反序列化", 1))


if __name__ == "__main__":
    unittest.main()
