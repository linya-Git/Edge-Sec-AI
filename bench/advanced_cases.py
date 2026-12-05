"""泛化层评测集：100 道更接近真实代码的题目（case-101 ~ case-200）。

与回归层（case-001 ~ case-100）的区别：
  - 不再是一行一漏洞的模板题：有中间变量、跨函数传递、类方法、路由入口；
  - 代码更长（8–16 行），sink 与外部输入之间可能隔了几行；
  - 25 道安全题是「看着危险、实际安全」的难负例（常量拼接、int 转换、
    白名单、参数化查询等），专门压误报。

仍然只覆盖 5 类标准漏洞，仍然只读分析，不执行被扫描代码。
"""
from __future__ import annotations

from typing import Any


def _vuln(
    title: str,
    difficulty: str,
    code: str,
    alert_line: int,
    vuln_type: str,
    cwe: str,
    rationale: str,
    tag: str,
) -> dict[str, Any]:
    return {
        "title": title,
        "difficulty": difficulty,
        "code": code.strip("\n") + "\n",
        "expected": {
            "vulnerable": True,
            "vuln_type": vuln_type,
            "cwe": cwe,
            "line": alert_line,
        },
        "rationale": rationale,
        "tags": [tag, "advanced"],
    }


def _safe(
    title: str,
    difficulty: str,
    code: str,
    rationale: str,
) -> dict[str, Any]:
    return {
        "title": title,
        "difficulty": difficulty,
        "code": code.strip("\n") + "\n",
        "expected": {"vulnerable": False},
        "rationale": rationale,
        "tags": ["safe", "advanced"],
    }


# ---------------------------------------------------------------------------
# SQL 注入（15）
# ---------------------------------------------------------------------------

_SQL = [
    _vuln(
        "查询语句先拼接后执行",
        "进阶",
        """\
import sqlite3


def find_user(conn, username):
    cursor = conn.cursor()
    query = "SELECT id FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()
""",
        7,
        "SQL注入",
        "CWE-89",
        "外部输入先拼进 query，再交给 execute；sink 在 execute 这一行。",
        "sql",
    ),
    _vuln(
        "过滤器由辅助函数拼装",
        "困难",
        """\
import sqlite3


def build_filter(value):
    return " WHERE name = '" + value + "'"


def find_user(conn, username):
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users" + build_filter(username))
    return cursor.fetchone()
""",
        10,
        "SQL注入",
        "CWE-89",
        "输入经过 build_filter 才拼进 SQL，跨函数传递仍没有参数化。",
        "sql",
    ),
    _vuln(
        "字典取值拼进 SQL",
        "进阶",
        """\
import sqlite3


def load_order(conn, keyword):
    cursor = conn.cursor()
    filters = {"keyword": keyword}
    query = "SELECT id FROM orders WHERE note = '" + filters["keyword"] + "'"
    cursor.execute(query)
    return cursor.fetchall()
""",
        8,
        "SQL注入",
        "CWE-89",
        "输入先放进字典再取出，最终仍以字符串拼接进入 SQL。",
        "sql",
    ),
    _vuln(
        "IN 列表由 join 生成",
        "进阶",
        """\
import sqlite3


def find_user(conn, ids):
    cursor = conn.cursor()
    placeholders = ",".join(ids)
    query = "SELECT * FROM users WHERE id IN (" + placeholders + ")"
    cursor.execute(query)
    return cursor.fetchall()
""",
        8,
        "SQL注入",
        "CWE-89",
        "ids 直接 join 成 SQL 片段，不是参数占位符。",
        "sql",
    ),
    _vuln(
        "仓储类的命名查询",
        "进阶",
        """\
import sqlite3


class PatientRepository:
    def __init__(self, conn):
        self.conn = conn

    def by_name(self, name):
        cursor = self.conn.cursor()
        sql = "SELECT * FROM patients WHERE name = '%s'" % name
        cursor.execute(sql)
        return cursor.fetchall()
""",
        11,
        "SQL注入",
        "CWE-89",
        "类方法里的 % 格式化同样不是参数化，输入仍进入 SQL 文本。",
        "sql",
    ),
    _vuln(
        "路由参数直接查询",
        "困难",
        """\
import sqlite3
from flask import Flask, request


app = Flask(__name__)


@app.route("/user")
def user_lookup():
    name = request.args.get("name", "")
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cursor.fetchone()
""",
        12,
        "SQL注入",
        "CWE-89",
        "HTTP 查询参数未经处理拼进 SQL，属于典型注入入口。",
        "sql",
    ),
    _vuln(
        "kwargs 格式化查询",
        "进阶",
        """\
import sqlite3


def lookup(conn, **params):
    cursor = conn.cursor()
    query = "SELECT * FROM accounts WHERE name = '{name}'".format(**params)
    cursor.execute(query)
    return cursor.fetchall()
""",
        7,
        "SQL注入",
        "CWE-89",
        "format(**params) 把外部键值写进 SQL，效果等同拼接。",
        "sql",
    ),
    _vuln(
        "批量导入的表名格式化",
        "困难",
        """\
import sqlite3


def import_rows(conn, rows, table):
    cursor = conn.cursor()
    cursor.executemany("INSERT INTO %s VALUES (?, ?)" % table, rows)
    conn.commit()
""",
        6,
        "SQL注入",
        "CWE-89",
        "executemany 的表名由 % 格式化产生，值参数化挡不住标识符注入。",
        "sql",
    ),
    _vuln(
        "更新语句用 f-string",
        "进阶",
        """\
import sqlite3


def rename(conn, new_name, record_id):
    cursor = conn.cursor()
    cursor.execute(f"UPDATE users SET name = '{new_name}' WHERE id = {record_id}")
    conn.commit()
""",
        6,
        "SQL注入",
        "CWE-89",
        "f-string 把外部输入直接写进 UPDATE 语句。",
        "sql",
    ),
    _vuln(
        "删除条件用 format",
        "进阶",
        """\
import sqlite3


def purge(conn, cutoff):
    cursor = conn.cursor()
    statement = "DELETE FROM records WHERE created < '{}'".format(cutoff)
    cursor.execute(statement)
    return cursor.rowcount
""",
        7,
        "SQL注入",
        "CWE-89",
        "format 生成的删除条件可被输入改写，扩大删除范围。",
        "sql",
    ),
    _vuln(
        "LIKE 模式串拼接",
        "进阶",
        """\
import sqlite3


def search(conn, term):
    cursor = conn.cursor()
    pattern = "%" + term + "%"
    cursor.execute("SELECT * FROM patients WHERE name LIKE '" + pattern + "'")
    return cursor.fetchall()
""",
        7,
        "SQL注入",
        "CWE-89",
        "通配符与输入一起拼进 SQL 文本，可注入额外条件。",
        "sql",
    ),
    _vuln(
        "表名变量再格式化",
        "困难",
        """\
import sqlite3


def import_table(conn, rows, name):
    cursor = conn.cursor()
    table = "t_" + name
    cursor.executemany(f"INSERT INTO {table} VALUES (?, ?)", rows)
    conn.commit()
""",
        7,
        "SQL注入",
        "CWE-89",
        "表名先拼接再在 f-string 中使用，仍然来自外部输入。",
        "sql",
    ),
    _vuln(
        "排序字段来自请求参数",
        "困难",
        """\
import sqlite3
from flask import request


def sort_users(conn):
    column = request.args["sort"]
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users ORDER BY " + column)
    return cursor.fetchall()
""",
        8,
        "SQL注入",
        "CWE-89",
        "ORDER BY 的列名无法参数化，必须白名单校验，这里直接拼接。",
        "sql",
    ),
    _vuln(
        "跨行拼接查询",
        "进阶",
        """\
import sqlite3


def find_user(conn, name):
    cursor = conn.cursor()
    query = ("SELECT id FROM users "
             "WHERE name = '" + name + "'")
    cursor.execute(query)
    return cursor.fetchone()
""",
        8,
        "SQL注入",
        "CWE-89",
        "括号内跨行拼接仍是同一个字符串构造，输入未参数化。",
        "sql",
    ),
    _vuln(
        "连接对象直接执行",
        "进阶",
        """\
import sqlite3


def count_orders(conn, status):
    sql = "SELECT COUNT(*) FROM orders WHERE status = '" + status + "'"
    return conn.execute(sql).fetchone()
""",
        6,
        "SQL注入",
        "CWE-89",
        "sqlite3.Connection.execute 与 Cursor.execute 语义相同，同样可注入。",
        "sql",
    ),
]

# ---------------------------------------------------------------------------
# 命令注入（15）
# ---------------------------------------------------------------------------

_COMMAND = [
    _vuln(
        "命令先拼接再执行",
        "进阶",
        """\
import os


def ping_host(host):
    cmd = "ping -c 1 " + host
    os.system(cmd)
""",
        6,
        "命令注入",
        "CWE-78",
        "命令在上一行拼好，sink 在 os.system 这一行。",
        "command",
    ),
    _vuln(
        "命令由辅助函数生成",
        "困难",
        """\
import os


def build_cmd(target):
    return "nslookup " + target


def lookup(target):
    os.system(build_cmd(target))
""",
        9,
        "命令注入",
        "CWE-78",
        "输入经过 build_cmd 才进入 shell，跨函数传递没有转义。",
        "command",
    ),
    _vuln(
        "文件复制拼接命令",
        "进阶",
        """\
import subprocess


def copy_file(src, dst):
    subprocess.run("cp " + src + " " + dst, shell=True, check=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "shell=True 下字符串拼接，源和目的路径都可注入。",
        "command",
    ),
    _vuln(
        "sh -c 执行格式化脚本",
        "困难",
        """\
import subprocess


def convert(path):
    subprocess.run(["sh", "-c", f"convert {path} out.png"], check=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "显式 sh -c 与 shell=True 等价，f-string 中的路径会被 shell 解析。",
        "command",
    ),
    _vuln(
        "popen 执行拼接命令",
        "进阶",
        """\
import os


def tail(path):
    cmd = "tail -n 50 " + path
    return os.popen(cmd).read()
""",
        6,
        "命令注入",
        "CWE-78",
        "os.popen 经过 shell，命令变量包含外部输入。",
        "command",
    ),
    _vuln(
        "check_call 重启服务",
        "进阶",
        """\
import subprocess


def restart(service):
    subprocess.check_call(f"systemctl restart {service}", shell=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "服务名来自外部输入并被 f-string 拼进 shell 命令。",
        "command",
    ),
    _vuln(
        "bash -c 执行拼接脚本",
        "困难",
        """\
import subprocess


def audit(folder):
    script = "find " + folder + " -name '*.log'"
    subprocess.run(["bash", "-c", script], check=True)
""",
        6,
        "命令注入",
        "CWE-78",
        "脚本字符串包含外部目录，bash -c 会把它当命令解释。",
        "command",
    ),
    _vuln(
        "日志检索命令拼接",
        "进阶",
        """\
import subprocess


def grep_log(pattern, path):
    subprocess.run("grep " + pattern + " " + path, shell=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "模式串和路径都进入 shell 命令行。",
        "command",
    ),
    _vuln(
        "echo 格式化注入",
        "进阶",
        """\
import os


def notice(message):
    os.system("echo %s" % message)
""",
        5,
        "命令注入",
        "CWE-78",
        "% 格式化不是转义，消息里的分号仍会执行。",
        "command",
    ),
    _vuln(
        "join 生成 ping 命令",
        "困难",
        """\
import os


def ping(host):
    os.system("".join(["ping -c 1 ", host]))
""",
        5,
        "命令注入",
        "CWE-78",
        "字符串 join 与拼接等价，host 直接进入 shell。",
        "command",
    ),
    _vuln(
        "Popen 打包目录",
        "进阶",
        """\
import subprocess


def backup(archive, folder):
    subprocess.Popen("tar czf " + archive + " " + folder, shell=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "Popen 配合 shell=True，打包路径可携带额外命令。",
        "command",
    ),
    _vuln(
        "sh -c 列目录",
        "困难",
        """\
import subprocess


def list_files(folder):
    subprocess.call(["sh", "-c", "ls " + folder])
""",
        5,
        "命令注入",
        "CWE-78",
        "列表参数里仍是 sh -c 加拼接脚本，注入面不变。",
        "command",
    ),
    _vuln(
        "外部命令字符串直接执行",
        "基础",
        """\
import subprocess


def run_user_command(cmd):
    subprocess.run(cmd, shell=True)
""",
        5,
        "命令注入",
        "CWE-78",
        "命令字符串完全来自调用方，shell=True 不做任何转义。",
        "command",
    ),
    _vuln(
        "df 挂载点查询",
        "进阶",
        """\
import os


def disk_usage(mount):
    return os.popen("df -h " + mount).read()
""",
        5,
        "命令注入",
        "CWE-78",
        "挂载点参数拼进 shell 命令，可注入分号或 $()。",
        "command",
    ),
    _vuln(
        "网卡信息查询",
        "进阶",
        """\
import subprocess


def iface_info(iface):
    return subprocess.getoutput("ip addr show " + iface)
""",
        5,
        "命令注入",
        "CWE-78",
        "getoutput 内部经过 shell，网卡名可被注入。",
        "command",
    ),
]

# ---------------------------------------------------------------------------
# 代码执行（15）
# ---------------------------------------------------------------------------

_EXEC = [
    _vuln(
        "f-string 求值",
        "进阶",
        """\
def evaluate(expr):
    return eval(f"{expr}")
""",
        2,
        "代码执行",
        "CWE-95",
        "f-string 不是字符串字面量，表达式仍由 eval 执行。",
        "exec",
    ),
    _vuln(
        "内置命名空间下标调用",
        "困难",
        """\
import builtins


def run_expression(expr):
    return __builtins__["eval"](expr)
""",
        5,
        "代码执行",
        "CWE-95",
        "通过 __builtins__ 下标取 eval，语义与直接调用相同。",
        "exec",
    ),
    _vuln(
        "编译后执行源码",
        "进阶",
        """\
def run_source(source):
    return exec(compile(source, "<src>", "exec"))
""",
        2,
        "代码执行",
        "CWE-95",
        "compile 只负责编译，exec 仍然执行不受信源码。",
        "exec",
    ),
    _vuln(
        "类中的表达式求值",
        "进阶",
        """\
class RuleEngine:
    def __init__(self, expression):
        self.expression = expression

    def apply(self):
        return eval(self.expression)
""",
        6,
        "代码执行",
        "CWE-95",
        "表达式保存在实例属性里，最终仍交给 eval。",
        "exec",
    ),
    _vuln(
        "JSON 请求体求值",
        "基础",
        """\
from flask import request


def apply_rule():
    expr = request.get_json()["expr"]
    return eval(expr, {})
""",
        6,
        "代码执行",
        "CWE-95",
        "请求体字段直接作为 eval 表达式，属于远程代码执行入口。",
        "exec",
    ),
    _vuln(
        "自定义命名空间执行",
        "进阶",
        """\
def run_script(text):
    exec(text, globals(), locals())
""",
        2,
        "代码执行",
        "CWE-95",
        "命名空间参数不改变 exec 执行外部代码的事实。",
        "exec",
    ),
    _vuln(
        "表达式 strip 后求值",
        "进阶",
        """\
def evaluate(expr):
    return eval(expr.strip())
""",
        2,
        "代码执行",
        "CWE-95",
        "strip 只去掉空白，不构成任何过滤。",
        "exec",
    ),
    _vuln(
        "多行脚本执行",
        "进阶",
        """\
def run_lines(lines):
    exec("\\n".join(lines))
""",
        2,
        "代码执行",
        "CWE-95",
        "join 生成的字符串仍是外部内容，被 exec 执行。",
        "exec",
    ),
    _vuln(
        "表单公式求值",
        "基础",
        """\
from flask import request


def compute():
    return eval(request.form["formula"])
""",
        5,
        "代码执行",
        "CWE-95",
        "表单字段直接进入 eval。",
        "exec",
    ),
    _vuln(
        "脚本文件加载执行",
        "进阶",
        """\
def run_file(script):
    exec(open(script).read(), {})
""",
        2,
        "代码执行",
        "CWE-95",
        "脚本路径可由调用方控制，文件内容被直接执行。",
        "exec",
    ),
    _vuln(
        "带模块的求值环境",
        "进阶",
        """\
import math


def evaluate(user_input):
    return eval(user_input, {"math": math})
""",
        5,
        "代码执行",
        "CWE-95",
        "提供 math 命名空间不等于限制执行能力。",
        "exec",
    ),
    _vuln(
        "base64 载荷执行",
        "困难",
        """\
import base64


def run_payload(blob):
    exec(base64.b64decode(blob))
""",
        5,
        "代码执行",
        "CWE-95",
        "base64 只是编码，解码后的内容仍被 exec。",
        "exec",
    ),
    _vuln(
        "空内置求值",
        "困难",
        """\
def evaluate(expr):
    return eval(expr, {"__builtins__": None})
""",
        2,
        "代码执行",
        "CWE-95",
        "清空 __builtins__ 不能阻止对象链逃逸，仍是不安全求值。",
        "exec",
    ),
    _vuln(
        "片段拼接后求值",
        "进阶",
        """\
def evaluate(parts):
    return eval(" ".join(parts))
""",
        2,
        "代码执行",
        "CWE-95",
        "表达式由外部片段拼接，内容完全可控。",
        "exec",
    ),
    _vuln(
        "builtins 模块调用",
        "困难",
        """\
import builtins


def run_script(code):
    builtins.exec(code)
""",
        5,
        "代码执行",
        "CWE-95",
        "builtins.exec 与内置 exec 等价，只是换了访问路径。",
        "exec",
    ),
]

# ---------------------------------------------------------------------------
# 硬编码凭证（15）
# ---------------------------------------------------------------------------

_SECRET = [
    _vuln(
        "嵌套配置里的口令",
        "困难",
        """\
CONFIG = {
    "database": {
        "host": "db.internal",
        "password": "demo-value-1001",
    },
}
""",
        4,
        "硬编码凭证",
        "CWE-798",
        "口令藏在嵌套字典里，同样是明文硬编码。",
        "secret",
    ),
    _vuln(
        "构造器关键字凭证",
        "进阶",
        """\
class Settings:
    pass


settings = Settings(password="demo-value-1002")
""",
        5,
        "硬编码凭证",
        "CWE-798",
        "凭证只出现在调用参数里，不做赋值也能泄露。",
        "secret",
    ),
    _vuln(
        "类属性保存 Token",
        "困难",
        """\
class Connector:
    token = "demo-value-1003"

    def __init__(self):
        self.host = "db.internal"
""",
        2,
        "硬编码凭证",
        "CWE-798",
        "类级别的 token 属性同样是源码中的固定凭证。",
        "secret",
    ),
    _vuln(
        "环境变量下标写入",
        "困难",
        """\
import os


os.environ["DB_PASSWORD"] = "demo-value-1004"
""",
        4,
        "硬编码凭证",
        "CWE-798",
        "写进环境变量不会改变源码里已有明文口令的事实。",
        "secret",
    ),
    _vuln(
        "应用配置密钥",
        "进阶",
        """\
from flask import Flask


app = Flask(__name__)
app.config["SECRET_KEY"] = "demo-value-1005"
""",
        5,
        "硬编码凭证",
        "CWE-798",
        "Web 框架的签名密钥硬编码，泄露后可伪造会话。",
        "secret",
    ),
    _vuln(
        "关键字默认口令",
        "困难",
        """\
def connect(host, *, password="demo-value-1006"):
    return host, password
""",
        1,
        "硬编码凭证",
        "CWE-798",
        "keyword-only 默认参数同样会把口令写死在源码里。",
        "secret",
    ),
    _vuln(
        "单行嵌套配置",
        "困难",
        """\
SETTINGS = {"db": {"password": "demo-value-1007"}}
""",
        1,
        "硬编码凭证",
        "CWE-798",
        "单行嵌套字典里的口令同样是硬编码。",
        "secret",
    ),
    _vuln(
        "默认 Token 常量",
        "进阶",
        """\
DEFAULT_TOKEN = "demo-value-1008"
""",
        1,
        "硬编码凭证",
        "CWE-798",
        "带 TOKEN 的常量名直接暴露固定凭证。",
        "secret",
    ),
    _vuln(
        "私钥写进源码",
        "困难",
        """\
PRIVATE_KEY = "demo-private-key-fixture"
""",
        1,
        "硬编码凭证",
        "CWE-798",
        "私钥内容直接写入源码，必须通过密钥管理服务注入。",
        "secret",
    ),
    _vuln(
        "客户端构造参数",
        "进阶",
        """\
class HttpClient:
    def __init__(self, api_key=None):
        self.api_key = api_key


client = HttpClient(api_key="demo-value-1009")
""",
        6,
        "硬编码凭证",
        "CWE-798",
        "API Key 作为构造参数写死，换环境时必须改代码。",
        "secret",
    ),
    _vuln(
        "实例属性事后赋值",
        "困难",
        """\
class Client:
    def __init__(self):
        self.token = None


client = Client()
client.token = "demo-value-1010"
""",
        7,
        "硬编码凭证",
        "CWE-798",
        "先置空再赋固定值，凭证仍在源码里。",
        "secret",
    ),
    _vuln(
        "setdefault 兜底口令",
        "困难",
        """\
import os


os.environ.setdefault("DB_PASSWORD", "demo-value-1011")
""",
        4,
        "硬编码凭证",
        "CWE-798",
        "环境变量缺失时会使用源码中的兜底口令。",
        "secret",
    ),
    _vuln(
        "云凭证字典",
        "进阶",
        """\
CREDENTIALS = {
    "access_key": "demo-value-1012",
    "region": "cn-south-1",
}
""",
        2,
        "硬编码凭证",
        "CWE-798",
        "访问密钥写在配置字典里，随仓库一起分发。",
        "secret",
    ),
    _vuln(
        "配置下标写入",
        "困难",
        """\
CONFIG = {}


CONFIG["secret"] = "demo-value-1013"
""",
        4,
        "硬编码凭证",
        "CWE-798",
        "通过下标给配置写入固定密钥，不改变硬编码性质。",
        "secret",
    ),
    _vuln(
        "环境读取的兜底值",
        "困难",
        """\
import os


API_KEY = os.environ.get("API_KEY", "demo-value-1014")
""",
        4,
        "硬编码凭证",
        "CWE-798",
        "第二个参数是硬编码兜底值，环境缺失时直接使用源码密钥。",
        "secret",
    ),
]

# ---------------------------------------------------------------------------
# 不安全反序列化（15）
# ---------------------------------------------------------------------------

_DESER = [
    _vuln(
        "请求体反序列化",
        "基础",
        """\
import pickle


def restore(request):
    return pickle.loads(request.get_data())
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "HTTP 请求体直接交给 pickle，等价于远程代码执行入口。",
        "deser",
    ),
    _vuln(
        "显式 Loader 加载",
        "进阶",
        """\
import yaml


def load_config(stream):
    return yaml.load(stream, Loader=yaml.Loader)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "yaml.Loader 允许构造 Python 对象，不能用于不可信输入。",
        "deser",
    ),
    _vuln(
        "位置参数 Loader",
        "困难",
        """\
import yaml


def load_config(stream):
    return yaml.load(stream, yaml.Loader)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "位置参数写 Loader 与关键字写法等价，仍然不安全。",
        "deser",
    ),
    _vuln(
        "base64 解码后反序列化",
        "进阶",
        """\
import codecs
import pickle


def restore(payload):
    return pickle.loads(codecs.decode(payload, "base64"))
""",
        6,
        "不安全反序列化",
        "CWE-502",
        "编码转换不提供任何保护，pickle 仍会执行恶意对象。",
        "deser",
    ),
    _vuln(
        "Unpickler 加载请求体",
        "困难",
        """\
import pickle


def restore(body):
    return pickle.Unpickler(body).load()
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "Unpickler.load 与 pickle.load 等价，只是接口不同。",
        "deser",
    ),
    _vuln(
        "多文档 YAML 加载",
        "进阶",
        """\
import yaml


def load_all(stream):
    return list(yaml.load_all(stream))
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "load_all 使用默认构造器，每个文档都可能构造对象。",
        "deser",
    ),
    _vuln(
        "dill 加载状态",
        "困难",
        """\
import dill


def load_state(fh):
    return dill.load(fh)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "dill 基于 pickle，加载不可信文件同样可执行代码。",
        "deser",
    ),
    _vuln(
        "任务模型加载",
        "进阶",
        """\
import joblib


def load_model(upload):
    return joblib.load(upload)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "joblib 底层是 pickle，上传的模型文件可携带恶意对象。",
        "deser",
    ),
    _vuln(
        "模型权重加载",
        "困难",
        """\
import torch


def load_weights(model_path):
    return torch.load(model_path)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "未限制 weights_only，torch.load 仍走 pickle 反序列化。",
        "deser",
    ),
    _vuln(
        "本地缓存读取",
        "进阶",
        """\
import shelve


def load_cache(path):
    return shelve.open(path)["state"]
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "shelve 的值由 pickle 反序列化，缓存文件不可信时同样危险。",
        "deser",
    ),
    _vuln(
        "marshal 字节码加载",
        "困难",
        """\
import marshal


def load_code(raw):
    return marshal.loads(raw)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "marshal 不是安全格式，不可信数据可能导致崩溃或对象构造。",
        "deser",
    ),
    _vuln(
        "压缩包反序列化",
        "进阶",
        """\
import pickle
import zlib


def restore(blob):
    return pickle.loads(zlib.decompress(blob))
""",
        6,
        "不安全反序列化",
        "CWE-502",
        "解压只改变数据形态，pickle 仍会执行恶意载荷。",
        "deser",
    ),
    _vuln(
        "unsafe_load 显式调用",
        "进阶",
        """\
import yaml


def load_state(text):
    return yaml.unsafe_load(text)
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "接口名已经说明不安全，只能用于完全可信的数据。",
        "deser",
    ),
    _vuln(
        "文件对象反序列化",
        "进阶",
        """\
import pickle


def restore(path):
    with open(path, "rb") as fh:
        return pickle.load(fh)
""",
        6,
        "不安全反序列化",
        "CWE-502",
        "文件路径若来自外部，pickle 内容即可执行代码。",
        "deser",
    ),
    _vuln(
        "十六进制载荷反序列化",
        "困难",
        """\
import pickle


def restore(payload):
    return pickle.loads(bytes.fromhex(payload))
""",
        5,
        "不安全反序列化",
        "CWE-502",
        "hex 解码只是表示转换，不改变 pickle 的危险性。",
        "deser",
    ),
]

# ---------------------------------------------------------------------------
# 安全对照（25）：看着危险、实际安全
# ---------------------------------------------------------------------------

_SAFE = [
    _safe(
        "常量查询变量（安全）",
        "进阶",
        """\
import sqlite3


def count_users(conn):
    cursor = conn.cursor()
    query = "SELECT COUNT(*) FROM users"
    cursor.execute(query)
    return cursor.fetchone()
""",
        "query 是常量，没有外部输入参与 SQL 构造。",
    ),
    _safe(
        "常量 shell 命令（安全）",
        "进阶",
        """\
import subprocess


def list_root():
    subprocess.run("ls -la", shell=True)
""",
        "命令是字符串字面量，shell=True 也不会引入外部输入。",
    ),
    _safe(
        "常量拼接命令（安全）",
        "困难",
        """\
import subprocess


def show_time():
    cmd = "date" + " +%s"
    subprocess.run(cmd, shell=True)
""",
        "拼接的两段都是常量，结果不包含任何外部输入。",
    ),
    _safe(
        "常量表达式求值（安全）",
        "进阶",
        """\
def calculate():
    expr = "1 + 1"
    return eval(expr)
""",
        "expr 是源码中的常量字符串，不构成代码注入。",
    ),
    _safe(
        "CSafeLoader 加载（安全）",
        "进阶",
        """\
import yaml


def load_config(stream):
    return yaml.load(stream, Loader=yaml.CSafeLoader)
""",
        "CSafeLoader 与 SafeLoader 等价，禁止构造任意对象。",
    ),
    _safe(
        "整数转换后拼接（安全）",
        "困难",
        """\
import sqlite3


def find_order(conn, order_id):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = " + str(int(order_id)))
    return cursor.fetchone()
""",
        "int() 强制转换后只可能得到数字，无法注入 SQL 片段。",
    ),
    _safe(
        "常量表名拼接（安全）",
        "困难",
        """\
import sqlite3


def count_rows(conn):
    table = "users"
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM " + table)
    return cursor.fetchone()
""",
        "table 是函数内的常量，不由调用方控制。",
    ),
    _safe(
        "白名单校验列名（安全）",
        "困难",
        """\
import sqlite3


def sort_users(conn, column):
    if column not in {"name", "created_at"}:
        raise ValueError("bad column")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users ORDER BY {column}")
    return cursor.fetchall()
""",
        "列名先经过固定集合校验，不在白名单内直接拒绝。",
    ),
    _safe(
        "常量脚本 sh -c（安全）",
        "进阶",
        """\
import subprocess


def uptime():
    script = "uptime"
    return subprocess.run(["sh", "-c", script], check=True)
""",
        "script 是常量，sh -c 执行的内容不可被调用方改变。",
    ),
    _safe(
        "空字符串兜底（安全）",
        "进阶",
        """\
import os


DB_PASSWORD = os.getenv("DB_PASSWORD", "")
""",
        "兜底值是空字符串，不存在硬编码口令。",
    ),
    _safe(
        "环境变量或空（安全）",
        "基础",
        """\
import os


API_TOKEN = os.environ.get("API_TOKEN") or ""
""",
        "只读取环境变量，缺失时为空，没有固定密钥。",
    ),
    _safe(
        "keyword-only 空默认（安全）",
        "进阶",
        """\
def connect(host, *, password=None):
    return host, password or ""
""",
        "默认值是 None，口令必须由调用方在运行时提供。",
    ),
    _safe(
        "常量求值带命名空间（安全）",
        "基础",
        """\
def calculate():
    return eval("2 ** 10", {})
""",
        "eval 的参数是常量表达式，命名空间参数不影响结论。",
    ),
    _safe(
        "常量查询配合参数化（安全）",
        "进阶",
        """\
import sqlite3


def find_user(conn, name):
    cursor = conn.cursor()
    query = "SELECT id FROM users WHERE name = ?"
    cursor.execute(query, (name,))
    return cursor.fetchone()
""",
        "SQL 文本是常量，输入通过参数元组传递。",
    ),
    _safe(
        "常量命令用 shlex 拆分（安全）",
        "进阶",
        """\
import shlex
import subprocess


def list_root():
    subprocess.run(shlex.split("ls -la /"), check=True)
""",
        "命令是常量，shell=False（默认）下参数不会被解释。",
    ),
    _safe(
        "元组参数执行（安全）",
        "基础",
        """\
import subprocess


def ping(host):
    subprocess.run(("ping", "-c", "1", host), check=True)
""",
        "参数以序列传入且 shell=False，host 不会被拼进命令字符串。",
    ),
    _safe(
        "SafeLoader 显式加载（安全）",
        "进阶",
        """\
import yaml


def load_config(text):
    return yaml.load(text, Loader=yaml.SafeLoader)
""",
        "显式指定 SafeLoader，只构造基础类型，禁止任意对象。",
    ),
    _safe(
        "随机请求 ID（安全）",
        "基础",
        """\
import uuid


def new_request_id():
    return str(uuid.uuid4())
""",
        "标识符运行时随机生成，源码中没有固定凭证。",
    ),
    _safe(
        "环境变量无兜底（安全）",
        "基础",
        """\
import os


token = os.getenv("API_TOKEN")
""",
        "只读取环境变量，没有把默认密钥写进源码。",
    ),
    _safe(
        "字典口令来自参数（安全）",
        "进阶",
        """\
def connection_config(password):
    return {"host": "db.internal", "password": password}
""",
        "字典里的值是函数参数，不是硬编码字面量。",
    ),
    _safe(
        "常量 SQL 批量写入（安全）",
        "进阶",
        """\
import sqlite3


def save_rows(conn, rows):
    cursor = conn.cursor()
    cursor.executemany('INSERT INTO records VALUES (?, ?)', rows)
    conn.commit()
""",
        "SQL 是常量，值通过占位符传入。",
    ),
    _safe(
        "占位符动态生成（安全）",
        "困难",
        """\
import sqlite3


def find_users(conn, ids):
    placeholders = ",".join("?" for _ in ids)
    query = f"SELECT * FROM users WHERE id IN ({placeholders})"
    cursor = conn.cursor()
    cursor.execute(query, ids)
    return cursor.fetchall()
""",
        "f-string 里只有问号占位符，id 值全部通过参数传入。",
    ),
    _safe(
        "固定子命令（安全）",
        "基础",
        """\
import subprocess


def git_status(repo):
    return subprocess.run(
        ["git", "-C", repo, "status"], check=True, capture_output=True
    )
""",
        "参数以列表传入，repo 只是一个参数，不会变成 shell 命令。",
    ),
    _safe(
        "格式化参数是常量（安全）",
        "困难",
        """\
import sqlite3


def recent_orders(conn):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE status = '{}'".format("open"))
    return cursor.fetchall()
""",
        "format 的参数是常量字符串，SQL 文本不可被外部改变。",
    ),
    _safe(
        "环境变量必需项（安全）",
        "基础",
        """\
import os


SECRET_KEY = os.environ["SECRET_KEY"]
""",
        "密钥来自环境变量，缺失时启动失败而不是使用默认值。",
    ),
]


def advanced_specs() -> list[dict[str, Any]]:
    """返回 case-101 ~ case-200 的题目定义（顺序固定）。"""
    specs = _SQL + _COMMAND + _EXEC + _SECRET + _DESER + _SAFE
    groups = {
        "SQL": len(_SQL),
        "命令注入": len(_COMMAND),
        "代码执行": len(_EXEC),
        "硬编码凭证": len(_SECRET),
        "不安全反序列化": len(_DESER),
        "安全对照": len(_SAFE),
    }
    for name, count in groups.items():
        expected = 25 if name == "安全对照" else 15
        if count != expected:
            raise ValueError(f"泛化层 {name} 应为 {expected} 道，实际 {count} 道")
    if len(specs) != 100:
        raise ValueError(f"泛化层应为 100 道，实际 {len(specs)} 道")
    return specs
