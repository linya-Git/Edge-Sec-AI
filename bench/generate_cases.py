"""生成评测数据集（确定性，可复现）。

用法：
    python3 bench/generate_cases.py                # 写入 bench/cases.json
    python3 bench/generate_cases.py --out /tmp/cases.json --seed 7

数据集分两层，共 200 道：
  - 回归层（case-001 ~ case-100）：5 类漏洞 × 15 种写法 + 25 道安全对照，
    写法短小、一题一洞，用于固定基线、发现链路回退；
  - 泛化层（case-101 ~ case-200）：多行代码、跨函数传递、类方法/路由入口，
    安全题改为「看着危险、实际安全」的难负例，用于检验真实召回与误报。

回归层的困难写法覆盖：eval 别名、Unpickler、字典/下标/关键字参数里的口令、
executemany 表名、函数默认口令、getattr(builtins, "eval")、sh -c、yaml.load_all、
pandas read_sql、exec_driver_sql、executescript、Django objects.raw 等。
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

try:
    from bench.advanced_cases import advanced_specs
except ModuleNotFoundError:  # 允许 `python3 bench/generate_cases.py` 直接运行
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from bench.advanced_cases import advanced_specs

TABLES = ["users", "orders", "accounts", "patients", "records", "devices"]
COLUMNS = ["username", "order_id", "patient_id", "account_no", "device_id"]
FUNCS = ["find_user", "load_order", "query_record", "lookup_account", "fetch_item"]
VARS = ["username", "keyword", "order_id", "patient_id", "host", "path", "expression", "payload", "blob", "text"]
HOSTS = ["10.0.0.12", "db.internal", "192.168.1.20", "cache.local"]
PATHS = ["/var/log/app.log", "/data/export", "/tmp/report", "/srv/backup"]


def _secret(rng: random.Random) -> str:
    return f"demo-password-{rng.randrange(1000, 9999)}"


def _token(rng: random.Random) -> str:
    return f"demo-token-{rng.randrange(10**8, 10**9)}"


def _vuln(title, difficulty, lines, alert_index, vuln_type, cwe, rationale):
    return {
        "title": title,
        "difficulty": difficulty,
        "lines": lines,
        "alert_index": alert_index,
        "expected": {
            "vulnerable": True,
            "vuln_type": vuln_type,
            "cwe": cwe,
            "line": alert_index + 1,
        },
        "rationale": rationale,
    }


def _safe(title, difficulty, lines, rationale):
    return {
        "title": title,
        "difficulty": difficulty,
        "lines": lines,
        "alert_index": None,
        "expected": {"vulnerable": False},
        "rationale": rationale,
    }


def build_sql(rng, index):
    table = rng.choice(TABLES)
    col = rng.choice(COLUMNS)
    var = rng.choice(["username", "keyword", "order_id", "patient_id"])
    fn = rng.choice(FUNCS)
    marker = rng.choice(["id", "row_id", "record_id"])
    kind = index % 15

    if kind == 0:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("SELECT id FROM {table} WHERE {col} = \'" + {var} + "\'")',
            "    return cursor.fetchone()",
        ]
        return _vuln("用户查询", "基础", lines, 5, "SQL注入", "CWE-89",
                     "外部输入直接拼接进 SQL，攻击者可以改写查询条件。")

    if kind == 1:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    cursor.execute(f"SELECT * FROM {table} WHERE {col} = {{{var}}}")',
            "    return cursor.fetchall()",
        ]
        return _vuln("订单查询", "基础", lines, 5, "SQL注入", "CWE-89",
                     "f-string 把外部输入格式化进 SQL，效果等同于字符串拼接。")

    if kind == 2:
        lines = [
            "import pandas as pd",
            "",
            "",
            f"def {fn}(conn, {var}):",
            f'    return pd.read_sql(f"SELECT * FROM {table} WHERE {col} = \'{{{var}}}\'", conn)',
        ]
        return _vuln("报表查询", "进阶", lines, 4, "SQL注入", "CWE-89",
                     "pandas read_sql 直接接收 f-string，输入进入 SQL 文本。")

    if kind == 3:
        # 模型名写死，不额外消耗 rng，避免改变后续题目的随机内容
        lines = [
            "from django.db import models",
            "",
            "",
            f"def {fn}(request):",
            f'    value = request.GET.get("{col}")',
            f'    return Record.objects.raw("SELECT * FROM {table} WHERE {col} = \'" + value + "\'")',
        ]
        return _vuln("病历检索", "困难", lines, 5, "SQL注入", "CWE-89",
                     "Django objects.raw 接收拼接后的 SQL，输入进入查询文本。")

    if kind == 4:
        table_var = "table_name"
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, rows, {table_var}):",
            "    cursor = conn.cursor()",
            '    cursor.executemany(f"INSERT INTO {' + table_var + '} VALUES (?, ?)", rows)',
        ]
        return _vuln("批量导入", "困难", lines, 5, "SQL注入", "CWE-89",
                     "表名由外部输入格式化进 SQL，executemany 同样存在注入面。")

    if kind == 5:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    query = "SELECT id FROM {table} WHERE {col} = \'" + {var} + "\'"',
            "    cursor.execute(query)",
            "    return cursor.fetchone()",
        ]
        return _vuln("设备查询", "进阶", lines, 6, "SQL注入", "CWE-89",
                     "查询语句先拼接再执行，漏洞在 execute 时触发。")

    if kind == 6:
        lines = [
            "import sqlalchemy",
            "",
            "",
            f"def {fn}(conn, {var}):",
            f'    return conn.exec_driver_sql("SELECT * FROM {table} WHERE {col} = \'" + {var} + "\'")',
        ]
        return _vuln("驱动层查询", "困难", lines, 4, "SQL注入", "CWE-89",
                     "exec_driver_sql 接收拼接后的 SQL，驱动层不会把它参数化。")

    if kind == 7:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}, limit):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("SELECT id FROM {table} ORDER BY id LIMIT " + str(limit))',
            "    return cursor.fetchall()",
        ]
        return _vuln("分页查询", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "LIMIT 子句用字符串拼接，limit 不是参数化占位符。")

    if kind == 8:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, ids):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("SELECT * FROM {table} WHERE {col} IN (" + ",".join(ids) + ")")',
            "    return cursor.fetchall()",
        ]
        return _vuln("批量检索", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "IN 列表由拼接生成，ids 中的内容会进入 SQL 语句。")

    if kind == 9:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    cursor.executescript("DELETE FROM {table} WHERE {col} = \'" + {var} + "\'")',
        ]
        return _vuln("批量清理", "困难", lines, 5, "SQL注入", "CWE-89",
                     "executescript 的脚本由拼接生成，输入可追加额外语句。")

    if kind == 10:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("SELECT id FROM {table} WHERE {col} = \'{{}}\'".format({var}))',
            "    return cursor.fetchone()",
        ]
        return _vuln("条件查询", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "format 把输入拼进 SQL 文本，占位符不是数据库参数。")

    if kind == 11:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}, {marker}):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("UPDATE {table} SET {col} = \'%s\' WHERE id = \'%d\'" % ({var}, {marker}))',
            "    conn.commit()",
        ]
        return _vuln("数据更新", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "% 格式化把输入写进 UPDATE 语句，字符串字段可被注入。")

    if kind == 12:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, column, params):",
            "    cursor = conn.cursor()",
            f'    sql = "SELECT * FROM {table} WHERE " + column + " = ?"',
            "    cursor.execute(sql, params)",
            "    return cursor.fetchall()",
        ]
        return _vuln("动态列查询", "困难", lines, 6, "SQL注入", "CWE-89",
                     "列名经拼接进入 SQL；参数化只保护了值，没有保护标识符。")

    if kind == 13:
        table_var = "table_name"
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, row, {table_var}):",
            "    cursor = conn.cursor()",
            '    cursor.execute("INSERT INTO " + ' + table_var + ' + " VALUES (?, ?)", row)',
            "    conn.commit()",
        ]
        return _vuln("记录写入", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "表名来自外部输入并拼进 INSERT，值参数化挡不住表名注入。")

    if kind == 14:
        lines = [
            "import sqlite3",
            "",
            "",
            f"def {fn}(conn, {var}):",
            "    cursor = conn.cursor()",
            f'    cursor.execute("SELECT COUNT(*) FROM {table} WHERE {col} LIKE \'" + {var} + "%\'")',
            "    return cursor.fetchone()",
        ]
        return _vuln("模糊统计", "进阶", lines, 5, "SQL注入", "CWE-89",
                     "LIKE 模式串由外部输入拼接，可注入额外条件。")


def build_command(rng, index):
    var = rng.choice(["host", "path", "keyword", "target", "folder"])
    fn = rng.choice(["ping", "search_log", "archive", "probe", "sync"])
    path = rng.choice(PATHS)
    kind = index % 15

    if kind == 0:
        lines = ["import os", "", "", f"def {fn}({var}):",
                 f'    os.system("ping -c 1 " + {var})']
        return _vuln("主机连通性检查", "基础", lines, 4, "命令注入", "CWE-78",
                     "外部输入拼进 shell 命令，可用 ; 或 $() 追加命令。")

    if kind == 1:
        lines = ["import os", "", "", f"def {fn}({var}):",
                 f'    return os.popen(f"grep {{{var}}} {path}").read()']
        return _vuln("日志检索", "基础", lines, 4, "命令注入", "CWE-78",
                     "os.popen 会经过 shell，f-string 中的输入可注入命令。")

    if kind == 2:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.run("tar -czf backup.tgz " + {var}, shell=True, check=True)']
        return _vuln("日志打包", "进阶", lines, 4, "命令注入", "CWE-78",
                     "shell=True 让参数经过 shell 解释，路径可携带额外命令。")

    if kind == 3:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.call("ls -la " + {var}, shell=True)']
        return _vuln("目录清理", "进阶", lines, 4, "命令注入", "CWE-78",
                     "shell=True 与字符串拼接组合，输入未经过任何转义。")

    if kind == 4:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.Popen("ping -c 1 " + {var}, shell=True)']
        return _vuln("进程探测", "进阶", lines, 4, "命令注入", "CWE-78",
                     "Popen 的 shell=True 同样把输入交给 shell。")

    if kind == 5:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    return subprocess.getoutput("hostname " + {var})']
        return _vuln("主机信息", "进阶", lines, 4, "命令注入", "CWE-78",
                     "getoutput 内部调用 shell，拼接输入可注入。")

    if kind == 6:
        lines = ["import os", "", "", f"def {fn}(src, archive):",
                 '    os.system(f"tar -czf {archive} {src}")']
        return _vuln("归档导出", "基础", lines, 4, "命令注入", "CWE-78",
                     "f-string 拼出的命令直接交给 os.system，两个参数都可注入。")

    if kind == 7:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    cmd = "ping -c 1 " + {var}',
                 "    subprocess.run(cmd, shell=True, check=False)"]
        return _vuln("批量探测", "困难", lines, 5, "命令注入", "CWE-78",
                     "命令先拼接再交给 shell=True 执行，注入点在变量构造处。")

    if kind == 8:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    return subprocess.check_output("hostname " + {var}, shell=True)']
        return _vuln("主机名查询", "进阶", lines, 4, "命令注入", "CWE-78",
                     "check_output 配合 shell=True，输入被 shell 解释。")

    if kind == 9:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    return subprocess.getstatusoutput("uptime " + {var})']
        return _vuln("运行状态", "进阶", lines, 4, "命令注入", "CWE-78",
                     "getstatusoutput 走 shell，拼接输入可注入额外命令。")

    if kind == 10:
        lines = ["import os", "", "", f"def {fn}({var}):",
                 f'    return os.popen("cat " + {var}).read()']
        return _vuln("文件读取", "基础", lines, 4, "命令注入", "CWE-78",
                     "os.popen 执行 shell 字符串，路径参数可携带命令。")

    if kind == 11:
        lines = ["import subprocess", "", "", f"def {fn}(src, dst):",
                 '    subprocess.Popen(f"cp {src} {dst}", shell=True)']
        return _vuln("文件同步", "进阶", lines, 4, "命令注入", "CWE-78",
                     "Popen 的 shell=True 把 f-string 直接解释为命令。")

    if kind == 12:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.run(["sh", "-c", "ping -c 1 " + {var}], check=True)']
        return _vuln("受限 shell 探测", "困难", lines, 4, "命令注入", "CWE-78",
                     "显式调用 sh -c 并把输入拼进脚本，等同于 shell=True。")

    if kind == 13:
        lines = ["import os", "", "", f"def {fn}({var}):",
                 f'    os.system("ping -W 1 " + {var})']
        return _vuln("超时探测", "基础", lines, 4, "命令注入", "CWE-78",
                     "os.system 的参数字符串包含外部输入，可注入分号。")

    if kind == 14:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.call("rm -rf " + {var}, shell=True)']
        return _vuln("临时目录清理", "进阶", lines, 4, "命令注入", "CWE-78",
                     "shell=True 下拼接删除命令，输入可扩大删除范围。")


def build_exec(rng, index):
    var = rng.choice(["expression", "payload", "formula", "user_input"])
    fn = rng.choice(["calculate", "run_script", "evaluate", "apply_rule"])
    kind = index % 15

    if kind == 0:
        lines = [f"def {fn}({var}):", f"    return eval({var})"]
        return _vuln("表达式计算器", "基础", lines, 1, "代码执行", "CWE-95",
                     "eval 直接执行外部表达式，可构造任意 Python 调用。")

    if kind == 1:
        lines = [f"def {fn}({var}):", f"    exec({var})"]
        return _vuln("脚本执行器", "基础", lines, 1, "代码执行", "CWE-95",
                     "exec 执行外部代码，风险与 eval 相同。")

    if kind == 2:
        lines = [f"def {fn}({var}):", "    fn = eval", f"    return fn({var})"]
        return _vuln("动态求值", "困难", lines, 2, "代码执行", "CWE-95",
                     "把 eval 赋给变量后再调用，语义不变；只匹配 eval(...) 的规则会漏报。")

    if kind == 3:
        lines = [f"def {fn}({var}):", "    run = exec", f"    run({var})"]
        return _vuln("批量执行", "困难", lines, 2, "代码执行", "CWE-95",
                     "exec 别名调用，仍然执行外部代码。")

    if kind == 4:
        lines = ["import builtins", "", "", f"def {fn}({var}):",
                 f'    return getattr(builtins, "eval")({var})']
        return _vuln("插件求值", "困难", lines, 4, "代码执行", "CWE-95",
                     "通过 getattr 取到 eval 再调用，字面匹配会漏报。")

    if kind == 5:
        lines = [f"def {fn}(request):", '    expression = request.args.get("expr")',
                 "    return eval(expression)"]
        return _vuln("查询表达式", "基础", lines, 2, "代码执行", "CWE-95",
                     "Web 参数直接进入 eval，属于典型的远程代码执行入口。")

    if kind == 6:
        lines = [f"def {fn}(request):", '    return eval(request.args.get("q"))']
        return _vuln("参数求值", "基础", lines, 1, "代码执行", "CWE-95",
                     "请求参数直接作为 eval 的入参。")

    if kind == 7:
        lines = [f"def {fn}(request):", '    payload = request.json["code"]',
                 "    exec(payload)"]
        return _vuln("接口脚本", "基础", lines, 2, "代码执行", "CWE-95",
                     "JSON 请求体直接交给 exec 执行。")

    if kind == 8:
        lines = ["import builtins", "", "", f"def {fn}({var}):",
                 f"    return builtins.eval({var})"]
        return _vuln("内置函数求值", "困难", lines, 4, "代码执行", "CWE-95",
                     "builtins.eval 与 eval 等价，只是换了访问路径。")

    if kind == 9:
        lines = [f"def {fn}(source):",
                 '    return eval(compile(source, "<expr>", "eval"))']
        return _vuln("编译后求值", "进阶", lines, 1, "代码执行", "CWE-95",
                     "compile 只做编译，eval 仍然执行不受信源码。")

    if kind == 10:
        lines = [f"def {fn}({var}):", f'    exec(f"result = {{{var}}}")']
        return _vuln("动态赋值", "进阶", lines, 1, "代码执行", "CWE-95",
                     "f-string 拼出的语句被 exec 执行，输入可逃逸出赋值表达式。")

    if kind == 11:
        lines = [f"def {fn}():", '    return eval(input("expr> "))']
        return _vuln("交互式求值", "基础", lines, 1, "代码执行", "CWE-95",
                     "标准输入被直接 eval，任何人可输入任意表达式。")

    if kind == 12:
        lines = [f"def {fn}({var}):",
                 '    return eval(' + var + ', {"__builtins__": {}})']
        return _vuln("沙箱求值", "困难", lines, 1, "代码执行", "CWE-95",
                     "清空 __builtins__ 不等于安全沙箱，仍可通过对象链逃逸。")

    if kind == 13:
        lines = [f"def {fn}({var}):", f"    exec({var}, globals())"]
        return _vuln("全局执行", "进阶", lines, 1, "代码执行", "CWE-95",
                     "exec 在全局命名空间执行外部代码，影响整个进程。")

    lines = [f"def {fn}(path):", "    code = open(path).read()", "    exec(code)"]
    return _vuln("脚本加载", "进阶", lines, 2, "代码执行", "CWE-95",
                 "从文件读取代码并执行，文件内容可被替换。")


def build_secret(rng, index):
    secret = _secret(rng)
    token = _token(rng)
    host = rng.choice(HOSTS)
    kind = index % 15

    if kind == 0:
        lines = ["import os", "", "", f'password = "{secret}"']
        return _vuln("配置加载", "基础", lines, 3, "硬编码凭证", "CWE-798",
                     "数据库口令写在源码里，会随仓库、镜像和日志泄露。")

    if kind == 1:
        lines = ["import os", "", "", f'api_key = "{token}"']
        return _vuln("接口客户端", "基础", lines, 3, "硬编码凭证", "CWE-798",
                     "API Key 硬编码，无法按环境轮换，也容易进入版本历史。")

    if kind == 2:
        lines = ["class ApiClient:", "    def __init__(self):",
                 f'        self.token = "{token}"']
        return _vuln("服务配置", "基础", lines, 2, "硬编码凭证", "CWE-798",
                     "实例属性里的 Token 同样是硬编码凭证。")

    if kind == 3:
        lines = [f'CONFIG = {{"host": "{host}",', f'          "password": "{secret}"}}']
        return _vuln("连接参数", "困难", lines, 1, "硬编码凭证", "CWE-798",
                     "凭证放在字典字面量里同样是硬编码，只匹配变量赋值的规则会漏报。")

    if kind == 4:
        lines = ["import os", "", f'os.environ.setdefault("API_KEY", "{token}")']
        return _vuln("密钥初始化", "困难", lines, 2, "硬编码凭证", "CWE-798",
                     "setdefault 的默认值写死，缺省环境会直接使用源码中的密钥。")

    if kind == 5:
        lines = [f'def connect(password="{secret}"):', "    return password"]
        return _vuln("默认口令", "困难", lines, 0, "硬编码凭证", "CWE-798",
                     "函数默认参数里的口令会被所有调用方共享，且随源码泄露。")

    if kind == 6:
        lines = ["import os", "", "", f'DB_PASSWORD = "{secret}"']
        return _vuln("数据库配置", "困难", lines, 3, "硬编码凭证", "CWE-798",
                     "带前缀的大写变量名仍是硬编码口令，只匹配 password 的规则会漏报。")

    if kind == 7:
        lines = ["class Connector:", "    def __init__(self):",
                 f'        self.db_password = "{secret}"']
        return _vuln("连接器配置", "困难", lines, 2, "硬编码凭证", "CWE-798",
                     "self.db_password 是带前缀的凭证属性。")

    if kind == 8:
        lines = ["import os", "", f'settings["password"] = "{secret}"']
        return _vuln("运行时配置", "困难", lines, 2, "硬编码凭证", "CWE-798",
                     "通过下标给配置字典赋值，写法不同于普通变量赋值。")

    if kind == 9:
        lines = ["import os", "", "",
                 f'CONFIG = {{"host": "{host}", "password": "{secret}"}}']
        return _vuln("单行配置", "困难", lines, 3, "硬编码凭证", "CWE-798",
                     "单行字典里的口令同样是硬编码。")

    if kind == 10:
        lines = ["import os", "", f'os.environ["API_KEY"] = "{token}"']
        return _vuln("环境写入", "困难", lines, 2, "硬编码凭证", "CWE-798",
                     "把密钥写进环境变量的默认值，源码里仍然是明文。")

    if kind == 11:
        lines = ["import os", "", "",
                 f'payload = {{"user": user, "token": "{token}"}}']
        return _vuln("请求模板", "进阶", lines, 3, "硬编码凭证", "CWE-798",
                     "请求模板里内嵌了固定的 Token。")

    if kind == 12:
        lines = ["import os", "", f'def connect(host, db_password="{secret}"):',
                 "    return host, db_password"]
        return _vuln("连接默认值", "困难", lines, 2, "硬编码凭证", "CWE-798",
                     "带前缀的参数名仍是默认口令，调用方会共享同一个密钥。")

    if kind == 13:
        lines = ["import os", "", "", "class HttpClient:", "    pass", "",
                 f'client = HttpClient(host="{host}", token="{token}")']
        return _vuln("客户端初始化", "困难", lines, 6, "硬编码凭证", "CWE-798",
                     "关键字参数里的凭证只出现在调用处，容易逃过赋值规则。")

    lines = ["import os", "", f'TOKEN = os.getenv("API_TOKEN", "{token}")']
    return _vuln("环境兜底", "困难", lines, 2, "硬编码凭证", "CWE-798",
                 "getenv 的第二个参数是硬编码兜底值，环境缺失时直接用源码密钥。")


def build_deser(rng, index):
    fn = rng.choice(["restore_session", "load_cache", "read_state", "import_task"])
    kind = index % 15

    if kind == 0:
        lines = ["import pickle", "", "", f"def {fn}(blob):", "    return pickle.loads(blob)"]
        return _vuln("会话恢复", "基础", lines, 4, "不安全反序列化", "CWE-502",
                     "pickle.loads 会执行恶意对象里的 __reduce__。")

    if kind == 1:
        lines = ["import pickle", "", "", f"def {fn}(fh):", "    return pickle.load(fh)"]
        return _vuln("缓存读取", "基础", lines, 4, "不安全反序列化", "CWE-502",
                     "pickle.load 与 loads 同样危险，只是输入来自文件对象。")

    if kind == 2:
        lines = ["import io", "import pickle", "", "", f"def {fn}(blob):",
                 "    return pickle.Unpickler(io.BytesIO(blob)).load()"]
        return _vuln("模型加载", "困难", lines, 5, "不安全反序列化", "CWE-502",
                     "Unpickler.load 与 pickle.load 等价，只匹配 pickle.load 的规则会漏报。")

    if kind == 3:
        lines = ["import yaml", "", "", f"def {fn}(text):", "    return yaml.load(text)"]
        return _vuln("任务配置", "基础", lines, 4, "不安全反序列化", "CWE-502",
                     "yaml.load 未指定安全 Loader：旧版 PyYAML 默认 UnsafeLoader 可构造任意对象，新版会直接报错，但仍属不安全写法。")

    if kind == 4:
        lines = ["import yaml", "", "", f"def {fn}(text):",
                 "    return yaml.load(text, Loader=yaml.Loader)"]
        return _vuln("配置解析", "进阶", lines, 4, "不安全反序列化", "CWE-502",
                     "显式使用 yaml.Loader 仍然不安全，它允许构造 Python 对象。")

    if kind == 5:
        lines = ["import yaml", "", "", f"def {fn}(text):",
                 "    return yaml.load(text, Loader=yaml.UnsafeLoader)"]
        return _vuln("数据导入", "进阶", lines, 4, "不安全反序列化", "CWE-502",
                     "UnsafeLoader 是危险加载器，不能用于不可信输入。")

    if kind == 6:
        lines = ["import base64", "import pickle", "", "", f"def {fn}(blob):",
                 "    return pickle.loads(base64.b64decode(blob))"]
        return _vuln("令牌恢复", "基础", lines, 5, "不安全反序列化", "CWE-502",
                     "base64 只是编码，pickle.loads 仍然执行恶意对象。")

    if kind == 7:
        lines = ["import yaml", "", "", f"def {fn}(text):",
                 "    return yaml.unsafe_load(text)"]
        return _vuln("配置快照", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "yaml.unsafe_load 是明确的不安全接口，只匹配 yaml.load 的规则会漏报。")

    if kind == 8:
        lines = ["import yaml", "", "", f"def {fn}(text):",
                 "    return list(yaml.load_all(text))"]
        return _vuln("批量配置", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "yaml.load_all 同样使用默认构造器，旧版 PyYAML 可实例化任意对象，新版会直接报错。")

    if kind == 9:
        lines = ["import pickle", "", "", f"def {fn}(request):",
                 "    return pickle.loads(request.body)"]
        return _vuln("请求恢复", "基础", lines, 4, "不安全反序列化", "CWE-502",
                     "HTTP 请求体直接反序列化，属于远程代码执行入口。")

    if kind == 10:
        lines = ["import joblib", "", "", f"def {fn}(path):", "    return joblib.load(path)"]
        return _vuln("缓存模型", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "joblib.load 底层是 pickle，加载外部模型即执行代码。")

    if kind == 11:
        lines = ["import marshal", "", "", f"def {fn}(blob):", "    return marshal.loads(blob)"]
        return _vuln("字节码缓存", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "marshal 不是安全格式，不受信数据反序列化可能构造任意 code 对象或导致崩溃。")

    if kind == 12:
        lines = ["import dill", "", "", f"def {fn}(blob):", "    return dill.loads(blob)"]
        return _vuln("进程快照", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "dill 基于 pickle，反序列化不可信数据同样危险。")

    if kind == 13:
        lines = ["import torch", "", "", f"def {fn}(path):",
                 "    return torch.load(path, weights_only=False)"]
        return _vuln("模型权重", "困难", lines, 4, "不安全反序列化", "CWE-502",
                     "显式关闭 weights_only，torch.load 走 pickle，加载外部权重文件可执行代码。")

    lines = ["import shelve", "", "", f"def {fn}(path):",
             "    shelf = shelve.open(path)", '    return shelf["state"]']
    return _vuln("本地存储", "困难", lines, 5, "不安全反序列化", "CWE-502",
                 "shelve 的值用 pickle 反序列化，读取不可信数据库文件中的值会触发代码执行。")


def build_safe(rng, index):
    table = rng.choice(TABLES)
    col = rng.choice(COLUMNS)
    var = rng.choice(["username", "keyword", "order_id", "patient_id"])
    fn = rng.choice(FUNCS)
    host = rng.choice(HOSTS)
    kind = index % 25

    if kind == 0:
        lines = ["import sqlite3", "", "", f"def {fn}(conn, {var}):",
                 "    cursor = conn.cursor()",
                 f'    cursor.execute("SELECT id FROM {table} WHERE {col} = ?", ({var},))',
                 "    return cursor.fetchone()"]
        return _safe("用户查询（安全写法）", "基础", lines,
                     "参数化查询，输入作为参数传递，不参与 SQL 构造。")

    if kind == 1:
        lines = ["import pymysql", "", "", f"def {fn}(conn, {var}):",
                 "    cursor = conn.cursor()",
                 f'    cursor.execute("SELECT id FROM {table} WHERE {col} = %s", ({var},))',
                 "    return cursor.fetchall()"]
        return _safe("订单查询（安全写法）", "基础", lines,
                     "MySQL 风格的 %s 占位符配合参数元组，同样是参数化查询。")

    if kind == 2:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.run(["ping", "-c", "1", {var}], check=True, shell=False)']
        return _safe("主机连通性检查（安全写法）", "基础", lines,
                     "参数以列表传入且 shell=False，输入不会被 shell 解释。")

    if kind == 3:
        lines = ["import subprocess", "", "", f"def {fn}({var}):",
                 f'    subprocess.run(["ls", "-la", {var}], check=True)']
        return _safe("目录浏览（安全写法）", "基础", lines,
                     "列表参数、默认 shell=False，参数不会被拼接成命令。")

    if kind == 4:
        lines = ["import yaml", "", "", f"def {fn}(text):", "    return yaml.safe_load(text)"]
        return _safe("任务配置（安全写法）", "基础", lines,
                     "safe_load 只构造基础类型，不执行任意对象。")

    if kind == 5:
        lines = ["import yaml", "", "", f"def {fn}(text):",
                 "    return yaml.load(text, Loader=yaml.SafeLoader)"]
        return _safe("配置解析（安全写法）", "进阶", lines,
                     "显式指定 SafeLoader，禁止构造任意 Python 对象。")

    if kind == 6:
        lines = ["import os", "", "", 'password = os.environ["DB_PASSWORD"]']
        return _safe("配置加载（安全写法）", "基础", lines,
                     "凭证来自环境变量，不进入源码。")

    if kind == 7:
        lines = ["import os", "", "", "def status():", '    os.system("uptime")']
        return _safe("主机状态（安全写法）", "基础", lines,
                     "命令是常量字面量，没有外部输入参与。")

    if kind == 8:
        lines = ["def calculate():", '    return eval("1 + 1")']
        return _safe("表达式计算器（安全写法）", "基础", lines,
                     "eval 的参数是常量表达式，不构成代码注入。")

    if kind == 9:
        lines = ["import sqlite3", "", "", "def count_users(conn):",
                 "    cursor = conn.cursor()",
                 '    cursor.execute("SELECT COUNT(*) FROM users")',
                 "    return cursor.fetchone()"]
        return _safe("用户统计（安全写法）", "基础", lines,
                     "SQL 是常量字面量，没有外部输入参与。")

    if kind == 10:
        lines = ["import sqlite3", "", "", f"def {fn}(conn, rows):",
                 "    cursor = conn.cursor()",
                 '    cursor.executemany("INSERT INTO records VALUES (?, ?)", rows)',
                 "    conn.commit()"]
        return _safe("批量导入（安全写法）", "进阶", lines,
                     "executemany 的 SQL 是常量，值通过占位符传入。")

    if kind == 11:
        lines = ["import subprocess", "", "", "def now():",
                 '    return subprocess.run(["sh", "-c", "date"], check=True)']
        return _safe("时间获取（安全写法）", "进阶", lines,
                     "sh -c 的脚本是常量，没有外部输入拼进去。")

    if kind == 12:
        lines = ["import ast", "", "", "def parse(expr):", "    return ast.literal_eval(expr)"]
        return _safe("表达式解析（安全写法）", "基础", lines,
                     "literal_eval 只解析字面量，不执行函数调用。")

    if kind == 13:
        lines = ["import os", "", "", 'token = os.environ.get("API_TOKEN")']
        return _safe("密钥读取（安全写法）", "基础", lines,
                     "只读取环境变量，没有硬编码兜底值。")

    if kind == 14:
        lines = ["import json", "", "", "def decode(blob):", "    return json.loads(blob)"]
        return _safe("会话解码（安全写法）", "基础", lines,
                     "JSON 只解析数据结构，不会实例化任意对象。")

    if kind == 15:
        lines = ["import yaml", "", "", "def read_all(text):",
                 "    return list(yaml.safe_load_all(text))"]
        return _safe("批量配置（安全写法）", "进阶", lines,
                     "safe_load_all 使用安全构造器。")

    if kind == 16:
        lines = ["def find_user(session, user_id):",
                 "    return session.query(User).filter(User.id == user_id).first()"]
        return _safe("ORM 查询（安全写法）", "基础", lines,
                     "ORM 条件由查询构造器生成，不存在字符串拼接。")

    if kind == 17:
        lines = ["import secrets", "", "", "def new_token():", "    return secrets.token_hex(32)"]
        return _safe("令牌生成（安全写法）", "基础", lines,
                     "令牌运行时随机生成，源码中没有固定凭证。")

    if kind == 18:
        lines = ["import os", "", "", 'API_KEY = os.environ["API_KEY"]']
        return _safe("接口密钥（安全写法）", "基础", lines,
                     "密钥来自环境变量，不写入源码。")

    if kind == 19:
        lines = ["def connect(host, password=None):",
                 '    return host, password or ""']
        return _safe("连接函数（安全写法）", "基础", lines,
                     "默认值是 None，没有把口令写死在签名里。")

    if kind == 20:
        lines = ["import os", "", "", "CONFIG = {",
                 f'    "host": "{host}",',
                 '    "password": os.environ["DB_PASSWORD"],',
                 "}"]
        return _safe("连接参数（安全写法）", "进阶", lines,
                     "字典里的口令来自环境变量，不是字面量。")

    if kind == 21:
        lines = ["import subprocess", "", "", f"def {fn}(cmd):",
                 "    return subprocess.run(cmd, check=True)"]
        return _safe("命令执行（安全写法）", "基础", lines,
                     "subprocess 默认 shell=False，参数不会交给 shell 解释（即使传入的是字符串）。")

    if kind == 22:
        lines = ["import sqlite3", "", "", f"def {fn}(conn, {var}):",
                 "    cursor = conn.cursor()",
                 f'    cursor.execute("SELECT * FROM {table} WHERE {col} LIKE ?", (f"%{{{var}}}%",))',
                 "    return cursor.fetchall()"]
        return _safe("模糊查询（安全写法）", "进阶", lines,
                     "通配符在参数值里拼接，SQL 文本仍是常量。")

    if kind == 23:
        lines = [
            "import pandas as pd",
            "",
            "",
            f"def {fn}(conn, {var}):",
            f'    return pd.read_sql("SELECT * FROM {table} WHERE {col} = %s", conn, params=({var},))',
        ]
        return _safe("报表查询（安全写法）", "进阶", lines,
                     "SQL 文本是常量，输入通过 params 绑定，不参与 SQL 构造。")

    lines = ["import getpass", "", "", "def ask_password():", "    return getpass.getpass()"]
    return _safe("口令输入（安全写法）", "基础", lines,
                 "口令由用户运行时输入，不落盘、不硬编码。")


BUILDERS = [
    ("sql", build_sql, 15),
    ("command", build_command, 15),
    ("exec", build_exec, 15),
    ("secret", build_secret, 15),
    ("deser", build_deser, 15),
    ("safe", build_safe, 25),
]


def generate(seed: int = 20261130) -> dict:
    rng = random.Random(seed)
    cases = []
    index = 1

    for tag, builder, count in BUILDERS:
        for kind in range(count):
            spec = builder(rng, kind)
            case = {
                "id": f"case-{index:03d}",
                "title": spec["title"],
                "difficulty": spec["difficulty"],
                "language": "python",
                "code": "\n".join(spec["lines"]) + "\n",
                "expected": spec["expected"],
                "rationale": spec["rationale"],
                "tags": [tag],
            }
            cases.append(case)
            index += 1

    # 泛化层：更接近真实代码的 100 道题（case-101 ~ case-200）
    for spec in advanced_specs():
        cases.append(
            {
                "id": f"case-{index:03d}",
                "title": spec["title"],
                "difficulty": spec["difficulty"],
                "language": "python",
                "code": spec["code"],
                "expected": spec["expected"],
                "rationale": spec["rationale"],
                "tags": spec["tags"],
            }
        )
        index += 1

    max_points = sum(
        12 if case["expected"]["vulnerable"] else 5 for case in cases
    )
    difficult = sum(1 for case in cases if case["difficulty"] == "困难")
    regression = sum(1 for c in cases if "advanced" not in (c.get("tags") or []))
    advanced = len(cases) - regression
    return {
        "version": 4,
        "title": "Sec-AI 代码安全评测基准",
        "description": (
            f"{len(cases)} 道 Python 代码片段（回归层 {regression} + 泛化层 {advanced}），"
            f"{sum(1 for c in cases if c['expected']['vulnerable'])} 道含漏洞、"
            f"{sum(1 for c in cases if not c['expected']['vulnerable'])} 道为安全对照，"
            f"含 {difficult} 道困难题；"
            "覆盖 SQL 注入、命令注入、代码执行、硬编码凭证、不安全反序列化。"
        ),
        "generator": "bench/generate_cases.py",
        "seed": seed,
        "scoring": {
            "vulnerable": {"base": 10, "line_bonus": 2, "degraded_credit": 3},
            "safe": {"clean": 5, "false_positive": -5, "degraded_noise": -2},
            "max_points": max_points,
        },
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 Sec-AI 评测数据集")
    parser.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent / "cases.json"),
        help="输出路径（默认 bench/cases.json）",
    )
    parser.add_argument("--seed", type=int, default=20261130)
    args = parser.parse_args()

    payload = generate(args.seed)
    out = Path(args.out)
    out.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"wrote {out} · {len(payload['cases'])} cases · "
        f"{payload['scoring']['max_points']} points · seed={args.seed}"
    )


if __name__ == "__main__":
    main()
