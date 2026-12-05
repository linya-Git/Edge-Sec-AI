"""SQL 注入示例（漏洞版）。

用 f-string 把用户输入拼进 SQL 文本，攻击者可改变查询语义。
"""
import sqlite3


def get_user(conn: sqlite3.Connection, username: str) -> sqlite3.Cursor:
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return conn.execute(query)
