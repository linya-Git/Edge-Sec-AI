"""SQL 注入示例（已修复版）。

用参数化查询，占位符由数据库驱动转义，用户输入不进 SQL 文本。
"""
import sqlite3


def get_user(conn: sqlite3.Connection, username: str) -> sqlite3.Cursor:
    return conn.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    )
