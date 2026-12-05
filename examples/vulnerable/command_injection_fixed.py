"""命令注入示例（已修复版）。

参数用列表传入、shell=False（默认），不经过 shell 解析，注入面消除。
"""
import subprocess


def run_ping(host: str) -> None:
    subprocess.run(["ping", "-c", "1", host], check=True)
