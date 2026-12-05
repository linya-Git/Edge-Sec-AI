"""命令注入示例（漏洞版）。

os.system 直接拼接外部输入，攻击者可用 ; / && 注入任意命令。
"""
import os


def run_ping(host: str) -> None:
    os.system(f"ping -c 1 {host}")
