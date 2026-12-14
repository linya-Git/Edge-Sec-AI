"""V1.0 采集与适配连接器：只读本地数据，离线优先。"""
from engine.connectors.assets import load_assets, parse_assets

__all__ = ["load_assets", "parse_assets"]
