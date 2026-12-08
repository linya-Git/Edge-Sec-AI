"""契约层结构版本。

所有 Finding / Evidence / Asset / Verdict / Plan 的 `schema_version` 必须与本值
一致；反序列化时版本不匹配直接拒绝，避免旧结构被当成新结构使用。
"""

SCHEMA_VERSION = "1.0"