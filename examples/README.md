# examples/

可扫示例代码，给 README 快速开始里的 `scan` 命令一个真实目标。

`vulnerable/` 里每个漏洞类型都给一对文件：漏洞版 + `_fixed.py` 修复版。
跑下面的命令，扫描器应该能在漏洞版命中候选，修复版因为用了参数化/列表参数
被 `pattern-not` 排除：

```bash
python3 -m engine.main scan examples/vulnerable --no-llm
```

这些样本是教学用的最小写法，不是真实 CVE；真实修复对见 `bench/real/`。
