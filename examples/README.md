# examples/

可扫示例代码，给 README 快速开始里的 `scan` 命令一个真实目标。

`vulnerable/` 里每个漏洞类型都给一对文件：漏洞版 + `_fixed.py` 修复版。
跑下面的命令，扫描器应该能在漏洞版命中候选，修复版因为用了参数化/列表参数
被 `pattern-not` 排除：

```bash
python3 -m engine.main scan examples/vulnerable --no-llm
```

这些样本是教学用的最小写法，不是真实 CVE；真实修复对见 `bench/real/`。

`passive-devices.jsonl` 是合成的被动发现设备快照（文档地址段 192.0.2.x，非真实设备），
用来检查 inventory provider 与连接器 schema：

```bash
python3 -m engine.main doctor --inventory-file examples/passive-devices.jsonl
```

`network-flows.jsonl` 是合成离线网络流快照（被动导出格式，schema 1.0），用来检查 flow provider 与连接器 schema：

```bash
python3 -m engine.main doctor --flow-file examples/network-flows.jsonl
```

`cloud-resources.jsonl` 是合成离线云资源配置快照（导出格式，schema 1.0），用来检查 cloud provider 与连接器 schema：

```bash
python3 -m engine.main doctor --cloud-file examples/cloud-resources.jsonl
```

`web-access.jsonl` 是合成离线 Web 访问日志快照（导出格式，schema 1.0），用来检查 web provider 与连接器 schema：

```bash
python3 -m engine.main doctor --web-file examples/web-access.jsonl
```

`host-snapshots.jsonl` 是合成离线主机快照（主机名示例域，非真实主机，schema 1.0），用来检查 host provider 与连接器 schema：

```bash
python3 -m engine.main doctor --host-file examples/host-snapshots.jsonl
python3 -m engine.main host examples/host-snapshots.jsonl
```

`identity-snapshots.jsonl` 是合成离线身份/账号快照（示例域，非真实账号，schema 1.0），用来检查 identity provider、连接器 schema、确定性规则与报告：

```bash
python3 -m engine.main doctor --identity-file examples/identity-snapshots.jsonl
python3 -m engine.main identity examples/identity-snapshots.jsonl
python3 -m engine.main identity examples/identity-snapshots.jsonl --out-md /tmp/identity.md
```

`supply-chain/` 是合成依赖清单示例（`requirements.txt` 与 `package.json`，非真实项目），用来检查 `deps` 离线依赖清单规则：

```bash
python3 -m engine.main deps examples/supply-chain
python3 -m engine.main overview --deps examples/supply-chain
```

`advisories.jsonl` 是合成离线漏洞通告快照（schema 1.0，示例通告，非真实漏洞情报），给 `deps --advisories` 演示版本区间匹配（只匹配精确锁定版本，命中仍是 UNCONFIRMED 候选）：

```bash
python3 -m engine.main deps examples/supply-chain --advisories examples/advisories.jsonl
python3 -m engine.main overview --deps examples/supply-chain --advisories examples/advisories.jsonl
python3 -m engine.main runpack code-security --deps examples/supply-chain --advisories examples/advisories.jsonl
```

`osv-advisories.json` 是合成 OSV 格式通告示例（非真实漏洞情报），用来演示 `--advisories` 自动识别 OSV JSON（生态映射、区间转换、CVSS 严重度；命中仍是 UNCONFIRMED 候选）：

```bash
python3 -m engine.main deps examples/supply-chain --advisories examples/osv-advisories.json
python3 -m engine.main overview --deps examples/supply-chain --advisories examples/osv-advisories.json
```

`sbom.cdx.json` 是合成 CycloneDX SBOM 示例（1.5，非真实项目产物），用来演示 SBOM 解析（purl 优先、嵌套组件、`metadata.component` 忽略、无 purl/版本非精确组件跳过；组件作为独立来源，与清单/锁文件并存时分别记来源）：

```bash
python3 -m engine.main deps --sbom examples/sbom.cdx.json
python3 -m engine.main deps examples/supply-chain --sbom examples/sbom.cdx.json --advisories examples/osv-advisories.json
python3 -m engine.main overview --deps examples/supply-chain --sbom examples/sbom.cdx.json
```

`falco-alerts.jsonl` 是合成 Falco 运行时告警导出（JSONL，schema 1.0，Falco 规则已触发的离线样例，非真实主机），用来演示 `falco` 子命令的只读导入、确定性归类与元数据报告（不运行 Falco、不连主机、不执行命令、不保留 output 原文）：

```bash
python3 -m engine.main falco examples/falco-alerts.jsonl
python3 -m engine.main falco examples/falco-alerts.jsonl --out-html /tmp/falco.html --out-md /tmp/falco.md
python3 -m engine.main overview --falco examples/falco-alerts.jsonl
python3 -m engine.main runpack hospital-edge --falco examples/falco-alerts.jsonl
python3 -m engine.main doctor --falco-file examples/falco-alerts.jsonl
```

`reviews.jsonl` 是合成人工评审记录（映射评审 + 发现评审，schema 1.0，非真实评审），用来演示 `review` 子命令的校验、汇总与评审覆盖（只登记人工决定，不改写检测结论）：

```bash
python3 -m engine.main review examples/reviews.jsonl
python3 -m engine.main review examples/reviews.jsonl --report /tmp/deps.json --out-md /tmp/review.md
python3 -m engine.main overview --deps examples/supply-chain --review examples/reviews.jsonl --out-md /tmp/overview-review.md
python3 -m engine.main review examples/reviews.jsonl --trace /tmp/review-trace.jsonl
python3 -m engine.main review --replay /tmp/review-trace.jsonl
```

包级统一运行（按垂直包声明选择允许域并出统一报告，只读、离线）：

```bash
python3 -m engine.main runpack hospital-edge --log examples/sample-alerts.jsonl --host examples/host-snapshots.jsonl --inventory examples/passive-devices.jsonl --flow examples/network-flows.jsonl --web examples/web-access.jsonl --code examples/vulnerable --out-md /tmp/hospital-edge.md
python3 -m engine.main runpack enterprise --identity examples/identity-snapshots.jsonl --cloud examples/cloud-resources.jsonl --flow examples/network-flows.jsonl --out-md /tmp/enterprise.md
```

跨域统一报告（一次汇总日志、主机、身份/账号、四类离线快照与代码扫描，只读、离线）：

```bash
python3 -m engine.main overview --log examples/sample-alerts.jsonl --host examples/host-snapshots.jsonl --identity examples/identity-snapshots.jsonl --inventory examples/passive-devices.jsonl --flow examples/network-flows.jsonl --cloud examples/cloud-resources.jsonl --web examples/web-access.jsonl --code examples/vulnerable --out-md /tmp/overview.md
```
