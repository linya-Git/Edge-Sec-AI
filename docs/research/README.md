# 研究工件索引

**证据快照**：2026-12-08
**主报告**：[`../第一阶段_全球技术与产品生态调研.md`](../第一阶段_全球技术与产品生态调研.md)

## 目录

| 路径 | 内容 |
|---|---|
| `data/projects.csv` | 50 个开源项目的结构化元数据（stars/forks/last_push/license/language/size/描述） |
| `raw/github/repos.jsonl` | GitHub API 原始返回（部分行因追加写入需按 `}{` 切分） |
| `raw/readmes/` | 关键项目 README，含 `Edge-Sec-AI.md`、`security-gym`、`SpikeIDS-MCU`、`PIDSMaker`、`theseus`、`AiSOC` |
| `raw/openalex/` | OpenAlex 论文检索原始 JSON |
| `raw/*.txt` | 数据集/硬件/产品页面文本（由 `tools/page_text.py` 生成） |
| `tools/openalex_title.py` | 论文标题检索 |
| `tools/bing.py` | Bing HTML 检索（无官方搜索 API 时的替代） |
| `tools/page_text.py` | 网页正文抽取 |
| `notes/01_research_map.md` | 研究地图、问题、评分体系草案、评测协议 |
| `notes/02_candidate_verification.md` | 历史候选名称与关键项目的核验记录 |
| `notes/03_datasets.md` | 数据集矩阵与许可证风险 |
| `notes/04_watchlist.md` | 第二阶段深潜名单与理由 |

## 证据规则

- **E0**：传闻/无法定位来源；只作线索。
- **E1**：仓库/论文元数据；可用于版图统计。
- **E2**：README/官网/摘要自述；只能写“声称”。
- **E3**：代码、测试、配置、数据卡；可用于架构判断。
- **E4**：本团队复现；可用于性能结论。
- **E5**：独立第三方复现；可对外主张。

> 本阶段没有任何 E4/E5 性能数据。所有延迟、功耗、准确率均为厂商声明、论文声称或原项目设计预算。

## 复现命令（摘要）

```bash
# GitHub 元数据（需已登录 gh）
gh api repos/<owner>/<repo> --jq '{full:.full_name,stars:.stargazers_count,pushed:.pushed_at,license:(.license.spdx_id//"none")}'

# 论文标题检索
python3 -I research/tools/openalex_title.py "provenance intrusion" "eBPF security"

# 网页正文
python3 -I research/tools/page_text.py <url> research/raw/<name>.txt
```

## 已知环境限制

- arXiv `export.arxiv.org` API 超时；`arxiv.org/search` 返回 400；改用 OpenAlex/Crossref 定位 DOI。
- DBLP 返回 bot 挑战页；Semantic Scholar 429；DuckDuckGo HTML 202。
- Zenodo 网页 403；改用 DataCite API 读许可证元数据。
- Microsoft Security Copilot 403、SentinelOne 429；商业产品证据不完整。