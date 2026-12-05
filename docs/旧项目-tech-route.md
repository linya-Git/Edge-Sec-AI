# 技术路线：RK3588 优先的边缘离线方案

> 场景：佛山市网信办委托，拟落地佛山市第一人民医院示范点。
> 约束：纯离线、尽可能小的模型、秒级响应、安全防御优先；RK3588 优先，Jetson 兜底。
> 需求与验收口径见 [PRD.md](PRD.md)；排期见 [里程碑.md](里程碑.md)。

---

## 0. 结论

1. **RK3588 可行**：6 TOPS NPU + 8GB 内存，Qwen2.5-1.5B（Q4）经 RKLLM 参考实测约
   10–20 tok/s；判定只输出 1–3 个 token，热态可做到 1s 内。
2. **STM32N6 不可行**：600 GOPS 是 INT8 峰值，但只有 **4.2MB 片上 RAM**，
   装不下任何有实用价值的 LLM；它适合视觉/语音小模型，不适合代码分析。
3. **真正的瓶颈是扫描器调用方式，不是模型**：容器或 CLI 每次启动要 1–2s；
   改为直接调用 **semgrep-core 原生二进制**（保留现有 YAML 规则）后约 0.1–0.2s，
   Bandit 并行补漏，这是“秒级”的关键。
4. **推荐组合**：`semgrep-core + Bandit（本地双引擎）→ Qwen2.5-Coder-0.5B/1.5B
   （RKLLM 判定）→ 轻量模板检索 → 原生 Web UI（FastAPI/uvicorn）`。
5. **迁移只换三个部件**：Semgrep CLI → semgrep-core 本地直调 + Bandit；Ollama → RKLLM；
   ChromaDB/torch → 轻量检索。状态机、判定降级逻辑、安全红线保持不变。
6. **小模型只能判候选，不能独立扫描**：同一套 200 题，不给规则候选、仅 1.5B 直接读代码
   得 374/2050（18.2%），换提示也无法补救。规则层负责召回，模型在“给定类型 + ±2 行上下文”
   时判 True/False；这决定了 RK3588 上 0.5B 的定位是判定器而非扫描器。
7. **当前基线（x86）**：2050/2050（召回 150/150、精确率 100%、误报 0/50），
   单题扫描约 0.18s，首响约 0.22s。9 道泛化层难负例由静态过滤证明后排除。

---

## 1. 硬件可行性

| 平台 | 算力 | 内存 | 跑 1.5B LLM | 结论 |
| --- | --- | --- | --- | --- |
| **RK3588** | 6 TOPS INT8 NPU | 8GB LPDDR4X（约 34GB/s） | RKLLM 参考实测 10–20 tok/s | **首选**：判定够快，解释可流式 |
| **Jetson Orin Nano Super** | 67 TOPS（旧款 40 TOPS） | 8GB | llama.cpp/Ollama 30–60 tok/s | **兜底/开发机**：生态最成熟 |
| **STM32N6** | 0.6 TOPS NPU | 4.2MB | 不可行 | 仅适合视觉/语音小模型 |

> LLM 解码是**内存带宽受限**的负载，算力数字好看不代表能跑。4.2MB 连 1B 参数的
> 千分之一都放不下，工具链对 attention/动态 shape 的支持也有限。若团队有 MCU 积累，
> 可以让它做“传感器/语音前端”，不要承担代码分析。

---

## 2. 推荐架构

![边缘版组件与数据流](assets/tech-route.svg)

状态机是**原生 Python 顺序逻辑**，不做自主规划；医院场景要的是可解释、可审计、可复现。

---

## 3. 组件选型

| 环节 | 当前 Demo（x86） | 边缘版（RK3588） | 原因 |
| --- | --- | --- | --- |
| 规则扫描 | **semgrep-core 本地直调 + Bandit** | 同左；ast-grep 可选 | 复用现有 YAML 规则；core 约 0.1–0.2s，不启动容器 |
| 模型运行时 | Ollama（GPU/CPU） | **RKLLM Runtime**（NPU） | Ollama 在 RK3588 无 NPU 后端，CPU 太慢 |
| 模型 | Qwen2.5-Coder-1.5B Q4 | 0.5B 或 1.5B，**w8a8** | 0.5B 更快、判定够用；1.5B 解释更好。公开资料称 RK3588 只支持 w8a8（w4a16 主要面向 RK3576，未核实），模型约 2GB，不是 Q4 的 1GB |
| 检索 | ChromaDB + bge-small（torch ~2GB） | 精确/别名匹配 + BM25；必要时 onnxruntime 小向量模型 | 5 类模板不需要重型向量库 |
| UI | 原生静态页 + FastAPI/uvicorn | 同左 | 零前端依赖、离线可控 |
| 部署 | Docker Compose | **systemd 原生服务**（开发仍用 Docker） | 避免 Docker 与 NPU 设备权限的额外复杂度 |

> 迁移成本最低的做法：保留 `core/scanner.py`、`core/llm.py` 的接口，新增
> `RKLLMClient` 实现（以及可选的 `AstGrepScanner`），状态机与 UI 不动。

---

## 4. 性能预算（RK3588，1.5B Q4）

| 步骤 | 目标 | 依据/手段 |
| --- | --- | --- |
| 规则扫描 | 0.1–0.3s/文件 | semgrep-core 原生二进制 + Bandit 并行 |
| 判定（True/False） | 0.2–0.8s | 3 token 解码 + 短 prefill；模型常驻 |
| 模板检索 | < 10ms | 精确匹配/BM25，无 torch |
| 首响 TTFT | **< 1s** | 扫描 + 判定；解释不必等 |
| 完整报告 | 5–13s | 120–200 token @ 10–20 tok/s，流式输出 |
| 内存占用 | < 2.5GB | 1.5B Q4 约 1GB + 运行时 + Python |

> 若“秒级”指完整报告：① 解释限长 120 token；② 判定用 0.5B、解释按需生成；
> ③ 先出告警与结论，解释流式补上。

---

## 5. 模型选型

| 模型 | 大小（Q4） | RKLLM 支持 | 适用 |
| --- | --- | --- | --- |
| **Qwen2.5-Coder-1.5B-Instruct** | ~1GB | 官方未列 Coder 变体，架构同 Qwen2.5，需自行转换验证 | 首选：代码理解最好 |
| **Qwen2.5-1.5B-Instruct** | ~1GB | 官方支持 | Coder 转换失败时的直接替代 |
| **Qwen2.5-Coder-0.5B-Instruct** | ~400MB | 同上 | 追求速度/内存；判定任务足够 |
| **Qwen3-0.6B / 1.7B** | ~0.4/1.1GB | 官方支持 | 备选，需实测 |

原则：**先用 1.5B 跑通，再用同一评测集对比 0.5B/1.5B/Qwen3-0.6B 的检出率与延迟**，
用数据选型。

---

## 6. 合规与安全设计

- **只读**：不修改、不保存、不执行被扫描代码；无“一键应用补丁”。
- **数据不出院**：模型、规则、日志全部本地；默认不联网。
- **可审计**：每次扫描记录输入摘要（哈希）、模型版本、规则版本、判定结果。
- **权限**：Web UI 只绑定回环或院内白名单；操作日志留存。
- **渗透测试边界**：仅对授权资产、仅生成验证建议，不内置扫描/攻击编排。

---

## 7. 分阶段落地

| 阶段 | 内容 | 产出 | 状态 |
| --- | --- | --- | --- |
| P0 | 评测基准 + Web 评测平台 | 200 题、自动评分、排行榜；基线 2050/2050 | 已完成 |
| P1 | 扫描层本地化 | 单题从 3.8s 降到约 0.2s；同一评测集复测 | 已完成 |
| P2 | RK3588 + RKLLM Spike | 模型转换、tok/s、判定延迟、内存实测 | 待开始（1–2 周） |
| P3 | 产品化 | systemd 离线包、PDF 报告、院内剧本（审计日志、Markdown/JSON/HTML/SARIF 报告与代码/规则离线包已实现） | 进行中（2–3 周） |

> P0 的评测集同时是 P1/P2 的验收标准：换扫描器、换模型、换硬件，都用同一套题打分。

---

## 8. 风险与备选

| 风险 | 影响 | 备选 |
| --- | --- | --- |
| Qwen2.5-Coder 无法用 RKLLM 转换 | 阻塞 P2 | 改用官方支持的 Qwen2.5-1.5B / Qwen3-0.6B |
| 1.5B 在医院真实代码上误报高 | 体验差 | 评测集调优 + 规则收紧 + 少量授权样本微调 |
| RK3588 内存/带宽不足 | 解释慢 | 0.5B 模型；解释限长；按需生成 |
| “渗透测试”被误解为自动攻击 | 合规风险 | 明确授权边界，只输出验证建议 |
| 医院内网无法联网更新 | 规则/模型过期 | 离线升级包 + 版本校验 |

---

## 参考

- RK3588 + RKLLM 跑 1.5B 实测约 15 tok/s：[CSDN 实测](https://blog.csdn.net/weixin_30514745/article/details/97044890)、[电子发烧友](https://www.elecfans.com/d/7798365.html)
- RKLLM 支持模型族（Qwen2.5/Qwen3/Gemma 等）：[野火 RKLLM 文档](https://doc.embedfire.com/linux/rk356x/Ai/zh/latest/lubancat_ai/env/rkllm.html)、[Qwen3 示例](https://doc.embedfire.com/linux/rk356x/Ai/zh/latest/lubancat_ai/example/qwen3.html)
- STM32N6 规格（600 GOPS、4.2MB RAM）：[ST 官方](https://www.st.com/content/st_com/zh/campaigns/microcontrollers-for-edge-ai-z11.html)、[EEWORLD](https://news.eeworld.com.cn/mp/STM32/a405409.jspx)
- Semgrep arm64 支持问题：[nixpkgs #275525](https://github.com/NixOS/nixpkgs/issues/275525)
