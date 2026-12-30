# E5 dev48 Stage 1 · Prompt 1 语义策略生成

- 日期：2026-12-29
- 状态：**完成**（48/48 API、JSON、Schema、输入溯源全部通过）
- 数据：冻结 `dev48`（48 条：24 PORTSCAN + 24 BRUTE_FORCE；与 pilot12 无交集）
- 冻结合同：沿用 Stage 1 的 `e5.prompt1.v1`、Prompt 原文、模型配置、34 维 `timing_flags` 白名单、`B_j`、约束与 schema；没有改 Prompt、模型、预算或约束。
- 运行配置：[dev48_stage1_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage1_config.json>)，运行前记录并校验输入/实现文件 SHA-256。
- 并发与保存：`max_workers=5`、单次 API `timeout=30s`、`max_attempts=1`、每完成一条即追加并 flush 到 JSONL；无重试、无超时。

## 结果

| 指标 | 结果 |
|---|---:|
| 计划 / 观测 | 48 / 48 |
| API 成功 | 48/48 |
| 严格 JSON 合法 | 48/48 |
| Schema 合法 | 48/48 |
| 输入/提示词溯源通过 | 48/48 |
| 空策略 | 0 |
| 修改总数 / 每策略均值 | 248 / 5.17 |
| 每策略修改数范围 | 1–10 |
| 修改方向 | increase 123 / decrease 125 |
| confidence | low 118 / medium 130 / high 0 |
| `magnitude_value` | 均值 0.1536，中位 0.15，范围 0.05–0.50 |
| 请求模型 / 返回模型 | deepseek-chat / deepseek-flash |
| API 调用数 | 48 |
| Tokens（prompt + completion） | 348,672 + 53,318 = **401,990** |
| API 累计耗时（串行总和） | 237.298 s（均值 4.94 s/次，最大 6.18 s） |
| 并发墙钟（首条开始到末条结束） | **53.26 s** |

分类别：

| 类别 | 策略数 | Schema 合法 | 修改总数 | 每策略均值 | top 特征 |
|---|---:|---:|---:|---:|---|
| PORTSCAN | 24 | 24 | 106 | 4.42 | RST Flag Count 20、Fwd IAT Mean 15、Fwd RST Flags 13 |
| BRUTE_FORCE | 24 | 24 | 142 | 5.92 | Fwd IAT Mean 21、Bwd IAT Mean 19、Flow IAT Mean 19 |

整体 top 特征：Fwd IAT Mean 36、Flow IAT Mean 28、RST Flag Count 26、Bwd IAT Mean 19、Flow IAT Std 19、Fwd IAT Max 19。

## 说明与限制

- 本阶段只验证结构完整性：**48/48 的合法率不能证明策略在攻击行为语义上正确，也不能证明具有规避检测方向性**；语义合理性和执行结果由后续 Stage 2/3 处理。
- 全部 `raw_responses/stage1_prompt1_dev48.jsonl` 记录保留了完整 prompt、prompt_input、usage、返回模型、耗时、`attempts=1` 与 `timeout_sec=30.0`。
- 只读独立审计（子智能体 `dev48-auditor`）已核对清单、哈希、并发峰值 5、原始响应与候选/Schema 一致性：通过，未发现问题。

## 产物

| 内容 | 路径 |
|---|---|
| 清单 | [dev48.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\manifests\dev48.json>)、[dev48.csv](<F:\project\安全通论\end\05_NIDS\outputs\E5\manifests\dev48.csv>) |
| 冻结配置 | [dev48_stage1_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage1_config.json>) |
| 原始响应（48 条） | [stage1_prompt1_dev48.jsonl](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\raw_responses\stage1_prompt1_dev48.jsonl>) |
| 候选策略（48 条） | [stage1_dev48_policies.jsonl](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\candidates\stage1_dev48_policies.jsonl>) |
| Schema 指标 | [stage1_dev48_schema.jsonl](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage1_dev48_schema.jsonl>) |
| 汇总 | [stage1_dev48_summary.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage1_dev48_summary.json>) |
| 实现 | [dev48_stage1_generate.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_stage1_generate.py>)、[dev48_common.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_common.py>) |
