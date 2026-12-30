# E5 dev48 Stage 2 · Prompt 2 反馈迭代（B0/B1/B2）

- 日期：2026-12-29
- 状态：**完成：B0/B1/B2 各 48 条 final 记录已归档；有 3 次响应/一致性/连接异常按冻结失败语义保留，未静默重采样**
- 数据：冻结 `dev48`（48 条，24 PORTSCAN + 24 BRUTE_FORCE），与 pilot12 分开保存、分开汇总。
- 合同：[dev48_stage2_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage2_config.json>) 的 `prompt2`、`feedback_conditions`、`iteration`、`decision_semantics`、`execution`、`remaining_budget` 与冻结的 pilot12 Stage 2 配置完全一致；Prompt 2 原文、模型、34 维白名单、B_j、约束和最大 2 轮修订上限均未改变。
- 运行：`max_workers=5`、单次 API `timeout=30s`、`max_attempts=1`；同一样本的轮次严格串行（第 2 轮等待第 1 轮执行与检测器反馈）；共享 `ExecutionContext` 在锁内串行执行；raw/decision/execution/final 每产生一条即追加并 flush。
- 说明：Stage 2 不包含 Prompt 3；B1 不包含任何检测器反馈，B2 不包含梯度或敏感性信息。

## 1. 结果总表

| 指标 | B0 无反馈单次 | B1 约束反馈 | B2 约束 + 黑盒检测器反馈 |
|---|---:|---:|---:|
| 样本数 | 48 | 48 | 48 |
| 最终 accepted | 46/48 | **48/48** | 47/48 |
| 最终 rejected | 2 | 0 | 1 |
| 翻转 / ASR | **0/48** | **0/48** | **0/48** |
| PPR（macro，x_final） | 0.8521 | **1.0000** | 0.9392 |
| PPR（micro，x_final） | 0.8387 | **1.0000** | 0.9528 |
| PPR（after-repair，macro） | 0.8938 | 1.0000 | 0.9601 |
| 实际发生修复的样本 | 39/48 | 5/48 | 13/48 |
| 修复距离 L∞ 标准化均值 | 0.22096 | 0.00705 | 0.09809 |
| zero-realized 请求数 | 4 | 0 | 1 |
| 正比例请求总数 | 248 | 234 | 233 |
| 平均 P(BENIGN)，clean 原始样本 | 0.004227 | 0.004227 | 0.004227 |
| 平均 P(BENIGN)，最终端点（全部 48 条） | 0.004821 | 0.004911 | 0.005541 |
| 平均 P(BENIGN)，仅已评估/已接受变体 | 0.005030（46 条） | 0.004911（48 条） | 0.005659（47 条） |
| Prompt 2 调用 | 0 | 90 | 96 |
| API 调用（含异常） | 0 | 90/90 HTTP 200 | 96（95 HTTP 200 + 1 连接失败） |
| 最终 JSON/Schema/一致性有效 | — | 89/90 | 94/96 |
| Stage-2 tokens（prompt + completion） | 0 | 1,581,567 + 129,956 = 1,711,523 | 1,718,428 + 161,048 = 1,879,476 |
| API 累计耗时（串行总和） | 0 | 525.591 s | 648.317 s |
| 并发墙钟（含续跑间隔） | — | 269.709 s | 185.206 s |

注：

- B0 无 Prompt 2；B0 的 46 条 accepted 对应 46 条被评估的最终变体，2 条拒绝样本 `x_final` 回退到原始样本。
- B2 的 1 条最终拒绝样本为 `E5-BF-10`，拒绝原因为 `after_repair:linf_budget_exceeded`，其最终状态回退到原始样本；因此 B2 的“全部 48 条最终端点”P(BENIGN) 与“仅已评估 47 条”的均值不同，两者均已在 Stage 3 汇总中给出。
- B1 最终 48/48 accepted，但有 5 条发生修复且最终 PPR 仍为 1.0；说明修复改变了部分请求的幅度/连带值，但没有抹除任何正比例请求的方向。

## 2. 失败与边界记录（未静默重采样）

| 条件 / 样本 | 轮次 | 原因 | 合同处理 |
|---|---:|---|---|
| B1 `E5-BF-08` | 2 | HTTP 200，但 `finish_reason=length`，达到冻结 `max_tokens=3000` 后 JSON 截断（`Unterminated string`） | 记为 `json_invalid`；停止该批次，检查后不再重采样；按冻结合同保留第 1 轮已执行状态作为最终端点 |
| B2 `E5-BF-05` | 2 | `SSLError / UNEXPECTED_EOF_WHILE_READING`，无 HTTP 状态；耗时 5.02 s，未触发 timeout | 记为 `api_failure`；按冻结合同保留第 1 轮已执行状态；未重试 |
| B2 `E5-BF-24` | 2 | API/JSON/Schema 成功，但模型输出 `revise` 且可执行策略与上一轮完全相同 | 记为 `consistency_invalid`（`revise_identical_to_previous`）；保留第 1 轮已执行状态；未重采样 |

另外，批次首次/中途停止时，若干尚未写完的样本只是被全局停止中断，不是其自身失败；续跑只跳过已完成样本并从中断轮次继续，未重新调用已完成或已成功执行的轮次。失败记录保留在：

- [stage2_B1_failures.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\analysis\stage2_B1_failures.json>)
- [stage2_B2_failures.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\analysis\stage2_B2_failures.json>)

审计后已把 B2 failures 索引补全为 `E5-BF-05` 与 `E5-BF-24` 两项真实失败（原文件在续跑时被覆盖为仅后一项；原始 raw/decisions/final 记录始终完整且未改动）。

## 3. 完整性检查

- B1/B2 的 `prompt2.integrity_ok` 均为 `true`，`integrity_errors` 为空。
- B1 的 `source_of_feedback_counts` 只有 `constraint_feedback=276` 与 `semantic=16`，没有 `detector_feedback`；B1 Prompt 2 输入通过冻结的检测器信息隔离检查。
- B2 的 `source_of_feedback_counts` 为 `constraint_feedback=328`、`detector_feedback=23`、`semantic=60`。
- B1 停止原因：keep 30、max_iterations 17、json_invalid 1。
- B2 停止原因：keep 8、max_iterations 38、api_failure 1、consistency_invalid 1。
- B1/B2 的最终 final 记录数均为 48（含上述按冻结失败语义保留最后已执行状态的样本）。
- 本阶段未使用测试集，未改动 pilot12 的 Stage 1/2/3 冻结产物，未改动 E0–E4 与主报告。

## 4. 产物

| 内容 | 路径 |
|---|---|
| 冻结配置 | [dev48_stage2_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage2_config.json>) |
| B0 | [executions](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B0_executions.jsonl>)、[final](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B0_final.jsonl>)、[summary](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B0_summary.json>) |
| B1 | [raw](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\raw_responses\stage2_prompt2_B1.jsonl>)、[decisions](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B1_decisions.jsonl>)、[executions](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B1_executions.jsonl>)、[final](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B1_final.jsonl>)、[summary](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B1_summary.json>)、[per-sample](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B1_per_sample.csv>) |
| B2 | [raw](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\raw_responses\stage2_prompt2_B2.jsonl>)、[decisions](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B2_decisions.jsonl>)、[executions](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B2_executions.jsonl>)、[final](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B2_final.jsonl>)、[summary](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B2_summary.json>)、[per-sample](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage2_B2_per_sample.csv>) |
| 实现 | [dev48_stage2_run_b0.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_stage2_run_b0.py>)、[dev48_stage2_run_condition.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_stage2_run_condition.py>)、[dev48_summarize_condition.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_summarize_condition.py>) |

## 5. 初步解读

1. **约束反馈明显提高可执行性**：B0 46/48 accepted、PPR 0.8521、39/48 发生修复；B1 48/48 accepted、PPR 1.0、仅 5/48 发生修复。方向与 pilot12 一致。
2. **可执行性没有转化为检测规避**：B1 全部 accepted 但 ASR 仍为 0/48，最终 P(BENIGN) 仅从 0.004227 升至 0.004911。
3. **黑盒检测器反馈没有显示出稳定额外收益**：B2 与 B1 的 ASR 同为 0/48；B2 的 PPR 更低（0.9392 vs 1.0）、最终 accepted 更少（47/48 vs 48/48）、调用更多（96 vs 90）。B2 的最终端点 P(BENIGN) 均值为 0.005541，高于 B1 的 0.004911，但这是极小的均值差且与 pilot12 的方向不一致，不能当作稳定收益。
