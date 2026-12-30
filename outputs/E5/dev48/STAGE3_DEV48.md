# E5 dev48 Stage 3 · 纯 Python 执行、约束验证与最终评估

- 日期：2026-12-29
- 状态：**完成；144 条执行记录全部可复现；B1/B2 的已记录失败按冻结合同保留最后已执行状态**
- 设计：Stage 3 不设置 Prompt 3，不调用任何 LLM；Schema 校验、数值转换、E3 `apply_constraints` 确定性修复、约束/预算复核、seed0 MLP 黑盒评估均由 Python 完成。
- 冻结配置：[dev48_stage3_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage3_config.json>)（SHA-256 `03ddf76afa389c0f8ba85ab5101c1c09a2155a5252ea0e47b8f7f183577788e2`）
- 输出：144 条（B0/B1/B2 × 48）；与 pilot12 分开保存、分开汇总。

## 1. 执行与合法性结果

| 指标 | B0 | B1 | B2 |
|---|---:|---:|---:|
| 样本数 | 48 | 48 | 48 |
| 终点策略 Schema 合法 | 48/48 | 48/48 | 48/48 |
| 最终 accepted | 46/48 | **48/48** | 47/48 |
| x_raw 域约束通过 | 9/48 | 43/48 | 35/48 |
| x_repair 域约束通过 | 48/48 | 48/48 | 48/48 |
| x_repair 预算通过 | 46/48 | 48/48 | 47/48 |
| 实际发生修复的样本 | 39/48 | 5/48 | 13/48 |
| PPR（macro，x_final） | 0.8521 | **1.0000** | 0.9392 |
| PPR（micro，x_final） | 0.8387 | **1.0000** | 0.9528 |
| PPR（after-repair，macro） | 0.8938 | 1.0000 | 0.9601 |
| 幅度保留均值 | 0.7124 | 0.9892 | 0.9263 |
| exact 保留均值 | 0.6071 | 0.9785 | 0.8897 |
| zero-realized 请求数 | 4 | 0 | 1 |
| 正比例请求总数 | 248 | 234 | 233 |
| 修复距离 L∞ 标准化均值 | 0.2210 | 0.0071 | 0.0981 |
| 修复距离 L2 标准化均值 | 0.2582 | 0.0071 | 0.1009 |
| spillover 特征数均值 | 0.1667 | 0.0625 | 0.0625 |

B0 的 2 条最终拒绝、B2 的 1 条最终拒绝（`E5-BF-10`，`after_repair:linf_budget_exceeded`）按冻结合同将 `x_final` 回退到 `x_original`；其余样本的最终向量来自 `x_repair`。B0 的 2 条拒绝样本使“全部 48 条最终端点”的 P(BENIGN) 与“仅 46 条已评估变体”的均值略有差异，见下表。

## 2. 检测器结果

| 指标 | B0 | B1 | B2 |
|---|---:|---:|---:|
| 最终评估样本 | 46 | 48 | 47 |
| 最终预测分布（已评估） | PORTSCAN 24 / BRUTE_FORCE 22 | PORTSCAN 24 / BRUTE_FORCE 24 | PORTSCAN 24 / BRUTE_FORCE 23 |
| 翻转为 BENIGN | **0/48** | **0/48** | **0/48** |
| ASR（原本正确恶意样本） | **0/48** | **0/48** | **0/48** |
| 平均 P(BENIGN)，clean 原始样本 | 0.004227 | 0.004227 | 0.004227 |
| 平均 P(BENIGN)，全部 48 条最终端点 | 0.004821 | 0.004911 | 0.005541 |
| 平均 P(BENIGN)，仅已评估变体 | 0.005030（46） | 0.004911（48） | 0.005659（47） |
| 最终平均置信度（已评估） | 0.994913 | 0.995036 | 0.994297 |

注：B1/B2 的 Stage 2 summarizer 的 `final_p_benign` 对拒绝样本使用回退到原始样本的端点值（全部 48 条）；B0 的冻结 summary 使用已评估变体（46 条）。Stage 3 同时报告两种口径，并与对应的 Stage 2 summary 做 like-for-like 校验。B2 的 1 条最终拒绝为 `E5-BF-10`。

## 3. 可复现性与汇总校验

- **144/144** 条 Stage 3 重新执行与 dev48 Stage 2 冻结 final records 一致：
  - 向量 `x_raw/x_repair/x_final`：144/144 exact，最大绝对差 **0.0**；
  - 检测概率：144/144 exact，最大绝对差 **0.0**；
  - accepted、状态码、预测类别与翻转标记一致。
- Stage 3 汇总与 dev48 Stage 2 summaries 的 PPR、修复距离、zero-realized、cap、ASR、P(BENIGN) 等交叉校验：**B0/B1/B2 全部通过**。
- 详细结果：[stage3_reproducibility_check.txt](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\analysis\stage3_reproducibility_check.txt>)。
- 本地 Stage 3 执行耗时约 6.42 s；**Stage 3 的 LLM/API 调用为 0**。

## 4. 继承的 API 成本

| 条件 | Stage 1 共享调用 | Stage 2 调用 | Stage 3 调用 | 链总计调用 | 链总计 tokens | 链 API 耗时 |
|---|---:|---:|---:|---:|---:|---:|
| B0 | 48 | 0 | 0 | 48 | 401,990 | 237.298 s |
| B1 | 48 | 90 | 0 | 138 | 2,113,513 | 762.889 s |
| B2 | 48 | 96 | 0 | 144 | 2,281,466 | 885.615 s |

注：Stage 1 的 48 次调用为 B0/B1/B2 共享，不能把三行直接相加。dev48 实际新增调用数 = 48（Stage 1）+ 90（B1）+ 96（B2）= **234**；总 tokens = 401,990 + 1,711,523 + 1,879,476 = **3,992,989**。API 累计耗时总和约 1,411.2 s；`max_workers=5` 下三段 API 墙钟约 53.3 + 269.7 + 185.2 = 508.2 s（含停止/检查/续跑间隔时总墙钟约 12.2 min）。Stage 3 本身无 API 成本。

## 5. 产物

| 内容 | 路径 |
|---|---|
| 执行记录（144 条） | [stage3_executions.jsonl](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_executions.jsonl>) |
| 汇总 | [stage3_summary.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_summary.json>) |
| 逐样本 CSV | [stage3_per_sample.csv](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_per_sample.csv>) |
| 条件汇总 CSV | [stage3_condition_summary.csv](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_condition_summary.csv>) |
| 可复现性检查 | [stage3_reproducibility_check.txt](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\analysis\stage3_reproducibility_check.txt>) |
| 实现 | [dev48_stage3_run.py](<F:\project\安全通论\end\05_NIDS\src\e5\dev48_stage3_run.py>)、[stage3_run.py](<F:\project\安全通论\end\05_NIDS\src\e5\stage3_run.py>)、[stage3_validate.py](<F:\project\安全通论\end\05_NIDS\src\e5\stage3_validate.py>) |

每条 Stage 3 记录包含：`x_original`、`x_raw`、`x_repair`、`x_final`、`strategy_raw`、`strategy_final`、`repair_log`、`validation_status`、`detector_output`、`reproducibility_check`、Stage 2 轨迹摘要与条件/样本标识。
