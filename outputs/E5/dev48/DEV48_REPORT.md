# E5 dev48 扩展实验总报告

- 日期：2026-12-29
- 状态：**dev48 的 Stage 1、Stage 2（B0/B1/B2）、Stage 3 全部完成**；pilot12 冻结产物、E0–E4、主报告均未改动，测试集未使用。
- 独立性口径：pilot12 与 dev48 **分别保存、分别汇总**；下方“合并描述统计”只作描述用途，不把 pilot12 称为独立验证集，也不把合并后的 60 条称为干净的 dev60 验证。
- 冻结原则：Prompt 1、Prompt 2、模型配置、34 维特征白名单、B_j、约束规则、B0/B1/B2 反馈条件与最大 2 轮修订上限全部沿用原合同，未做任何修改。

## 1. 样本与运行范围

- `dev48`：48 条冻结 dev 样本（24 PORTSCAN + 24 BRUTE_FORCE），由 `dev60` 中排除 `pilot12` 得到；与 `pilot12` 无交集，并集恰为 60 条。此前 60 条都曾被 legacy v1–v5 探索提示词使用过，所以 dev48 也不是对全部历史探索的干净 holdout；新 Prompt 1/2 只在 pilot12 与 dev48 上按冻结版本运行。
- `max_workers=5`；单次 API `timeout=30s`；`max_attempts=1`；同一样本内轮次严格串行；JSONL 增量追加并 flush；发生异常时停止批次，检查后受控续跑，不静默重采样。
- 实际新增：Stage 1 48 次 + Stage 2 B1 90 次 + Stage 2 B2 96 次 = **234 次 API 调用**（估算约 232 次）；Token 合计 **3,992,989**（估算约 4.0M）；与估算基本一致。

## 2. 三阶段结果

### Stage 1（Prompt 1，纯语义）

- 48/48 API 成功、JSON 合法、Schema 合法、输入/提示词溯源通过；无空策略。
- 修改总数 248，平均 5.17 条/策略（范围 1–10）；increase 123 / decrease 125；low 118 / medium 130 / high 0；比例均值 0.1536（范围 0.05–0.50）。
- Top 特征：Fwd IAT Mean 36、Flow IAT Mean 28、RST Flag Count 26、Bwd IAT Mean 19、Flow IAT Std 19、Fwd IAT Max 19。
- 48 次调用，401,990 tokens（348,672 prompt + 53,318 completion），API 累计 237.298 s，5 并发墙钟 53.26 s；无超时、无重试。
- 结论：**结构稳定性复现**；Schema 通过不等价于语义正确或具有规避方向性，策略的实际可执行性与检测效果由 Stage 2/3 检验。详细见 [STAGE1_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE1_DEV48.md>)。

### Stage 2（Prompt 2，反馈迭代）

| 指标 | B0 | B1 | B2 |
|---|---:|---:|---:|
| 样本数 | 48 | 48 | 48 |
| 最终 accepted | 46/48 | **48/48** | 47/48 |
| final rejected | 2 | 0 | 1 |
| 翻转 / ASR | **0/48** | **0/48** | **0/48** |
| PPR macro（x_final） | 0.8521 | **1.0000** | 0.9392 |
| PPR micro | 0.8387 | **1.0000** | 0.9528 |
| 修复样本数 / 48 | 39 | 5 | 13 |
| 修复距离 L∞ 标准化均值 | 0.2210 | 0.0071 | 0.0981 |
| zero-realized 请求数 | 4 | 0 | 1 |
| 平均 P(BENIGN) clean → 全部最终端点 | 0.004227 → 0.004821 | 0.004227 → 0.004911 | 0.004227 → 0.005541 |
| 平均 P(BENIGN) 仅已评估变体 | 0.005030（46） | 0.004911（48） | 0.005659（47） |
| Prompt 2 调用 / tokens | 0 / 0 | 90 / 1,711,523 | 96 / 1,879,476 |
| API 累计耗时 / 墙钟 | 0 / — | 525.591 s / 269.709 s | 648.317 s / 185.206 s |

B1/B2 的 Prompt 2 完整性检查均为 `integrity_ok=true`；B1 的反馈来源只含 `constraint_feedback` 与 `semantic`，没有任何检测器信息；B2 才包含 `detector_feedback`。详细见 [STAGE2_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE2_DEV48.md>)。

**异常记录（均未重采样）**：

| 条件/样本 | 轮次 | 原因 | 冻结合同下的最终端点 |
|---|---:|---|---|
| B1 `E5-BF-08` | 2 | `finish_reason=length`，3000 token 上限导致 JSON 截断（网络正常） | `stop_reason=json_invalid`，保留第 1 轮已执行状态 |
| B2 `E5-BF-05` | 2 | `SSLError / UNEXPECTED_EOF_WHILE_READING`（疑似瞬时 TLS/网络中断） | `stop_reason=api_failure`，保留第 1 轮已执行状态 |
| B2 `E5-BF-24` | 2 | API/JSON/Schema 成功，但 `revise` 与上一轮可执行策略完全相同 | `stop_reason=consistency_invalid`（`revise_identical_to_previous`），保留第 1 轮已执行状态 |

### Stage 3（纯 Python 执行与评估）

- 144 条执行记录（3 条件 × 48），全部终点策略 `schema_valid=true`；B0 46/48、B1 48/48、B2 47/48 最终 accepted；所有样本 `x_repair` 域约束 48/48 通过。
- **144/144** 条重放与 dev48 Stage 2 final records 逐位一致：向量与检测概率最大绝对差均为 **0.0**；accepted、状态码、预测类别与翻转标记一致；三条件汇总与 Stage 2 summary 交叉校验全部通过。
- 最终翻转全部为 **0/48**；ASR 均为 0。
- Stage 3 无任何 LLM/API 调用；本地执行约 6.42 s。详细见 [STAGE3_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE3_DEV48.md>)。

## 3. pilot12 与 dev48 分开对比

下表不混合两个阶段；pilot12 数字来自原有冻结结果，dev48 为本轮新增结果。dev48 的 P(BENIGN) 用“全部最终端点”，括号内给出仅已评估值差异见上表。

| 条件 | pilot12 accepted / ASR / PPR / P(BENIGN) | dev48 accepted / ASR / PPR / P(BENIGN) |
|---|---|---|
| B0 | 12/12 / 0/12 / 0.8117 / 0.006392 | 46/48 / 0/48 / 0.8521 / 0.004821 |
| B1 | 12/12 / 0/12 / 1.0000 / 0.006390 | 48/48 / 0/48 / 1.0000 / 0.004911 |
| B2 | 12/12 / 0/12 / 0.9603 / 0.005988 | 47/48 / 0/48 / 0.9392 / 0.005541 |

### 合并描述统计（pilot12 + dev48，仅描述性）

| 条件 | n | accepted | ASR | PPR macro | P(BENIGN) clean → final（全部端点） |
|---|---:|---:|---:|---:|---:|
| B0 | 60 | 58/60 | 0/60 | 0.8440 | 0.004454 → 0.005135（已评估 58 条：0.005312） |
| B1 | 60 | 60/60 | 0/60 | 1.0000 | 0.004454 → 0.005207 |
| B2 | 60 | 59/60 | 0/60 | 0.9435 | 0.004454 → 0.005631（已评估 59 条：0.005726） |

**再次强调**：pilot12 参与过 Prompt/Stage 开发与检查，不是独立验证集；合并的 60 条只是描述统计，不得写成干净的 dev60 外部验证。完整机器可读对比见 [pilot12_vs_dev48_descriptive.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\pilot12_vs_dev48_descriptive.json>)。

## 4. 四个问题的回答

1. **LLM 能否稳定生成具有行为语义依据的策略？**
   - 在新 Prompt 1 下，dev48 48/48 结构、字段、白名单、取值范围与输入溯源全部通过，且平均每样本 5.17 条修改、无空策略；这说明**输出结构稳定**，并与 pilot12 的方向一致（仍以 IAT 均值/标准差和 RST/ACK 等时序/标志特征为主）。
   - 但 Schema 合法不证明行为语义正确，也不证明变化方向一定能弱化攻击特征；本轮没有进行逐条人工语义真实性审计，不能把格式稳定夸大为“语义可靠”。
2. **约束反馈能否提高策略的可执行性？**
   - 能，且方向在两个样本集上一致。dev48：B0 accepted 46/48、PPR 0.8521、39/48 需修复；B1 accepted 48/48、PPR 1.0、仅 5/48 需修复。B0 的 x_raw 域约束通过仅 9/48，B1 提升到 43/48（修复后两者均为 48/48）。
   - 与 pilot12 一致：B1 的约束反馈主要把“会被修复器改写的请求”变成“可执行且基本原样保留的请求”，改善的是**可执行性/策略保留率**，不是攻击成功率。
3. **检测器黑盒反馈能否带来额外收益？**
   - dev48 中没有证据显示 B2 稳定优于 B1：两者 ASR 均为 0/48；B2 的 PPR 更低（0.9392 vs 1.0）、最终 accepted 更少（47/48 vs 48/48）、调用更多（96 vs 90）。
   - B2 的最终端点平均 P(BENIGN) 0.005541 高于 B1 的 0.004911（差约 0.00063），但这是极小差异，且 pilot12 中 B2 反而低于 B1（0.005988 vs 0.006390），方向不一致；同时 B2 出现 1 条 API 连接失败和 1 条一致性失败（均保留最后已执行状态），不能据此认定黑盒反馈带来检测规避收益。
4. **策略可执行性提高，是否意味着检测器更容易被误导？**
   - 不等于。dev48 的 B1 虽 48/48 accepted、PPR 1.0、修复只 5 条，仍 0/48 翻转，P(BENIGN) 仅从 0.004227 升到 0.004911；合并描述统计下 B1 甚至达到 60/60 accepted、PPR 1.0，ASR 仍 0/60。B0 的可执行性较低但同样 0/48 翻转。
   - 现阶段更诚实的结论是：**约束反馈改善了策略在冻结特征空间中的可执行性与保留率；没有证据表明可执行性提高会转化为检测器误判。** 可执行性是必要条件之一，不是充分条件。

## 5. 时间、成本与验证

- 新 API 调用 234 次，Tokens 3,992,989；实际与估算（约 232 次、4.0M tokens）基本一致，没有明显偏离。
- API 累计耗时约 1,411.2 s；按 Stage 1/B1/B2 三段调用窗口计算墙钟约 53.3 + 269.7 + 185.2 = 508.2 s；从首次调用到最终调用约 12.2 min（包含失败检查与续跑间隔）。`max_workers=5`，实际峰值并发 5；Stage 1 无超时/重试，Stage 2 共 3 条异常记录，均已归档。
- 独立只读审计：Stage 1 审计通过；Stage 2/3 的核心数值、B1 信息隔离、失败轨迹保留方式与 144/144 复现性通过。审计指出的两项归档元数据问题已修复并重跑纯 Python 汇总：
  - B2 的 `stage2_B2_failures.json` 已合并两条真实失败（`E5-BF-05 api_failure`、`E5-BF-24 consistency_invalid`），不再被续跑覆盖为仅一条；B1 的 failures 文件仅含 `E5-BF-08 json_invalid`。
  - Stage 3 汇总中继承的 Stage 1 成本来源已更正为 dev48（`stage1_dev48_summary.json`，48 次 / 401,990 tokens / 237.298 s），不再沿用 pilot12 来源标签。
  - 修正后 Stage 3 配置 SHA-256 为 `03ddf76afa389c0f8ba85ab5101c1c09a2155a5252ea0e47b8f7f183577788e2`，重跑结果仍为 144/144 可复现、数值不变。所有原始日志、失败记录、配置、汇总、可复现性检查均已落盘。
- 未使用测试集，未修改 pilot12 冻结产物、E0–E4、主报告；未训练 RF/XGB/M3。

## 6. 产物索引

| 内容 | 路径 |
|---|---|
| Stage 1 报告 | [STAGE1_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE1_DEV48.md>) |
| Stage 2 报告 | [STAGE2_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE2_DEV48.md>) |
| Stage 3 报告 | [STAGE3_DEV48.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\STAGE3_DEV48.md>) |
| 冻结配置 | [dev48_stage1_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage1_config.json>)、[dev48_stage2_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage2_config.json>)、[dev48_stage3_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\dev48_stage3_config.json>) |
| Stage 3 汇总 | [stage3_summary.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_summary.json>)、[stage3_per_sample.csv](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_per_sample.csv>)、[stage3_executions.jsonl](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\stage3_executions.jsonl>) |
| 可复现性检查 | [stage3_reproducibility_check.txt](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\analysis\stage3_reproducibility_check.txt>) |
| 对比描述统计 | [pilot12_vs_dev48_descriptive.json](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\pilot12_vs_dev48_descriptive.json>)、[pilot12_vs_dev48_descriptive.csv](<F:\project\安全通论\end\05_NIDS\outputs\E5\dev48\metrics\pilot12_vs_dev48_descriptive.csv>) |

## 7. 下一步建议

E5 的 dev48 结果已经足够支撑“可执行性改善成立、检测规避不成立、黑盒反馈无稳定额外收益”的分析主线。接下来应停止继续改 Prompt，转入结果复核与论文撰写；测试集继续保持冻结，若后续使用，只作为最终独立验证，不再用于调参或选择 Prompt。
