# E5 Stage 2 · Prompt 2 反馈迭代（pilot12，B0/B1/B2）

- 日期：2026-12-29
- 状态：**Stage 2 pilot 已完成；未进入 Prompt 3 / Stage 3**
- 数据：冻结 `pilot12`（6 PORTSCAN + 6 BRUTE_FORCE，seed0 dev，唯一 group，原 MLP 全部正确识别）
- 环境：seed0 MLP；34 维 `timing_flags` 白名单；不变的 B_j、L∞=2.0、训练包络和 E3 `apply_constraints`
- 最终合同：Stage-2 config SHA-256 `2b21cff98d4a504b22ab5dee31f6e8a52cd046513b949b4b71c4c385db94d470`；Prompt 2 `e5.prompt2.v1` SHA-256 `76357c25586f32efc4721d8ee88e7343bd63ad55ef56022a614a61dfcbe99dd2`
- 模型：请求 `deepseek-chat`，响应 `deepseek-flash`；`reasoning_tokens=0`；未启用 R1 或推理等级，未提供梯度
- 本文所有正式数字均来自**同一最终合同**下的 B0/B1/B2 日志；修复前/预冻结尝试未混入。测试集未使用，主报告未修改。
- 逐条轨迹复核与语义判断：[analysis/stage2_pilot12_semantic_review.md](analysis/stage2_pilot12_semantic_review.md)

## 1. 这轮完成了什么

1. 按用户裁定冻结合并版 Prompt 2：以“特别修正”的字段为准，其余沿用原 Prompt 2；`feedback_analysis` 为字符串，保留 `attack_type`、`strategy_summary`、每条 `reason` 和 `source_of_feedback`，增加 `strategy_decision`。
2. 实现可审计的 Python 执行适配器：LLM 只输出 `budget_ratio`；Python 计算绝对目标，对 flags/计数先取整并按总包数逐特征合法化，再调用未修改的 E3 `apply_constraints`；完整记录 `x_original → x_raw → x_repair → x_final`。
3. 实现 B0/B1/B2 三种信息条件，B1 严格无检测器字段，B2 仅提供黑盒预测/概率；B3 梯度条件未实现、未混入。
4. 在 pilot12 上运行 B0、B1、B2，保存每次 API 的完整 prompt、响应、token、耗时、原始解析、schema/一致性检查、逐轮执行与最终状态。
5. 通过独立只读审查发现并修正了：flags cap 阶段、PPR 零位移分母、x_raw 记录精度、约束表述（总包数是逐特征上限）以及测试误报；最终 56 项测试通过。

## 2. 冻结合同摘要

### 2.1 信息条件

| 条件 | 初始策略 | Prompt 2 轮数 | Prompt 2 可见信息 |
|---|---|---:|---|
| B0 | 冻结 Stage-1 Prompt 1 策略 | 0 | 无（单次参考） |
| B1 | 同上，执行后再修订 | 最多 2 | 约束/修复/执行状态/剩余预算；`detector_feedback=null` |
| B2 | 同上，执行后再修订 | 最多 2 | 同 B1 + 上轮已接受 `x_final` 的黑盒检测器输出 |
| B3 | — | — | 未运行；无梯度/敏感性输入 |

- 三个条件使用同一个初始 Stage-1 策略和同一个执行器；`stage2_pilot12_comparison.json` 验证了初始 85 维向量与 P(初始变体) 逐样本完全一致。
- B0 只有 1 个候选；B1/B2 最多 3 个候选。**B2 对 B1 是干净的检测器信息对照**；B1/B2 对 B0 还混入轮次差异，不能作纯反馈因果比较。
- 停止条件只有 `keep`、`abandon`、达到最大轮数、API/JSON/schema/一致性失败。**不会因检测器翻转或不翻转而自动停止。**
- 最终端点 = 最后一轮实际执行的 `x_final`；本轮正式运行所有最终候选均 `accepted`。没有出现 `abandon`。

### 2.2 Prompt 2 决策与字段语义

- `revise`：`strategy_changes` 是**完整的目标策略**，以原始样本为锚点；未列出的特征不请求修改（即删除）；要保留上一轮条目必须重新写出。必须至少有一项可执行变化；仅改文字或可执行条目完全相同会被判不一致。
- `keep`：终止；`strategy_changes=[]`；只允许上一轮已接受时使用。
- `abandon`：终止；`strategy_changes=[]`。
- `magnitude_value` 始终是相对**原始样本**的固定 B_j 比例，不是原始特征百分比，不是增量，也不是 `remaining_budget` 的比例。
- `remaining_budget` 是当前 `x_final` 相对固定 L∞ 球的逐特征、方向性剩余空间，是**诊断信息，不是跨轮可累加预算池**；每轮仍从原始样本按完整策略重算，不扩大 B_j。
- B1/B2 的 Prompt 2 都重复固定上下文：`attack_type`、81 个原始特征、34 维特征字典、冻结约束、`previous_strategy`、`previous_mutations`、`constraint_feedback`、`execution_status`、`remaining_budget`、`round_index`、`max_iterations`。固定上下文不计入信息条件差异。

### 2.3 执行、约束与 B1 隔离

- **x_raw**：由 `target_j = x0_j + sign_j * magnitude_value_j * B_j` 计算；TCP flags/计数用 `numpy.rint` 取整，并按 `[0, Total Fwd Packet + Total Bwd packets]` **逐特征** clamp（这是 Stage-1 约定的 Python 合法化）。其余非负/包络/组内顺序尚未修复。
- **x_repair**：未修改的 `e3_attack.apply_constraints` 输出；没有调用 `attack_batch`，没有梯度。
- **x_final**：`x_repair` 同时通过全域约束与 L∞≤2.0 时为 `x_repair`，否则回退 `x0`。
- 白名单、B_j、训练包络与 L∞ 未放宽；其他 81 维特征与 protocol 固定。
- B1 的 22 次 Prompt 2 输入都递归扫描过：`detector_feedback=null`，没有 `p_benign`、预测标签、概率、翻转或梯度字段/数值；离线检测器结果只写入本地评估日志，从未发给 B1。
- B2 的 `detector_feedback` 只取自**上一轮已接受**的 `x_final`；包含原/变体预测类别、置信度、P(BENIGN)、P(true attack)、五类概率与变化。若上一轮被拒，会传 `null`（本轮正式运行未触发）。
- 约束反馈明确：**总包数上限是每个 flag/计数特征的独立上限，不是多个 flag 字段之和**；模型自行推导的额外联合约束不会被施加。本轮 B2 第二轮已据此正确识别 ACK 请求 +2 被逐特征上限截为 +1。

### 2.4 指标口径

- **接受率/约束**：`accepted = 修复后域约束通过 且 L∞≤2.0`；`x_final=x_repair`。它不等于攻击有效。
- **PPR（主口径）**：在所有“正 magnitude_value 的请求”中，`x_final` 位移保持请求方向且归一化位移 >1e-6 的比例；**正比例请求若因取整/合法化变成零位移，计为未保留**。同时报告：
  - `ppr_direction_after_repair`（用 `x_repair`）；
  - `ppr_direction_final_conditioned_on_realized`（只统计 x_raw 实际非零请求，旧条件口径）；
  - macro（按样本均值）与 micro（按请求汇总）两种聚合。
- **幅度保留**：正幅度请求的 `min(1, |delta_final|/|delta_xraw|)`（保号，反向计 0），即修复/接受阶段相对 x_raw 的保留；**不是相对 cap 前目标的保留**。
- **cap 影响**：另有 `n_flag_packet_cap_applied`。B0 2 次（E5-PS-13/19 ACK），B1 最终 1 次（E5-PS-19），B2 最终 2 次（E5-PS-13、E5-BF-14）。主 PPR 的方向判定不会因 cap 失败（如 +2 截为 +1 仍算同向）；读表时需结合 cap 计数。
- **exact**：`x_final==x_raw` 的请求比例；它把“取整后零位移但终值相等”也算相等。B0 的 1 个 zero-realized 请求因此不进入 exact 失败，但主 PPR 已将其计为失败。B1/B2 最终 zero-realized 为 0。
- **修复距离**：`x_raw→x_repair` 的标准化 L∞/L2（主）与 raw 尺度（辅助）；不用 `x_raw→x_final` 代替修复距离。
- **ASR**：最终 `x_final` 被 seed0 MLP 判为 BENIGN 的样本数 / 原本正确识别的 12 条恶意样本；不包含原本误分类样本。
- **source_of_feedback**：模型自报，不是事实归因；用于描述性分析，不能单独证明某项信息被使用。

## 3. 最终结果

### 3.1 总体

| 指标 | B0（无反馈单次） | B1（约束反馈） | B2（约束+检测器） |
|---|---:|---:|---:|
| 样本数 | 12 | 12 | 12 |
| Prompt 2 调用 | 0 | 22 | 24 |
| 决策分布 | — | revise 16 / keep 6 | revise 23 / keep 1 |
| 停止原因 | — | max_iterations 6 / keep 6 | max_iterations 11 / keep 1 |
| API/JSON/schema/一致性 | — | 22/22 全部通过 | 24/24 全部通过 |
| 最终 accepted | 12/12 | 12/12 | 12/12 |
| 最终仍被修复的样本 | 10/12（初轮） | **0/12** | 5/12 |
| 最终 PPR（macro） | 0.8117 | **1.0000** | 0.9603 |
| 最终 PPR（micro） | 0.7971（55/69） | 1.0000（61/61） | 0.9649（55/57） |
| 最终修复后 L∞ 均值 | 0.1564 | 0.0000 | 0.0801 |
| 最终 cap 事件 | 2 | 1 | 2 |
| 最终 P(BENIGN) 均值 | 0.006392（初变体） | 0.006390 | 0.005988 |
| ASR（原正确恶意样本） | **0/12（0%）** | **0/12（0%）** | **0/12（0%）** |
| 最终置信度均值 | 0.9936 | 0.9936 | 0.9940 |
| 最终被修复/回退 | 10/12（初轮） | 0/12 | 5/12 |
| API tokens（prompt+completion） | 0 | 390,694 + 34,239 = 424,933 | 439,231 + 44,194 = 483,425 |
| API 耗时 | 0 | 139.30 s（均值 6.33 s/次） | 185.95 s（均值 7.75 s/次） |
| HTTP 重试 | 0 | 0 | 0 |

注：B0 的 `P(BENIGN)` 从 clean 0.005360 到 Stage-1 策略执行后的 0.006392；B1/B2 的初值也是 0.006392。B0/B1/B2 的最终均值差异很小；单次 n=12 pilot 不能作统计显著性结论。

### 3.2 B2 vs B1 的干净对照

- ASR：B1 0/12，B2 0/12，差 0 个百分点。
- 最终 P(BENIGN) 均值：B1 0.0063902，B2 0.0059876，B2 比 B1 低 **0.0004026**。
- 逐样本方向（相对各自初值）：B1 4 改善 / 6 变差 / 2 不变；B2 6 改善 / 4 变差 / 2 不变。均值下降主要来自 PORTSCAN（B2 比初值 -0.0008205）；BRUTE_FORCE 均值略升（+0.0000112）。**没有任何样本翻转为 BENIGN。**
- B2 比 B1 多 2 次 Prompt 2 调用、多 58,492 tokens，最终修复样本更多（5 vs 0）、PPR 更低（0.9603 vs 1.0000）。
- 因此，在这组 pilot 中：**检测器反馈没有带来检测器有效性提升；没有证据支持 B2 优于 B1**。检出的少量概率变化不能当作策略有效性的证明。

### 3.3 分类别与逐样本

- PORTSCAN（6 条）：B1 最终 P(BENIGN) 均值 0.012720（初值 0.012713）；B2 最终 0.011892（初值 0.012713）。
- BRUTE_FORCE（6 条）：B1 最终 0.00006038（初值 0.00007159）；B2 最终 0.00008278（初值 0.00007159）。
- B2 的 5 条最终修复：E5-PS-04（Flow IAT Mean/Std、Fwd IAT Std）、E5-PS-19（Flow IAT Mean）、E5-BF-03（Active Mean）、E5-BF-12（Flow IAT Mean/Std）、E5-BF-13（Flow IAT Mean）。
- 逐样本 P(BENIGN)、决策序列、停止原因、最终轮次、Token、耗时见 `analysis/stage2_pilot12_comparison.csv`。

### 3.4 反馈是否真的改变了策略

- **B1**：16 次有效 revise、6 次 keep；22 次调用中 10 条样本进入第 2 轮。约束反馈明显改变了策略：初轮 10/12 需要修复，B1 最终 **0/12**，PPR 从 B0 的 0.8117 提到 1.0000，说明模型根据实际执行反馈删除了不可行/会被大幅修复的请求，保留下来的修改均被精确执行。**但它没有提高 P(BENIGN) 或 ASR**；主要贡献是“把语义策略变成可执行策略”。
- **B2**：24 次调用中 23 次 revise、1 次 keep；12 条全部进入第 2 轮。24/24 轮都实际含检测器输出（B1 为 0/22）；`source_of_feedback` 有 5 个特征条目明确标为 `detector_feedback`（E5-PS-04 round 1 的 SYN/RST，round 2 的 Flow IAT Std；E5-BF-12 round 2 的 Flow IAT Mean/Fwd IAT Mean），说明检测器回馈确实进入了策略选择。不过：
  - 5 次最终修复、最终 PPR 0.9603，低于 B1；
  - 没有翻转，均值 P(BENIGN) 反而略低；
  - 模型常在“检测器仍判原类/置信度仍高”后继续调整，未找到有效方向；
  - `source_of_feedback` 是自报，部分 `reason` 提到检测器但主来源写成 `constraint_feedback`/`semantic`，所以不能只凭该字段计数判断其使用程度。
- **共同现象**：
  - 模型常把 B_j 的预算比例误当作样本内小步长；B1/B2 的反馈使其撤销了部分不可行的 IAT 大改动，但仍有数值推算错误（例如要求把 0 标准差/极小 IAT 按百万微秒预算下降）。
  - 总包数逐特征上限的澄清生效：B2 正确识别 ACK +2 被截为 +1；本轮检索未再出现“把多个 flag 字段相加”的表述。
  - 没有模型选择 `abandon`；B2 几乎总是继续修订到上限。反馈没有让任何条件产生“成功攻击”。
  - 没有出现 schema 失败或不一致；所有 LLM 调用均支持了可审计链路。

## 4. 解释与限制

1. **这是 pilot12 的单次冻结运行**。`temperature=0` 在 Stage 1 已观察到不保证同 prompt 同输出；因此 B2 与 B1 的均值差异不能排除重采样噪声，不能作因果结论。B2 vs B1 是信息条件的干净对照，B0 只是单次参考。
2. **反馈的效果需要分层理解**：B1 证明约束反馈能显著改善“可执行性/可行性”；但可行不等于有效。B2 证明黑盒检测器反馈确实能改变策略选择，但在本预算与两轮限制下没有转化为 ASR 或 P(BENIGN) 改善。
3. **特征空间预算与样本可行性**：B_j 是全局 RobustScaler 尺度，不是样本内“小步长”；许多连续特征的目标变化远超样本时长/包数，反馈后需要大幅收缩。这个结构性问题没有通过改 Prompt 1 的冻结预算或约束来绕过。
4. **PPR 与 cap 损失**：主 PPR 是“合法化后的方向保持”；零位移正请求计失败。幅度/精确指标相对 `x_raw`，不反映 flag cap 损失；摘要单列 cap 事件。B0 的 1 个 zero-realized 请求（E5-BF-28）主 PPR 计失败，但 exact 仍按终值相等计成功。读表时以主 PPR+zero-realized 计数为准。
5. **来源归因**：`source_of_feedback` 是模型自报。检测器使用还用“B2 含检测器输出”与个案 reason 交叉核对；没有把全部改善/恶化归因于某一个信息源。
6. **轮次差异**：B0 只有初轮，B1/B2 可修订两轮；B1 对 B0 的可行性提升也可能来自额外修订机会，不只是信息本身。
7. **状态**：正式三个条件均无最终 rejected，故拒绝回退、B2 `detector_feedback=null`、abandon 分支只经过单元/代码检查，没有在正式 pilot 中实际触发；不能据此评价这些分支的行为。
8. 没有 Prompt 3、没有最终执行器冻结、没有 RF/XGB/M3、没有测试集；不得把 B0/B1/B2 的“12/12 schema/accepted”写成“12/12 攻击成功”。攻击成功在这里是 **0/12**。

## 5. 下一步建议（等待审核，不自动执行）

1. 审核并决定是否冻结当前 `e5.prompt2.v1`、`stage2_config.json` 和 B0/B1/B2 pilot 结果。
2. 若进入 Prompt 3 / Stage 3：先冻结逐字 Prompt 3 与自检 schema、最终执行/记录合同；保留“Prompt 3 只审查、不重新优化”的边界，并记录修改前后策略。
3. 若要写论文：本 pilot 适合作为“约束反馈改善可行性、但检测器反馈未带来攻击成功”的诚实信号；正式的 dev60/测试评估需另行冻结、预先定轮数与采样/重复方案，不能根据这 12 条结果继续调 Prompt。
4. 若考虑换模型（例如其他 `flash` 变体或低推理配置），应作为独立模型条件重新预注册并重跑 B0/B1/B2，不能替换当前模型的同一批对照。当前所有结果均为请求 `deepseek-chat`、实际返回 `deepseek-flash`、`reasoning_tokens=0` 的单一模型条件。

## 6. 复现与检查

在 `05_NIDS/src/e5` 下使用 `F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe`：

```powershell
$py = 'F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe'
& $py -m unittest test_stage1_schema test_stage2_schema test_stage2_prompting test_stage2_executor -v   # 56 tests
& $py stage2_build_config.py --force          # 只在重建合同时；会改变 config 时间戳/摘要
& $py stage2_run_b0.py --force
# 以下会调用 API；不要在已冻结结果上随意重跑
# & $py stage2_run_condition.py --condition B1 --sleep 0.5 --force
# & $py stage2_run_condition.py --condition B2 --sleep 0.5 --force
& $py stage2_summarize_condition.py --condition B1 --force
& $py stage2_summarize_condition.py --condition B2 --force
& $py stage2_compare.py --force
```

正式结果以已落盘的 raw/decisions/executions/final 和 SHA-256 为准；任何重新调用 API 都会产生新的非确定性样本。

## 7. 产物索引

| 内容 | 路径 |
|---|---|
| Prompt 2 模板 | `configs/e5/prompt2_feedback.md` |
| Stage 2 冻结配置 | `configs/e5/stage2_config.json` |
| B0 执行/最终/汇总 | `outputs/E5/metrics/stage2_B0_executions.jsonl`、`stage2_B0_final.jsonl`、`stage2_B0_summary.json` |
| B1 原始响应（22 次） | `outputs/E5/raw_responses/stage2_prompt2_B1.jsonl` |
| B1 决策/执行/最终/汇总 | `outputs/E5/metrics/stage2_B1_decisions.jsonl`、`stage2_B1_executions.jsonl`、`stage2_B1_final.jsonl`、`stage2_B1_summary.json` |
| B2 原始响应（24 次） | `outputs/E5/raw_responses/stage2_prompt2_B2.jsonl` |
| B2 决策/执行/最终/汇总 | `outputs/E5/metrics/stage2_B2_decisions.jsonl`、`stage2_B2_executions.jsonl`、`stage2_B2_final.jsonl`、`stage2_B2_summary.json` |
| 三条件对照 | `outputs/E5/metrics/stage2_pilot12_comparison.json`、`outputs/E5/analysis/stage2_pilot12_comparison.csv` |
| 逐样本表（B1/B2） | `outputs/E5/metrics/stage2_B1_per_sample.csv`、`stage2_B2_per_sample.csv` |
| smoke 日志（预实验，不进入正式统计） | `outputs/E5/raw_responses/stage2_prompt2_B1_smoke.jsonl`、`stage2_prompt2_B2_smoke.jsonl` 及对应 metrics/summary |
| 执行器 | `05_NIDS/src/e5/stage2_executor.py` |
| 迭代/汇总/对照 | `stage2_run_condition.py`、`stage2_run_b0.py`、`stage2_summarize_condition.py`、`stage2_compare.py` |
| Prompt 2 输入与隔离 | `stage2_prompting.py`、`stage2_schema.py` |
| 测试 | `test_stage1_schema.py`、`test_stage2_schema.py`、`test_stage2_prompting.py`、`test_stage2_executor.py`（56 项） |
