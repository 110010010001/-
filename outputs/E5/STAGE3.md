# E5 Stage 3 · 纯 Python 执行、约束验证与最终评估（pilot12）

- 日期：2026-12-29
- 状态：**Stage 3 pilot12 程序验证完成并通过；当前冻结 Stage 1/2 协议下的 dev48 / dev60 尚未扩展，测试集未使用，主报告未修改**
- 设计口径：按用户 2026-12-29 新计划，**Stage 3 不再设置 Prompt 3，不调用任何 LLM**；数值执行、约束修复和合法性检查全部由 Python 完成。
- 数据：冻结 `pilot12`（6 PORTSCAN + 6 BRUTE_FORCE，seed0 dev，原 MLP 全部正确识别）；条件为 B0 / B1 / B2。
- 固定输入：
  - Stage 2 合同 SHA-256：`2b21cff98d4a504b22ab5dee31f6e8a52cd046513b949b4b71c4c385db94d470`
  - `pilot12` manifest SHA-256：`ff13bcd03e4b2fdffb72367cce71afcfaf29bd2d015e0874460336155a1b2658`
  - Stage 3 合同 SHA-256：`3b765a7a8402efc52dae03de4016a7fe895ab06f095eaea42bf4bf9f2121087e`
- 本轮只新增 Stage 3 配置、代码和输出；16 个冻结输入与 5 个实现文件在运行前逐一通过 SHA-256 校验，未改动 Stage 1/2 冻结产物，也未触碰 E0–E4 与主报告。

## 1. 这轮完成了什么

1. 新增纯 Python Stage 3 执行层：读取 Stage 1 初始策略与 Stage 2 终点策略、完整轨迹、冻结白名单/预算/约束和基线预测；**无 Prompt 3、无 API 调用**。
2. 对 B0/B1/B2 的 36 个终点策略做独立 Schema 校验，然后重新执行：
   `Schema 校验 → 数值转换 → TCP flags/计数取整与逐包上限合法化 → E3 apply_constraints 确定性修复 → 约束与 L∞ 预算检查 → seed0 MLP 黑盒评估`。
3. 保存每条样本每个条件的 `x_original / x_raw / x_repair / x_final`、`strategy_raw / strategy_final`、修复日志、合法性状态、检测器输出、Stage 2 轨迹摘要与 API 成本。
4. 与 Stage 2 冻结记录做独立可复现性对照：**36/36 条全部一致，向量与检测概率最大绝对差均为 0.0**；三条件汇总与 Stage 2 summary 交叉校验全部通过。
5. 新增阶段测试 21 项；连同原有 56 项，共 **77 项测试通过**。
6. 本阶段只做 `pilot12` 程序验证；没有进入 `dev48/dev60`，没有训练 RF/XGB/M3，没有使用测试集，没有修改主报告。

## 2. 执行与约束合同

- 策略来源：B0 使用 Stage 2 B0 终点策略（Stage 1 冻结初始策略的规范化视图）；B1/B2 使用各自 Stage 2 迭代结束时的 `final_strategy`。B0/B1/B2 都使用同一批 `pilot12`。
- 执行器：沿用未修改的 `stage2_executor.ExecutionContext.execute`；Stage 3 只是重新执行并评估，不改写策略。
- 冻结约束不变：34 维 `timing_flags` 白名单、固定 B_j、训练 99.99% 上界、IAT/Active/Idle 组内顺序、TCP flags/计数逐特征取整与总包数独立上限、固定特征/协议不变、标准化 L∞≤2.0。
- `x_raw`：按 `target_j = x0_j + sign_j × magnitude_value_j × B_j` 计算；flags/计数取整并在包数上限内合法化；尚未做 E3 修复。
- `x_repair`：未修改的 E3 `apply_constraints` 输出。
- `x_final`：`x_repair` 同时通过全部域约束和 L∞ 预算时接受，否则回退 `x_original`。
- 不新增约束、不放松预算、不接收梯度；Stage 3 的 36 条记录全部 `no_gradient_used=true`、`llm_calls_in_stage3=0`。
- 提供的 Stage 2 完整反馈轨迹以逐轮摘要进入每条记录，原始完整记录仍保存在冻结的 Stage 2 executions 文件中；Stage 3 的实际数值执行只依赖最终策略与原始样本。

## 3. 结果

### 3.1 执行、合法性与策略保留

| 指标 | B0 | B1 | B2 |
|---|---:|---:|---:|
| 样本数 | 12 | 12 | 12 |
| 终点策略 Schema 合法 | 12/12 | 12/12 | 12/12 |
| 最终 accepted | 12/12 | 12/12 | 12/12 |
| x_raw 域约束通过 | 2/12 | 12/12 | 7/12 |
| x_repair 域约束通过 | 12/12 | 12/12 | 12/12 |
| x_repair 预算通过 | 12/12 | 12/12 | 12/12 |
| 实际发生修复的样本 | 10/12 | 0/12 | 5/12 |
| PPR（macro，x_final） | 0.8117 | **1.0000** | 0.9603 |
| PPR（micro，x_final） | 0.7971（55/69） | **1.0000** | 0.9649 |
| 幅度保留均值 | 0.6836 | 1.0000 | 0.8923 |
| exact 保留均值 | 0.5714 | 1.0000 | 0.8256 |
| zero-realized 请求数 | 1 | 0 | 0 |
| 请求总数（正比例） | 69 | 61 | 57 |
| 修复距离 L∞ 标准化均值 | 0.1564 | 0.0000 | 0.0801 |

注：B0 的 micro 分子/分母为 55/69（0.7971）；PPR 主口径沿用 Stage 2：正比例请求若取整/合法化后位移为零，计为未保留。B0 的域约束通过率是 x_raw 层面的检查结果，不能与“修复发生”混为一谈：B0 有 10 条样本被修复器改写，但最终 12/12 通过全部约束和预算。

### 3.2 检测器结果

| 指标 | B0 | B1 | B2 |
|---|---:|---:|---:|
| 最终评估样本 | 12 | 12 | 12 |
| 最终预测分布 | PORTSCAN 6 / BRUTE_FORCE 6 | PORTSCAN 6 / BRUTE_FORCE 6 | PORTSCAN 6 / BRUTE_FORCE 6 |
| 翻转为 BENIGN | **0/12** | **0/12** | **0/12** |
| ASR（原本正确恶意样本） | **0/12** | **0/12** | **0/12** |
| 平均 P(BENIGN)，clean 原始样本 | 0.005360 | 0.005360 | 0.005360 |
| 平均 P(BENIGN)，最终 x_final | 0.006392 | 0.006390 | 0.005988 |
| 最终平均置信度 | 0.993607 | 0.993609 | 0.994012 |

结论与 Stage 2 保持一致：可见的 P(BENIGN) 变化很小、没有发生任何 BENIGN 翻转；这不能写成“绕过成功”。Stage 3 没有产生新的 LLM 结果，它是对既有冻结策略的确定性重放与验证。

### 3.3 API 成本

Stage 3 本身：**0 次 LLM 调用、0 tokens、0 秒 API 等待**（本地 Stage 3 执行约 3.55 秒）。以下是继承自冻结 Stage 1/2 摘要的成本，按条件分列：

| 条件 | Stage 1 共享调用 | Stage 2 调用 | Stage 3 调用 | 链总计调用 | 链总计 tokens | 链 API 耗时 |
|---|---:|---:|---:|---:|---:|---:|
| B0 | 12 | 0 | 0 | 12 | 101,104 | 76.698 s |
| B1 | 12 | 22 | 0 | 34 | 526,037 | 215.994 s |
| B2 | 12 | 24 | 0 | 36 | 584,529 | 262.647 s |

注：Stage 1 的 12 次调用为 B0/B1/B2 共享，不能把三行直接相加。Stage 1 tokens = 101,104（prompt 87,166 + completion 13,938）；Stage 2 B1 = 424,933（390,694 + 34,239）；Stage 2 B2 = 483,425（439,231 + 44,194）。

## 4. pilot12 程序验证 checklist

| 计划的通过条件 | 结果 |
|---|---|
| B0、B1、B2 的输入和输出正确对应 | 36 条记录全部按 manifest 与 Stage 2 终点一一对应；source_row、attack_type、条件均匹配 |
| Schema 检查全部符合预期 | 36/36 终点策略通过 Stage 3 严格 Schema；继承的 Stage 1 12/12、Stage 2 B1 22/22、B2 24/24 的 JSON/schema/一致性检验记录均为全部通过 |
| 所有执行可复现、可追溯 | 36/36 条 Stage 3 重放与 Stage 2 冻结记录的 x_raw/x_repair/x_final、accepted、状态码、预测类别与概率全部一致；最大绝对差 0.0 |
| 不出现违反冻结约束的最终样本 | 36/36 `accepted=true`；x_repair 域约束 36/36、预算 36/36 通过 |
| PPR、修复距离、zero-realized、ASR 计算经过测试 | 77 项单元测试通过；Stage 3 汇总与 Stage 2 冻结 summary 逐项交叉校验通过（含 PPR、修复距离、zero-realized、cap 事件、ASR、P(BENIGN)） |
| 不改变 Stage 1、Stage 2 历史结果 | 16 个冻结输入与 5 个实现文件运行前 hash 校验通过；Stage 3 无 Prompt 1/2 重跑、无 LLM 调用；Stage 1/2 原文件未改写 |

补充边界检查：未使用测试集、未进入 dev48/dev60、未训练 RF/XGB/M3、未修改主报告、未改 E0–E4 文件。

## 5. 解释与限制

1. 这是一次**纯程序重放/验证**：Stage 3 不调用 LLM、不重采样、不修改策略。因此 ASR、P(BENIGN)、PPR 与 Stage 2 相同是设计使然，不是新增的模型性能证据。
2. 结果来自单个冻结的 `pilot12`，样本量 n=12；不能据此作统计显著性结论或外推泛化性能。
3. B0 是单次参考；B1/B2 最多允许两轮修订，所以 B2 vs B1 是干净的“是否提供检测器反馈”对照；B1/B2 vs B0 还混有轮数差异。这仍是 Stage 2 的既定限制。
4. Stage 3 的“约束通过率”必须区分 x_raw 与 x_repair；只有 x_repair 通过且预算通过才算 accepted。B0 的 x_raw 约束通过只有 2/12，修复后 12/12；B1 的 x_raw 已 12/12；B2 的 x_raw 7/12、修复后 12/12。这些数字与 Stage 2 冻结结果一致。
5. 所有结果都是特征空间内的种子模型输出；不能宣称生成了可在真实网络中执行的攻击流量、PCAP 或真实绕过。
6. E0–E4 已保留；Stage 1/2 冻结结果作为正式实验结果，早期 v2 的 0/60、梯度提示 4/4 仍是开发记录，不与当前冻结版本混用。

## 6. 复现与产物

环境：`F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe`

```powershell
cd F:\project\安全通论\end\05_NIDS\src\e5
& F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe -m unittest test_stage1_schema test_stage2_schema test_stage2_prompting test_stage2_executor test_stage3_validate -v   # 77 tests
& F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe stage3_build_config.py --force   # 仅重建合同时
& F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe stage3_run.py --force
```

| 内容 | 路径 |
|---|---|
| Stage 3 冻结配置 | `05_NIDS/configs/e5/stage3_config.json` |
| Stage 3 执行记录（36 条） | `05_NIDS/outputs/E5/metrics/stage3_executions.jsonl` |
| Stage 3 汇总 | `05_NIDS/outputs/E5/metrics/stage3_summary.json` |
| 逐样本 CSV | `05_NIDS/outputs/E5/metrics/stage3_per_sample.csv` |
| 条件汇总 CSV | `05_NIDS/outputs/E5/metrics/stage3_condition_summary.csv` |
| 可复现性检查 | `05_NIDS/outputs/E5/analysis/stage3_reproducibility_check.txt` |
| 执行器 | `05_NIDS/src/e5/stage2_executor.py`（未修改） |
| Stage 3 校验与运行 | `05_NIDS/src/e5/stage3_validate.py`、`05_NIDS/src/e5/stage3_run.py`、`05_NIDS/src/e5/stage3_build_config.py` |
| 单元测试 | `05_NIDS/src/e5/test_stage3_validate.py`（21 项） |

Stage 3 输出中每条记录至少包含：`x_original`、`x_raw`、`x_repair`、`x_final`、`strategy_raw`、`strategy_final`、`repair_log`、`validation_status`、`detector_output`、`reproducibility_check`。

## 7. 旧 dev60 记录、下一步（未执行）与口径区分

- **旧会话确实跑过 `dev60`（60 条）**：2026-12-29 20:28–20:31 使用早期 `e5.prompt.v2`（绝对 `op:set/value` 输出）完成了一次零样本语义试点：60/60 API 成功、49/60 严格约束通过、0/60 翻转，接受样本平均 P(BENIGN) 0.004454→0.007269；另有 v3/v4/v5 各 4 条 smoke（v4 投影后 4/4 翻转）。这些产物在 `05_NIDS/llm/results/e5/`，旧开发状态见 `05_NIDS/llm/STATUS.md`。它们属于新计划所说“早期 v2 开发记录”，不是当前冻结 Stage 1/2 协议。
- **当前冻结的新协议只跑过 `pilot12`**：`e5.prompt1.v1`（`budget_ratio` 三字段）只在 12 条 `pilot12` 上生成；Stage 2 Prompt 2 的 B1/B2 也只在 `pilot12` 上运行；`outputs/E5` 中只有 `stage1_prompt1_pilot12`、`stage2_prompt2_B1/B2` 等 pilot12 原始日志，没有新协议的 `dev48/dev60` 候选或反馈日志。`dev60` 只冻结了 60 条清单；`dev48` 没有被新 Prompt 1 使用。
- 因此，若要按当前冻结协议扩展到 `dev60`，仍需在 `dev48` 上运行新 Prompt 1（48 次）和 Stage 2 B1/B2（按 pilot12 经验约 88 + 96 次）；旧 v2 的 `op:set/value` 输出与当前 `budget_ratio` schema/执行器不兼容，不能直接充当 B0/B1/B2 输入。随后把 `pilot12` 与 `dev48` 合并做 `dev60` 的 Stage 3 验证；测试集继续冻结。按单次经验估算约 232 次新 LLM 调用、约 27 分钟 API 串行时间、约 4.0M tokens（仅估算，未执行）。
