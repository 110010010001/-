# E5 Stage 1 · Prompt 1 冻结清单、预算与 pilot12 校验

- 日期：2026-12-29
- 状态：Stage 1 已完成；其后 Stage 2 已在冻结结果上完成，见 [STAGE2.md](STAGE2.md)。本文件保留 Stage 1 时点的记录；“未进入 Stage 2”描述的是 Stage 1 当时范围。
- 本次范围：冻结 `dev60` / `pilot12`，Pre定义 34 维特征的预算 B_j 与约束，冻结 Prompt 1，实现严格 schema 校验，并在 pilot12 上完成 1 条 smoke + 12 条正式生成。
- 严格边界：**没有**执行 Prompt 2、Prompt 3、特征数值写入、`apply_constraints`、修复距离/PPR、变体后检测器评估、RF/XGB、M3 或测试集评估。主报告未改动。

## 1. 本轮完成事项

1. 从冻结来源 `pilot60_source_S20261229.json` 建立正式 `dev60` 与 `pilot12` 清单，补齐 `sample_id`、`source_group_id`、基线预测、`baseline_p_benign`、`feature_hash` 等字段。
2. 以 seed0 训练集 99.99 分位数为上包络，以 E3 同款 RobustScaler 的 scale 计算 34 个特征的 B_j；冻结 L∞=2.0 预算与 E3 兼容约束。
3. 写入并冻结 Prompt 1 `e5.prompt1.v1`：策略输出使用 `feature / direction / magnitude_type=budget_ratio / magnitude_value∈[0,1] / semantic_reason / confidence`，不再使用自由文本 `magnitude`。
4. 实现严格 JSON 解析、schema 校验器（19 个单元测试）以及输入/提示词溯源检查。
5. 在 pilot12 上先运行 1 条 smoke（E5-PS-02），校验通过后串行完成 12 条正式生成，保存原始响应、候选策略、逐样本 schema 指标和汇总指标。
6. 逐条阅读 12 条策略并写入语义复核，明确它不是 ASR 或约束通过率证据。

## 2. 冻结合同清单

### 2.1 来源与 `dev60`

- 来源：`05_NIDS/outputs/E5/source/pilot60_source_S20261229.json`（旧 `05_NIDS/llm/data/pilot_dev_manifest_S20261229.json` 的只读复制）。
- 60 条：30 PORTSCAN + 30 BRUTE_FORCE；全部来自 seed0 `dev`；按唯一 group hash 抽样；原样本均为 MLP 正确识别的恶意样本。
- 正式清单：`manifests/dev60_manifest.csv` / `dev60_manifest.json`。
- 规范化顺序：先 PORTSCAN 后 BRUTE_FORCE，类内按 `source_row` 升序；ID 为 `E5-PS-01..30`、`E5-BF-01..30`。
- 每条记录包含：
  - `sample_id`、`source_row`、`source_group_id`、`attack_type`、`original_label`、`baseline_prediction`、`baseline_p_benign`、`feature_hash`、`split`、`subset`；
  - 另附 `original_label_id`、`baseline_prediction_id`、`baseline_correct`、`baseline_p_true`、`protocol`、`source_manifest_index`。
- `feature_hash`：完整 85 维模型输入（81 个数值特征 + 4 个 Protocol one-hot）按 C 顺序、小端 float32 的 SHA-256。
- 基线检查：60 条全部被 seed0 MLP 正确分类；`baseline_p_benign` 仅写入清单，**不传给 Prompt 1**。

### 2.2 `pilot12`

- 抽选种子：`20261230`；每类 6 条。
- 方法：每类 30 条按数值 `source_group_id` 升序排列，用 `np.random.default_rng(20261230).permutation(30)[:6]` 选出 pilot，其余 48 条为 `dev48`。
- pilot12：`E5-PS-02, E5-PS-04, E5-PS-13, E5-PS-14, E5-PS-19, E5-PS-24, E5-BF-03, E5-BF-12, E5-BF-13, E5-BF-14, E5-BF-28, E5-BF-30`。
- 正式清单：`manifests/pilot12_manifest.csv` / `pilot12_manifest.json`。
- **诚实说明**：这 60 条此前在 legacy 探索中都被旧 v1–v5 提示词跑过，因此 dev60 不是对全部前期工作的干净 holdout。新 Prompt 1 目前只用了 pilot12；dev48 未被新 Prompt 1 使用；test 从未用于生成。本报告不把 pilot12 称为“从未被使用过的样本”。

## 3. 特征预算 B_j 与约束

冻结配置：`configs/e5/stage1_config.json`；人读预算表：`configs/e5/stage1_feature_budgets.csv`。

- 白名单：E3 `timing_flags` 的 34 维：20 个连续时序统计量 + 14 个 TCP flag/计数特征。
- 固定上下文：Flow Duration、Total Fwd Packet、Total Bwd packets、protocol；所有白名单之外的 81 维特征不可修改，也不会被重算。
- B_j 定义：
  - 连续时序特征：`B_j = 2.0 × scaler.scale_j`，单位微秒；
  - 整数 flag/计数特征：`B_j = floor(2.0 × scaler.scale_j)`，单位计数。
  - `scaler` 为 seed0 训练集拟合的 RobustScaler；B_j 是每特征、每方向的原始尺度最大变化，不是所有特征共享的可加总预算。
- Prompt 中只输出 `magnitude_value = r_j ∈ [0,1]`；后续 Python（尚未在 Stage 1 实现）应计算 `Δx_j = sign_j × r_j × B_j`；TCP flags/计数由 Python 取整和合法化，再交给 E3 的 `apply_constraints`。B_j 由配置给定，LLM 不得修改或编造。
- B_j 示例：Flow IAT Mean `2,227,193.125` µs；Fwd IAT Mean `3,937,028.75` µs；SYN Flag Count `4`；ACK Flag Count `40`；PSH Flag Count `14`；Idle Mean `19,924,259` µs。完整 34 行见 CSV。
- 约束：
  1. 非负；不超过训练集 99.99 分位包络。
  2. Flow/Fwd/Bwd IAT、Active、Idle：`min ≤ mean ≤ max ≤ Flow Duration`；std 只要求非负。
  3. TCP flags/计数为非负整数，且 `≤ Total Fwd Packet + Total Bwd packets`。
  4. RobustScaler 规范化空间中 L∞ ≤ 2.0；B_j 是该预算的原始尺度等价。
  5. 白名单之外不可改。
- 包络来源：仅 seed0 train（1,411,088 行）逐特征 `np.percentile(..., 99.99)`，与 E3 一致；副本 `source/train_hi_seed0.npy`。
- 注意：B_j 是全局尺度预算，不等于样本内“小扰动”。对 436–627 µs 的 PortScan 短流，`r=0.05` 的 Flow IAT Mean 预算已是 111,359.7 µs。这个语义校准问题记录在语义复核中，Stage 1 没有因此修改预算或提示词。

## 4. Prompt 1

- 版本：`e5.prompt1.v1`
- 模板：`configs/e5/prompt1_semantic.md`
- 模板 SHA-256：`f55e342e6fcfa4d3b807e900de0694189fb8c9547d27097a3ed04de685812c62`
- 调用方式：每条样本一个 `user` 消息，渲染后即为完整提示词；**没有隐藏 system prompt**。
- 输入占位符只有四类：`attack_type`、`original_features`、`feature_dictionary`、`feature_constraints`。
  - `original_features`：81 个原始数值 + 固定 protocol 说明；
  - `feature_dictionary`：34 维白名单及语义、类型、单位、分组、B_j；
  - `feature_constraints`：白名单、不可变字段、包络、组内顺序、flag 规则、预算规则。
- 不包含：标签、基线预测、P(attack)、P(BENIGN)、检测器梯度、模型权重、迭代反馈。
- 输出字段：`attack_type, strategy_summary, modifications[], expected_effect, potential_constraints[], uncertainties[]`；每条修改固定为 `feature, direction, magnitude_type, magnitude_value, semantic_reason, confidence`。
- 允许空 `modifications` 并解释；空策略在校验器中是合法的，同时会被记为 warning。
- 提示词在 smoke 和正式运行后**没有根据结果修改**。Stage 1 没有用 pilot12 调参调提示词；建议将其作为 Stage 2 前的候选冻结版本，等待审核。

### 4.1 严格校验规则

- 只接受裸 JSON；**不使用**代码围栏/子串回退；任何 Markdown 包裹或额外文字都算 JSON 不合法。
- 顶层字段必须完整且不得多字段；每条修改字段必须完整且不得多字段。
- `attack_type` 必须与输入完全一致；feature 必须在 34 维白名单中且不能重复；`direction ∈ {increase, decrease}`；`magnitude_type == budget_ratio`；`magnitude_value` 必须是有限 JSON 数值（拒绝字符串和布尔）且 `0 ≤ r ≤ 1`；`confidence ∈ {high, medium, low}`；`semantic_reason` 非空。
- JSON 数值中的 `NaN/Infinity` 被拒绝；`magnitude_value=0` 合法但记 warning。
- 校验器与测试：`src/e5/stage1_schema.py`、`src/e5/test_stage1_schema.py`（19/19 通过）。

## 5. 运行记录与结果

### 5.1 API 设置

- Provider：DeepSeek，`https://api.deepseek.com`；请求模型 `deepseek-chat`；响应 `model` 字段实际为 `deepseek-flash`。
- `temperature=0.0`，`max_tokens=2000`，`response_format=json_object`；单进程串行，间隔 0.5 s。
- 计划 12 条；正式运行实际调用 12 次。另有一次独立的 1 条 smoke（同一 E5-PS-02），两批合计 13 次 completion 调用；smoke 不计入 12 条汇总，单独留存。
- 正式运行 12 次 HTTP 尝试全部一次成功，无重试；`finish_reason` 均为 `stop`。

### 5.2 正式 12 条结果

| 指标 | 数值 |
|---|---:|
| API 成功 | 12 / 12 |
| 严格 JSON 合法 | 12 / 12 |
| Schema 合法 | 12 / 12 |
| 输入/提示词溯源通过 | 12 / 12 |
| 空策略 | 0 |
| 修改总数 | 69 |
| 每策略修改数 | 均值 5.75（min 3，max 10） |
| 使用的不同特征 | 18 / 34 |
| confidence | low 33，medium 36，high 0 |
| direction | increase 35，decrease 34 |
| `magnitude_value` | min 0.05，mean 0.143，median 0.15，max 0.25 |
| ratio 分布 | `[0,0.2)` 47 项，`[0.2,0.4)` 22 项 |
| 请求模型 / 返回模型 | `deepseek-chat` / `deepseek-flash` |
| Tokens（prompt / completion / total） | 87,166 / 13,938 / 101,104；平均 8,425/条 |
| 耗时 | 平均 6.39 s/条；总 76.70 s |
| 正式原始日志 | `raw_responses/stage1_prompt1_pilot12.jsonl` |

按类别：

- PORTSCAN：6 条，34 项修改（increase 30，decrease 4）；高频特征为 RST Flag Count(6)、Fwd RST Flags(5)、Flow IAT Mean(4)、Fwd IAT Mean(4)、SYN Flag Count(4)。
- BRUTE_FORCE：6 条，35 项修改（increase 5，decrease 30）；高频特征为 Bwd IAT Mean(4)、Flow IAT Mean(4)、Fwd IAT Mean(4)、ACK Flag Count(3)、Flow IAT Max(3)。
- 全样本 Top：Flow IAT Mean 8、Fwd IAT Mean 8、RST Flag Count 7、ACK Flag Count 5、Flow IAT Max 5、Fwd RST Flags 5、Bwd IAT Mean 4、SYN Flag Count 4。
- 未使用的 16 个白名单特征：Active Max/Min/Std、Bwd IAT Max/Min、Bwd PSH/URG Flags、CWR/ECE/FIN/URG Flag Count、Fwd PSH/URG Flags、Idle Max/Min/Std。

### 5.3 Smoke

- 文件：`raw_responses/stage1_prompt1_smoke.jsonl`；`metrics/stage1_smoke_summary.json`。
- E5-PS-02，1/1 API、JSON、schema、溯源通过；7 项修改。
- **非确定性观察**：smoke 与正式运行使用同一 E5-PS-02、同一渲染提示词 SHA-256、同一模型、同一 `temperature=0.0`，但返回内容不同（smoke 7 项修改 vs 正式 4 项修改）。因此服务商在 `temperature=0` 下不保证逐字确定性；本报告正式结果固定为那次 12 条运行，没有按质量重采。后续比较应固定提示词与采样规则，必要时报告多次重复或明确只报告单次冻结运行。

## 6. 语义复核摘要

完整复核：`analysis/stage1_pilot12_semantic_review.md`。

- 语法与语义完整性合格：12 条都能引用样本数值上下文，解释攻击行为与特征关系；没有空策略、没有越界字段。
- **但不能推出有效规避**：无检测器信息时，模型没有一致的“降低恶意评分”方向。部分 PortScan 策略增加 SYN/RST 或放慢探测节奏，反而更像典型扫描；BruteForce 多数压缩 IAT，可能更像高频重复尝试。PS-19 等少数策略朝常规短连接方向移动。
- **Schema 通过 ≠ 执行约束通过**：模型常提到 Flow Duration、包总数上限，但仍提出可能被夹紧/取整归零的修改。所有 pilot 样本 Active/Idle 全为 0，BF-12/13/14 仍修改相关均值；按冻结组内顺序，单改均值会被压回 0（静态判断，未执行、未修复）。
- **预算比例语义需 Stage 2 校准**：r 很小不代表样本内变化很小；B_j 是全局尺度。
- **跨字段假设**：模型常把“方向性 flag”和“总 flag 计数”当成一致性规则，但冻结的 E3 约束只逐项限制在包总数内，不检查两者联动。后续不能静默新增该约束；若要加入，应作为显式的新约束变体报告。
- 不确定性标注总体诚实：无 high confidence，uncertainties 多次提到无检测器反馈、时长/包数上限和类别内差异；但存在“知道 Active/Idle 为 0 仍修改”的知而不行。

## 7. Legacy 对照与未做事项

- 旧纯语义 `v2` 的 60 条结果（49/60 严格约束、0/60 翻转）仍保存在 `05_NIDS/llm/`，未被本次运行覆盖或删除。它是旧接口（绝对数值操作）的历史基线，不能与新的结构化 budget_ratio Prompt 1 直接视为同一提示词的前后对比；若需要“原始纯语义提示词对照”，应在后续正式对照中把它作为独立条件重新登记。
- 旧的梯度提示 4 条 smoke（修复后 4/4）同样是历史探索，不属于 Stage 1，也不替代 A3/A4。
- 未做：Prompt 2/3、执行器、`apply_constraints` 调用、修复前后距离、PPR、变体后置信度、ASR、RF/XGB、M3、测试集。Stage 1 的“12/12”均指格式/schema，不是攻击成功率。

## 8. 建议下一步

1. 先审核本报告的 Prompt 1、B_j 定义和 12 条策略，确认是否冻结 `e5.prompt1.v1`。
2. Stage 2 开始前冻结 Prompt 2 的逐字模板与反馈 schema（`source_of_feedback` 枚举、轮次、保留/删除字段、停止条件）；先做单纯约束反馈条件，再做检测器反馈条件，不同时混在一起。
3. 实现 Python 执行适配器，明确记录 `x_original → x_requested → x_repair → x_final`；修复后的结果不得反称 LLM 原始输出。Stage 2 要先用约束反馈量化本轮发现的全 0 特征、方向性 flags 一致性和 B_j 校准问题。
4. 继续等待用户审核后再扩展 dev48/dev60；测试集保持未使用。

## 9. 复现与检查命令

在 `05_NIDS/src/e5` 下使用实验解释器 `F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe`：

```powershell
$py = 'F:\project\安全通论\end\04_实验\.venv\Scripts\python.exe'

# schema 单元测试
& $py -m unittest test_stage1_schema -v

# 从 train 重算包络并生成 configs/e5（会覆盖生成物，需 --force）
& $py stage1_build_config.py --force

# 重建 dev60 / pilot12（会覆盖清单，需 --force）
& $py stage1_build_manifests.py --force

# 只重放校验，不调用 API（--force 会覆盖 metrics/candidates）
& $py stage1_validate.py --raw ..\..\outputs\E5\raw_responses\stage1_prompt1_pilot12.jsonl --manifest ..\..\outputs\E5\manifests\pilot12.json --force
```

不要随意重跑生成命令：再次调用 API 会产生新的非确定性样本，并改变正式日志。Stage 1 的验收以本目录中已冻结的文件和 SHA-256 为准。

## 10. 关键产物索引

| 内容 | 路径 |
|---|---|
| Prompt 1 模板 | `configs/e5/prompt1_semantic.md` |
| 冻结配置（B_j、约束、prompt hash、模型设置） | `configs/e5/stage1_config.json` |
| 34 维 B_j 与包络表 | `configs/e5/stage1_feature_budgets.csv` |
| 训练包络数组 | `outputs/E5/source/train_hi_seed0.npy` |
| dev60 清单 | `outputs/E5/manifests/dev60_manifest.csv` / `.json` |
| pilot12 清单 | `outputs/E5/manifests/pilot12_manifest.csv` / `.json` |
| 正式原始响应（含完整 prompt/输入/token） | `outputs/E5/raw_responses/stage1_prompt1_pilot12.jsonl` |
| 正式候选策略（含解析结果与错误） | `outputs/E5/candidates/stage1_pilot12_policies.jsonl` |
| 逐样本 schema 指标 | `outputs/E5/metrics/stage1_pilot12_schema.jsonl` |
| 汇总指标 | `outputs/E5/metrics/stage1_pilot12_summary.json` |
| smoke 原始/候选/解析/汇总 | `outputs/E5/raw_responses/stage1_prompt1_smoke.jsonl`、`candidates/stage1_smoke_policy.jsonl`、`metrics/stage1_smoke_schema.jsonl`、`metrics/stage1_smoke_summary.json` |
| 语义复核 | `outputs/E5/analysis/stage1_pilot12_semantic_review.md` |
| 构建/生成/校验代码 | `05_NIDS/src/e5/`（`stage1_build_config.py`、`stage1_build_manifests.py`、`stage1_generate.py`、`stage1_validate.py`、`stage1_schema.py`、`test_stage1_schema.py`） |
