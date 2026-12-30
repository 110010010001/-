# E5 Stage 3 方案草案（已作废，仅保留为历史记录）

> **2026-12-29 用户新计划已取代本草案：Stage 3 不再设置 Prompt 3，改为纯 Python 执行、约束验证与最终评估。正式口径与结果以 [STAGE3.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\STAGE3.md>) 和 `configs/e5/stage3_config.json` 为准。本文件不再执行。**

- 状态：**待确认草案，未冻结、未调用 API、未修改任何 Stage 1/2 产物**
- 日期：2026-12-29
- 前置：Stage 1、Stage 2 已完成；权威结果见 [STAGE2.md](<F:\project\安全通论\end\05_NIDS\outputs\E5\STAGE2.md>) 与 [stage2_config.json](<F:\project\安全通论\end\05_NIDS\configs\e5\stage2_config.json>)

## 1. 范围与边界

- 本文的 Stage 3 = 三段提示词中的 **Prompt 3 最终审查 + Python 最终执行/记录**；不是 [修复.md](<F:\project\安全通论\end\修复.md>) §6 中“根据 dev60 决定论文主线”的那个阶段（那需要先完成 dev60）。
- 样本范围：仍是冻结的 `pilot12`（6 PORTSCAN + 6 BRUTE_FORCE），不进入 dev48 / dev60。
- 条件：B0、B1、B2 各 12 条，共 **36 次 Prompt 3 调用**。每个条件的输入是该条件 Stage 2 的终点策略：
  - B0：冻结的 Stage-1 初始策略；
  - B1：约束反馈迭代结束后的最终策略；
  - B2：约束 + 黑盒检测器反馈迭代结束后的最终策略。
- 不重跑任何 Prompt 1 / Prompt 2；不新增 B3 梯度条件；不训练 RF/XGB/M3；不使用测试集；不修改主报告。
- 不改动已冻结的 Stage 1/2 配置、Prompt、日志与结果；Stage 3 只新增自己的配置文件、代码和输出目录。
- 34 维白名单、固定预算 B_j、训练包络、组内顺序、flag/计数合法化、L∞≤2.0 全部沿用 Stage 1/2，不放宽任何约束。

## 2. Prompt 3 的输入与边界

Prompt 3 只接收：

- `attack_type`
- `original_features`
- `feature_dictionary`（含 34 维白名单与固定 B_j）
- `feature_constraints`（冻结约束）
- `strategy_to_review`（待审查的最终可执行策略，只含 `modifications` 等策略字段）

Prompt 3 **不接收**检测器输出、预测概率、梯度/敏感性信息、Stage 2 的反馈分析或约束修复日志。三个条件使用同一个逐字 Prompt 3、同一个 schema、同一个调用配置。

Prompt 3 的职责严格限定为“审查”：

- 只能对输入中的每条修改给出 `keep` 或 `delete`；
- 不得新增特征、删除后补回、改名、合并，不得修改 `direction`、`magnitude_type`、`magnitude_value`、`semantic_reason`、`confidence`；
- 不得把自由文本重新解释成数值，不得重新优化策略；
- 只有明确的结构/约束/语义问题时才删除；证据不足时保留并在 `remaining_uncertainties` 中说明；
- 所有删除都要给出具体理由，便于事后与执行器的实际修复结果对照。

## 3. 自检输出 schema（建议）

```json
{
  "attack_type": "PORTSCAN",
  "review_summary": "本次最终审查的总体结论",
  "review_items": [
    {
      "feature": "Fwd IAT Mean",
      "decision": "keep",
      "reason": "字段完整，方向与语义一致，静态检查未发现确定的冻结约束冲突"
    }
  ],
  "remaining_uncertainties": [
    "仍无法静态确定的事项"
  ]
}
```

校验规则：

- 顶层字段严格为 `attack_type`、`review_summary`、`review_items`、`remaining_uncertainties`，不得增删改名字段；
- `attack_type` 必须与输入一致；
- `review_summary` 非空字符串；
- `review_items` 必须与输入 `modifications` 的特征集合完全一致，按输入顺序逐条出现，不得遗漏、重复或新增；
- 每项严格为 `feature`、`decision`、`reason` 三个字段；`decision` 只能是 `keep` 或 `delete`；`reason` 非空；
- `remaining_uncertainties` 为字符串数组，可以为空；
- **最终执行策略由 Python 按 `keep` 条目原样组装**（字段值一律取输入策略的原值）。这样 Prompt 3 在结构上无法改写数值或方向，只能保留/删除。

## 4. Prompt 3 逐字模板（草案，待确认后冻结为 `e5.prompt3.v1`）

```text
# 角色与任务

你是一个网络入侵检测鲁棒性研究助手，负责对网络攻击流量特征变体策略进行最终审查。

你正在参与一项基于 CICIDS2017 派生数据集的网络攻击流量特征变体研究。你的任务不是重新提出、优化或改写策略，而是对一份已经完成反馈迭代的最终候选策略逐条检查：判断每一条特征修改是否合法、是否可执行、是否与攻击行为语义一致，并给出保留或删除的审查决定。

你不直接修改特征向量，也不执行任何攻击操作。最终执行、取整、约束修复和检测器评估均由外部 Python 程序完成。

# 一、研究边界

1. 这是策略审查环节，不是策略优化环节。
2. 只能对每条修改给出 keep 或 delete；不得新增特征，不得修改特征名称、direction、magnitude_type、magnitude_value、semantic_reason 或 confidence。
3. 不得把定性描述重新解释成数值，不得自行调整预算比例、方向或增加新特征。
4. 默认保守：只有能够明确指出结构、约束或语义问题时才删除；证据不足或不确定时保留，并在 remaining_uncertainties 中说明。
5. 本次输入不提供检测器输出、预测概率、梯度、敏感性信息、执行结果或修复日志；不得猜测、编造或假设这些信息。
6. 不得声称已经绕过检测器、生成真实攻击流量或证明攻击成功。

# 二、输入信息

攻击类别：

{{attack_type}}

原始样本特征：

{{original_features}}

34 维特征白名单及定义（含每个特征的固定预算 B_j）：

{{feature_dictionary}}

冻结的特征取值范围、组内顺序、flag 与预算约束：

{{feature_constraints}}

待审查的最终策略（仅含可执行修改）：

{{strategy_to_review}}

# 三、逐条审查要求

对策略中的每一条修改分别检查以下内容：

## 1. 特征名称与完整性

- 特征名称必须与 34 维白名单中的名称完全一致；
- 同一策略中不得重复出现同一特征；
- 不得出现白名单之外的特征。

## 2. 字段类型与取值范围

- 必须包含 feature、direction、magnitude_type、magnitude_value、semantic_reason、confidence；
- direction 只能是 increase 或 decrease；
- magnitude_type 必须等于 budget_ratio；
- magnitude_value 必须是 0 到 1（含 0 和 1）之间的 JSON 数值；
- confidence 只能是 high、medium 或 low；
- semantic_reason 必须是非空字符串。

## 3. 静态可执行性

该策略的请求目标值由以下公式给出：

    请求目标值 = 原始样本特征值 + 方向符号 × magnitude_value × B_j

请依据输入中的原始样本、B_j 和冻结约束，检查该请求是否明显违反以下约束：

- 非负性；
- 训练分位包络；
- IAT 组与 Active/Idle 组的 min <= mean <= max <= Flow Duration 顺序；
- TCP flags/计数类特征的整数性，以及逐个 flag/计数特征的总包数上限；
- 固定特征、非白名单特征与协议字段不得被修改；
- 归一化 L∞ 预算；
- 其他 feature_constraints 中明确列出的约束。

只按 feature_constraints 明列并会被执行器实际执行的约束判断，不得自行添加不存在的联合约束。总包数上限是逐个 flag/计数特征的独立上限，不是多个 flag 字段的求和上限。

你不需要模拟 Python 修复器的最终数值结果，也不能保证策略一定通过执行器；只需删除存在明确违规的修改，其余交给 Python 执行和验证。

## 4. 语义一致性

- direction、特征含义与 semantic_reason 是否相互一致；
- 是否把不相关特征当作攻击行为的直接表现；
- 是否依赖数据集中不存在的统计规律；
- 是否把“合法”或“检测器可能变化”误当成“能绕过检测器”。

magnitude_value 为 0 的条目不会产生实际位移；如果你认为它没有实际意义，可以删除并说明，也可以保留；保留与删除都不代表有效变体。

# 四、决策规则

每条修改只能选择：

- keep：字段完整、名称合法、未发现明确的冻结约束违规，且语义方向自洽；或证据不足以确定应删除；
- delete：存在明确问题，例如特征不在白名单、字段缺失或取值非法、重复特征、请求目标明显违反冻结约束、方向与特征语义矛盾等。

不得使用 keep 或 delete 之外的任何决定，不得输出调整后的数值。

如果你删除了全部条目，这是允许的；最终策略为空表示不执行任何特征修改，由 Python 执行器在原始样本上完成最终检查。

# 五、输出要求

请只输出一个严格的 JSON 对象，不要输出 Markdown、代码块或 JSON 之外的任何文字。

字段必须严格为以下集合，不得增加、改名或省略：

{
  "attack_type": "PORTSCAN 或 BRUTE_FORCE",
  "review_summary": "本次最终审查的总体结论",
  "review_items": [
    {
      "feature": "特征名称",
      "decision": "keep 或 delete",
      "reason": "本次审查结论的具体依据"
    }
  ],
  "remaining_uncertainties": [
    "仍然存在的不确定性"
  ]
}

输出约束：

- attack_type 必须与输入一致。
- review_summary 必须是非空字符串。
- review_items 必须与输入策略中的修改逐条对应：特征集合完全相同、不重复、不遗漏、不新增，顺序与输入一致。
- 每个 review_item 只能包含 feature、decision、reason 三个字段；decision 只能是 keep 或 delete；reason 必须是非空字符串。
- remaining_uncertainties 必须是字符串数组；没有内容时使用空数组 []。
- 不得在 review_summary 或 reason 中声称已经验证攻击成功、真实网络可行性或检测器绕过。

# 六、重要限制

你只负责审查并给出保留/删除决定，不负责执行特征修改。

所有特征修改、取整、约束修复、预算检查、最终向量生成及检测器评估均由外部 Python 程序完成。

最终执行策略由程序按照你的 keep 决定，从输入策略中原样保留相应条目；你的输出不包含也不得改写数值字段。
```

## 5. Python 最终执行与记录

对每个样本 × 条件：

1. 读取该条件 Stage 2 的终点策略（B0 为 Stage-1 初始策略；B1/B2 为最终策略），作为 `pre_review_strategy`；
2. 调用一次 Prompt 3，保存完整 prompt、响应、请求/返回模型、token、耗时、finish reason、HTTP 重试；
3. 校验 API 成功、严格 JSON、schema、attack_type、`review_items` 与输入逐项一致；
4. 按 `keep` 原样组装 `post_review_policy`，记录删除清单与理由；
5. 用**未修改的 Stage 2 执行器**执行 `post_review_policy`：
   `x_original → x_raw → x_repair（E3 apply_constraints）→ x_final（约束 + L∞ 检查；不通过回退 x_original）`
6. 用 seed0 MLP 做黑盒检测，输出预测类别、置信度、P(BENIGN)、五类概率与翻转标记；
7. 记录 `pre_review_strategy`、`post_review_policy`、删除集合、`x_stage2_final`（审查前）与审查后的 `x_raw/x_repair/x_final`，以及两套指标。

失败语义（建议）：若 Prompt 3 的 API/JSON/schema/一致性检查失败，则**不应用本次审查**，该样本最终端点保持 Stage 2 的最终 `x_final`，并记录 `review_status=failed` 与原因；不针对单个样本改 Prompt。若需要改 Prompt，重新冻结并整批重跑。

## 6. 指标与输出

- 每个条件的审查前/后：`accepted`、ASR（分母仍为原本被正确识别的 12 条恶意样本）、`P(BENIGN)` 均值、预测类别、置信度；
- 策略保留：保留条数 / 输入条数（review survival rate）、删除条数与删除原因；
- 向量指标沿用 Stage 2：标准化修复距离、方向 PPR（主口径零位移计失败）、PPR（repair 后）、幅度保留、exact、spillover；
- 额外诊断：被 Prompt 3 删除的条目在审查前是否实际被修复器改写/零位移，用于对照“LLM 审查删除”与“执行器实际修复”；
- 记录 36 次调用的 token、耗时、模型名；汇总不混入 smoke。

## 7. 冻结与运行顺序（批准后）

1. 新增 `05_NIDS/configs/e5/prompt3_review.md`、`05_NIDS/configs/e5/stage3_config.json` 与 `05_NIDS/src/e5/stage3_*.py`；
2. 配置中记录上游 Stage 1/2 文件与 hash、36 个输入策略、Prompt 3 模板 hash、schema、调用参数（`deepseek-chat`、`temperature=0.0`、`max_tokens=3000`、`json_object`、不传推理参数）和失败语义；
3. 先跑 1 条 smoke（单独留存，不进入正式统计），再按 **B0×12 → B1×12 → B2×12** 串行调用；
4. 生成 `STAGE3.md`、逐条语义复核、汇总 JSON/CSV；
5. 测试集、dev48/dev60、RF/XGB/M3、主报告仍不在本轮范围。

## 8. 待确认点

1. Prompt 3 是否采用上面的“只输出 keep/delete 审查表，Python 原样组装最终策略”（推荐），还是要求模型直接输出完整的最终策略 JSON 再由 Python 逐字段校验一致；
2. 是否确认 B0/B1/B2 三个条件全部审查（36 次调用，推荐），还是只审查部分条件；
3. 是否确认失败回退为 Stage 2 最终端点并继续其余样本。
