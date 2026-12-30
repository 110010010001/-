# 阶段汇报：E2 特征依赖 + E3 受约束规避（seed0）

日期：2026-12-28  
范围：改进版 CICIDS2017 主五类；seed0 分组分层切分；训练集 300k BENIGN 下采样 + 全部目标攻击（599,166 行）；test 保留原始分布（303,262 行）。

## E2：模型到底依赖什么

### 特征组消融（XGBoost，100 树）

| 实验 | 特征数 | Accuracy | Macro-F1 | BENIGN FPR |
|---|---:|---:|---:|---:|
| F1（81 流量 + Protocol one-hot） | 85 | 0.999960 | 0.999854 | 0.000034 |
| F2（F1 + 源/目的端口） | 87 | 0.999970 | 0.999775 | 0.000034 |
| 去掉 Protocol | 81 | 0.999960 | 0.999854 | 0.000034 |
| 去掉 TCP flags | 71 | 0.999941 | 0.999825 | 0.000050 |
| 去掉速率类 | 79 | 0.999960 | 0.999669 | 0.000025 |
| 去掉时间/IAT | 61 | 0.999977 | 0.999877 | 0.000013 |

结论：加入端口没有有意义的提升，去掉单个特征组也没有使性能明显下降。当前数据上各特征组存在极强冗余；模型的高分不能直接解释成跨攻击场景泛化能力。

### 特征重要性

- XGBoost gain 前五：RST Flag Count、Flow Duration、Bwd Packet Length Max、Bwd Init Win Bytes、Flow IAT Max。
- 置换重要性（test 分层 500 样本、2 次重复、Macro-F1）：Fwd PSH Flags 0.0744、Bwd Init Win Bytes 0.0100、Packet Length Mean 0.0020，其余接近 0。
- gain 与置换重要性的排序不一致；在接近满分的设置下两者都不稳定，不能只拿一张排行榜下结论。

### 错误分析（seed0 test）

| 模型 | 错误数 | 主要错误对 |
|---|---:|---|
| XGBoost | 7 | BENIGN↔DOS、BENIGN↔PORTSCAN 为主 |
| Random Forest | 10 | PORTSCAN→BENIGN 3、其他零散 |
| MLP | 2,041 | DOS→BENIGN 1,241；BENIGN→BRUTE_FORCE 306；BENIGN→DOS 285 |

## E3：严格校验后的受约束特征空间规避

### 方法

- 目标模型：E1 的 MLP（seed0）。
- 攻击目标：BENIGN；只取原 MLP 正确识别的恶意 test 样本。
- PGD：targeted，归一化特征空间，`--eps 2.0 --steps 20 --alpha 0.5`；该配置由 dev 选定，test 只运行一次。
- 白名单 34 维：Flow/Fwd/Bwd IAT 的 min/mean/max/std（20 维）+ TCP flag 计数（14 维）。不修改 IP、时间戳、端口、Flow Duration 或独立速率特征。
- 约束：非负；时间组 min≤mean≤max；IAT/active/idle max≤Flow Duration；flag 为非负整数且不超过总包数；训练集范围边界。
- 严格校验：最终可行性投影后重新检查 ε 与训练集范围；不满足的样本拒绝并计入拒绝率，不再把超预算样本算作攻击成功。此前 `duration_timing eps=0.1` 的 25.1% 结果因超过预算/不满足约束，作废。

### 最终 test 结果

- 原正确识别恶意样本：63,707。
- 接受：62,352；拒绝：1,355；接受率：97.87%。
- ASR（接受样本中）：55.07%。
- ASR（全部原正确恶意，拒绝算失败）：53.90%。
- 逐类 ASR（分母为原正确恶意，含拒绝）：BRUTE_FORCE 75.99%，DOS 92.72%，DDOS 25.25%，PORTSCAN 30.27%。
- Clean → 对抗后：
  - Accuracy 0.993270 → 0.873294
  - Macro-F1 0.965785 → 0.585684
  - Weighted-F1 0.993291 → 0.840855
  - BENIGN FPR 0.003169 → 0.003169（未攻击 BENIGN）
- 位移（归一化空间，自由白名单）：mean L∞ 0.494，p95 2.0，max 2.0（eps=2.0）。
- 解释：这是高预算特征空间压力测试，不是低预算、可直接在链路上执行的攻击。MLP 在该威胁模型下暴露明显脆弱性，尤其 DOS 与 BRUTE_FORCE；下一步用同威胁模型做 E4 对抗训练。

## 产物

- `results/json/E2_feature_analysis.json`
- `results/tables/E2_feature_group_ablation.csv`
- `results/tables/E2_permutation_importance.csv`
- `results/json/E3_attack_final_timing_flags_eps2.json`
- `results/json/E3_attack_dev_*_strict.json`
- `results/logs/mlp_save.log`
- `results/models/mlp_seed0.pt`、`mlp_scaler_seed0.joblib`

## 未完成

- E4 对抗训练（M0/M1/M2）尚未开始。
- 5 seeded repeat 尚未做；目前为 seed0。
- E3 预算曲线的非单调拒绝率需要补充解释；目前只把最终 test 结果作为主报告。
