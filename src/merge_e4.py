# -*- coding: utf-8 -*-
"""Merge the E4 seed0 M0/M1/M2 runs into one comparison JSON/CSV."""
from __future__ import annotations

import json
from pathlib import Path
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
J = ROOT / "results" / "json"
T = ROOT / "results" / "tables"

base = json.load(open(J / "E4_adversarial_training_seed0.json", encoding="utf-8"))  # M0 only
m1_025 = json.load(open(J / "E4_seed0_M1_lambda0.25.json", encoding="utf-8"))["models"]["M1"]
m1_050 = json.load(open(J / "E4_seed0_lambda0.5.json", encoding="utf-8"))["models"]["M1"]
m2_025 = json.load(open(J / "E4_seed0_lambda0.25.json", encoding="utf-8"))["models"]["M2"]
m2_050 = json.load(open(J / "E4_seed0_lambda0.5.json", encoding="utf-8"))["models"]["M2"]
m2_075 = json.load(open(J / "E4_seed0_lambda0.75.json", encoding="utf-8"))["models"]["M2"]
base["models"] = {
    "M0": base["models"]["M0"],
    "M1_lambda0.25": m1_025,
    "M1_lambda0.50": m1_050,
    "M2_lambda0.25": m2_025,
    "M2_lambda0.50": m2_050,
    "M2_lambda0.75": m2_075,
}
base["selection"] = {
    "selected_M2_lambda": 0.25,
    "basis": "dev Macro-F1 (M2 lambda 0.25: 0.950693; 0.50: 0.929463; 0.75: 0.789441); lambda was from the pre-registered grid; test was not used for hyperparameter selection",
    "selected_M1_lambda_for_comparison": 0.25,
    "notes": "M1 and M2 at lambda 0.25 are the matched augmentation-weight comparison. M2 is targeted-PGD adversarial augmentation; M1 is random uniform perturbation on the same whitelist/feasibility set.",
}
with open(J / "E4_adversarial_training_seed0.json", "w", encoding="utf-8") as f:
    json.dump(base, f, ensure_ascii=False, indent=2)
rows = []
for name, v in base["models"].items():
    rows.append({
        "model": name,
        "lambda": v.get("training", {}).get("lambda", 0.0),
        "clean_accuracy": v["clean"]["accuracy"],
        "clean_macro_f1": v["clean"]["macro_f1"],
        "clean_weighted_f1": v["clean"]["weighted_f1"],
        "clean_benign_fpr": v["clean"]["benign_fpr"],
        "robust_accuracy": v["adversarial"]["accuracy"],
        "robust_macro_f1": v["adversarial"]["macro_f1"],
        "robust_weighted_f1": v["adversarial"]["weighted_f1"],
        "robust_benign_fpr": v["adversarial"]["benign_fpr"],
        "asr_all_originally_correct": v["asr_all_originally_correct"],
        "asr_accepted": v["asr_accepted"],
        "acceptance_rate": v["acceptance_rate"],
        "selected": v["selected_originally_correct_attack"],
    })
pd.DataFrame(rows).to_csv(T / "E4_defense_comparison.csv", index=False, encoding="utf-8-sig")
print(pd.DataFrame(rows).to_string(index=False))
