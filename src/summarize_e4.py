# -*- coding: utf-8 -*-
"""Aggregate E4 selected-lambda (0.25) results across seeds 0-4."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
J = ROOT / "results" / "json"
T = ROOT / "results" / "tables"
SEEDS = list(range(5))


def mean_std(a):
    a = np.asarray(a, dtype=float)
    return {"mean": float(a.mean()), "std": float(a.std(ddof=1)) if len(a) > 1 else 0.0, "n": int(len(a))}


def main():
    rows = []
    for s in SEEDS:
        fp = J / f"E4_adversarial_training_seed{s}.json"
        j = json.load(open(fp, encoding="utf-8"))
        if s == 0:
            models = {"M0": j["models"]["M0"],
                      "M1": j["models"]["M1_lambda0.25"],
                      "M2": j["models"]["M2_lambda0.25"]}
        else:
            models = {k: j["models"][k] for k in ["M0", "M1", "M2"]}
        for name, v in models.items():
            rows.append({
                "seed": s, "model": name,
                "clean_accuracy": v["clean"]["accuracy"],
                "clean_macro_f1": v["clean"]["macro_f1"],
                "clean_weighted_f1": v["clean"]["weighted_f1"],
                "clean_benign_fpr": v["clean"]["benign_fpr"],
                "robust_accuracy": v["adversarial"]["accuracy"],
                "robust_macro_f1": v["adversarial"]["macro_f1"],
                "robust_weighted_f1": v["adversarial"]["weighted_f1"],
                "robust_benign_fpr": v["adversarial"]["benign_fpr"],
                "asr_all": v["asr_all_originally_correct"],
                "asr_accepted": v["asr_accepted"],
                "acceptance_rate": v["acceptance_rate"],
                "selected": v["selected_originally_correct_attack"],
                "train_time_sec": v.get("training", {}).get("train_time_sec"),
                "aug_acceptance": v.get("training", {}).get("aug_acceptance"),
                "best_dev_macro_f1": v.get("training", {}).get("best_dev_macro_f1"),
            })
    df = pd.DataFrame(rows)
    df.to_csv(T / "E4_adversarial_training_all_seeds.csv", index=False, encoding="utf-8-sig")
    metrics = ["clean_accuracy", "clean_macro_f1", "clean_weighted_f1", "clean_benign_fpr",
               "robust_accuracy", "robust_macro_f1", "robust_weighted_f1", "robust_benign_fpr",
               "asr_all", "asr_accepted", "acceptance_rate"]
    summary = {}
    for m in ["M0", "M1", "M2"]:
        g = df[df["model"] == m]
        summary[m] = {k: mean_std(g[k]) for k in metrics}
    with open(J / "E4_adversarial_training_summary_5seeds.json", "w", encoding="utf-8") as f:
        json.dump({"lambda_selected": 0.25, "seeds": SEEDS, "models": summary}, f, ensure_ascii=False, indent=2)
    out = []
    for m in ["M0", "M1", "M2"]:
        out.append({"model": m,
                    "clean_macro_f1": f"{summary[m]['clean_macro_f1']['mean']:.6f} ± {summary[m]['clean_macro_f1']['std']:.6f}",
                    "robust_macro_f1": f"{summary[m]['robust_macro_f1']['mean']:.6f} ± {summary[m]['robust_macro_f1']['std']:.6f}",
                    "asr_all": f"{summary[m]['asr_all']['mean']*100:.3f}% ± {summary[m]['asr_all']['std']*100:.3f}%",
                    "acceptance_rate": f"{summary[m]['acceptance_rate']['mean']*100:.2f}% ± {summary[m]['acceptance_rate']['std']*100:.2f}%",
                    "clean_benign_fpr": f"{summary[m]['clean_benign_fpr']['mean']*100:.3f}% ± {summary[m]['clean_benign_fpr']['std']*100:.3f}%"})
    pd.DataFrame(out).to_csv(T / "E4_adversarial_training_summary_5seeds.csv", index=False, encoding="utf-8-sig")
    print(pd.DataFrame(out).to_string(index=False))


if __name__ == "__main__":
    main()
