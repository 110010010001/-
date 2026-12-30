# -*- coding: utf-8 -*-
"""Aggregate 5-seed E1/E2/E3 result files (no paper prose)."""
from __future__ import annotations

import json
import glob
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
J = ROOT / "results" / "json"
T = ROOT / "results" / "tables"
SEEDS = list(range(5))
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def mean_std(vals):
    a = np.asarray(vals, dtype=float)
    return {"mean": float(a.mean()), "std": float(a.std(ddof=1)) if len(a) > 1 else 0.0, "n": int(len(a))}


def main():
    # ---- E1 ----
    e1 = {}
    for m in ["lr", "rf", "xgb", "mlp"]:
        rows = []
        for s in SEEDS:
            j = json.load(open(J / f"E1_baseline_{m}_seed{s}.json", encoding="utf-8"))
            row = {"seed": s, "accuracy": j["accuracy"], "macro_f1": j["macro_f1"],
                   "weighted_f1": j["weighted_f1"], "benign_fpr": j["benign_fpr"],
                   "train_time_sec": j["train_time_sec"], "test_n": j["test_n"]}
            for c in CLASSES:
                row[f"recall_{c}"] = j["per_class"][c]["recall"]
                row[f"f1_{c}"] = j["per_class"][c]["f1-score"]
            rows.append(row)
        df = pd.DataFrame(rows)
        df.to_csv(T / f"E1_baseline_{m}_all_seeds.csv", index=False, encoding="utf-8-sig")
        metrics = ["accuracy", "macro_f1", "weighted_f1", "benign_fpr", "train_time_sec"]
        e1[m] = {k: mean_std(df[k]) for k in metrics}
        e1[m]["per_class_recall"] = {c: mean_std(df[f"recall_{c}"]) for c in CLASSES}
    allrows = []
    for m in ["lr", "rf", "xgb", "mlp"]:
        for s in SEEDS:
            j = json.load(open(J / f"E1_baseline_{m}_seed{s}.json", encoding="utf-8"))
            allrows.append({"model": m, "seed": s, "accuracy": j["accuracy"], "macro_f1": j["macro_f1"],
                            "weighted_f1": j["weighted_f1"], "benign_fpr": j["benign_fpr"],
                            "train_time_sec": j["train_time_sec"]})
    pd.DataFrame(allrows).to_csv(T / "E1_baseline_all_models_all_seeds.csv", index=False, encoding="utf-8-sig")
    with open(J / "E1_baseline_summary_5seeds.json", "w", encoding="utf-8") as f:
        json.dump(e1, f, ensure_ascii=False, indent=2)

    # ---- E2 ----
    e2_rows = []
    for s in SEEDS:
        j = json.load(open(J / f"E2_feature_analysis_seed{s}.json", encoding="utf-8"))
        for name, v in j["experiments"].items():
            e2_rows.append({"seed": s, "experiment": name, "n_features": v["n_features"],
                            "accuracy": v["accuracy"], "macro_f1": v["macro_f1"],
                            "weighted_f1": v["weighted_f1"], "benign_fpr": v["benign_fpr"],
                            "train_time_sec": v["train_time_sec"]})
    e2 = pd.DataFrame(e2_rows)
    e2.to_csv(T / "E2_feature_ablation_all_seeds.csv", index=False, encoding="utf-8-sig")
    e2sum = []
    for name, g in e2.groupby("experiment"):
        rec = {"experiment": name, "n_features": int(g["n_features"].iloc[0])}
        for k in ["accuracy", "macro_f1", "weighted_f1", "benign_fpr"]:
            rec[k + "_mean"] = float(g[k].mean()); rec[k + "_std"] = float(g[k].std(ddof=1))
        e2sum.append(rec)
    pd.DataFrame(e2sum).to_csv(T / "E2_feature_ablation_summary_5seeds.csv", index=False, encoding="utf-8-sig")
    # per-seed gain top 10 / permutation top 10 just collected into a json
    e2imp = {}
    for s in SEEDS:
        j = json.load(open(J / f"E2_feature_analysis_seed{s}.json", encoding="utf-8"))
        e2imp[str(s)] = {
            "gain_top10": list(j.get("xgb_feature_importance_gain", {}).items())[:10],
            "permutation_top10": j.get("permutation_importance_sample", {}).get("top", [])[:10],
        }
    with open(J / "E2_feature_importance_all_seeds.json", "w", encoding="utf-8") as f:
        json.dump(e2imp, f, ensure_ascii=False, indent=2)

    # ---- E3 ----
    e3files = [J / "E3_attack_final_timing_flags_eps2.json"] + [J / f"E3_attack_final_timing_flags_eps2_seed{s}.json" for s in range(1, 5)]
    e3rows = []
    for fp in e3files:
        j = json.load(open(fp, encoding="utf-8"))
        row = {"seed": j["seed"], "selected": j["selected"], "accepted": j["accepted"], "rejected": j["rejected"],
               "acceptance_rate": j["acceptance_rate"], "asr_all": j["asr"], "asr_accepted": j["asr_accepted"],
               "clean_macro_f1": j["clean_metrics"]["macro_f1"],
               "clean_accuracy": j["clean_metrics"]["accuracy"],
               "clean_benign_fpr": j["clean_metrics"]["benign_fpr"],
               "adv_macro_f1": j["adversarial_metrics"]["macro_f1"],
               "adv_accuracy": j["adversarial_metrics"]["accuracy"],
               "adv_benign_fpr": j["adversarial_metrics"]["benign_fpr"]}
        for c in ["BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]:
            row[f"asr_{c}"] = j["asr_by_class"][c]["asr"]
        e3rows.append(row)
    e3 = pd.DataFrame(e3rows).sort_values("seed")
    e3.to_csv(T / "E3_attack_all_seeds.csv", index=False, encoding="utf-8-sig")
    e3sum = {}
    for k in ["acceptance_rate", "asr_all", "asr_accepted", "clean_macro_f1", "clean_accuracy",
              "clean_benign_fpr", "adv_macro_f1", "adv_accuracy", "adv_benign_fpr"]:
        e3sum[k] = mean_std(e3[k])
    for c in ["BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]:
        e3sum[f"asr_{c}"] = mean_std(e3[f"asr_{c}"])
    with open(J / "E3_attack_summary_5seeds.json", "w", encoding="utf-8") as f:
        json.dump({"config": {"whitelist": "timing_flags", "eps": 2.0, "steps": 20, "alpha": 0.5},
                   "summary": e3sum}, f, ensure_ascii=False, indent=2)
    print("E1 summary: saved; E2 summary: saved; E3 summary: saved")
    print("E1 macro-f1", {m: round(e1[m]["macro_f1"]["mean"], 6) for m in e1})
    print("E3 asr_all", e3sum["asr_all"], "asr_accepted", e3sum["asr_accepted"])


if __name__ == "__main__":
    main()
