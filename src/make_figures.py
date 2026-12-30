# -*- coding: utf-8 -*-
"""Generate 5-seed figures (no manuscript text)."""
from pathlib import Path
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
J = ROOT / "results" / "json"
F = ROOT / "results" / "figures"
F.mkdir(parents=True, exist_ok=True)

# E1
e1 = json.load(open(J / "E1_baseline_summary_5seeds.json", encoding="utf-8"))
labels = ["LR", "RF", "XGBoost", "MLP"]
means = [e1[m]["macro_f1"]["mean"] for m in ["lr", "rf", "xgb", "mlp"]]
stds = [e1[m]["macro_f1"]["std"] for m in ["lr", "rf", "xgb", "mlp"]]
fig, ax = plt.subplots(figsize=(6.2, 4.2))
ax.bar(labels, means, yerr=stds, capsize=4, color=["#9e9e9e", "#6baed6", "#2171b5", "#fd8d3c"])
ax.set_ylim(0, 1.05); ax.set_ylabel("Macro-F1 (mean ± std, 5 seeds)")
ax.set_title("E1 baseline: test Macro-F1")
for i, v in enumerate(means):
    ax.text(i, min(v + 0.025, 1.03), f"{v:.4f}", ha="center", fontsize=8)
fig.tight_layout(); fig.savefig(F / "E1_macro_f1_5seeds.png", dpi=180); plt.close(fig)

# E3
e3 = json.load(open(J / "E3_attack_summary_5seeds.json", encoding="utf-8"))["summary"]
classes = ["BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]
means = [e3["asr_" + c]["mean"] for c in classes]
stds = [e3["asr_" + c]["std"] for c in classes]
fig, ax = plt.subplots(figsize=(6.2, 4.2))
ax.bar(classes, means, yerr=stds, capsize=4, color=["#fdae61", "#d7191c", "#abd9e9", "#2c7bb6"])
ax.set_ylim(0, 1.05); ax.set_ylabel("ASR_all (mean ± std, 5 seeds)")
ax.set_title("E3: ASR_all by class (timing_flags, eps=2.0)")
for i, v in enumerate(means):
    ax.text(i, min(v + stds[i] + 0.025, 1.04), f"{v:.2%}", ha="center", va="bottom", fontsize=8)
fig.tight_layout(); fig.savefig(F / "E3_asr_by_class_5seeds.png", dpi=180); plt.close(fig)

# E4 if available
fp = J / "E4_adversarial_training_summary_5seeds.json"
if fp.exists():
    e4 = json.load(open(fp, encoding="utf-8"))["models"]
    labels = ["M0", "M1", "M2"]
    clean = [e4[m]["clean_macro_f1"]["mean"] for m in labels]
    clean_std = [e4[m]["clean_macro_f1"]["std"] for m in labels]
    robust = [e4[m]["robust_macro_f1"]["mean"] for m in labels]
    robust_std = [e4[m]["robust_macro_f1"]["std"] for m in labels]
    x = np.arange(3); w = 0.36
    fig, ax = plt.subplots(figsize=(6.2, 4.7))
    ax.bar(x - w/2, clean, w, yerr=clean_std, capsize=4, label="Clean", color="#9ecae1")
    ax.bar(x + w/2, robust, w, yerr=robust_std, capsize=4, label="Robust", color="#fd8d3c")
    ax.set_xticks(x); ax.set_xticklabels(labels); ax.set_ylim(0, 1.05)
    ax.set_ylabel("Macro-F1 (mean ± std, 5 seeds)")
    ax.set_title("E4: Clean vs Robust Macro-F1")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2, frameon=False)
    fig.tight_layout(); fig.savefig(F / "E4_clean_robust_5seeds.png", dpi=180); plt.close(fig)
    print("E4 figure generated")
print("figures saved", F)
