# -*- coding: utf-8 -*-
"""Aggregate E3 development budget sweep (5 seeds)."""
from pathlib import Path
import glob, re, json
import numpy as np
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
J = ROOT / "results" / "json"
T = ROOT / "results" / "tables"
rows = []
for fp in glob.glob(str(J / "E3_attack_budget_seed*_eps*.json")):
    j = json.load(open(fp, encoding="utf-8"))
    m = re.search(r"seed(\d+)_eps([0-9.]+)", Path(fp).name)
    rows.append({"seed": int(m.group(1)), "eps": float(m.group(2).rstrip(".")),
                 "selected": j["selected"], "accepted": j["accepted"], "acceptance_rate": j["acceptance_rate"],
                 "asr": j["asr"], "asr_accepted": j["asr_accepted"],
                 "attack_time_sec": j["attack_time_sec"]})
df = pd.DataFrame(rows).sort_values(["eps", "seed"])
df.to_csv(T / "E3_budget_sweep_all.csv", index=False, encoding="utf-8-sig")
g = df.groupby("eps").agg(n=("seed", "count"),
                          asr_mean=("asr", "mean"), asr_std=("asr", "std"),
                          asr_accepted_mean=("asr_accepted", "mean"), asr_accepted_std=("asr_accepted", "std"),
                          acceptance_mean=("acceptance_rate", "mean"), acceptance_std=("acceptance_rate", "std"))
g.to_csv(T / "E3_budget_sweep_summary.csv", encoding="utf-8-sig")
print(g.round(4).to_string())
print(df.round(4).to_string(index=False))
