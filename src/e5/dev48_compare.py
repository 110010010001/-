# -*- coding: utf-8 -*-
"""Descriptive comparison of frozen pilot12 and dev48 Stage-2/3 results.

Combined statistics are descriptive only.  pilot12 is not an independent
validation set; do not call the combined rows a clean dev60 validation.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(r"F:\project\安全通论\end")
E5 = ROOT / "05_NIDS" / "outputs" / "E5"
OUT_DIR = E5 / "dev48" / "metrics"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def pilot_metrics(c, dev48_s3):
    s = load(E5 / "metrics" / f"stage2_{c}_summary.json")
    if c == "B0":
        n = s["n_samples"]
        accepted = s["n_accepted_initial"]
        flips = s["detector"]["n_flipped_to_benign"]
        ppr = s["policy_preservation"]["ppr_final"]["mean"]
        p_before = s["detector"]["p_benign_before"]["mean"]
        p_all = s["detector"]["p_benign_after"]["mean"]
        p_eval = s["detector"]["p_benign_after"]["mean"]
        n_eval = s["detector"]["p_benign_after"]["n"]
    else:
        n = s["run_n"]
        accepted = s["final_outcomes"]["n_final_accepted"]
        flips = s["final_outcomes"]["n_final_flipped"]
        ppr = s["constraint_repair"]["final"]["ppr_direction_final"]["mean"]
        p_before = s["final_outcomes"]["clean_p_benign"]["mean"]
        p_all = s["final_outcomes"]["final_p_benign"]["mean"]
        p_eval = s["final_outcomes"]["final_p_benign"]["mean"]
        n_eval = s["final_outcomes"]["final_p_benign"]["n"]
    return {
        "n": n, "n_accepted": accepted, "n_flipped_to_benign": flips,
        "asr": float(flips / n) if n else None,
        "ppr_final_mean": ppr, "p_benign_before_mean": p_before,
        "p_benign_after_all_final_endpoints_mean": p_all,
        "p_benign_after_evaluated_mean": p_eval,
        "n_evaluated": n_eval,
    }


def dev48_metrics(c, dev48_s3):
    s = load(E5 / "dev48" / "metrics" / f"stage2_{c}_summary.json")
    x = dev48_s3["by_condition"][c]
    if c == "B0":
        accepted = s["n_accepted_initial"]
        flips = s["detector"]["n_flipped_to_benign"]
        p_before = s["detector"]["p_benign_before"]["mean"]
        ppr = s["policy_preservation"]["ppr_final"]["mean"]
    else:
        accepted = s["final_outcomes"]["n_final_accepted"]
        flips = s["final_outcomes"]["n_final_flipped"]
        p_before = s["final_outcomes"]["clean_p_benign"]["mean"]
        ppr = s["constraint_repair"]["final"]["ppr_direction_final"]["mean"]
    return {
        "n": x["n_samples"], "n_accepted": accepted, "n_flipped_to_benign": flips,
        "asr": float(flips / x["n_samples"]) if x["n_samples"] else None,
        "ppr_final_mean": ppr, "p_benign_before_mean": p_before,
        "p_benign_after_all_final_endpoints_mean": x["detector"]["p_benign_all_final_endpoints"]["mean"],
        "p_benign_after_evaluated_mean": x["detector"]["p_benign_after"]["mean"],
        "n_evaluated": x["detector"]["n_evaluated_variants"],
    }


def combined(a, b):
    n = a["n"] + b["n"]
    n_eval = a["n_evaluated"] + b["n_evaluated"]
    return {
        "n": n,
        "n_accepted": a["n_accepted"] + b["n_accepted"],
        "n_flipped_to_benign": a["n_flipped_to_benign"] + b["n_flipped_to_benign"],
        "asr": float((a["n_flipped_to_benign"] + b["n_flipped_to_benign"]) / n) if n else None,
        "ppr_final_mean": (a["ppr_final_mean"] * a["n"] + b["ppr_final_mean"] * b["n"]) / n,
        "p_benign_before_mean": (a["p_benign_before_mean"] * a["n"] + b["p_benign_before_mean"] * b["n"]) / n,
        "p_benign_after_all_final_endpoints_mean": (
            a["p_benign_after_all_final_endpoints_mean"] * a["n"]
            + b["p_benign_after_all_final_endpoints_mean"] * b["n"]
        ) / n,
        "p_benign_after_evaluated_mean": (
            a["p_benign_after_evaluated_mean"] * a["n_evaluated"]
            + b["p_benign_after_evaluated_mean"] * b["n_evaluated"]
        ) / n_eval,
        "n_evaluated": n_eval,
    }


def main():
    dev48_s3 = load(E5 / "dev48" / "metrics" / "stage3_summary.json")
    out = {
        "schema_version": "e5.dev48.descriptive_comparison.v1",
        "note": (
            "pilot12 and dev48 are reported separately. Combined rows are descriptive only; "
            "pilot12 was used for prompt/stage development and is not an independent validation set. "
            "The combined 60 rows must not be called a clean dev60 validation."
        ),
        "conditions": {},
    }
    rows = []
    for c in ("B0", "B1", "B2"):
        p = pilot_metrics(c, dev48_s3)
        d = dev48_metrics(c, dev48_s3)
        cb = combined(p, d)
        out["conditions"][c] = {"pilot12": p, "dev48": d, "combined_descriptive": cb}
        for label, vals in (("pilot12", p), ("dev48", d), ("combined_descriptive", cb)):
            rows.append({"condition": c, "sample_set": label, **vals})
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "pilot12_vs_dev48_descriptive.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    with open(OUT_DIR / "pilot12_vs_dev48_descriptive.csv", "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print("saved", OUT_DIR / "pilot12_vs_dev48_descriptive.json")
    for c in ("B0", "B1", "B2"):
        print(c, json.dumps(out["conditions"][c]["dev48"], ensure_ascii=False))
        print(c, "combined", json.dumps(out["conditions"][c]["combined_descriptive"], ensure_ascii=False))


if __name__ == "__main__":
    main()
