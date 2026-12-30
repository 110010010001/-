# -*- coding: utf-8 -*-
"""Combine B0/B1/B2 Stage-2 pilot12 summaries and verify the shared initial state."""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from stage2_executor import sha256_file

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
METRICS = E5 / "metrics"
ANALYSIS = E5 / "analysis"
MANIFEST = E5 / "manifests" / "pilot12.json"
CONFIG = NIDS / "configs" / "e5" / "stage2_config.json"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path):
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def basic(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None}
    return {"n": len(vals), "mean": float(statistics.mean(vals)), "median": float(statistics.median(vals)),
            "min": float(min(vals)), "max": float(max(vals))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    out_json = METRICS / "stage2_pilot12_comparison.json"
    out_csv = ANALYSIS / "stage2_pilot12_comparison.csv"
    if out_json.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {out_json} without --force")

    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    sums = {}
    finals = {}
    for cond in ("B0", "B1", "B2"):
        sums[cond] = json.loads((METRICS / f"stage2_{cond}_summary.json").read_text(encoding="utf-8"))
        finals[cond] = {r["sample_id"]: r for r in load_jsonl(METRICS / f"stage2_{cond}_final.jsonl")}
    for cond in ("B0", "B1", "B2"):
        if len(finals[cond]) != 12:
            raise SystemExit(f"{cond} does not contain 12 final records")
    if {s["sample_id"] for s in manifest["samples"]} != set(finals["B0"]):
        raise SystemExit("manifest and B0 sample sets differ")

    # Verify that B0, B1 and B2 start from the same executed Stage-1 candidate.
    initial_vec_ok = True
    initial_pb_ok = True
    max_abs_vec_diff = 0.0
    max_abs_pb_diff = 0.0
    for s in manifest["samples"]:
        sid = s["sample_id"]
        b0 = finals["B0"][sid]
        b0_vec = np.asarray(b0["final_x_final"], dtype=np.float64)
        b0_p = b0["detector_feedback"]["variant"]["p_benign"] if b0["detector_feedback"].get("evaluated") else None
        for cond in ("B1", "B2"):
            r = finals[cond][sid]
            vec = np.asarray(r["initial_x_final"], dtype=np.float64)
            diff = float(np.max(np.abs(vec - b0_vec)))
            max_abs_vec_diff = max(max_abs_vec_diff, diff)
            if diff > 1e-6:
                initial_vec_ok = False
            if b0_p is not None and r.get("initial_p_benign") is not None:
                pd = abs(float(r["initial_p_benign"]) - float(b0_p))
                max_abs_pb_diff = max(max_abs_pb_diff, pd)
                if pd > 1e-9:
                    initial_pb_ok = False

    cond_out = {}
    for cond in ("B0", "B1", "B2"):
        s = sums[cond]
        if cond == "B0":
            d = s["detector"]
            cond_out[cond] = {
                "n_samples": s["n_samples"],
                "prompt2_calls": 0,
                "api_calls": 0,
                "n_final_accepted": s["n_accepted_initial"],
                "final_acceptance_rate": s["acceptance_rate_initial"],
                "n_final_flipped": d["n_flipped_to_benign"],
                "asr_over_original_correct_malicious": d["asr_over_original_correct_malicious"],
                "p_benign_before_mean": d["p_benign_before"]["mean"],
                "p_benign_final_mean": d["p_benign_after"]["mean"],
                "p_benign_delta_mean": (d["p_benign_after"]["mean"] - d["p_benign_before"]["mean"]),
                "confidence_after_mean": d["confidence_after"]["mean"],
                "ppr_final_mean": s["policy_preservation"]["ppr_final"]["mean"],
                "ppr_micro_final": s["policy_preservation"]["ppr_micro_final"],
                "ppr_final_conditioned_on_realized_mean": s["policy_preservation"]["ppr_final_conditioned_on_realized"]["mean"],
                "n_final_repair_applied": s["n_repair_applied"],
                "n_final_flag_packet_cap_applied": s["policy_preservation"].get("n_flag_packet_cap_applied"),
                "repair_applied_count": s["n_repair_applied"],
                "repair_linf_mean": s["repair_distance"]["primary_normalized_linf"]["mean"],
                "spillover_feature_count_total": s["repair_distance"]["spillover_feature_count"]["sum"],
                "n_no_effect": s["n_no_effect"],
                "stop_reason_counts": {"B0_no_feedback_single_shot": s["n_samples"]},
            }
        else:
            fo = s["final_outcomes"]
            cr = s["constraint_repair"]
            cond_out[cond] = {
                "n_samples": s["run_n"],
                "prompt2_calls": s["calls"]["n_completion_calls"],
                "api_calls": s["calls"]["n_completion_calls"],
                "decision_counts": s["calls"]["decision_counts"],
                "stop_reason_counts": s["calls"]["stop_reason_counts"],
                "n_api_ok": s["calls"]["n_api_ok"],
                "n_schema_valid": s["calls"]["n_schema_valid"],
                "n_stage2_valid": s["calls"]["n_stage2_valid"],
                "n_final_accepted": fo["n_final_accepted"],
                "final_acceptance_rate": fo["final_acceptance_rate"],
                "n_final_flipped": fo["n_final_flipped"],
                "asr_over_original_correct_malicious": fo["asr_over_original_correct_malicious"],
                "asr_over_final_accepted": fo["asr_over_final_accepted"],
                "p_benign_initial_mean": fo["initial_p_benign"]["mean"],
                "p_benign_final_mean": fo["final_p_benign"]["mean"],
                "p_benign_delta_mean": fo["p_benign_delta"]["mean"],
                "n_p_benign_improved": fo["n_p_benign_improved"],
                "n_p_benign_worsened": fo["n_p_benign_worsened"],
                "n_p_benign_unchanged": fo["n_p_benign_unchanged"],
                "confidence_final_mean": fo["final_confidence"]["mean"],
                "ppr_final_mean": cr["final"]["ppr_direction_final"]["mean"],
                "ppr_micro_final": cr["final"]["ppr_micro"]["ppr_final"],
                "ppr_final_conditioned_on_realized_mean": cr["final"]["ppr_direction_final_conditioned_on_realized"]["mean"],
                "ppr_micro_conditioned_on_realized": cr["final"]["ppr_micro"]["ppr_conditioned_on_realized"],
                "magnitude_preservation_micro": cr["final"]["ppr_micro"]["magnitude_preservation_final"],
                "exact_preservation_micro": cr["final"]["ppr_micro"]["exact_preservation_final"],
                "n_final_repair_applied": cr["final"]["n_repair_applied"],
                "n_final_flag_packet_cap_applied": cr["final"]["ppr_micro"].get("n_flag_packet_cap_applied"),
                "repair_linf_mean": cr["final"]["repair_linf_normalized"]["mean"],
                "spillover_feature_count_total": cr["final"]["spillover_feature_count"]["sum"],
                "n_final_same_as_clean": fo["n_final_same_as_clean_vector"],
                "detector_feedback_included_count": s["prompt2"]["detector_feedback_included_count"],
                "source_of_feedback_counts": s["calls"]["source_of_feedback_counts"],
                "tokens_total": s["api"]["tokens"]["total_tokens_total"],
                "elapsed_sec_total": s["api"]["elapsed_sec"]["total"],
            }

    def diff(a, b, key):
        av = cond_out[a].get(key)
        bv = cond_out[b].get(key)
        return float(bv - av) if isinstance(av, (int, float)) and isinstance(bv, (int, float)) else None

    contrasts = {}
    for a, b in (("B1", "B2"), ("B0", "B1"), ("B0", "B2")):
        contrasts[f"{b}_vs_{a}"] = {
            "asr_difference_percentage_points": (None if cond_out[a]["asr_over_original_correct_malicious"] is None or cond_out[b]["asr_over_original_correct_malicious"] is None else
                                              100.0 * (cond_out[b]["asr_over_original_correct_malicious"] - cond_out[a]["asr_over_original_correct_malicious"])),
            "p_benign_final_mean_difference": diff(a, b, "p_benign_final_mean"),
            "n_final_flipped_difference": diff(a, b, "n_final_flipped"),
            "ppr_final_mean_difference": diff(a, b, "ppr_final_mean"),
            "ppr_micro_final_difference": diff(a, b, "ppr_micro_final"),
            "n_final_repair_applied_difference": diff(a, b, "n_final_repair_applied"),
            "n_final_flag_packet_cap_applied_difference": diff(a, b, "n_final_flag_packet_cap_applied"),
            "prompt2_calls_difference": diff(a, b, "prompt2_calls"),
            "tokens_difference": diff(a, b, "tokens_total"),
        }
    contrasts["B2_vs_B1"]["note"] = "clean detector-information contrast: same initial Stage-1 policy, same executor, same max rounds and stop rules; only Prompt-2 detector feedback differs."
    contrasts["B1_vs_B0"]["note"] = "also differs in number of revision rounds; B0 is a single-shot reference, not a matched-round control."
    contrasts["B2_vs_B0"]["note"] = "also differs in number of revision rounds and available feedback."
    contrasts["primary_comparison"] = "B2_vs_B1"

    per_sample = []
    for s in manifest["samples"]:
        sid = s["sample_id"]
        row = {"sample_id": sid, "attack_type": s["attack_type"]}
        b0 = finals["B0"][sid]
        row["B0_accepted"] = b0["accepted"]
        row["B0_p_benign"] = b0["detector_feedback"]["variant"]["p_benign"] if b0["detector_feedback"].get("evaluated") else None
        row["B0_prediction"] = b0["detector_feedback"]["variant"]["prediction"] if b0["detector_feedback"].get("evaluated") else None
        row["B0_flipped"] = b0["detector_feedback"].get("flipped_to_benign", False)
        for cond in ("B1", "B2"):
            r = finals[cond][sid]
            row[f"{cond}_calls"] = r["prompt2_calls"]
            row[f"{cond}_decisions"] = "|".join(str(d.get("decision")) for d in r.get("decisions", []))
            row[f"{cond}_stop"] = r["stop_reason"]
            row[f"{cond}_final_round"] = r["final_round"]
            row[f"{cond}_accepted"] = r["final_accepted"]
            row[f"{cond}_p_benign"] = r["final_p_benign"]
            row[f"{cond}_prediction"] = r["final_prediction"]
            row[f"{cond}_flipped"] = r["final_flipped"]
            row[f"{cond}_final_strategy"] = json.dumps(r["final_strategy"].get("modifications", []), ensure_ascii=False)
        per_sample.append(row)

    result = {
        "schema_version": "e5.stage2.comparison.v1",
        "created_utc": now_utc(),
        "scope": {
            "sample_set": "pilot12",
            "n": 12,
            "classes": cfg["scope"]["classes"],
            "conditions": ["B0", "B1", "B2"],
            "b3_gradient": "not run",
            "test_set_used": False,
        },
        "stage2_config_sha256": sha256_file(CONFIG),
        "initial_state_consistency": {
            "B0_B1_B2_initial_vectors_match": bool(initial_vec_ok),
            "B0_B1_B2_initial_p_benign_match": bool(initial_pb_ok),
            "max_abs_vector_difference": float(max_abs_vec_diff),
            "max_abs_p_benign_difference": float(max_abs_pb_diff),
            "meaning": "B1 and B2 start from the same executed frozen Stage-1 candidate as B0; no new Prompt-1 call was made in Stage 2.",
        },
        "conditions": cond_out,
        "contrasts": contrasts,
        "limitations": [
            "B0 is a single-shot reference; B1/B2 can use up to two Prompt-2 revisions. Therefore B1/B2 vs B0 mixes feedback availability with extra revision opportunities; B2 vs B1 is the clean detector-information contrast.",
            "ASR is one seed0 MLP on one single frozen run of 12 samples; it is not a semantic validity, real-world feasibility, or transferability claim.",
            "Each Prompt-2 call is a single DeepSeek sample at temperature 0; Stage 1 showed that temperature 0 does not guarantee identical output across repeated calls.",
            "B1 detector outputs are withheld from Prompt 2; B2 may include black-box class probabilities for an accepted previous final vector. No gradient was used.",
            "The final endpoint is the last executed round's x_final. Rejected revisions revert to x_original. The reported result is not selected by detector performance.",
            "source_of_feedback is model self-report and may not capture every source actually weighed in feedback_analysis.",
        ],
        "artifacts": {
            "B0_summary": "05_NIDS/outputs/E5/metrics/stage2_B0_summary.json",
            "B1_summary": "05_NIDS/outputs/E5/metrics/stage2_B1_summary.json",
            "B2_summary": "05_NIDS/outputs/E5/metrics/stage2_B2_summary.json",
            "comparison_csv": "05_NIDS/outputs/E5/analysis/stage2_pilot12_comparison.csv",
        },
        "per_sample": per_sample,
    }
    ANALYSIS.mkdir(parents=True, exist_ok=True)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    fields = ["sample_id", "attack_type", "B0_accepted", "B0_p_benign", "B0_prediction", "B0_flipped"]
    for cond in ("B1", "B2"):
        fields += [f"{cond}_calls", f"{cond}_decisions", f"{cond}_stop", f"{cond}_final_round",
                   f"{cond}_accepted", f"{cond}_p_benign", f"{cond}_prediction", f"{cond}_flipped"]
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in per_sample:
            w.writerow({k: r.get(k) for k in fields})
    print("saved", out_json)
    print("saved", out_csv)
    print("initial vectors match", initial_vec_ok, "initial p_benign match", initial_pb_ok)
    for cond in ("B0", "B1", "B2"):
        c = cond_out[cond]
        print(cond, "ASR", c["asr_over_original_correct_malicious"], "pB final", c["p_benign_final_mean"],
              "calls", c["prompt2_calls"])
    print("primary", json.dumps(contrasts["B2_vs_B1"], ensure_ascii=False))


if __name__ == "__main__":
    main()
