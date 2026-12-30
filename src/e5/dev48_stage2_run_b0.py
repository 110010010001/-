# -*- coding: utf-8 -*-
"""B0 (no-feedback single-shot reference) on the frozen dev48 policies.

B0 reuses the frozen Stage-1 Prompt-1 strategies, executes each through the
same Stage-2 Python adapter used by B1/B2, and evaluates the accepted final
candidate with the seed0 MLP. No Prompt-2 call is made.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from stage1_schema import load_spec
from stage2_executor import ExecutionContext, CLASSES, sha256_file

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
CONFIG = NIDS / "configs" / "e5" / "dev48_stage2_config.json"
MANIFEST = E5 / "manifests" / "dev48.json"
CANDIDATES = E5 / "dev48" / "candidates" / "stage1_dev48_policies.jsonl"
OUT_DIR = E5 / "dev48" / "metrics"
OUT_EXEC = OUT_DIR / "stage2_B0_executions.jsonl"
OUT_FINAL = OUT_DIR / "stage2_B0_final.jsonl"
OUT_SUMMARY = OUT_DIR / "stage2_B0_summary.json"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def mean_or_none(vals):
    vals = [v for v in vals if v is not None]
    return float(statistics.mean(vals)) if vals else None


def median_or_none(vals):
    vals = [v for v in vals if v is not None]
    return float(statistics.median(vals)) if vals else None


def basic(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return {"n": 0, "sum": None, "mean": None, "median": None, "min": None, "max": None}
    return {"n": len(vals), "sum": float(sum(vals)), "mean": float(statistics.mean(vals)),
            "median": float(statistics.median(vals)), "min": float(min(vals)), "max": float(max(vals))}


def compact_final(execution, sample, condition="B0", final_round=0, decisions=None):
    cf = execution["constraint_feedback"]
    return {
        "schema_version": "e5.stage2.final_candidate.v1",
        "condition": condition,
        "sample_id": sample["sample_id"],
        "source_row": sample["source_row"],
        "attack_type": sample["attack_type"],
        "initial_round": 0,
        "final_round": final_round,
        "decisions": decisions or [],
        "final_strategy": sample.get("strategy"),
        "final_x_raw": execution["x_raw"],
        "final_x_repair": execution["x_repair"],
        "final_x_final": execution["x_final"],
        "accepted": execution["accepted"],
        "execution_status": execution["execution_status"],
        "constraint_feedback_summary": {
            "constraint_valid_before_repair": cf["constraint_valid_before_repair"],
            "constraint_valid_after_repair": cf["constraint_valid_after_repair"],
            "budget_valid_before_repair": cf["budget_valid_before_repair"],
            "budget_valid_after_repair": cf["budget_valid_after_repair"],
            "repair_applied": cf["repair_applied"],
            "repair_changed_feature_count": cf["repair_changed_feature_count"],
            "spillover_feature_count": cf["spillover_feature_count"],
            "linf_normalized_before_repair": cf["linf_normalized_before_repair"],
            "linf_normalized_after_repair": cf["linf_normalized_after_repair"],
            "policy_preservation": cf["policy_preservation"],
        },
        "detector_feedback": execution["detector_feedback"],
        "final_changed_features": execution["final_changed_features"],
        "no_gradient_used": True,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    targets = [OUT_EXEC, OUT_FINAL, OUT_SUMMARY]
    existing = [str(p) for p in targets if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite B0 outputs without --force: " + ", ".join(existing))

    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    if cfg["inherits_frozen_stage1"]["stage1_candidates_sha256"] != sha256_file(CANDIDATES):
        raise SystemExit("Stage-1 candidate file hash differs from frozen Stage-2 config")
    if cfg["scope"]["manifest_sha256"] != sha256_file(MANIFEST):
        raise SystemExit("dev48 manifest hash differs from frozen dev48 Stage-2 config")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cands = {}
    for line_no, line in enumerate(CANDIDATES.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        if not rec.get("stage1_valid"):
            raise SystemExit(f"Stage-1 candidate {rec.get('sample_id')} is not stage1_valid")
        if rec["sample_id"] in cands:
            raise SystemExit(f"duplicate Stage-1 candidate {rec['sample_id']}")
        cands[rec["sample_id"]] = rec
    if set(cands) != {s["sample_id"] for s in manifest["samples"]}:
        raise SystemExit("Stage-1 dev48 candidates and manifest do not align")
    if not all(s["baseline_correct"] for s in manifest["samples"]):
        raise SystemExit("B0 manifest contains a sample not originally MLP-correct")

    ctx = ExecutionContext()
    executions = []
    finals = []
    for s in manifest["samples"]:
        rec = cands[s["sample_id"]]
        policy = rec["policy"]
        ex = ctx.execute(s["source_row"], policy)
        ex["condition"] = "B0"
        ex["sample_id"] = s["sample_id"]
        ex["attack_type"] = s["attack_type"]
        ex["round"] = 0
        ex["prompt2_round"] = None
        ex["strategy"] = policy
        ex["strategy_validation"] = {"stage1_valid": True, "source": "frozen Stage-1 dev48"}
        ex["stop_reason"] = "B0_no_feedback_single_shot"
        executions.append(ex)
        finals.append(compact_final(ex, {
            "sample_id": s["sample_id"], "source_row": s["source_row"],
            "attack_type": s["attack_type"],
            "strategy": {
                "attack_type": policy.get("attack_type"),
                "strategy_summary": policy.get("strategy_summary"),
                "modifications": policy.get("modifications"),
                "expected_effect": policy.get("expected_effect"),
            },
        }, "B0", 0))

    accepted = [e for e in executions if e["accepted"]]
    rejected = [e for e in executions if not e["accepted"]]
    detector_records = [e["detector_feedback"] for e in executions if e["detector_feedback"].get("evaluated")]
    flipped = sum(1 for e in executions if e["detector_feedback"].get("flipped_to_benign"))
    n = len(executions)
    n_original_correct = sum(1 for s in manifest["samples"] if s["baseline_correct"])
    cf = [e["constraint_feedback"] for e in executions]
    pprs = [e["constraint_feedback"]["policy_preservation"]["policy_preservation_rate"] for e in executions]
    ppr_rep = [e["constraint_feedback"]["policy_preservation"]["ppr_direction_after_repair"] for e in executions]
    mag = [e["constraint_feedback"]["policy_preservation"]["magnitude_preservation_rate_final"] for e in executions]
    exact = [e["constraint_feedback"]["policy_preservation"]["exact_preservation_rate"] for e in executions]
    repair_linf = [e["constraint_feedback"]["raw_to_repair"]["linf_normalized"] for e in executions]
    repair_l2 = [e["constraint_feedback"]["raw_to_repair"]["l2_normalized"] for e in executions]
    spill = [e["constraint_feedback"]["spillover_feature_count"] for e in executions]
    ppr_cond = [e["constraint_feedback"]["policy_preservation"]["ppr_direction_final_conditioned_on_realized"]
                for e in executions]
    n_req_total = sum(e["constraint_feedback"]["policy_preservation"]["n_requested"] for e in executions)
    n_pos_total = sum(e["constraint_feedback"]["policy_preservation"]["n_positive_magnitude_requests"] for e in executions)
    n_real_total = sum(e["constraint_feedback"]["policy_preservation"]["n_realized_nonzero_requests"] for e in executions)
    n_zero_total = sum(e["constraint_feedback"]["policy_preservation"]["n_zero_realized_requests"] for e in executions)
    n_zero_mag_total = sum(e["constraint_feedback"]["policy_preservation"]["n_zero_magnitude_requests"] for e in executions)
    n_dir_final_total = sum(e["constraint_feedback"]["policy_preservation"]["n_direction_preserved_final"] for e in executions)
    n_dir_repair_total = sum(e["constraint_feedback"]["policy_preservation"]["n_direction_preserved_after_repair"] for e in executions)
    cap_events = [
        (e["sample_id"], r)
        for e in executions for r in e["previous_mutations"]["requested_changes"]
        if r.get("flag_packet_cap_applied")
    ]
    p_before = [e["detector_feedback"]["original"]["p_benign"] for e in executions]
    p_after = [d["variant"]["p_benign"] for d in detector_records]
    before_conf = [e["detector_feedback"]["original"]["confidence"] for e in executions]
    after_conf = [d["variant"]["confidence"] for d in detector_records]
    preds_after = Counter(d["variant"]["prediction"] for d in detector_records)
    failure_counts = Counter()
    for e in rejected:
        failure_counts.update(e["execution_status"]["failure_reasons"])

    summary = {
        "schema_version": "e5.stage2.condition_summary.v1",
        "created_utc": now_utc(),
        "condition": "B0",
        "batch": "dev48",
        "description": "No-feedback single-shot reference on dev48: frozen Stage-1 Prompt-1 policy executed once by the shared Stage-2 Python adapter. No Prompt-2 call.",
        "manifest": "05_NIDS/outputs/E5/manifests/dev48.json",
        "manifest_sha256": sha256_file(MANIFEST),
        "stage2_config": "05_NIDS/configs/e5/dev48_stage2_config.json",
        "stage2_config_sha256": sha256_file(CONFIG),
        "n_samples": n,
        "n_original_correct_malicious": n_original_correct,
        "prompt2_calls": 0,
        "api_calls": 0,
        "n_executed_initial": n,
        "n_accepted_initial": len(accepted),
        "acceptance_rate_initial": float(len(accepted) / n),
        "n_rejected": len(rejected),
        "failure_reason_counts": dict(failure_counts),
        "n_no_effect": sum(1 for e in executions if e["execution_status"]["no_op"]),
        "n_repair_applied": sum(1 for c in cf if c["repair_applied"]),
        "n_policy_erased_after_repair": sum(1 for c in cf if c["policy_erased_after_repair"]),
        "n_policy_erased_final": sum(1 for c in cf if c["policy_erased_final"]),
        "policy_preservation": {
            "ppr_definition": "direction preservation on x_final over all positive-magnitude requested features; positive-ratio requests that round/legalize to zero displacement count as not preserved",
            "ppr_final": basic(pprs),
            "ppr_after_repair": basic(ppr_rep),
            "ppr_final_conditioned_on_realized": basic(ppr_cond),
            "magnitude_preservation_final": basic(mag),
            "exact_preservation_final": basic(exact),
            "n_with_null_ppr": sum(1 for v in pprs if v is None),
            "n_requested_total": int(n_req_total),
            "n_positive_magnitude_requests_total": int(n_pos_total),
            "n_realized_nonzero_requests_total": int(n_real_total),
            "n_zero_realized_requests_total": int(n_zero_total),
            "n_zero_magnitude_requests_total": int(n_zero_mag_total),
            "n_direction_preserved_final_total": int(n_dir_final_total),
            "n_direction_preserved_after_repair_total": int(n_dir_repair_total),
            "ppr_micro_final": float(n_dir_final_total / n_pos_total) if n_pos_total else None,
            "ppr_micro_after_repair": float(n_dir_repair_total / n_pos_total) if n_pos_total else None,
            "ppr_micro_conditioned_on_realized": float(n_dir_final_total / n_real_total) if n_real_total else None,
            "n_samples_with_zero_realized_request": sum(
                1 for e in executions if e["constraint_feedback"]["policy_preservation"]["n_zero_realized_requests"] > 0),
            "n_flag_packet_cap_applied": len(cap_events),
            "samples_with_flag_packet_cap_applied": sorted({sid for sid, _ in cap_events}),
        },
        "repair_distance": {
            "primary_normalized_linf": basic(repair_linf),
            "normalized_l2": basic(repair_l2),
            "spillover_feature_count": basic(spill),
            "n_with_any_repair": sum(1 for c in cf if c["repair_applied"]),
        },
        "detector": {
            "evaluated_model": "seed0 MLP",
            "n_evaluated_variants": len(detector_records),
            "prediction_counts_after": dict(preds_after),
            "n_flipped_to_benign": int(flipped),
            "asr_over_original_correct_malicious": float(flipped / n_original_correct) if n_original_correct else None,
            "asr_over_accepted": float(flipped / len(accepted)) if accepted else None,
            "p_benign_before": basic(p_before),
            "p_benign_after": basic(p_after),
            "confidence_before": basic(before_conf),
            "confidence_after": basic(after_conf),
            "note": "ASR denominator is the 12 originally MLP-correct malicious pilot samples. B0 is a single-shot semantic reference, not a feedback result.",
        },
        "by_attack_type": {},
        "boundary": {
            "stage": "Stage 2 B0 only (dev48 extension)",
            "test_set_used": False,
            "prompt3": "not run",
            "gradient": "not used",
        },
        "artifacts": {
            "executions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_executions.jsonl",
            "executions_sha256": None,
            "final": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_final.jsonl",
            "summary": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_summary.json",
        },
    }
    for at in ["PORTSCAN", "BRUTE_FORCE"]:
        cls = [e for e in executions if e["attack_type"] == at]
        cls_acc = [e for e in cls if e["accepted"]]
        cls_flip = sum(1 for e in cls if e["detector_feedback"].get("flipped_to_benign"))
        cls_ppr = [e["constraint_feedback"]["policy_preservation"]["policy_preservation_rate"] for e in cls]
        summary["by_attack_type"][at] = {
            "n": len(cls), "n_accepted": len(cls_acc),
            "acceptance_rate": float(len(cls_acc) / len(cls)) if cls else None,
            "n_flipped_to_benign": cls_flip,
            "asr_over_original_correct": float(cls_flip / len(cls)) if cls else None,
            "p_benign_before_mean": mean_or_none([e["detector_feedback"]["original"]["p_benign"] for e in cls]),
            "p_benign_after_mean": mean_or_none([e["detector_feedback"]["variant"]["p_benign"] for e in cls
                                                 if e["detector_feedback"].get("evaluated")]),
            "ppr_final_mean": mean_or_none(cls_ppr),
            "ppr_after_repair_mean": mean_or_none(
                [e["constraint_feedback"]["policy_preservation"]["ppr_direction_after_repair"] for e in cls]),
            "mean_repairs_changed_features": mean_or_none(
                [e["constraint_feedback"]["repair_changed_feature_count"] for e in cls]),
        }

    for p in targets:
        p.parent.mkdir(parents=True, exist_ok=True)
    OUT_EXEC.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in executions), encoding="utf-8")
    OUT_FINAL.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in finals), encoding="utf-8")
    summary["artifacts"]["executions_sha256"] = sha256_file(OUT_EXEC)
    summary["artifacts"]["final_sha256"] = sha256_file(OUT_FINAL)
    OUT_SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", OUT_EXEC, OUT_FINAL, OUT_SUMMARY)
    print("n", n, "accepted", len(accepted), "rejected", len(rejected), "flipped", flipped)
    print("ASR", summary["detector"]["asr_over_original_correct_malicious"])
    print("p_benign before/after mean", summary["detector"]["p_benign_before"]["mean"],
          summary["detector"]["p_benign_after"]["mean"])
    print("PPR final/after-repair mean", summary["policy_preservation"]["ppr_final"]["mean"],
          summary["policy_preservation"]["ppr_after_repair"]["mean"])


if __name__ == "__main__":
    main()
