# -*- coding: utf-8 -*-
"""Stage-3 pure-Python execution, constraint validation and final evaluation.

No Prompt 3, no LLM calls, no training, no test-set access.  The frozen final
strategies from Stage 1/2 are re-executed through the unchanged Stage-2
execution adapter, checked against the frozen Stage-2 vectors/detector
outputs, archived, and summarized with the frozen metric definitions.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import statistics
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from stage1_schema import load_spec
from stage2_executor import ExecutionContext, sha256_file
from stage3_validate import compare_execution_to_stage2, validate_final_strategy

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
CONFIG = NIDS / "configs" / "e5" / "stage3_config.json"
METRICS = E5 / "metrics"
OUT_EXEC = METRICS / "stage3_executions.jsonl"
OUT_SUMMARY = METRICS / "stage3_summary.json"
OUT_PER_SAMPLE = METRICS / "stage3_per_sample.csv"
OUT_CONDITION_CSV = METRICS / "stage3_condition_summary.csv"
OUT_REPRO = E5 / "analysis" / "stage3_reproducibility_check.txt"
TARGETS = [OUT_EXEC, OUT_SUMMARY, OUT_PER_SAMPLE, OUT_CONDITION_CSV, OUT_REPRO]
CONDITIONS = ("B0", "B1", "B2")
CLASSES = ("PORTSCAN", "BRUTE_FORCE")


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def basic(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return {"n": 0, "sum": None, "mean": None, "median": None, "min": None, "max": None}
    return {
        "n": len(vals),
        "sum": float(sum(vals)),
        "mean": float(statistics.mean(vals)),
        "median": float(statistics.median(vals)),
        "min": float(min(vals)),
        "max": float(max(vals)),
    }


def mean_or_none(vals):
    vals = [float(v) for v in vals if v is not None]
    return float(statistics.mean(vals)) if vals else None


def load_jsonl(path: Path):
    out = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"invalid JSONL at {path}:{line_no}: {exc}") from exc
    return out


def abs_path(rel: str) -> Path:
    return ROOT / rel


def verify_frozen(cfg):
    for group in ("frozen_inputs", "frozen_implementation"):
        for name, ent in cfg[group].items():
            p = abs_path(ent["path"])
            if not p.exists():
                raise SystemExit(f"missing frozen file {name}: {p}")
            actual = sha256_file(p)
            if actual != ent["sha256"]:
                raise SystemExit(
                    f"frozen hash mismatch for {name} ({p}): config={ent['sha256']} actual={actual}"
                )


def trajectory_summaries(executions):
    by_sample = defaultdict(list)
    for ex in executions:
        by_sample[ex["sample_id"]].append(ex)
    out = {}
    for sid, rows in by_sample.items():
        rows = sorted(rows, key=lambda r: int(r.get("round", 0)))
        compact = []
        for ex in rows:
            cf = ex["constraint_feedback"]
            pp = cf["policy_preservation"]
            det = ex["detector_feedback"]
            variant = det.get("variant") if det.get("evaluated") else None
            compact.append({
                "round": ex.get("round"),
                "accepted": bool(ex["accepted"]),
                "status_code": ex["execution_status"]["status_code"],
                "strategy_summary": (ex.get("strategy") or {}).get("strategy_summary"),
                "n_requested": pp["n_requested"],
                "n_positive_magnitude_requests": pp["n_positive_magnitude_requests"],
                "n_zero_realized_requests": pp["n_zero_realized_requests"],
                "ppr_final": pp["policy_preservation_rate"],
                "repair_applied": cf["repair_applied"],
                "repair_changed_feature_count": cf["repair_changed_feature_count"],
                "final_changed_features": ex.get("final_changed_features", []),
                "prediction": variant.get("prediction") if variant else None,
                "p_benign": variant.get("p_benign") if variant else None,
                "flipped_to_benign": bool(det.get("flipped_to_benign", False)) if det.get("evaluated") else False,
            })
        out[sid] = compact
    return out


def build_record(condition, sample, stage1_policy, final_record, execution, validation,
                 reproducibility, round_summaries, cfg):
    det = execution["detector_feedback"]
    cf = execution["constraint_feedback"]
    strategy_raw = copy.deepcopy(final_record["final_strategy"])
    strategy_final = copy.deepcopy(final_record["final_strategy"])
    if condition == "B0":
        stage2_final_path = cfg["frozen_inputs"]["stage2_final_B0"]["path"]
        stage2_exec_path = cfg["frozen_inputs"]["stage2_executions_B0"]["path"]
    else:
        stage2_final_path = cfg["frozen_inputs"][f"stage2_final_{condition}"]["path"]
        stage2_exec_path = cfg["frozen_inputs"][f"stage2_executions_{condition}"]["path"]
    trajectory = {
        "prompt2_calls": int(final_record.get("prompt2_calls", 0)),
        "executed_rounds": final_record.get("executed_rounds", [0]),
        "final_round": final_record.get("final_round", 0),
        "stop_reason": final_record.get("stop_reason", "B0_no_feedback_single_shot"),
        "decisions": copy.deepcopy(final_record.get("decisions", [])),
        "initial_strategy": copy.deepcopy(final_record.get("initial_strategy")),
        "round_summaries": round_summaries,
        "source_final_record": stage2_final_path,
        "source_executions": stage2_exec_path,
    }
    record = {
        "schema_version": "e5.stage3.execution.v1",
        "stage": "stage3_python_execution",
        "condition": condition,
        "sample_id": sample["sample_id"],
        "source_row": int(sample["source_row"]),
        "attack_type": sample["attack_type"],
        "baseline_correct": bool(sample.get("baseline_correct")),
        "baseline_prediction": sample.get("baseline_prediction"),
        "baseline_p_benign": sample.get("baseline_p_benign"),
        "llm_calls_in_stage3": 0,
        "api_calls_in_stage3": 0,
        "strategy_raw_definition": (
            "final LLM strategy adopted at the end of Stage 1/2, in the normalized executable view "
            "(final_strategy); raw API responses remain in the frozen Stage-2 raw_responses logs"
        ),
        "strategy_final_definition": (
            "same finalized strategy re-used unchanged by the Stage-3 Python executor; "
            "Stage 3 does not rewrite feature names, directions or magnitudes"
        ),
        "strategy_raw": strategy_raw,
        "strategy_final": strategy_final,
        "stage1_initial_strategy": copy.deepcopy(stage1_policy),
        "stage2_trajectory": trajectory,
        "x_original": execution["x_original"],
        "x_raw": execution["x_raw"],
        "x_repair": execution["x_repair"],
        "x_final": execution["x_final"],
        "x_raw_numeric81": execution["x_raw_numeric81"],
        "x_repair_numeric81": execution["x_repair_numeric81"],
        "x_final_numeric81": execution["x_final_numeric81"],
        "repair_log": {
            "definitions": cf["definitions"],
            "constraint_feedback": cf,
            "previous_mutations": execution["previous_mutations"],
            "remaining_budget": execution["remaining_budget"],
        },
        "validation_status": {
            "schema_valid": bool(validation["schema_valid"]),
            "schema_errors": validation["errors"],
            "schema_warnings": validation["warnings"],
            "constraint_valid_before_repair": bool(cf["constraint_valid_before_repair"]),
            "constraint_valid_after_repair": bool(cf["constraint_valid_after_repair"]),
            "budget_valid_before_repair": bool(cf["budget_valid_before_repair"]),
            "budget_valid_after_repair": bool(cf["budget_valid_after_repair"]),
            "accepted": bool(execution["accepted"]),
            "status_code": execution["execution_status"]["status_code"],
            "failure_reasons": list(execution["execution_status"]["failure_reasons"]),
            "no_op": bool(execution["execution_status"]["no_op"]),
        },
        "accepted": bool(execution["accepted"]),
        "execution_status": execution["execution_status"],
        "policy_preservation": cf["policy_preservation"],
        "detector_output": det,
        "reproducibility_check": reproducibility,
        "no_gradient_used": True,
        "e3_apply_constraints_used": True,
    }
    return record


def stage2_crosscheck(stats, condition, stage2_summary):
    """Compare Stage-3 aggregates with the frozen Stage-2 summary."""
    if condition == "B0":
        ref = {
            "n_accepted": stage2_summary["n_accepted_initial"],
            "n_flipped_to_benign": stage2_summary["detector"]["n_flipped_to_benign"],
            "p_benign_after_mean": stage2_summary["detector"]["p_benign_after"]["mean"],
            "ppr_final_mean": stage2_summary["policy_preservation"]["ppr_final"]["mean"],
            "ppr_final_micro": stage2_summary.get("policy_preservation", {}).get("ppr_micro_final"),
            "repair_linf_normalized_mean": stage2_summary["repair_distance"]["primary_normalized_linf"]["mean"],
            "n_repair_applied": stage2_summary["n_repair_applied"],
            "n_requested": stage2_summary["policy_preservation"]["n_requested_total"],
            "n_zero_realized": stage2_summary["policy_preservation"]["n_zero_realized_requests_total"],
            "n_flag_packet_cap_applied": stage2_summary["policy_preservation"]["n_flag_packet_cap_applied"],
        }
    else:
        ref = {
            "n_accepted": stage2_summary["final_outcomes"]["n_final_accepted"],
            "n_flipped_to_benign": stage2_summary["final_outcomes"]["n_final_flipped"],
            "p_benign_after_mean": stage2_summary["final_outcomes"]["final_p_benign"]["mean"],
            "ppr_final_mean": stage2_summary["constraint_repair"]["final"]["ppr_direction_final"]["mean"],
            "ppr_final_micro": stage2_summary["constraint_repair"]["final"]["ppr_micro"]["ppr_final"],
            "repair_linf_normalized_mean": stage2_summary["constraint_repair"]["final"]["repair_linf_normalized"]["mean"],
            "n_repair_applied": stage2_summary["constraint_repair"]["final"]["n_repair_applied"],
            "n_requested": stage2_summary["constraint_repair"]["final"]["ppr_micro"]["n_requested"],
            "n_zero_realized": stage2_summary["constraint_repair"]["final"]["ppr_micro"]["n_zero_realized_requests"],
            "n_flag_packet_cap_applied": stage2_summary["constraint_repair"]["final"]["ppr_micro"]["n_flag_packet_cap_applied"],
        }
    ours = {
        "n_accepted": stats["n_accepted"],
        "n_flipped_to_benign": stats["detector"]["n_flipped_to_benign"],
        "p_benign_after_mean": stats["detector"]["p_benign_after"]["mean"],
        "ppr_final_mean": stats["policy_preservation"]["ppr_final"]["mean"],
        "ppr_final_micro": stats["policy_preservation"]["ppr_micro_final"],
        "repair_linf_normalized_mean": stats["repair_distance"]["primary_normalized_linf"]["mean"],
        "n_repair_applied": stats["n_repair_applied"],
        "n_requested": stats["policy_preservation"]["n_requested_total"],
        "n_zero_realized": stats["policy_preservation"]["n_zero_realized_requests_total"],
        "n_flag_packet_cap_applied": stats["policy_preservation"]["n_flag_packet_cap_applied"],
    }
    comparisons = []
    ok = True
    for key, ref_val in ref.items():
        our_val = ours.get(key)
        if isinstance(ref_val, (int, float)) and not isinstance(ref_val, bool) and isinstance(our_val, (int, float)):
            diff = abs(float(ref_val) - float(our_val))
            match = diff <= 1e-9
        else:
            diff = None
            match = ref_val == our_val
        ok = ok and bool(match)
        comparisons.append({
            "metric": key,
            "stage2": ref_val,
            "stage3": our_val,
            "abs_diff": diff,
            "match": bool(match),
        })
    return {"condition": condition, "ok": bool(ok), "comparisons": comparisons}


def summarize_condition(condition, records, stage2_summary, inherited_cost):
    n = len(records)
    accepted = [r for r in records if r["accepted"]]
    rejected = [r for r in records if not r["accepted"]]
    cfs = [r["repair_log"]["constraint_feedback"] for r in records]
    pps = [r["policy_preservation"] for r in records]
    dets = [r["detector_output"] for r in records]
    evaluated_dets = [d for d in dets if d.get("evaluated")]

    ppr_final = [p["policy_preservation_rate"] for p in pps]
    ppr_repair = [p["ppr_direction_after_repair"] for p in pps]
    ppr_cond = [p["ppr_direction_final_conditioned_on_realized"] for p in pps]
    mag_final = [p["magnitude_preservation_rate_final"] for p in pps]
    exact_final = [p["exact_preservation_rate"] for p in pps]
    repair_linf = [c["raw_to_repair"]["linf_normalized"] for c in cfs]
    repair_l2 = [c["raw_to_repair"]["l2_normalized"] for c in cfs]
    spillover = [c["spillover_feature_count"] for c in cfs]
    n_req_total = sum(p["n_requested"] for p in pps)
    n_pos_total = sum(p["n_positive_magnitude_requests"] for p in pps)
    n_real_total = sum(p["n_realized_nonzero_requests"] for p in pps)
    n_zero_total = sum(p["n_zero_realized_requests"] for p in pps)
    n_zero_mag_total = sum(p["n_zero_magnitude_requests"] for p in pps)
    n_dir_final_total = sum(p["n_direction_preserved_final"] for p in pps)
    n_dir_repair_total = sum(p["n_direction_preserved_after_repair"] for p in pps)
    cap_events = [
        (r["sample_id"], req)
        for r in records
        for req in r["repair_log"]["previous_mutations"]["requested_changes"]
        if req.get("flag_packet_cap_applied")
    ]
    n_original_correct = sum(1 for r in records if r["baseline_correct"])
    flipped_records = [
        r for r in records
        if r["baseline_correct"] and r["detector_output"].get("flipped_to_benign")
    ]
    failure_counts = Counter()
    for r in rejected:
        failure_counts.update(r["execution_status"]["failure_reasons"])

    p_before = [d["original"]["p_benign"] for d in dets if d.get("original")]
    p_after = [d["variant"]["p_benign"] for d in evaluated_dets]
    conf_before = [d["original"]["confidence"] for d in dets if d.get("original")]
    conf_after = [d["variant"]["confidence"] for d in evaluated_dets]
    preds_after = Counter(d["variant"]["prediction"] for d in evaluated_dets)

    stats = {
        "condition": condition,
        "n_samples": n,
        "n_schema_valid": sum(1 for r in records if r["validation_status"]["schema_valid"]),
        "schema_valid_rate": float(sum(1 for r in records if r["validation_status"]["schema_valid"]) / n) if n else None,
        "n_original_correct_malicious": n_original_correct,
        "n_accepted": len(accepted),
        "acceptance_rate": float(len(accepted) / n) if n else None,
        "n_rejected": len(rejected),
        "failure_reason_counts": dict(failure_counts),
        "constraint_validation": {
            "n_constraint_valid_before_repair": sum(1 for c in cfs if c["constraint_valid_before_repair"]),
            "constraint_pass_rate_before_repair": float(sum(1 for c in cfs if c["constraint_valid_before_repair"]) / n) if n else None,
            "n_constraint_valid_after_repair": sum(1 for c in cfs if c["constraint_valid_after_repair"]),
            "constraint_pass_rate_after_repair": float(sum(1 for c in cfs if c["constraint_valid_after_repair"]) / n) if n else None,
            "n_budget_valid_before_repair": sum(1 for c in cfs if c["budget_valid_before_repair"]),
            "budget_pass_rate_before_repair": float(sum(1 for c in cfs if c["budget_valid_before_repair"]) / n) if n else None,
            "n_budget_valid_after_repair": sum(1 for c in cfs if c["budget_valid_after_repair"]),
            "budget_pass_rate_after_repair": float(sum(1 for c in cfs if c["budget_valid_after_repair"]) / n) if n else None,
            "n_accepted": len(accepted),
        },
        "n_no_effect": sum(1 for r in records if r["execution_status"]["no_op"]),
        "n_repair_applied": sum(1 for c in cfs if c["repair_applied"]),
        "n_policy_erased_after_repair": sum(1 for c in cfs if c["policy_erased_after_repair"]),
        "n_policy_erased_final": sum(1 for c in cfs if c["policy_erased_final"]),
        "policy_preservation": {
            "ppr_definition": (
                "direction preservation on x_final over all positive-magnitude requested features; "
                "positive-ratio requests that round/legalize to zero displacement count as not preserved"
            ),
            "ppr_final": basic(ppr_final),
            "ppr_after_repair": basic(ppr_repair),
            "ppr_final_conditioned_on_realized": basic(ppr_cond),
            "magnitude_preservation_final": basic(mag_final),
            "exact_preservation_final": basic(exact_final),
            "n_with_null_ppr": sum(1 for v in ppr_final if v is None),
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
                1 for p in pps if p["n_zero_realized_requests"] > 0),
            "n_flag_packet_cap_applied": len(cap_events),
            "samples_with_flag_packet_cap_applied": sorted({sid for sid, _ in cap_events}),
        },
        "repair_distance": {
            "primary_normalized_linf": basic(repair_linf),
            "normalized_l2": basic(repair_l2),
            "spillover_feature_count": basic(spillover),
            "n_with_any_repair": sum(1 for c in cfs if c["repair_applied"]),
        },
        "detector": {
            "evaluated_model": "seed0 MLP",
            "n_evaluated_variants": len(evaluated_dets),
            "prediction_counts_after": dict(preds_after),
            "n_flipped_to_benign": len(flipped_records),
            "asr_over_original_correct_malicious": (
                float(len(flipped_records) / n_original_correct) if n_original_correct else None),
            "asr_over_accepted": float(len(flipped_records) / len(accepted)) if accepted else None,
            "p_benign_before": basic(p_before),
            "p_benign_after": basic(p_after),
            "confidence_before": basic(conf_before),
            "confidence_after": basic(conf_after),
            "note": (
                "ASR denominator is originally MLP-correct malicious samples. p_benign_before is the "
                "clean original sample; p_benign_after is the final accepted x_final variant. "
                "A detector flip is a single-model observation, not proof of real-world attack success."
            ),
        },
        "api_cost": {
            "stage3_llm_calls": 0,
            "stage3_prompt_tokens": 0,
            "stage3_completion_tokens": 0,
            "stage3_total_tokens": 0,
            "stage3_elapsed_sec": 0.0,
            "inherited": inherited_cost,
        },
        "by_attack_type": {},
    }
    for at in CLASSES:
        cls = [r for r in records if r["attack_type"] == at]
        cls_eval = [r["detector_output"] for r in cls if r["detector_output"].get("evaluated")]
        cls_flipped = sum(
            1 for r in cls
            if r["baseline_correct"] and r["detector_output"].get("flipped_to_benign")
        )
        cls_n_correct = sum(1 for r in cls if r["baseline_correct"])
        stats["by_attack_type"][at] = {
            "n": len(cls),
            "n_accepted": sum(1 for r in cls if r["accepted"]),
            "n_flipped_to_benign": cls_flipped,
            "asr_over_original_correct": float(cls_flipped / cls_n_correct) if cls_n_correct else None,
            "p_benign_before_mean": mean_or_none([d["original"]["p_benign"] for d in cls_eval] ),
            "p_benign_after_mean": mean_or_none([d["variant"]["p_benign"] for d in cls_eval]),
            "ppr_final_mean": mean_or_none([r["policy_preservation"]["policy_preservation_rate"] for r in cls]),
            "ppr_after_repair_mean": mean_or_none(
                [r["policy_preservation"]["ppr_direction_after_repair"] for r in cls]),
            "mean_repairs_changed_features": mean_or_none(
                [r["repair_log"]["constraint_feedback"]["repair_changed_feature_count"] for r in cls]),
        }
    return stats


def write_csv(path: Path, fieldnames, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def inherited_costs(stage1_summary, stage2_summaries):
    api1 = stage1_summary["api"]
    stage1_cost = {
        "n_llm_calls": int(api1["n_completion_requests"]),
        "prompt_tokens": int(api1["tokens"]["prompt_tokens_total"]),
        "completion_tokens": int(api1["tokens"]["completion_tokens_total"]),
        "total_tokens": int(api1["tokens"]["total_tokens_total"]),
        "elapsed_sec": float(api1["elapsed_sec"]["total"]),
        "scope": "Stage-1 Prompt-1 calls on pilot12, shared by B0/B1/B2",
        "source": "05_NIDS/outputs/E5/metrics/stage1_pilot12_summary.json",
    }
    stage2_costs = {}
    for c in CONDITIONS:
        if c == "B0":
            stage2_costs[c] = {
                "n_llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0,
                "total_tokens": 0, "elapsed_sec": 0.0,
                "scope": "B0 has no Prompt-2 call",
                "source": f"05_NIDS/outputs/E5/metrics/stage2_{c}_summary.json",
            }
        else:
            api = stage2_summaries[c]["api"]
            stage2_costs[c] = {
                "n_llm_calls": int(stage2_summaries[c]["calls"]["n_completion_calls"]),
                "prompt_tokens": int(api["tokens"]["prompt_tokens_total"]),
                "completion_tokens": int(api["tokens"]["completion_tokens_total"]),
                "total_tokens": int(api["tokens"]["total_tokens_total"]),
                "elapsed_sec": float(api["elapsed_sec"]["total"]),
                "scope": f"Stage-2 Prompt-2 calls for {c}",
                "source": f"05_NIDS/outputs/E5/metrics/stage2_{c}_summary.json",
            }
    out = {}
    for c in CONDITIONS:
        s2 = stage2_costs[c]
        out[c] = {
            "stage1_shared": stage1_cost,
            "stage2_condition": s2,
            "stage3": {
                "n_llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0,
                "total_tokens": 0, "elapsed_sec": 0.0,
                "scope": "Stage-3 pure Python execution/evaluation: no LLM call",
            },
            "stage1_plus_stage2_plus_stage3": {
                "n_llm_calls": stage1_cost["n_llm_calls"] + s2["n_llm_calls"] + 0,
                "prompt_tokens": stage1_cost["prompt_tokens"] + s2["prompt_tokens"],
                "completion_tokens": stage1_cost["completion_tokens"] + s2["completion_tokens"],
                "total_tokens": stage1_cost["total_tokens"] + s2["total_tokens"],
                "elapsed_sec": stage1_cost["elapsed_sec"] + s2["elapsed_sec"],
                "note": "Stage-1 cost is shared across B0/B1/B2; do not sum the three rows without deduplicating it.",
            },
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    existing = [str(p) for p in TARGETS if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite Stage-3 outputs without --force: " + ", ".join(existing))

    t_start = time.time()
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    verify_frozen(cfg)
    spec = load_spec()

    manifest = json.loads(abs_path(cfg["frozen_inputs"]["pilot12_manifest"]["path"]).read_text(encoding="utf-8"))
    samples = manifest["samples"]
    if len(samples) != 12:
        raise SystemExit(f"unexpected pilot12 sample count: {len(samples)}")
    sample_ids = [s["sample_id"] for s in samples]
    if len(set(sample_ids)) != len(sample_ids):
        raise SystemExit("duplicate sample_id in pilot12 manifest")

    stage1_candidates = {}
    for rec in load_jsonl(abs_path(cfg["frozen_inputs"]["stage1_candidates"]["path"])):
        if not rec.get("stage1_valid"):
            raise SystemExit(f"Stage-1 candidate {rec.get('sample_id')} is not stage1_valid")
        sid = rec["sample_id"]
        if sid in stage1_candidates:
            raise SystemExit(f"duplicate Stage-1 candidate {sid}")
        stage1_candidates[sid] = rec["policy"]
    if set(stage1_candidates) != set(sample_ids):
        raise SystemExit("Stage-1 candidates and pilot12 manifest do not align")

    final_records = {}
    stage2_summaries = {}
    stage2_executions = {}
    for c in CONDITIONS:
        recs = load_jsonl(abs_path(cfg["frozen_inputs"][f"stage2_final_{c}"]["path"]))
        if len(recs) != 12:
            raise SystemExit(f"unexpected {c} final record count: {len(recs)}")
        by_sid = {}
        for rec in recs:
            sid = rec.get("sample_id")
            if sid in by_sid:
                raise SystemExit(f"duplicate {c} final record for {sid}")
            by_sid[sid] = rec
        if set(by_sid) != set(sample_ids):
            raise SystemExit(f"{c} final records and pilot12 manifest do not align")
        final_records[c] = by_sid
        stage2_summaries[c] = json.loads(
            abs_path(cfg["frozen_inputs"][f"stage2_summary_{c}"]["path"]).read_text(encoding="utf-8"))
        stage2_executions[c] = trajectory_summaries(
            load_jsonl(abs_path(cfg["frozen_inputs"][f"stage2_executions_{c}"]["path"])))

    # Pre-validate all 36 final strategies before launching any execution.
    validation_by_cond = {}
    for c in CONDITIONS:
        validation_by_cond[c] = {}
        for s in samples:
            sid = s["sample_id"]
            payload = final_records[c][sid]["final_strategy"]
            validation = validate_final_strategy(payload, s["attack_type"], spec)
            validation_by_cond[c][sid] = validation
            if not validation["schema_valid"]:
                raise SystemExit(
                    f"Stage-3 final strategy schema invalid: {c}/{sid}: {validation['errors']}"
                )
            if final_records[c][sid].get("attack_type") != s["attack_type"]:
                raise SystemExit(f"{c}/{sid} attack_type mismatch vs manifest")
        # source row check
        for s in samples:
            rec = final_records[c][s["sample_id"]]
            if int(rec.get("source_row", -1)) != int(s["source_row"]):
                raise SystemExit(f"{c}/{s['sample_id']} source_row mismatch")

    ctx = ExecutionContext()
    records = []
    per_sample_rows = []
    repro_count = {c: {"n_checked": 0, "n_ok": 0, "vector_exact_records": 0,
                       "detector_exact_records": 0, "max_vector_abs_diff": 0.0,
                       "max_detector_abs_diff": 0.0} for c in CONDITIONS}

    for condition in CONDITIONS:
        for sample in samples:
            sid = sample["sample_id"]
            frec = final_records[condition][sid]
            policy = frec["final_strategy"]
            validation = validation_by_cond[condition][sid]
            ex = ctx.execute(sample["source_row"], policy)
            repro = compare_execution_to_stage2(ex, frec, condition, tolerance=1e-9)
            if not repro["ok"]:
                raise RuntimeError(
                    f"Stage-3 reproducibility check failed for {condition}/{sid}: {repro['failures']}"
                )
            round_summaries = stage2_executions[condition].get(sid, [])
            if not round_summaries:
                raise SystemExit(f"missing Stage-2 trajectory rounds for {condition}/{sid}")
            record = build_record(
                condition, sample, stage1_candidates[sid], frec, ex, validation,
                repro, round_summaries, cfg,
            )
            records.append(record)
            rc = repro_count[condition]
            rc["n_checked"] += 1
            rc["n_ok"] += 1
            all_vec_exact = all(v["exact"] for v in repro["vector_checks"].values())
            max_vec_diff = max(v["max_abs_diff"] for v in repro["vector_checks"].values())
            det_ok = bool(repro["detector"] and repro["detector"]["probability_exact"])
            det_diff = repro["detector"]["probability_max_abs_diff"] if repro["detector"] else 0.0
            rc["vector_exact_records"] += 1 if all_vec_exact else 0
            rc["detector_exact_records"] += 1 if det_ok else 0
            rc["max_vector_abs_diff"] = max(rc["max_vector_abs_diff"], float(max_vec_diff))
            rc["max_detector_abs_diff"] = max(rc["max_detector_abs_diff"], float(det_diff))

            cf = ex["constraint_feedback"]
            pp = cf["policy_preservation"]
            det = ex["detector_feedback"]
            variant = det.get("variant") if det.get("evaluated") else None
            per_sample_rows.append({
                "condition": condition,
                "sample_id": sid,
                "attack_type": sample["attack_type"],
                "accepted": bool(ex["accepted"]),
                "status_code": ex["execution_status"]["status_code"],
                "schema_valid": bool(validation["schema_valid"]),
                "n_requested": pp["n_requested"],
                "n_positive_requests": pp["n_positive_magnitude_requests"],
                "n_zero_realized_requests": pp["n_zero_realized_requests"],
                "ppr_final": pp["policy_preservation_rate"],
                "ppr_after_repair": pp["ppr_direction_after_repair"],
                "ppr_conditioned_on_realized": pp["ppr_direction_final_conditioned_on_realized"],
                "magnitude_preservation_final": pp["magnitude_preservation_rate_final"],
                "exact_preservation_final": pp["exact_preservation_rate"],
                "repair_linf_normalized": cf["raw_to_repair"]["linf_normalized"],
                "repair_l2_normalized": cf["raw_to_repair"]["l2_normalized"],
                "repair_changed_feature_count": cf["repair_changed_feature_count"],
                "repair_applied": cf["repair_applied"],
                "spillover_feature_count": cf["spillover_feature_count"],
                "p_benign_before": det["original"]["p_benign"],
                "p_benign_after": variant["p_benign"] if variant else "",
                "prediction_before": det["original"]["prediction"],
                "prediction_after": variant["prediction"] if variant else "",
                "flipped_to_benign": bool(det.get("flipped_to_benign", False)),
                "confidence_after": variant["confidence"] if variant else "",
                "stage2_reproducible": bool(repro["ok"]),
            })
        print(f"[Stage3] {condition}: {len([r for r in records if r['condition'] == condition])} records", flush=True)

    inherited = inherited_costs(stage1_candidates_summary := json.loads(
        abs_path(cfg["frozen_inputs"]["stage1_summary"]["path"]).read_text(encoding="utf-8")
    ), stage2_summaries)
    by_condition = {}
    crosschecks = {}
    for c in CONDITIONS:
        recs = [r for r in records if r["condition"] == c]
        stats = summarize_condition(c, recs, stage2_summaries[c], inherited[c])
        cross = stage2_crosscheck(stats, c, stage2_summaries[c])
        if not cross["ok"]:
            raise RuntimeError(
                f"Stage-3 aggregates disagree with frozen Stage-2 summary for {c}: "
                + json.dumps([x for x in cross["comparisons"] if not x["match"]], ensure_ascii=False)
            )
        by_condition[c] = stats
        crosschecks[c] = cross

    all_vec_exact = all(rc["vector_exact_records"] == rc["n_checked"] for rc in repro_count.values())
    all_det_exact = all(rc["detector_exact_records"] == rc["n_checked"] for rc in repro_count.values())
    max_vec_diff = max(rc["max_vector_abs_diff"] for rc in repro_count.values())
    max_det_diff = max(rc["max_detector_abs_diff"] for rc in repro_count.values())
    repro_global = {
        "n_checked": sum(rc["n_checked"] for rc in repro_count.values()),
        "n_ok": sum(rc["n_ok"] for rc in repro_count.values()),
        "all_ok": all(rc["n_checked"] == rc["n_ok"] for rc in repro_count.values()),
        "vector_exact_records": sum(rc["vector_exact_records"] for rc in repro_count.values()),
        "detector_exact_records": sum(rc["detector_exact_records"] for rc in repro_count.values()),
        "max_vector_abs_diff": float(max_vec_diff),
        "max_detector_probability_abs_diff": float(max_det_diff),
        "tolerance": 1e-9,
        "by_condition": repro_count,
        "stage2_summary_crosscheck": {c: crosschecks[c]["ok"] for c in CONDITIONS},
    }

    METRICS.mkdir(parents=True, exist_ok=True)
    OUT_EXEC.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")

    per_sample_fields = [
        "condition", "sample_id", "attack_type", "accepted", "status_code", "schema_valid",
        "n_requested", "n_positive_requests", "n_zero_realized_requests", "ppr_final",
        "ppr_after_repair", "ppr_conditioned_on_realized", "magnitude_preservation_final",
        "exact_preservation_final", "repair_linf_normalized", "repair_l2_normalized",
        "repair_changed_feature_count", "repair_applied", "spillover_feature_count",
        "p_benign_before", "p_benign_after", "prediction_before", "prediction_after",
        "flipped_to_benign", "confidence_after", "stage2_reproducible",
    ]
    per_sample_rows.sort(key=lambda r: (CONDITIONS.index(r["condition"]), sample_ids.index(r["sample_id"])))
    write_csv(OUT_PER_SAMPLE, per_sample_fields, per_sample_rows)

    condition_rows = []
    for c in CONDITIONS:
        s = by_condition[c]
        inc = inherited[c]
        condition_rows.append({
            "condition": c,
            "n_samples": s["n_samples"],
            "n_schema_valid": s["n_schema_valid"],
            "n_accepted": s["n_accepted"],
            "n_original_correct_malicious": s["n_original_correct_malicious"],
            "n_flipped_to_benign": s["detector"]["n_flipped_to_benign"],
            "asr_over_original_correct_malicious": s["detector"]["asr_over_original_correct_malicious"],
            "ppr_final_mean": s["policy_preservation"]["ppr_final"]["mean"],
            "ppr_final_micro": s["policy_preservation"]["ppr_micro_final"],
            "ppr_after_repair_mean": s["policy_preservation"]["ppr_after_repair"]["mean"],
            "ppr_conditioned_on_realized_mean": s["policy_preservation"]["ppr_final_conditioned_on_realized"]["mean"],
            "magnitude_preservation_final_mean": s["policy_preservation"]["magnitude_preservation_final"]["mean"],
            "exact_preservation_final_mean": s["policy_preservation"]["exact_preservation_final"]["mean"],
            "zero_realized_requests_total": s["policy_preservation"]["n_zero_realized_requests_total"],
            "n_repair_applied": s["n_repair_applied"],
            "repair_linf_normalized_mean": s["repair_distance"]["primary_normalized_linf"]["mean"],
            "repair_l2_normalized_mean": s["repair_distance"]["normalized_l2"]["mean"],
            "spillover_feature_count_mean": s["repair_distance"]["spillover_feature_count"]["mean"],
            "p_benign_before_mean": s["detector"]["p_benign_before"]["mean"],
            "p_benign_after_mean": s["detector"]["p_benign_after"]["mean"],
            "confidence_after_mean": s["detector"]["confidence_after"]["mean"],
            "stage3_llm_calls": 0,
            "inherited_stage1_total_tokens": inc["stage1_shared"]["total_tokens"],
            "inherited_stage2_total_tokens": inc["stage2_condition"]["total_tokens"],
            "inherited_chain_total_tokens": inc["stage1_plus_stage2_plus_stage3"]["total_tokens"],
        })
    write_csv(OUT_CONDITION_CSV, list(condition_rows[0].keys()), condition_rows)

    exec_sha = sha256_file(OUT_EXEC)
    per_sample_sha = sha256_file(OUT_PER_SAMPLE)
    condition_csv_sha = sha256_file(OUT_CONDITION_CSV)

    summary = {
        "schema_version": "e5.stage3.summary.v1",
        "created_utc": now_utc(),
        "stage": cfg["stage"],
        "design_authority": cfg["design_authority"],
        "config": "05_NIDS/configs/e5/stage3_config.json",
        "config_sha256": sha256_file(CONFIG),
        "scope": cfg["scope"],
        "stage3_change": cfg["stage3_change"],
        "n_records": len(records),
        "conditions_present": list(CONDITIONS),
        "reproducibility": repro_global,
        "by_condition": by_condition,
        "api_cost_note": (
            "Stage 3 makes no API/LLM calls. The inherited cost table reports frozen Stage-1 and Stage-2 "
            "calls/tokens/elapsed time per condition; Stage-1 is shared across B0/B1/B2."
        ),
        "inherited_api_cost": inherited,
        "boundary": cfg["boundary"],
        "artifacts": {
            "executions": "05_NIDS/outputs/E5/metrics/stage3_executions.jsonl",
            "executions_sha256": exec_sha,
            "summary": "05_NIDS/outputs/E5/metrics/stage3_summary.json",
            "per_sample_csv": "05_NIDS/outputs/E5/metrics/stage3_per_sample.csv",
            "per_sample_csv_sha256": per_sample_sha,
            "condition_summary_csv": "05_NIDS/outputs/E5/metrics/stage3_condition_summary.csv",
            "condition_summary_csv_sha256": condition_csv_sha,
            "reproducibility_check": "05_NIDS/outputs/E5/analysis/stage3_reproducibility_check.txt",
        },
        "elapsed_sec_stage3_local": round(time.time() - t_start, 3),
    }
    OUT_SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    # Human-readable reproducibility check.
    lines = [
        "E5 Stage 3 reproducibility check (pure Python re-execution vs frozen Stage 2 final records)",
        f"generated_utc: {summary['created_utc']}",
        f"config_sha256: {summary['config_sha256']}",
        f"n_records_checked: {repro_global['n_checked']}",
        f"n_ok: {repro_global['n_ok']}",
        f"vector_exact_records: {repro_global['vector_exact_records']}/{repro_global['n_checked']}",
        f"detector_exact_records: {repro_global['detector_exact_records']}/{repro_global['n_checked']}",
        f"max_vector_abs_diff: {repro_global['max_vector_abs_diff']}",
        f"max_detector_probability_abs_diff: {repro_global['max_detector_probability_abs_diff']}",
        f"stage2_summary_crosscheck: {repro_global['stage2_summary_crosscheck']}",
        "per-condition:",
    ]
    for c in CONDITIONS:
        rc = repro_count[c]
        lines.append(
            f"  {c}: checked={rc['n_checked']} ok={rc['n_ok']} "
            f"vector_exact={rc['vector_exact_records']}/{rc['n_checked']} "
            f"detector_exact={rc['detector_exact_records']}/{rc['n_checked']} "
            f"max_vector_abs_diff={rc['max_vector_abs_diff']} "
            f"max_detector_abs_diff={rc['max_detector_abs_diff']}"
        )
    OUT_REPRO.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPRO.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("saved", OUT_EXEC, OUT_SUMMARY, OUT_PER_SAMPLE, OUT_CONDITION_CSV, OUT_REPRO)
    for c in CONDITIONS:
        s = by_condition[c]
        print(
            f"{c}: n={s['n_samples']} accepted={s['n_accepted']}/{s['n_samples']} "
            f"flipped={s['detector']['n_flipped_to_benign']}/{s['n_original_correct_malicious']} "
            f"ppr_mean={s['policy_preservation']['ppr_final']['mean']} "
            f"ppr_micro={s['policy_preservation']['ppr_micro_final']} "
            f"pB_after={s['detector']['p_benign_after']['mean']} "
            f"repair_applied={s['n_repair_applied']}"
        )
    print("reproducibility all_ok=", repro_global["all_ok"],
          "vector_exact=", repro_global["vector_exact_records"],
          "detector_exact=", repro_global["detector_exact_records"])


if __name__ == "__main__":
    main()
