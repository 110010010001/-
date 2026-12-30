# -*- coding: utf-8 -*-
"""Aggregate one dev48 B1/B2 condition from its raw, decision, execution and final logs."""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from stage1_generate import sha256_text
from stage2_executor import sha256_file
from stage2_prompting import find_forbidden_detector_material

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
CONFIG = NIDS / "configs" / "e5" / "dev48_stage2_config.json"
MANIFEST = E5 / "manifests" / "dev48.json"
RAW_DIR = E5 / "dev48" / "raw_responses"
METRICS_DIR = E5 / "dev48" / "metrics"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def basic(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return {"n": 0, "sum": None, "mean": None, "median": None, "min": None, "max": None}
    return {
        "n": len(vals), "sum": float(sum(vals)), "mean": float(statistics.mean(vals)),
        "median": float(statistics.median(vals)), "min": float(min(vals)), "max": float(max(vals)),
    }


def load_jsonl(path):
    rows = []
    for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"invalid JSON in {path}:{line_no}: {exc}")
    return rows


def paths_for(condition, tag):
    suffix = ("_" + tag) if tag else ""
    return {
        "raw": RAW_DIR / f"stage2_prompt2_{condition}{suffix}.jsonl",
        "decisions": METRICS_DIR / f"stage2_{condition}{suffix}_decisions.jsonl",
        "executions": METRICS_DIR / f"stage2_{condition}{suffix}_executions.jsonl",
        "final": METRICS_DIR / f"stage2_{condition}{suffix}_final.jsonl",
        "summary": METRICS_DIR / f"stage2_{condition}{suffix}_summary.json",
        "per_sample_csv": METRICS_DIR / f"stage2_{condition}{suffix}_per_sample.csv",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--condition", required=True, choices=["B1", "B2"])
    ap.add_argument("--tag", default="")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    paths = paths_for(args.condition, args.tag)
    if paths["summary"].exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {paths['summary']} without --force")
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    prompt2_sha = cfg["prompt2"]["template_sha256"]
    raw = load_jsonl(paths["raw"])
    decisions = load_jsonl(paths["decisions"])
    executions = load_jsonl(paths["executions"])
    finals = load_jsonl(paths["final"])
    exec_by_key = {(e.get("sample_id"), int(e.get("round", 0))): e for e in executions}
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if len(raw) != len(decisions):
        raise SystemExit("raw and decision log lengths differ")

    if not raw:
        raise SystemExit("no raw responses")

    # ---- integrity checks ----
    integrity_errors = []
    raw_line_by_key = {}
    for i, r in enumerate(raw, start=1):
        key = (r.get("sample_id"), r.get("round_index"))
        if key in raw_line_by_key:
            integrity_errors.append(f"duplicate raw key {key}")
        raw_line_by_key[key] = i
        if r.get("condition") != args.condition:
            integrity_errors.append(f"raw line {i}: condition mismatch")
        if r.get("prompt_version") != cfg["prompt2"]["version"]:
            integrity_errors.append(f"raw line {i}: prompt_version mismatch")
        if r.get("template_sha256") != prompt2_sha:
            integrity_errors.append(f"raw line {i}: template hash mismatch")
        msgs = r.get("messages") or []
        if len(msgs) != 1 or msgs[0].get("role") != "user":
            integrity_errors.append(f"raw line {i}: message structure mismatch")
        elif sha256_text(msgs[0].get("content", "")) != r.get("prompt_sha256"):
            integrity_errors.append(f"raw line {i}: prompt hash mismatch")
        if args.condition == "B1":
            if r.get("detector_feedback_included"):
                integrity_errors.append(f"raw line {i}: B1 says detector feedback included")
            hits = find_forbidden_detector_material(r.get("prompt_input") or {})
            if hits:
                integrity_errors.append(f"raw line {i}: B1 detector leak {hits}")
        elif r.get("detector_feedback_included") and not (r.get("prompt_input") or {}).get("detector_feedback"):
            integrity_errors.append(f"raw line {i}: B2 says detector included but payload is null")
    for i, d in enumerate(decisions, start=1):
        key = (d.get("sample_id"), d.get("round_index"))
        if d.get("raw_response_line") != raw_line_by_key.get(key):
            integrity_errors.append(f"decision line {i}: raw_response_line mismatch")
        if d.get("prompt_sha256") != raw[raw_line_by_key[key] - 1].get("prompt_sha256"):
            integrity_errors.append(f"decision line {i}: prompt hash mismatch with raw")

    n = len(finals)
    n_manifest = len(manifest["samples"])
    final_ids = [f["sample_id"] for f in finals]
    if len(set(final_ids)) != n:
        integrity_errors.append("duplicate final sample_id")
    if set(final_ids) != {r["sample_id"] for r in raw}:
        integrity_errors.append("final and raw sample sets differ")

    # ---- decision / schema counts ----
    n_calls = len(raw)
    n_api_ok = sum(1 for r in raw if r.get("ok") and r.get("http_status") == 200 and r.get("content"))
    n_json = sum(1 for d in decisions if d.get("json_valid"))
    n_schema = sum(1 for d in decisions if d.get("schema_valid"))
    n_consistency = sum(1 for d in decisions if d.get("consistency_valid"))
    n_valid = sum(1 for d in decisions if d.get("stage2_valid"))
    schema_errors = Counter()
    consistency_errors = Counter()
    warnings = Counter()
    decisions_by_round = defaultdict(Counter)
    source_counts = Counter()
    for d in decisions:
        schema_errors.update(d.get("schema_error_codes") or [])
        consistency_errors.update(d.get("consistency_error_codes") or [])
        warnings.update(d.get("warning_codes") or [])
        decisions_by_round[str(d.get("round_index"))][str(d.get("decision"))] += 1
        for k, v in (d.get("source_of_feedback_counts") or {}).items():
            source_counts[k] += int(v)

    decision_counts = Counter(str(d.get("decision")) for d in decisions)
    stop_counts = Counter(f["stop_reason"] for f in finals)
    detector_included = sum(1 for r in raw if r.get("detector_feedback_included"))
    initial_records = sum(1 for e in executions if e.get("round") == 0)
    revised_executions = [e for e in executions if e.get("round", 0) > 0]

    # ---- API usage ----
    usages = [r["usage"] for r in raw if isinstance(r.get("usage"), dict)]
    pt = [int(u.get("prompt_tokens", 0)) for u in usages]
    ct = [int(u.get("completion_tokens", 0)) for u in usages]
    tt = [int(u.get("total_tokens", 0)) for u in usages]
    cache_hits = [int(u.get("prompt_cache_hit_tokens", 0)) for u in usages]
    elapsed = [float(r.get("elapsed_sec")) for r in raw if r.get("elapsed_sec") is not None]
    attempts = [int(r.get("attempts", 0)) for r in raw if r.get("attempts") is not None]
    ret_count = sum(max(0, a - 1) for a in attempts)

    # ---- final outcomes ----
    n_orig_correct = sum(1 for s in manifest["samples"] if s.get("baseline_correct"))
    if args.tag:
        n_orig_correct = sum(1 for s in manifest["samples"] if s["sample_id"] in set(final_ids))
    final_flips = sum(1 for f in finals if f.get("final_flipped"))
    initial_flips = sum(1 for f in finals if f.get("initial_flipped"))
    final_pb = [f.get("final_p_benign") for f in finals]
    initial_pb = [f.get("initial_p_benign") for f in finals]
    clean_pb = [f.get("clean_p_benign") for f in finals]
    initial_conf = []
    final_conf = []
    initial_p_true = []
    final_p_true = []
    for f in finals:
        idet = f.get("initial_detector_feedback", {})
        if idet.get("evaluated"):
            initial_conf.append(idet["variant"].get("confidence"))
            initial_p_true.append(idet["variant"].get("p_true_attack"))
        fdet = f.get("final_detector_feedback", {})
        if fdet.get("evaluated"):
            final_conf.append(fdet["variant"].get("confidence"))
            final_p_true.append(fdet["variant"].get("p_true_attack"))
    delta_pb = [float(b - a) for a, b in zip(initial_pb, final_pb) if a is not None and b is not None]
    eps_pb = 1e-12
    n_improved = sum(1 for d in delta_pb if d > eps_pb)
    n_worsened = sum(1 for d in delta_pb if d < -eps_pb)
    n_unchanged = sum(1 for d in delta_pb if abs(d) <= eps_pb)
    pred_init = Counter(f.get("initial_prediction") for f in finals)
    pred_final = Counter(f.get("final_prediction") for f in finals)
    n_pred_changed = sum(1 for f in finals if f.get("initial_prediction") != f.get("final_prediction"))
    n_final_same_clean = sum(1 for f in finals if f.get("final_execution_status", {}).get("no_op"))
    n_final_accepted = sum(1 for f in finals if f.get("final_accepted"))
    n_initial_accepted = sum(1 for f in finals if f.get("initial_accepted"))
    reject_reasons = Counter()
    for f in finals:
        if not f.get("final_accepted"):
            reject_reasons.update(f.get("final_execution_status", {}).get("failure_reasons") or [])

    final_ppr = []
    final_ppr_repair = []
    final_mag = []
    final_exact = []
    final_repair_applied = 0
    final_spill = []
    final_linf = []
    final_l2 = []
    final_erased = 0
    init_ppr = []
    final_executions = []
    for f in finals:
        key = (f["sample_id"], int(f.get("final_round", 0)))
        if key not in exec_by_key:
            raise SystemExit(f"final execution missing for {key}")
        final_executions.append(exec_by_key[key])
    for f in finals:
        fs = f.get("final_constraint_summary", {})
        p = fs.get("policy_preservation", {})
        final_ppr.append(p.get("policy_preservation_rate"))
        final_ppr_repair.append(p.get("ppr_direction_after_repair"))
        final_mag.append(p.get("magnitude_preservation_rate_final"))
        final_exact.append(p.get("exact_preservation_rate"))
        final_repair_applied += 1 if fs.get("repair_applied") else 0
        final_spill.append(fs.get("spillover_feature_count"))
        if p.get("policy_preservation_rate") == 0.0 and p.get("n_positive_magnitude_requests", 0) > 0:
            final_erased += 1
        rr = fs.get("raw_to_repair", {})
        final_linf.append(rr.get("linf_normalized"))
        final_l2.append(rr.get("l2_normalized"))
        init_ppr.append(f.get("initial_constraint_summary", {}).get("policy_preservation", {}).get("policy_preservation_rate"))

    # Primary PPR is macro over samples; also report request-level micro and
    # zero-realized coverage so that no-op rounding requests cannot disappear
    # from the denominator.
    micro = {"n_requested": 0, "n_positive": 0, "n_realized": 0, "n_zero_realized": 0,
             "n_zero_magnitude": 0, "dir_final": 0, "dir_repair": 0, "exact": 0,
             "mag_sum": 0.0, "n_samples_zero": 0, "ppr_cond_num": 0, "ppr_cond_den": 0,
             "n_flag_caps": 0, "samples_flag_caps": set()}
    for e in final_executions:
        p = e["constraint_feedback"]["policy_preservation"]
        rows = e["previous_mutations"]["requested_changes"]
        micro["n_requested"] += int(p["n_requested"])
        micro["n_positive"] += int(p["n_positive_magnitude_requests"])
        micro["n_realized"] += int(p["n_realized_nonzero_requests"])
        micro["n_zero_realized"] += int(p["n_zero_realized_requests"])
        micro["n_zero_magnitude"] += int(p["n_zero_magnitude_requests"])
        micro["dir_final"] += int(p["n_direction_preserved_final"])
        micro["dir_repair"] += int(p["n_direction_preserved_after_repair"])
        micro["exact"] += int(p["n_exactly_preserved"])
        micro["n_samples_zero"] += 1 if p["n_zero_realized_requests"] > 0 else 0
        for r in rows:
            if r.get("flag_packet_cap_applied"):
                micro["n_flag_caps"] += 1
                micro["samples_flag_caps"].add(e.get("sample_id"))
            if r.get("positive_magnitude_request"):
                micro["mag_sum"] += float(r.get("retained_fraction_of_realized_request") or 0.0)
                if r.get("realized_nonzero_request"):
                    micro["ppr_cond_den"] += 1
                    if r.get("direction_preserved_final"):
                        micro["ppr_cond_num"] += 1
    final_ppr_cond = [
        e["constraint_feedback"]["policy_preservation"].get("ppr_direction_final_conditioned_on_realized")
        for e in final_executions
    ]

    # ---- by attack type ----
    by_class = {}
    for at in cfg["scope"]["classes"]:
        cls = [f for f in finals if f.get("attack_type") == at]
        cls_delta = []
        for f in cls:
            if f.get("initial_p_benign") is not None and f.get("final_p_benign") is not None:
                cls_delta.append(float(f["final_p_benign"] - f["initial_p_benign"]))
        by_class[at] = {
            "n": len(cls),
            "n_initial_accepted": sum(1 for f in cls if f.get("initial_accepted")),
            "n_final_accepted": sum(1 for f in cls if f.get("final_accepted")),
            "n_final_rejected": sum(1 for f in cls if not f.get("final_accepted")),
            "n_initial_flipped": sum(1 for f in cls if f.get("initial_flipped")),
            "n_final_flipped": sum(1 for f in cls if f.get("final_flipped")),
            "asr_over_original_correct": float(sum(1 for f in cls if f.get("final_flipped")) / len(cls)) if cls else None,
            "initial_p_benign_mean": basic([f.get("initial_p_benign") for f in cls])["mean"],
            "final_p_benign_mean": basic([f.get("final_p_benign") for f in cls])["mean"],
            "p_benign_delta_mean": basic(cls_delta)["mean"],
            "n_improved": sum(1 for d in cls_delta if d > eps_pb),
            "n_worsened": sum(1 for d in cls_delta if d < -eps_pb),
            "n_unchanged": sum(1 for d in cls_delta if abs(d) <= eps_pb),
            "final_ppr_mean": basic([f.get("final_constraint_summary", {}).get("policy_preservation", {}).get("policy_preservation_rate") for f in cls])["mean"],
            "final_accepted_rate": float(sum(1 for f in cls if f.get("final_accepted")) / len(cls)) if cls else None,
            "prompt2_calls": sum(int(f.get("prompt2_calls", 0)) for f in cls),
            "stop_reasons": dict(Counter(f.get("stop_reason") for f in cls)),
        }

    # ---- per-sample API accounting and lightweight trajectory table ----
    raw_by_sample = defaultdict(list)
    for r in raw:
        raw_by_sample[r["sample_id"]].append(r)
    per_sample = []
    for f in finals:
        rs = raw_by_sample[f["sample_id"]]
        tokens = [int((r.get("usage") or {}).get("total_tokens", 0)) for r in rs if isinstance(r.get("usage"), dict)]
        pt_s = [int((r.get("usage") or {}).get("prompt_tokens", 0)) for r in rs if isinstance(r.get("usage"), dict)]
        ct_s = [int((r.get("usage") or {}).get("completion_tokens", 0)) for r in rs if isinstance(r.get("usage"), dict)]
        latency = [float(r.get("elapsed_sec")) for r in rs if r.get("elapsed_sec") is not None]
        ppr_final = f.get("final_constraint_summary", {}).get("policy_preservation", {}).get("policy_preservation_rate")
        ppr_init = f.get("initial_constraint_summary", {}).get("policy_preservation", {}).get("policy_preservation_rate")
        per_sample.append({
            "sample_id": f["sample_id"],
            "attack_type": f["attack_type"],
            "prompt2_calls": int(f.get("prompt2_calls", 0)),
            "executed_rounds": f.get("executed_rounds"),
            "stop_reason": f.get("stop_reason"),
            "decisions": [d.get("decision") for d in f.get("decisions", [])],
            "initial_accepted": f.get("initial_accepted"),
            "final_accepted": f.get("final_accepted"),
            "final_round": f.get("final_round"),
            "initial_p_benign": f.get("initial_p_benign"),
            "final_p_benign": f.get("final_p_benign"),
            "p_benign_delta": (f.get("final_p_benign") - f.get("initial_p_benign")
                               if f.get("final_p_benign") is not None and f.get("initial_p_benign") is not None else None),
            "initial_prediction": f.get("initial_prediction"),
            "final_prediction": f.get("final_prediction"),
            "final_flipped": f.get("final_flipped"),
            "initial_ppr_final": ppr_init,
            "final_ppr_final": ppr_final,
            "prompt_tokens": int(sum(pt_s)),
            "completion_tokens": int(sum(ct_s)),
            "total_tokens": int(sum(tokens)),
            "latency_sec": float(sum(latency)),
        })

    summary = {
        "schema_version": "e5.stage2.condition_summary.v2",
        "created_utc": now_utc(),
        "condition": args.condition,
        "tag": args.tag or None,
        "description": cfg["feedback_conditions"][args.condition]["description"],
        "batch": "dev48",
        "stage2_config": "05_NIDS/configs/e5/dev48_stage2_config.json",
        "stage2_config_sha256": sha256_file(CONFIG),
        "manifest": "05_NIDS/outputs/E5/manifests/dev48.json",
        "manifest_sha256": sha256_file(MANIFEST),
        "manifest_n": n_manifest,
        "run_n": n,
        "max_iterations": cfg["iteration"]["max_iterations"],
        "scope": {
            "condition": args.condition,
            "sample_set": "dev48" if n >= n_manifest and not args.tag else "dev48 subset / smoke",
            "n_original_correct_malicious": n_orig_correct,
            "test_set_used": False,
            "prompt1_calls": 0,
            "prompt1_source": "frozen Stage-1 dev48 policies",
            "detector_feedback_to_prompt2": bool(args.condition == "B2"),
            "gradient_used": False,
        },
        "prompt2": {
            "version": cfg["prompt2"]["version"],
            "template_sha256": prompt2_sha,
            "observed_prompt_sha256": sorted({r.get("prompt_sha256") for r in raw if r.get("prompt_sha256")}),
            "requested_model": cfg["prompt2"]["llm"]["requested_model"],
            "returned_models": sorted({r.get("returned_model") for r in raw if r.get("returned_model")}),
            "requested_models": sorted({r.get("requested_model") for r in raw if r.get("requested_model")}),
            "detector_feedback_included_count": detector_included,
            "detector_feedback_withheld_count": n_calls - detector_included,
            "integrity_errors": integrity_errors,
            "integrity_ok": len(integrity_errors) == 0,
        },
        "calls": {
            "n_completion_calls": n_calls,
            "n_api_ok": n_api_ok,
            "n_api_failed": n_calls - n_api_ok,
            "n_json_valid": n_json,
            "n_schema_valid": n_schema,
            "n_consistency_valid": n_consistency,
            "n_stage2_valid": n_valid,
            "n_invalid": n_calls - n_valid,
            "decision_counts": dict(decision_counts),
            "decision_counts_by_round": {k: dict(v) for k, v in sorted(decisions_by_round.items())},
            "schema_error_counts": dict(schema_errors),
            "consistency_error_counts": dict(consistency_errors),
            "warning_counts": dict(warnings),
            "source_of_feedback_counts": dict(source_counts),
            "stop_reason_counts": dict(stop_counts),
            "http_status_counts": dict(Counter(str(r.get("http_status")) for r in raw)),
            "finish_reason_counts": dict(Counter(str(r.get("finish_reason")) for r in raw)),
            "http_attempts_total": int(sum(attempts)),
            "http_retry_attempts": int(ret_count),
        },
        "iteration_flow": {
            "n_samples": n,
            "n_initial_executions": initial_records,
            "n_revise_executions": len(revised_executions),
            "n_total_executions": len(executions),
            "n_samples_with_round1": sum(1 for f in finals if 1 in (f.get("executed_rounds") or [])),
            "n_samples_with_round2": sum(1 for f in finals if 2 in (f.get("executed_rounds") or [])),
            "final_round_counts": dict(Counter(str(f.get("final_round")) for f in finals)),
            "n_final_from_initial": sum(1 for f in finals if f.get("final_round") == 0),
            "n_final_from_revise": sum(1 for f in finals if f.get("final_round", 0) > 0),
            "prompt2_calls_total": sum(int(f.get("prompt2_calls", 0)) for f in finals),
            "prompt2_calls_mean_per_sample": basic([f.get("prompt2_calls") for f in finals])["mean"],
            "stop_reason_counts": dict(stop_counts),
        },
        "api": {
            "n_completion_requests": n_calls,
            "n_api_success": n_api_ok,
            "tokens": {
                "prompt_tokens_total": int(sum(pt)),
                "completion_tokens_total": int(sum(ct)),
                "total_tokens_total": int(sum(tt)),
                "prompt_cache_hit_tokens_total": int(sum(cache_hits)),
                "prompt_tokens_stats": basic(pt),
                "completion_tokens_stats": basic(ct),
                "total_tokens_stats": basic(tt),
                "aggregation_scope": "responses with a usage object",
            },
            "elapsed_sec": {
                "total": float(sum(elapsed)),
                "mean": basic(elapsed)["mean"],
                "median": basic(elapsed)["median"],
                "min": basic(elapsed)["min"],
                "max": basic(elapsed)["max"],
                "aggregation_scope": "all completion calls including retry time",
            },
        },
        "final_outcomes": {
            "n_original_correct_malicious": n_orig_correct,
            "n_initial_accepted": n_initial_accepted,
            "n_final_accepted": n_final_accepted,
            "n_final_rejected": n - n_final_accepted,
            "final_acceptance_rate": float(n_final_accepted / n) if n else None,
            "n_final_same_as_clean_vector": n_final_same_clean,
            "final_rejection_reason_counts": dict(reject_reasons),
            "n_initial_flipped": initial_flips,
            "n_final_flipped": final_flips,
            "initial_flip_rate": float(initial_flips / n_orig_correct) if n_orig_correct else None,
            "asr_over_original_correct_malicious": float(final_flips / n_orig_correct) if n_orig_correct else None,
            "asr_over_final_accepted": float(final_flips / n_final_accepted) if n_final_accepted else None,
            "initial_prediction_counts": dict(pred_init),
            "final_prediction_counts": dict(pred_final),
            "n_prediction_changed_from_initial": n_pred_changed,
            "clean_confidence": basic([f.get("initial_detector_feedback", {}).get("original", {}).get("confidence") for f in finals]),
            "initial_confidence": basic(initial_conf),
            "final_confidence": basic(final_conf),
            "initial_p_true_attack": basic(initial_p_true),
            "final_p_true_attack": basic(final_p_true),
            "clean_p_benign": basic(clean_pb),
            "initial_p_benign": basic(initial_pb),
            "final_p_benign": basic(final_pb),
            "p_benign_delta": basic(delta_pb),
            "n_p_benign_improved": n_improved,
            "n_p_benign_worsened": n_worsened,
            "n_p_benign_unchanged": n_unchanged,
            "p_benign_improved_definition": "final_p_benign > initial_p_benign by more than 1e-12",
            "note": "final endpoint is the last executed round's x_final; ASR counts final x_final predicted BENIGN over originally MLP-correct attacks. It is a single-model result and not proof of semantic validity or real-world attack success.",
        },
        "constraint_repair": {
            "initial": {
                "n_accepted": n_initial_accepted,
                "ppr_final_mean": basic(init_ppr)["mean"],
            },
            "final": {
                "n_accepted": n_final_accepted,
                "n_repair_applied": final_repair_applied,
                "ppr_direction_final": basic(final_ppr),
                "ppr_direction_after_repair": basic(final_ppr_repair),
                "ppr_direction_final_conditioned_on_realized": basic(final_ppr_cond),
                "magnitude_preservation_final": basic(final_mag),
                "exact_preservation_final": basic(final_exact),
                "n_policy_direction_erased_final": final_erased,
                "repair_linf_normalized": basic(final_linf),
                "repair_l2_normalized": basic(final_l2),
                "spillover_feature_count": basic(final_spill),
                "ppr_micro": {
                    "definition": "request-level micro over final executed candidates; zero-realized positive-ratio requests are failures",
                    "n_requested": micro["n_requested"],
                    "n_positive_magnitude_requests": micro["n_positive"],
                    "n_realized_nonzero_requests": micro["n_realized"],
                    "n_zero_realized_requests": micro["n_zero_realized"],
                    "n_zero_magnitude_requests": micro["n_zero_magnitude"],
                    "n_samples_with_zero_realized_request": micro["n_samples_zero"],
                    "n_flag_packet_cap_applied": micro["n_flag_caps"],
                    "samples_with_flag_packet_cap_applied": sorted(micro["samples_flag_caps"]),
                    "n_direction_preserved_final": micro["dir_final"],
                    "n_direction_preserved_after_repair": micro["dir_repair"],
                    "n_exactly_preserved": micro["exact"],
                    "ppr_final": float(micro["dir_final"] / micro["n_positive"]) if micro["n_positive"] else None,
                    "ppr_after_repair": float(micro["dir_repair"] / micro["n_positive"]) if micro["n_positive"] else None,
                    "ppr_conditioned_on_realized": float(micro["ppr_cond_num"] / micro["ppr_cond_den"]) if micro["ppr_cond_den"] else None,
                    "magnitude_preservation_final": float(micro["mag_sum"] / micro["n_positive"]) if micro["n_positive"] else None,
                    "exact_preservation_final": float(micro["exact"] / micro["n_positive"]) if micro["n_positive"] else None,
                },
            },
            "note": "PPR primary is directional preservation on x_final over all positive-magnitude requests; zero-realized positive-ratio requests count as failures. Macro (per-sample) and request-level micro values are both reported. Repair distance is x_raw -> x_repair. x_final is only used for detector evaluation and final outcome.",
        },
        "by_attack_type": by_class,
        "per_sample": per_sample,
        "boundary": {
            "stage": f"Stage 2 {args.condition} only",
            "prompt3": "not run",
            "gradient": "not used",
            "test_set_used": False,
            "b0_note": "B0 is a separate 0-call single-shot reference. B2 vs B1 is the clean detector-information contrast; B1/B2 vs B0 also differs in number of revision rounds.",
        },
        "artifacts": {
            "raw_responses": paths["raw"].relative_to(ROOT).as_posix(),
            "raw_responses_sha256": sha256_file(paths["raw"]),
            "decisions": paths["decisions"].relative_to(ROOT).as_posix(),
            "decisions_sha256": sha256_file(paths["decisions"]),
            "executions": paths["executions"].relative_to(ROOT).as_posix(),
            "executions_sha256": sha256_file(paths["executions"]),
            "final": paths["final"].relative_to(ROOT).as_posix(),
            "final_sha256": sha256_file(paths["final"]),
            "summary": paths["summary"].relative_to(ROOT).as_posix(),
            "per_sample_csv": paths["per_sample_csv"].relative_to(ROOT).as_posix(),
        },
    }
    csv_fields = [
        "sample_id", "attack_type", "prompt2_calls", "executed_rounds", "stop_reason",
        "decisions", "initial_accepted", "final_accepted", "final_round",
        "initial_p_benign", "final_p_benign", "p_benign_delta",
        "initial_prediction", "final_prediction", "final_flipped",
        "initial_ppr_final", "final_ppr_final",
        "prompt_tokens", "completion_tokens", "total_tokens", "latency_sec",
    ]
    with open(paths["per_sample_csv"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        for r in per_sample:
            row = dict(r)
            row["executed_rounds"] = "|".join(str(x) for x in (r["executed_rounds"] or []))
            row["decisions"] = "|".join(str(x) for x in r["decisions"])
            w.writerow({k: row.get(k) for k in csv_fields})
    paths["summary"].write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", paths["summary"])
    print("condition", args.condition, "samples", n, "calls", n_calls, "valid", n_valid,
          "decisions", dict(decision_counts), "stop", dict(stop_counts))
    print("final accepted", n_final_accepted, "flips", final_flips, "ASR", summary["final_outcomes"]["asr_over_original_correct_malicious"])
    print("pB initial/final mean", summary["final_outcomes"]["initial_p_benign"]["mean"],
          summary["final_outcomes"]["final_p_benign"]["mean"],
          "improved/worsened", n_improved, n_worsened)
    print("PPR final mean", summary["constraint_repair"]["final"]["ppr_direction_final"]["mean"])
    print("integrity errors", integrity_errors)


if __name__ == "__main__":
    main()
