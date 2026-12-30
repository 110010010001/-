# -*- coding: utf-8 -*-
"""Stage-3 pure-Python execution/evaluation for the dev48 extension.

No Prompt 3 / no LLM calls.  The frozen dev48 Stage-1/2 strategies are
re-executed through the unchanged Stage-2 adapter; vectors and detector outputs
are checked against the frozen dev48 Stage-2 final records, then archived and
summarized separately from pilot12.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from dev48_common import DEV48, DEV48_STAGE3_CONFIG, abs_path, read_jsonl, verify_frozen_hashes
from stage1_schema import load_spec
from stage2_executor import ExecutionContext, sha256_file
from stage3_run import (
    basic, write_csv, summarize_condition, stage2_crosscheck, inherited_costs,
    trajectory_summaries, build_record, CONDITIONS, now_utc,
)
from stage3_validate import validate_final_strategy, compare_execution_to_stage2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(DEV48_STAGE3_CONFIG))
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    verify_frozen_hashes(cfg)
    spec = load_spec()
    outputs = cfg["outputs"]
    out_exec = abs_path(outputs["executions"])
    out_summary = abs_path(outputs["summary"])
    out_per_sample = abs_path(outputs["per_sample_csv"])
    out_condition_csv = abs_path(outputs["condition_summary_csv"])
    out_repro = abs_path(outputs["reproducibility_check"])
    targets = [out_exec, out_summary, out_per_sample, out_condition_csv, out_repro]
    existing = [str(p) for p in targets if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite existing dev48 Stage-3 outputs without --force: "
                         + ", ".join(existing))

    t_start = time.time()
    manifest = json.loads(abs_path(cfg["frozen_inputs"]["dev48_manifest"]["path"]).read_text(encoding="utf-8"))
    samples = manifest["samples"]
    if len(samples) != 48 or len({s["sample_id"] for s in samples}) != 48:
        raise SystemExit("dev48 manifest must contain 48 unique samples")
    sample_ids = [s["sample_id"] for s in samples]

    stage1_candidates = {}
    for rec in read_jsonl(abs_path(cfg["frozen_inputs"]["stage1_candidates"]["path"])):
        if not rec.get("stage1_valid"):
            raise SystemExit(f"dev48 Stage-1 candidate {rec.get('sample_id')} is not stage1_valid")
        sid = rec["sample_id"]
        if sid in stage1_candidates:
            raise SystemExit(f"duplicate dev48 Stage-1 candidate {sid}")
        stage1_candidates[sid] = rec["policy"]
    if set(stage1_candidates) != set(sample_ids):
        raise SystemExit("dev48 Stage-1 candidates and manifest do not align")

    final_records = {}
    stage2_summaries = {}
    stage2_executions = {}
    for c in CONDITIONS:
        recs = read_jsonl(abs_path(cfg["frozen_inputs"][f"stage2_final_{c}"]["path"]))
        if len(recs) != 48:
            raise SystemExit(f"unexpected dev48 {c} final record count: {len(recs)}")
        by_sid = {r["sample_id"]: r for r in recs}
        if len(by_sid) != 48 or set(by_sid) != set(sample_ids):
            raise SystemExit(f"dev48 {c} final records do not align with manifest")
        final_records[c] = by_sid
        stage2_summaries[c] = json.loads(
            abs_path(cfg["frozen_inputs"][f"stage2_summary_{c}"]["path"]).read_text(encoding="utf-8"))
        stage2_executions[c] = trajectory_summaries(
            read_jsonl(abs_path(cfg["frozen_inputs"][f"stage2_executions_{c}"]["path"])))

    validation_by_cond = {}
    for c in CONDITIONS:
        validation_by_cond[c] = {}
        for s in samples:
            sid = s["sample_id"]
            frec = final_records[c][sid]
            if int(frec.get("source_row", -1)) != int(s["source_row"]) or frec.get("attack_type") != s["attack_type"]:
                raise SystemExit(f"dev48 {c}/{sid} provenance mismatch vs manifest")
            validation = validate_final_strategy(frec["final_strategy"], s["attack_type"], spec)
            validation_by_cond[c][sid] = validation
            if not validation["schema_valid"]:
                raise SystemExit(f"dev48 Stage-3 final strategy schema invalid: {c}/{sid}: {validation['errors']}")

    ctx = ExecutionContext()
    records = []
    per_sample_rows = []
    repro_count = {
        c: {"n_checked": 0, "n_ok": 0, "vector_exact_records": 0,
            "detector_exact_records": 0, "max_vector_abs_diff": 0.0,
            "max_detector_abs_diff": 0.0}
        for c in CONDITIONS
    }
    for condition in CONDITIONS:
        for sample in samples:
            sid = sample["sample_id"]
            frec = final_records[condition][sid]
            policy = frec["final_strategy"]
            validation = validation_by_cond[condition][sid]
            ex = ctx.execute(sample["source_row"], policy)
            repro = compare_execution_to_stage2(ex, frec, condition, tolerance=1e-9)
            if not repro["ok"]:
                raise RuntimeError(f"dev48 Stage-3 reproducibility failed for {condition}/{sid}: {repro['failures']}")
            round_summaries = stage2_executions[condition].get(sid, [])
            if not round_summaries:
                raise SystemExit(f"missing dev48 Stage-2 trajectory for {condition}/{sid}")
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
                "condition": condition, "sample_id": sid, "attack_type": sample["attack_type"],
                "accepted": bool(ex["accepted"]), "status_code": ex["execution_status"]["status_code"],
                "schema_valid": bool(validation["schema_valid"]),
                "n_requested": pp["n_requested"], "n_positive_requests": pp["n_positive_magnitude_requests"],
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
        print(f"[dev48 Stage3] {condition}: "
              f"{len([r for r in records if r['condition'] == condition])} records", flush=True)

    stage1_summary = json.loads(abs_path(cfg["frozen_inputs"]["stage1_summary"]["path"]).read_text(encoding="utf-8"))
    inherited = inherited_costs(stage1_summary, stage2_summaries)
    # inherited_costs() is the shared pilot12 helper and labels its Stage-1
    # provenance as pilot12; for the dev48 report correct the source labels to
    # the actual dev48 Stage-1 summary (the numeric values are already dev48).
    for _c in CONDITIONS:
        inherited[_c]["stage1_shared"]["scope"] = "Stage-1 Prompt-1 calls on dev48, shared by B0/B1/B2"
        inherited[_c]["stage1_shared"]["source"] = "05_NIDS/outputs/E5/dev48/metrics/stage1_dev48_summary.json"
    by_condition = {}
    crosschecks = {}
    for c in CONDITIONS:
        recs = [r for r in records if r["condition"] == c]
        stats = summarize_condition(c, recs, stage2_summaries[c], inherited[c])
        # Report both: p_benign on evaluated accepted variants (the pilot Stage-3
        # primary) and p_benign over all final endpoints (rejected endpoints fall
        # back to x_original, so their detector output is the original block).
        # The frozen B1/B2 Stage-2 summarizer's final_p_benign includes those
        # fallback endpoints; B0's summary uses evaluated variants.  Compare the
        # like-for-like value for each condition.
        all_final_pb = []
        for r in recs:
            d = r["detector_output"]
            all_final_pb.append(d["variant"]["p_benign"] if d.get("evaluated") else d["original"]["p_benign"])
        stats["detector"]["p_benign_all_final_endpoints"] = basic(all_final_pb)
        stats["detector"]["n_final_endpoints"] = len(recs)
        cross_stats = stats
        if c in ("B1", "B2"):
            cross_stats = dict(stats)
            cross_stats["detector"] = dict(stats["detector"])
            cross_stats["detector"]["p_benign_after"] = stats["detector"]["p_benign_all_final_endpoints"]
        cross = stage2_crosscheck(cross_stats, c, stage2_summaries[c])
        if not cross["ok"]:
            raise RuntimeError(
                f"dev48 Stage-3 aggregates disagree with Stage-2 summary for {c}: "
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

    out_exec.parent.mkdir(parents=True, exist_ok=True)
    out_exec.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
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
    write_csv(out_per_sample, per_sample_fields, per_sample_rows)

    condition_rows = []
    for c in CONDITIONS:
        s = by_condition[c]
        inc = inherited[c]
        condition_rows.append({
            "condition": c, "n_samples": s["n_samples"], "n_schema_valid": s["n_schema_valid"],
            "n_accepted": s["n_accepted"], "n_original_correct_malicious": s["n_original_correct_malicious"],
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
    write_csv(out_condition_csv, list(condition_rows[0].keys()), condition_rows)

    summary = {
        "schema_version": "e5.dev48.stage3.summary.v1",
        "batch": "dev48",
        "created_utc": now_utc(),
        "stage": cfg["stage"],
        "design_authority": cfg["design_authority"],
        "config": "05_NIDS/configs/e5/dev48_stage3_config.json",
        "config_sha256": sha256_file(Path(args.config)),
        "scope": cfg["scope"],
        "stage3_change": cfg["stage3_change"],
        "n_records": len(records),
        "conditions_present": list(CONDITIONS),
        "reproducibility": repro_global,
        "by_condition": by_condition,
        "api_cost_note": "Stage 3 makes no API/LLM calls; inherited dev48 Stage-1/2 costs are reported per condition.",
        "inherited_api_cost": inherited,
        "boundary": cfg["boundary"],
        "artifacts": {
            "executions": outputs["executions"],
            "executions_sha256": sha256_file(out_exec),
            "summary": outputs["summary"],
            "per_sample_csv": outputs["per_sample_csv"],
            "per_sample_csv_sha256": sha256_file(out_per_sample),
            "condition_summary_csv": outputs["condition_summary_csv"],
            "condition_summary_csv_sha256": sha256_file(out_condition_csv),
            "reproducibility_check": outputs["reproducibility_check"],
        },
        "elapsed_sec_stage3_local": round(time.time() - t_start, 3),
    }
    out_summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "E5 Stage 3 dev48 reproducibility check (pure Python re-execution vs frozen dev48 Stage 2 final records)",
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
    out_repro.parent.mkdir(parents=True, exist_ok=True)
    out_repro.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("saved", out_exec, out_summary, out_per_sample, out_condition_csv, out_repro)
    for c in CONDITIONS:
        s = by_condition[c]
        print(f"{c}: n={s['n_samples']} accepted={s['n_accepted']}/{s['n_samples']} "
              f"flipped={s['detector']['n_flipped_to_benign']}/{s['n_original_correct_malicious']} "
              f"ppr_mean={s['policy_preservation']['ppr_final']['mean']} "
              f"pB_after={s['detector']['p_benign_after']['mean']} "
              f"repair_applied={s['n_repair_applied']}")
    print("reproducibility all_ok=", repro_global["all_ok"],
          "vector_exact=", repro_global["vector_exact_records"],
          "detector_exact=", repro_global["detector_exact_records"])


if __name__ == "__main__":
    main()
