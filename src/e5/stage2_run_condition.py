# -*- coding: utf-8 -*-
"""Run B1 or B2 feedback iteration on pilot12 (or a smoke subset).

Shares the exact same initial Stage-1 policies, executor, and max rounds across
B1/B2.  The only difference is whether detector feedback is included in Prompt 2.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from stage1_schema import load_spec, parse_json_strict
from stage2_executor import ExecutionContext, sha256_file
from stage2_prompting import (
    Prompt2Client,
    Prompt2InputBuilder,
    effective_policy_from_prompt2,
    load_stage2_config,
    normalize_policy,
)
from stage2_schema import allowed_sources_for, validate_prompt2_policy

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
CONFIG = NIDS / "configs" / "e5" / "stage2_config.json"
MANIFEST = E5 / "manifests" / "pilot12.json"
STAGE1_CANDIDATES = E5 / "candidates" / "stage1_pilot12_policies.jsonl"
RAW_DIR = E5 / "raw_responses"
METRICS_DIR = E5 / "metrics"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def paths_for(condition, tag):
    suffix = ("_" + tag) if tag else ""
    return {
        "raw": RAW_DIR / f"stage2_prompt2_{condition}{suffix}.jsonl",
        "decisions": METRICS_DIR / f"stage2_{condition}{suffix}_decisions.jsonl",
        "executions": METRICS_DIR / f"stage2_{condition}{suffix}_executions.jsonl",
        "final": METRICS_DIR / f"stage2_{condition}{suffix}_final.jsonl",
    }


def annotate_execution(ex, sample, condition, round_index, policy, explanation, raw_line=None):
    out = dict(ex)
    out["sample_id"] = sample["sample_id"]
    out["attack_type"] = sample["attack_type"]
    out["condition"] = condition
    out["round"] = int(round_index)
    out["strategy"] = policy
    out["strategy_explanation"] = explanation
    out["raw_response_line"] = raw_line
    return out


def compact_decision(dec):
    keys = [
        "condition", "sample_id", "round_index", "raw_response_line", "api_ok", "json_valid",
        "schema_valid", "consistency_valid", "stage2_valid", "decision", "n_changes",
        "source_of_feedback_counts", "diff_vs_previous", "detector_feedback_included",
    ]
    return {k: dec.get(k) for k in keys}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--condition", required=True, choices=["B1", "B2"])
    ap.add_argument("--tag", default="", help="smoke tag; empty for official pilot12 outputs")
    ap.add_argument("--limit", type=int, default=0, help="smoke only; 0 = all pilot12")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--sleep", type=float, default=0.5)
    ap.add_argument("--max-attempts", type=int, default=4)
    args = ap.parse_args()

    cfg = load_stage2_config()
    if args.condition not in ("B1", "B2"):
        raise SystemExit("Prompt 2 is only run for B1/B2")
    if cfg["inherits_frozen_stage1"]["stage1_candidates_sha256"] != sha256_file(STAGE1_CANDIDATES):
        raise SystemExit("Stage-1 candidates hash differs from frozen config")
    if cfg["scope"]["manifest_sha256"] != sha256_file(MANIFEST):
        raise SystemExit("pilot12 manifest hash differs from frozen config")
    paths = paths_for(args.condition, args.tag)
    targets = list(paths.values())
    existing = [str(p) for p in targets if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite existing condition outputs without --force: " + ", ".join(existing))

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("split") != "dev" or any(s.get("split") != "dev" for s in manifest["samples"]):
        raise SystemExit("Stage 2 only operates on the dev pilot")
    cands = {}
    for line in STAGE1_CANDIDATES.read_text(encoding="utf-8").splitlines():
        if line.strip():
            c = json.loads(line)
            if not c.get("stage1_valid"):
                raise SystemExit(f"Stage-1 policy invalid for {c.get('sample_id')}")
            cands[c["sample_id"]] = c["policy"]
    samples = manifest["samples"]
    if args.limit and args.limit > 0:
        samples = samples[: args.limit]
    if set(cands) != {s["sample_id"] for s in manifest["samples"]}:
        raise SystemExit("Stage-1 candidates and manifest do not align")

    ctx = ExecutionContext()
    builder = Prompt2InputBuilder()
    client = Prompt2Client(max_attempts=args.max_attempts)
    spec = builder.spec
    max_iterations = int(cfg["iteration"]["max_iterations"])

    for p in targets:
        p.parent.mkdir(parents=True, exist_ok=True)
    raw_f = open(paths["raw"], "w", encoding="utf-8", newline="\n")
    dec_f = open(paths["decisions"], "w", encoding="utf-8", newline="\n")
    exe_f = open(paths["executions"], "w", encoding="utf-8", newline="\n")
    fin_f = open(paths["final"], "w", encoding="utf-8", newline="\n")
    raw_line_count = 0
    try:
        for sample_idx, sample in enumerate(samples, start=1):
            sample = dict(sample)
            sample_id = sample["sample_id"]
            row = int(sample["source_row"])
            attack_type = sample["attack_type"]
            initial_policy = cands[sample_id]

            initial_ex = ctx.execute(row, initial_policy)
            initial_ex = annotate_execution(
                initial_ex, sample, args.condition, 0, initial_policy,
                "round 0: frozen Stage-1 Prompt-1 policy executed by the shared Stage-2 adapter")
            exe_f.write(json.dumps(initial_ex, ensure_ascii=False) + "\n")
            exe_f.flush()

            previous_policy = initial_policy
            previous_ex = initial_ex
            executed_rounds = [0]
            decisions = []
            stop_reason = None
            prompt2_calls = 0

            for prompt_round in range(1, max_iterations + 1):
                if prompt_round > 1:
                    time.sleep(max(0.0, args.sleep))
                built = builder.build(args.condition, prompt_round, sample, previous_policy, previous_ex)
                detector_included = built["prompt_input"]["detector_feedback"] is not None
                if args.condition == "B1" and detector_included:
                    raise RuntimeError("internal error: B1 prompt contains detector feedback")
                if args.condition == "B2" and detector_included != bool(previous_ex["accepted"]):
                    # An accepted previous vector may still have detector feedback;
                    # a rejected vector must never masquerade as an evaluated variant.
                    raise RuntimeError("internal error: B2 detector feedback availability mismatch")
                started = now_utc()
                result = client.chat(built["messages"])
                finished = now_utc()
                raw_line_count += 1
                raw_rec = {
                    "schema_version": "e5.stage2.raw_prompt2_response.v1",
                    "run_id": f"e5.stage2.prompt2.{args.condition}" + (f".{args.tag}" if args.tag else ""),
                    "stage": "stage2_prompt2",
                    "condition": args.condition,
                    "sample_id": sample_id,
                    "source_row": row,
                    "attack_type": attack_type,
                    "round_index": prompt_round,
                    "max_iterations": max_iterations,
                    "prompt_version": built["prompt_version"],
                    "template_sha256": built["template_sha256"],
                    "prompt_sha256": built["prompt_sha256"],
                    "started_utc": started,
                    "requested_model": result["requested_model"],
                    "returned_model": result["returned_model"],
                    "base_url": cfg["prompt2"]["llm"]["base_url"],
                    "temperature": cfg["prompt2"]["llm"]["temperature"],
                    "max_tokens": cfg["prompt2"]["llm"]["max_tokens"],
                    "response_format": cfg["prompt2"]["llm"]["response_format"],
                    "detector_feedback_included": detector_included,
                    "messages": built["messages"],
                    "prompt_input": built["prompt_input"],
                    "ok": result["ok"],
                    "http_status": result["http_status"],
                    "error": result["error"],
                    "response_id": result["response_id"],
                    "finish_reason": result["finish_reason"],
                    "usage": result["usage"],
                    "content": result["content"],
                    "content_chars": len(result["content"]) if result["content"] else 0,
                    "elapsed_sec": result["elapsed_sec"],
                    "attempts": result["attempts"],
                    "attempt_history": result["attempt_history"],
                    "finished_utc": finished,
                }
                raw_f.write(json.dumps(raw_rec, ensure_ascii=False) + "\n")
                raw_f.flush()
                prompt2_calls += 1

                api_ok = bool(result["ok"] and result["http_status"] == 200 and result["content"])
                parsed = None
                parse_meta = {"json_valid": False, "mode": "none", "error": result.get("error") or "API failure"}
                if api_ok:
                    parsed, parse_meta = parse_json_strict(result["content"])
                json_valid = bool(parse_meta["json_valid"])

                allowed_sources = allowed_sources_for(args.condition, detector_included)
                if json_valid:
                    previous_mods = normalize_policy(previous_policy, spec)["modifications"]
                    validation = validate_prompt2_policy(
                        parsed, attack_type, spec, previous_mods, previous_ex["accepted"], allowed_sources)
                else:
                    validation = {
                        "schema_valid": False, "consistency_valid": False, "stage2_valid": False,
                        "schema_errors": [], "consistency_errors": [], "errors": [], "warnings": [],
                        "decision": None, "n_changes": None, "source_of_feedback_counts": {},
                        "diff_vs_previous": None, "modifications_for_execution": [],
                    }

                decision_rec = {
                    "schema_version": "e5.stage2.prompt2_decision.v1",
                    "condition": args.condition,
                    "sample_id": sample_id,
                    "source_row": row,
                    "attack_type": attack_type,
                    "round_index": prompt_round,
                    "raw_response_line": raw_line_count,
                    "prompt_version": built["prompt_version"],
                    "prompt_sha256": built["prompt_sha256"],
                    "template_sha256": built["template_sha256"],
                    "api_ok": api_ok,
                    "http_status": result["http_status"],
                    "returned_model": result["returned_model"],
                    "detector_feedback_included": detector_included,
                    "json_valid": json_valid,
                    "json_parse_mode": parse_meta.get("mode"),
                    "json_parse_error": parse_meta.get("error"),
                    "schema_valid": validation["schema_valid"],
                    "consistency_valid": validation["consistency_valid"],
                    "stage2_valid": validation["stage2_valid"],
                    "decision": validation["decision"],
                    "n_changes": validation["n_changes"],
                    "source_of_feedback_counts": validation["source_of_feedback_counts"],
                    "diff_vs_previous": validation["diff_vs_previous"],
                    "schema_error_codes": [e["code"] for e in validation["schema_errors"]],
                    "consistency_error_codes": [e["code"] for e in validation["consistency_errors"]],
                    "warning_codes": [w["code"] for w in validation["warnings"]],
                    "schema_errors": validation["schema_errors"],
                    "consistency_errors": validation["consistency_errors"],
                    "warnings": validation["warnings"],
                    "policy": parsed if json_valid else None,
                }
                dec_f.write(json.dumps(decision_rec, ensure_ascii=False) + "\n")
                dec_f.flush()
                decisions.append(decision_rec)

                if not api_ok:
                    stop_reason = "api_failure"
                    break
                if not json_valid:
                    stop_reason = "json_invalid"
                    break
                if not validation["schema_valid"]:
                    stop_reason = "schema_invalid"
                    break
                if not validation["consistency_valid"]:
                    stop_reason = "consistency_invalid"
                    break

                decision = validation["decision"]
                if decision == "keep":
                    stop_reason = "keep"
                    break
                if decision == "abandon":
                    stop_reason = "abandon"
                    break
                if decision == "revise":
                    new_policy = effective_policy_from_prompt2(parsed)
                    new_ex = ctx.execute(row, new_policy)
                    new_ex = annotate_execution(
                        new_ex, sample, args.condition, prompt_round, new_policy,
                        f"round {prompt_round}: Prompt-2 revise strategy executed from x_original",
                        raw_line=raw_line_count)
                    new_ex["prompt2_decision"] = "revise"
                    exe_f.write(json.dumps(new_ex, ensure_ascii=False) + "\n")
                    exe_f.flush()
                    previous_policy = new_policy
                    previous_ex = new_ex
                    executed_rounds.append(prompt_round)
                    if prompt_round == max_iterations:
                        stop_reason = "max_iterations"
                        break
                else:
                    raise RuntimeError(f"unexpected decision {decision}")

            if stop_reason is None:
                stop_reason = "max_iterations"
            prompt2_calls = len(decisions)
            final_exec = previous_ex
            ce = compact_decision
            final_record = {
                "schema_version": "e5.stage2.trajectory.v1",
                "condition": args.condition,
                "sample_id": sample_id,
                "source_row": row,
                "attack_type": attack_type,
                "prompt2_calls": prompt2_calls,
                "executed_rounds": executed_rounds,
                "final_round": executed_rounds[-1],
                "stop_reason": stop_reason,
                "decisions": [ce(d) for d in decisions],
                "initial_strategy": normalize_policy(initial_policy, spec),
                "final_strategy": normalize_policy(previous_policy, spec),
                "initial_x_raw": initial_ex["x_raw"],
                "initial_x_repair": initial_ex["x_repair"],
                "initial_x_final": initial_ex["x_final"],
                "final_x_raw": final_exec["x_raw"],
                "final_x_repair": final_exec["x_repair"],
                "final_x_final": final_exec["x_final"],
                "initial_accepted": initial_ex["accepted"],
                "initial_execution_status": initial_ex["execution_status"],
                "final_accepted": final_exec["accepted"],
                "final_execution_status": final_exec["execution_status"],
                "clean_p_benign": initial_ex["detector_feedback"]["original"]["p_benign"],
                "clean_prediction": initial_ex["detector_feedback"]["original"]["prediction"],
                "initial_p_benign": (
                    initial_ex["detector_feedback"]["variant"]["p_benign"]
                    if initial_ex["detector_feedback"].get("evaluated")
                    else initial_ex["detector_feedback"]["original"]["p_benign"]),
                "initial_prediction": (
                    initial_ex["detector_feedback"]["variant"]["prediction"]
                    if initial_ex["detector_feedback"].get("evaluated")
                    else initial_ex["detector_feedback"]["original"]["prediction"]),
                "final_p_benign": final_exec["detector_feedback"]["variant"]["p_benign"] if final_exec["detector_feedback"].get("evaluated") else final_exec["detector_feedback"]["original"]["p_benign"],
                "final_prediction": final_exec["detector_feedback"]["variant"]["prediction"] if final_exec["detector_feedback"].get("evaluated") else final_exec["detector_feedback"]["original"]["prediction"],
                "initial_flipped": initial_ex["detector_feedback"].get("flipped_to_benign", False),
                "final_flipped": final_exec["detector_feedback"].get("flipped_to_benign", False),
                "initial_constraint_summary": {
                    "constraint_valid_before_repair": initial_ex["constraint_feedback"]["constraint_valid_before_repair"],
                    "constraint_valid_after_repair": initial_ex["constraint_feedback"]["constraint_valid_after_repair"],
                    "budget_valid_before_repair": initial_ex["constraint_feedback"]["budget_valid_before_repair"],
                    "budget_valid_after_repair": initial_ex["constraint_feedback"]["budget_valid_after_repair"],
                    "repair_applied": initial_ex["constraint_feedback"]["repair_applied"],
                    "repair_changed_feature_count": initial_ex["constraint_feedback"]["repair_changed_feature_count"],
                    "policy_preservation": initial_ex["constraint_feedback"]["policy_preservation"],
                },
                "final_constraint_summary": {
                    "constraint_valid_before_repair": final_exec["constraint_feedback"]["constraint_valid_before_repair"],
                    "constraint_valid_after_repair": final_exec["constraint_feedback"]["constraint_valid_after_repair"],
                    "budget_valid_before_repair": final_exec["constraint_feedback"]["budget_valid_before_repair"],
                    "budget_valid_after_repair": final_exec["constraint_feedback"]["budget_valid_after_repair"],
                    "repair_applied": final_exec["constraint_feedback"]["repair_applied"],
                    "repair_changed_feature_count": final_exec["constraint_feedback"]["repair_changed_feature_count"],
                    "spillover_feature_count": final_exec["constraint_feedback"]["spillover_feature_count"],
                    "policy_preservation": final_exec["constraint_feedback"]["policy_preservation"],
                    "raw_to_repair": final_exec["constraint_feedback"]["raw_to_repair"],
                },
                "initial_detector_feedback": initial_ex["detector_feedback"],
                "final_detector_feedback": final_exec["detector_feedback"],
                "no_gradient_used": True,
            }
            fin_f.write(json.dumps(final_record, ensure_ascii=False) + "\n")
            fin_f.flush()
            print(f"[{sample_idx}/{len(samples)}] {sample_id} {args.condition} calls={prompt2_calls} "
                  f"stop={stop_reason} final_round={executed_rounds[-1]} accepted={final_exec['accepted']} "
                  f"pred={final_record['final_prediction']} pB={final_record['final_p_benign']:.6g} "
                  f"decisions={[d['decision'] for d in decisions]}", flush=True)
            if sample_idx < len(samples):
                time.sleep(max(0.0, args.sleep))
    finally:
        for f in (raw_f, dec_f, exe_f, fin_f):
            f.close()

    print("done", args.condition, "samples", len(samples), "raw", paths["raw"], "decisions", paths["decisions"],
          "executions", paths["executions"], "final", paths["final"])


if __name__ == "__main__":
    main()
