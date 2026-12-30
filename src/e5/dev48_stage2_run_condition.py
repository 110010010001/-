# -*- coding: utf-8 -*-
"""Concurrent Stage-2 B1/B2 feedback iteration on the 48 dev48 samples.

Per-sample Prompt-2 rounds are strictly sequential (round 2 waits for the
round-1 execution/detector result).  Different samples run concurrently with
max_workers=5; the shared ExecutionContext is serialized under a lock so the
seed0 MLP is never called concurrently.  Every HTTP call uses timeout=30s and
max_attempts=1 (no silent retry).  Raw/decision/execution/final records are
appended and flushed immediately.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import threading
import time
import traceback
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from stage1_schema import load_spec, parse_json_strict
from stage2_executor import ExecutionContext, sha256_file
from stage2_prompting import (
    Prompt2InputBuilder,
    effective_policy_from_prompt2,
    load_stage2_config,
    normalize_policy,
)
from stage2_schema import allowed_sources_for, validate_prompt2_policy
from dev48_common import (
    DEV48, DEV48_STAGE2_CONFIG, ThreadSafeJSONL, Dev48Client,
    abs_path, now_utc, read_jsonl, rel, verify_frozen_hashes,
)


def annotate_execution(ex, sample, condition, round_index, policy, explanation, raw_line=None):
    out = dict(ex)
    out["sample_id"] = sample["sample_id"]
    out["attack_type"] = sample["attack_type"]
    out["condition"] = condition
    out["round"] = int(round_index)
    out["strategy"] = policy
    out["strategy_explanation"] = explanation
    out["raw_response_line"] = raw_line
    out["batch"] = "dev48"
    return out


def compact_decision(dec):
    keys = [
        "condition", "sample_id", "round_index", "raw_response_line", "api_ok", "json_valid",
        "schema_valid", "consistency_valid", "stage2_valid", "decision", "n_changes",
        "source_of_feedback_counts", "diff_vs_previous", "detector_feedback_included",
    ]
    return {k: dec.get(k) for k in keys}


def build_final_record(condition, sample, initial_policy, initial_ex, previous_policy, previous_ex,
                       executed_rounds, decisions, stop_reason, spec):
    sid = sample["sample_id"]
    row = int(sample["source_row"])
    attack_type = sample["attack_type"]
    final_exec = previous_ex
    prompt2_calls = len(decisions)
    return {
        "schema_version": "e5.stage2.trajectory.v1",
        "batch": "dev48",
        "condition": condition,
        "sample_id": sid,
        "source_row": row,
        "attack_type": attack_type,
        "prompt2_calls": prompt2_calls,
        "executed_rounds": list(executed_rounds),
        "final_round": executed_rounds[-1],
        "stop_reason": stop_reason,
        "decisions": [compact_decision(d) for d in decisions],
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--condition", required=True, choices=["B1", "B2"])
    ap.add_argument("--config", default=str(DEV48_STAGE2_CONFIG))
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    verify_frozen_hashes(cfg)
    frozen2 = load_stage2_config()
    for key in ("prompt2", "decision_semantics", "execution", "remaining_budget",
                "feedback_conditions", "iteration"):
        if cfg.get(key) != frozen2.get(key):
            raise SystemExit(f"dev48 config differs from frozen Stage-2 contract field {key}")
    run_cfg = cfg["run"]
    max_workers = int(run_cfg["max_workers"])
    timeout_sec = float(run_cfg["api_timeout_sec"])
    max_attempts = int(run_cfg["max_attempts"])
    if max_workers != 5 or timeout_sec != 30.0 or max_attempts != 1:
        raise SystemExit(f"unexpected frozen run settings: workers={max_workers} timeout={timeout_sec} attempts={max_attempts}")

    manifest_path = abs_path(cfg["scope"]["manifest"])
    if sha256_file(manifest_path) != cfg["scope"]["manifest_sha256"]:
        raise SystemExit("dev48 manifest hash differs from frozen dev48 Stage-2 config")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("name") != "dev48" or len(manifest["samples"]) != 48:
        raise SystemExit("dev48 manifest scope mismatch")
    samples = manifest["samples"]
    sample_by_id = {s["sample_id"]: s for s in samples}
    if len(sample_by_id) != 48:
        raise SystemExit("duplicate sample_id in dev48 manifest")

    candidates_path = abs_path(cfg["inherits_frozen_stage1"]["stage1_candidates"]["path"])
    if sha256_file(candidates_path) != cfg["inherits_frozen_stage1"]["stage1_candidates_sha256"]:
        raise SystemExit("dev48 Stage-1 candidates hash differs from frozen config")
    cands = {}
    for line_no, line in enumerate(candidates_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        c = json.loads(line)
        sid = c.get("sample_id")
        if sid in cands:
            raise SystemExit(f"duplicate Stage-1 candidate {sid}")
        if not c.get("stage1_valid"):
            raise SystemExit(f"Stage-1 candidate {sid} is not stage1_valid")
        if sid not in sample_by_id:
            raise SystemExit(f"Stage-1 candidate {sid} is not in dev48 manifest")
        if c.get("source_row") != sample_by_id[sid]["source_row"] or c.get("attack_type") != sample_by_id[sid]["attack_type"]:
            raise SystemExit(f"Stage-1 candidate {sid} does not align with dev48 manifest")
        cands[sid] = c["policy"]
    if set(cands) != set(sample_by_id):
        raise SystemExit("dev48 Stage-1 candidates and manifest do not align")

    outputs = cfg["outputs"]
    raw_path = abs_path(outputs[f"stage2_{args.condition}_raw"])
    dec_path = abs_path(outputs[f"stage2_{args.condition}_decisions"])
    exe_path = abs_path(outputs[f"stage2_{args.condition}_executions"])
    fin_path = abs_path(outputs[f"stage2_{args.condition}_final"])
    targets = [raw_path, dec_path, exe_path, fin_path]
    existing = [p for p in targets if p.exists() and p.stat().st_size > 0]
    if existing and not args.resume:
        raise SystemExit("refusing to overwrite existing dev48 condition outputs without --resume: "
                         + ", ".join(str(p) for p in existing))

    raw_existing = read_jsonl(raw_path)
    dec_existing = read_jsonl(dec_path)
    exe_existing = read_jsonl(exe_path)
    fin_existing = read_jsonl(fin_path)
    final_ids = {f.get("sample_id") for f in fin_existing}
    if len(final_ids) != len(fin_existing) or not final_ids <= set(sample_by_id):
        raise SystemExit("existing dev48 final log has duplicate or unexpected sample_id")
    ctx = ExecutionContext()
    builder = Prompt2InputBuilder()
    spec = builder.spec
    max_iterations = int(cfg["iteration"]["max_iterations"])
    resume_states = {}
    if args.resume:
        raw_by_sid = defaultdict(list)
        dec_by_sid = defaultdict(list)
        exe_by_sid = defaultdict(list)
        for r in raw_existing:
            raw_by_sid[r.get("sample_id")].append(r)
        for d in dec_existing:
            dec_by_sid[d.get("sample_id")].append(d)
        for e in exe_existing:
            exe_by_sid[e.get("sample_id")].append(e)
        existing_ids = set(raw_by_sid) | set(dec_by_sid) | set(exe_by_sid)
        unknown = existing_ids - set(sample_by_id)
        if unknown:
            raise SystemExit("existing dev48 logs contain samples outside manifest: " + ", ".join(sorted(unknown)))
        incomplete = sorted(existing_ids - final_ids)
        for sid in incomplete:
            exes = sorted(exe_by_sid.get(sid, []), key=lambda e: int(e.get("round", 0)))
            decs = sorted(dec_by_sid.get(sid, []), key=lambda d: int(d.get("round_index", 0)))
            raws = sorted(raw_by_sid.get(sid, []), key=lambda r: int(r.get("round_index", 0)))
            if not exes or int(exes[0].get("round", -1)) != 0:
                raise SystemExit(f"cannot resume {sid}: initial execution record is missing")
            if len({int(e["round"]) for e in exes}) != len(exes):
                raise SystemExit(f"cannot resume {sid}: duplicate execution round")
            if len(decs) != len(raws):
                raise SystemExit(f"cannot resume {sid}: raw/decision counts differ")
            if sorted(int(d["round_index"]) for d in decs) != sorted(int(r["round_index"]) for r in raws):
                raise SystemExit(f"cannot resume {sid}: raw/decision round sets differ")
            initial_ex = exes[0]
            initial_policy = initial_ex["strategy"]
            if normalize_policy(initial_policy, spec) != normalize_policy(cands[sid], spec):
                raise SystemExit(f"cannot resume {sid}: initial strategy differs from frozen Stage-1 policy")
            previous_ex = exes[-1]
            previous_policy = previous_ex["strategy"]
            executed_rounds = [int(e["round"]) for e in exes]
            last_dec = decs[-1] if decs else None
            state = {
                "initial_policy": initial_policy,
                "initial_ex": initial_ex,
                "previous_policy": previous_policy,
                "previous_ex": previous_ex,
                "executed_rounds": executed_rounds,
                "decisions": decs,
            }
            if last_dec is not None and not last_dec.get("stage2_valid"):
                if not last_dec.get("api_ok"):
                    reason = "api_failure"
                elif not last_dec.get("json_valid"):
                    reason = "json_invalid"
                elif not last_dec.get("schema_valid"):
                    reason = "schema_invalid"
                else:
                    reason = "consistency_invalid"
                # A prior terminal error is retained as a per-sample terminal
                # endpoint with the last executed state, exactly as the frozen
                # Stage-2 contract specifies.  No resampling is performed.
                state.update({"terminal_failure": True, "stop_reason": reason})
            else:
                next_round = (int(last_dec["round_index"]) if last_dec else 0) + 1
                if next_round > max_iterations:
                    sr = last_dec.get("decision") if last_dec and last_dec.get("decision") in ("keep", "abandon") else "max_iterations"
                    state.update({"terminal_failure": True, "stop_reason": sr})
                else:
                    state.update({"terminal_failure": False, "next_round": next_round})
            resume_states[sid] = state
    else:
        if raw_existing or dec_existing or exe_existing or fin_existing:
            raise SystemExit("existing output logs are not empty; use --resume after inspection")
        raw_existing = []
        dec_existing = []
        exe_existing = []
        fin_existing = []
        final_ids = set()

    to_run = [s for s in samples if s["sample_id"] not in final_ids]
    if not to_run:
        print(f"[dev48 {args.condition}] nothing to do: all {len(samples)} samples already have final records")
        return

    client = Dev48Client(frozen2["prompt2"]["llm"], timeout_sec=timeout_sec, max_attempts=max_attempts)
    raw_w = ThreadSafeJSONL(raw_path)
    dec_w = ThreadSafeJSONL(dec_path)
    exe_w = ThreadSafeJSONL(exe_path)
    fin_w = ThreadSafeJSONL(fin_path)
    exec_lock = threading.Lock()
    abort = threading.Event()
    failures = []
    failures_lock = threading.Lock()
    progress_lock = threading.Lock()
    progress = {"completed": 0, "failed": 0, "aborted": 0}
    sleep_sec = float(run_cfg.get("sleep_between_requests_per_worker_sec", 0.0))

    def add_failure(sid, round_index, reason, detail):
        with failures_lock:
            failures.append({
                "condition": args.condition, "sample_id": sid, "round": round_index,
                "reason": reason, "detail": detail,
            })

    def work(sample):
        sid = sample["sample_id"]
        if abort.is_set():
            with progress_lock:
                progress["aborted"] += 1
            return {"sample_id": sid, "skipped": True, "ok": False}
        try:
            row = int(sample["source_row"])
            attack_type = sample["attack_type"]
            stop_reason = None
            aborted = False
            state = resume_states.get(sid)
            if state is not None and state.get("terminal_failure"):
                final_record = build_final_record(
                    args.condition, sample,
                    state["initial_policy"], state["initial_ex"],
                    state["previous_policy"], state["previous_ex"],
                    state["executed_rounds"], state["decisions"],
                    state["stop_reason"], spec,
                )
                fin_w.append(final_record)
                with progress_lock:
                    progress["completed"] += 1
                print(f"[dev48 {args.condition}] {sid} RECOVERED-TERMINAL "
                      f"stop={state['stop_reason']} final_accepted={final_record['final_accepted']}",
                      flush=True)
                return {"sample_id": sid, "skipped": False, "ok": True}
            if state is not None:
                initial_policy = state["initial_policy"]
                initial_ex = state["initial_ex"]
                previous_policy = state["previous_policy"]
                previous_ex = state["previous_ex"]
                executed_rounds = list(state["executed_rounds"])
                decisions = list(state["decisions"])
                next_round = int(state["next_round"])
            else:
                initial_policy = cands[sid]
                with exec_lock:
                    initial_ex = ctx.execute(row, initial_policy)
                initial_ex = annotate_execution(
                    initial_ex, sample, args.condition, 0, initial_policy,
                    "round 0: frozen Stage-1 Prompt-1 dev48 policy executed by the shared Stage-2 adapter",
                )
                exe_w.append(initial_ex)
                previous_policy = initial_policy
                previous_ex = initial_ex
                executed_rounds = [0]
                decisions = []
                next_round = 1

            for prompt_round in range(next_round, max_iterations + 1):
                if abort.is_set():
                    aborted = True
                    break
                if prompt_round > 1:
                    time.sleep(max(0.0, sleep_sec))
                built = builder.build(args.condition, prompt_round, sample, previous_policy, previous_ex)
                detector_included = built["prompt_input"]["detector_feedback"] is not None
                if args.condition == "B1" and detector_included:
                    raise RuntimeError("internal error: B1 prompt contains detector feedback")
                if args.condition == "B2" and detector_included != bool(previous_ex["accepted"]):
                    raise RuntimeError("internal error: B2 detector feedback availability mismatch")

                started = now_utc()
                result = client.chat(built["messages"])
                finished = now_utc()
                raw_rec = {
                    "schema_version": "e5.stage2.raw_prompt2_response.v1",
                    "run_id": f"e5.stage2.prompt2.{args.condition}.dev48",
                    "stage": "dev48_stage2_prompt2",
                    "batch": "dev48",
                    "condition": args.condition,
                    "sample_id": sid,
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
                    "base_url": frozen2["prompt2"]["llm"]["base_url"],
                    "temperature": frozen2["prompt2"]["llm"]["temperature"],
                    "max_tokens": frozen2["prompt2"]["llm"]["max_tokens"],
                    "response_format": frozen2["prompt2"]["llm"]["response_format"],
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
                    "timeout_sec": result.get("timeout_sec"),
                    "max_workers": max_workers,
                    "finished_utc": finished,
                }
                raw_line = raw_w.append(raw_rec)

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
                    "batch": "dev48",
                    "condition": args.condition,
                    "sample_id": sid,
                    "source_row": row,
                    "attack_type": attack_type,
                    "round_index": prompt_round,
                    "raw_response_line": raw_line,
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
                    "timeout_sec": result.get("timeout_sec"),
                }
                dec_w.append(decision_rec)
                decisions.append(decision_rec)
                print(f"[dev48 {args.condition}] {sid} round={prompt_round} api={api_ok} json={json_valid} "
                      f"schema={validation['schema_valid']} consistency={validation['consistency_valid']} "
                      f"decision={validation['decision']} model={result['returned_model']} "
                      f"elapsed={result['elapsed_sec']}s", flush=True)

                if not api_ok:
                    stop_reason = "api_failure"
                    add_failure(sid, prompt_round, stop_reason, result.get("error"))
                    abort.set(); aborted = True; break
                if not json_valid:
                    stop_reason = "json_invalid"
                    add_failure(sid, prompt_round, stop_reason, parse_meta.get("error"))
                    abort.set(); aborted = True; break
                if not validation["schema_valid"]:
                    stop_reason = "schema_invalid"
                    add_failure(sid, prompt_round, stop_reason, [e["code"] for e in validation["schema_errors"]])
                    abort.set(); aborted = True; break
                if not validation["consistency_valid"]:
                    stop_reason = "consistency_invalid"
                    add_failure(sid, prompt_round, stop_reason, [e["code"] for e in validation["consistency_errors"]])
                    abort.set(); aborted = True; break
                decision = validation["decision"]
                if decision == "keep":
                    stop_reason = "keep"; break
                if decision == "abandon":
                    stop_reason = "abandon"; break
                if decision == "revise":
                    new_policy = effective_policy_from_prompt2(parsed)
                    with exec_lock:
                        new_ex = ctx.execute(row, new_policy)
                    new_ex = annotate_execution(
                        new_ex, sample, args.condition, prompt_round, new_policy,
                        f"round {prompt_round}: Prompt-2 revise strategy executed from x_original",
                        raw_line=raw_line,
                    )
                    new_ex["prompt2_decision"] = "revise"
                    exe_w.append(new_ex)
                    previous_policy = new_policy
                    previous_ex = new_ex
                    executed_rounds.append(prompt_round)
                    if prompt_round == max_iterations:
                        stop_reason = "max_iterations"; break
                else:
                    raise RuntimeError(f"unexpected decision {decision}")

            if aborted:
                with progress_lock:
                    progress["failed"] += 1
                return {"sample_id": sid, "skipped": False, "ok": False, "aborted": True}
            if stop_reason is None:
                stop_reason = "max_iterations"
            final_record = build_final_record(
                args.condition, sample, initial_policy, initial_ex,
                previous_policy, previous_ex, executed_rounds, decisions,
                stop_reason, spec,
            )
            fin_w.append(final_record)
            with progress_lock:
                progress["completed"] += 1
            print(f"[dev48 {args.condition}] {sid} DONE calls={len(decisions)} stop={stop_reason} "
                  f"final_accepted={final_record['final_accepted']} final_pred={final_record['final_prediction']} "
                  f"pB={final_record['final_p_benign']}", flush=True)
            return {"sample_id": sid, "skipped": False, "ok": True}
        except Exception as exc:
            abort.set()
            add_failure(sid, None, "exception", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}")
            with progress_lock:
                progress["failed"] += 1
            print(f"[dev48 {args.condition}] {sid} EXCEPTION {type(exc).__name__}: {exc}", flush=True)
            return {"sample_id": sid, "skipped": False, "ok": False, "aborted": True}

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(work, s) for s in to_run]
            results = [f.result() for f in concurrent.futures.as_completed(futures)]
    finally:
        raw_w.close(); dec_w.close(); exe_w.close(); fin_w.close()

    finals_after = read_jsonl(fin_path)
    print(f"[dev48 {args.condition}] batch done: completed_this_run={progress['completed']} "
          f"failed={progress['failed']} aborted={progress['aborted']} total_final={len(finals_after)}", flush=True)
    if failures:
        fail_path = DEV48 / "analysis" / f"stage2_{args.condition}_failures.json"
        fail_path.parent.mkdir(parents=True, exist_ok=True)
        fail_path.write_text(json.dumps(failures, ensure_ascii=False, indent=2), encoding="utf-8")
        raise SystemExit(f"Stage-2 dev48 {args.condition} halted after failure(s); see {fail_path}")
    final_ids_after = {f.get("sample_id") for f in finals_after}
    if final_ids_after != set(sample_by_id) or len(finals_after) != len(sample_by_id):
        raise SystemExit(f"Stage-2 dev48 {args.condition} incomplete: final={len(finals_after)}/{len(sample_by_id)}")
    if len(read_jsonl(raw_path)) != len(read_jsonl(dec_path)):
        raise SystemExit("dev48 raw/decision log lengths differ")


if __name__ == "__main__":
    main()
