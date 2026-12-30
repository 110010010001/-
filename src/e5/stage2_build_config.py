# -*- coding: utf-8 -*-
"""Build and freeze the Stage-2 configuration (pilot12 only).

Stage-2 decisions frozen here:
  * Prompt 2 output = user's special correction, with unmentioned fields carried
    over from the original Prompt 2 template;
  * revise => complete target strategy relative to the original sample x0;
    omitted features are unrequested (delete by omission);
  * keep/abandon => terminal, strategy_changes must be empty; keep requires a
    previously accepted execution;
  * remaining_budget is diagnostic headroom inside the unchanged Stage-1 ball,
    not a cumulative budget;
  * pilot12: at most two Prompt-2 calls per sample for B1/B2; B0 has no Prompt-2
    call and is reported as a single-shot reference.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
STAGE1_CONFIG = NIDS / "configs" / "e5" / "stage1_config.json"
STAGE1_PROMPT = NIDS / "configs" / "e5" / "prompt1_semantic.md"
PROMPT2 = NIDS / "configs" / "e5" / "prompt2_feedback.md"
STAGE2_CONFIG = NIDS / "configs" / "e5" / "stage2_config.json"
STAGE1_RAW = E5 / "raw_responses" / "stage1_prompt1_pilot12.jsonl"
STAGE1_CANDIDATES = E5 / "candidates" / "stage1_pilot12_policies.jsonl"
PILOT_MANIFEST = E5 / "manifests" / "pilot12.json"
MAX_ITERATIONS = 2


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def build():
    s1 = json.loads(STAGE1_CONFIG.read_text(encoding="utf-8"))
    prompt2 = PROMPT2.read_text(encoding="utf-8")
    manifest = json.loads(PILOT_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("n") != 12 or len(manifest.get("samples", [])) != 12:
        raise SystemExit("pilot12 manifest is not the frozen 12-sample manifest")
    if any(s.get("split") != "dev" for s in manifest["samples"]):
        raise SystemExit("Stage 2 may only use dev/pilot samples")
    if any(s.get("subset") != "pilot12" for s in manifest["samples"]):
        raise SystemExit("Stage 2 manifest must be the pilot12 subset")
    placeholders = [
        "{{attack_type}}",
        "{{original_features}}",
        "{{feature_dictionary}}",
        "{{feature_constraints}}",
        "{{previous_strategy}}",
        "{{previous_mutations}}",
        "{{constraint_feedback}}",
        "{{detector_feedback}}",
        "{{execution_status}}",
        "{{remaining_budget}}",
        "{{round_index}}",
        "{{max_iterations}}",
    ]
    for ph in placeholders:
        if ph not in prompt2:
            raise SystemExit(f"Prompt 2 template missing placeholder {ph}")

    config = {
        "schema_version": "e5.stage2.config.v1",
        "created_utc": now_utc(),
        "study_title": s1["study_title"],
        "stage": "Stage 2: Prompt-2 feedback-driven policy iteration on pilot12 (B0/B1/B2)",
        "scope": {
            "seed": 0,
            "split": "dev",
            "sample_set": "pilot12",
            "manifest": "05_NIDS/outputs/E5/manifests/pilot12.json",
            "manifest_sha256": sha256_file(PILOT_MANIFEST),
            "classes": s1["scope"]["classes"],
            "whitelist_name": s1["scope"]["whitelist_name"],
            "n_whitelist_features": s1["scope"]["n_whitelist_features"],
            "test_set_used": False,
            "b3_gradient_condition": "not implemented in this stage; no gradient or sensitivity information is supplied to any prompt",
        },
        "inherits_frozen_stage1": {
            "stage1_config": "05_NIDS/configs/e5/stage1_config.json",
            "stage1_config_sha256": sha256_file(STAGE1_CONFIG),
            "stage1_prompt": "05_NIDS/configs/e5/prompt1_semantic.md",
            "stage1_prompt_sha256": sha256_file(STAGE1_PROMPT),
            "stage1_prompt_version": s1["prompt1"]["version"],
            "stage1_raw_log": "05_NIDS/outputs/E5/raw_responses/stage1_prompt1_pilot12.jsonl",
            "stage1_raw_log_sha256": sha256_file(STAGE1_RAW),
            "stage1_candidates": "05_NIDS/outputs/E5/candidates/stage1_pilot12_policies.jsonl",
            "stage1_candidates_sha256": sha256_file(STAGE1_CANDIDATES),
            "prompt1_reuse": "B0/B1/B2 all start from the same frozen Stage-1 pilot12 policies; no new Prompt-1 calls are made in Stage 2.",
            "constraints_unchanged": "34-feature timing_flags whitelist, fixed non-whitelist fields, nonnegative/training 99.99th envelope, IAT/Active/Idle group order, integer flag counts bounded by total packets, and normalized L_inf <= 2.0 with the identical B_j.",
            "relaxation_forbidden": True,
            "e3_original_untouched": True,
        },
        "prompt2": {
            "version": "e5.prompt2.v1",
            "template_path": "05_NIDS/configs/e5/prompt2_feedback.md",
            "template_sha256": sha256_file(PROMPT2),
            "placeholders": placeholders,
            "messages": "one user message containing the rendered template; no hidden system prompt",
            "output_schema_contract": {
                "source_of_fields": "special correction takes precedence; fields not mentioned there use the original Prompt 2 template",
                "top_level_required": [
                    "attack_type", "strategy_summary", "feedback_analysis", "strategy_decision",
                    "strategy_changes", "expected_effect", "remaining_uncertainties",
                ],
                "top_level_extra_fields": "rejected",
                "feedback_analysis": "non-empty string; must cover constraint analysis, detector analysis (or state not provided), and previous-strategy weaknesses; not an object",
                "strategy_decision": ["keep", "revise", "abandon"],
                "modification_required": [
                    "feature", "direction", "magnitude_type", "magnitude_value",
                    "semantic_reason", "confidence", "reason", "source_of_feedback",
                ],
                "modification_extra_fields": "rejected",
                "magnitude_type": "budget_ratio",
                "magnitude_value": "finite JSON number in [0, 1]; strings and booleans rejected",
                "confidence": ["high", "medium", "low"],
                "source_of_feedback_enum": ["semantic", "constraint_feedback", "detector_feedback", "gradient_hint"],
                "source_of_feedback_stage_restriction": "gradient_hint is not usable in Stage 2 because no gradient information is supplied; B1 forbids detector_feedback; detector_feedback is forbidden in B2 rounds where detector_feedback input is null.",
                "reason_vs_semantic_reason": "semantic_reason explains the behaviour-semantic basis for the direction; reason explains why this round adjusts the previous strategy using the supplied feedback.",
            },
            "numeric_rules": {
                "budget_ratio": "magnitude_value is an absolute fraction of the frozen B_j relative to the original sample, not a percentage of the feature value, not an increment over the previous round, and not relative to remaining_budget.",
                "delta_formula": "target_j = x0_j + sign_j * magnitude_value_j * B_j",
                "execution": "Python converts the strategy, rounds integer flag/count features deterministically, then calls E3 apply_constraints; LLM never writes final values.",
            },
            "llm": {
                "provider": "DeepSeek",
                "base_url": "https://api.deepseek.com",
                "requested_model": "deepseek-chat",
                "returned_model_note": "Stage 1 observed requested deepseek-chat returning model=deepseek-flash; both are logged per call.",
                "temperature": 0.0,
                "max_tokens": 3000,
                "response_format": "json_object",
                "finite_reproducibility_note": "Stage 1 showed that temperature=0 did not guarantee identical output for the same prompt; Stage 2 reports single frozen runs and logs every raw response.",
            },
        },
        "decision_semantics": {
            "revise": "strategy_changes is the complete revised target strategy for the next round. It is anchored to x_original; omitted features are not requested (delete by omission). Previously retained features must be rewritten in full. It must contain at least one executable change (feature set, direction or magnitude_value) relative to the previous strategy; textual reason-only changes are invalid. An empty list is allowed only to delete all previous executable modifications, and only when the previous strategy had at least one modification.",
            "keep": "terminal; strategy_changes=[]; valid only if the previous execution was accepted; no new vector is executed; final state stays the previous x_final.",
            "abandon": "terminal; strategy_changes=[]; no new vector is executed; final state stays the previous x_final (no additional forced reset beyond the accepted/rejected rule).",
            "revise_identical_executable_set": "invalid (use keep for no executable change)",
            "keep_after_rejected": "invalid (use revise or abandon)",
            "terminal_final_endpoint": "x_final of the last executed round. keep/abandon stop there; max_iterations stops at the last executed round; API/JSON/schema/consistency errors stop the sample and keep the last executed state.",
            "detector_outcome_does_not_control_stopping": True,
            "empty_revise": "allowed only as deletion of all previous executable modifications; it becomes an empty strategy executed at x0 and may be followed by another round if rounds remain.",
            "delete_reason_recording": "deletion is represented by omission; its rationale can only be recorded in feedback_analysis/strategy_summary. The Prompt-2 decision log records the removed feature names via its set diff for analysis.",
        },
        "execution": {
            "context_module": "05_NIDS/src/e5/stage2_executor.py",
            "x_original": "81 numeric features of the original sample; model input is 85-dimensional with fixed 4-column protocol one-hot",
            "x_raw": "after deterministic Python conversion of the requested strategy: target=x0+sign*r*B_j; integer flag/count targets are rounded with numpy.rint (ties-to-even) and clamped independently to [0, Total Fwd Packet + Total Bwd packets] (Python legalization). E3 envelope/group-order repair is not applied in x_raw. Unrequested features stay at x0. x_raw is not the raw JSON and is never described as the final variant.",
            "x_repair": "exact output of E3's unmodified apply_constraints(x_raw; wl=34 timing_flags, train_hi=frozen 99.99th envelope). Deterministic; no model/gradient/prediction input.",
            "x_final": "x_repair if domain constraints and the normalized L_inf<=2.0 budget pass; otherwise x_original (E3-style rejection).",
            "accepted": "domain constraints valid after repair AND budget valid after repair. Accepted is independent of detector outcome and does not imply an effective or successful attack.",
            "domain_checks_before_after": ["nonnegativity", "training envelope", "fixed/non-whitelist features unchanged", "IAT and Active/Idle min<=mean<=max<=Flow Duration", "integer flags/counts", "flags/counts <= Total Fwd Packet + Total Bwd packets"],
            "budget_check": "max over 34 whitelist features of |(v_j-x0_j)/scale_j| <= 2.0 + 1e-5",
            "failure_status_codes": ["accepted", "rejected_constraint", "rejected_budget"],
            "not_executed_note": "API, JSON, schema or decision-consistency failures stop the sample before a new execution record; the last executed candidate remains the endpoint.",
            "detector": {
                "black_box_only": True,
                "model": "seed0 MLP",
                "gradient_provided": False,
                "outputs": "predicted class, predicted-class confidence, p_benign, p_true_attack, full five-class probability vector, p_benign delta, p_true_attack delta, confidence delta, prediction_changed, flipped_to_benign",
                "rejected_round": "if x_final was reset to x0, detector_feedback is null in Prompt 2 for B2 (and always null in B1); an offline log records that no accepted variant was evaluated",
                "warning": "A detector flip is a single-model, single-vector output, not proof of strategy semantic validity, real-world feasibility, or transferability.",
            },
            "repair_distance": {
                "primary": "x_raw -> x_repair, L_inf and L2 in RobustScaler-normalized space; raw-scale distances also logged",
                "raw_scale_note": "raw L1/L2 mixes microseconds and counts and is kept only as auxiliary evidence",
                "x_final_note": "not used to measure repair distance, because rejection resets x_final to x0",
            },
            "policy_preservation": {
                "primary_ppr": "direction PPR on x_final: over ALL positive-magnitude requested features, fraction whose x_final displacement keeps the requested direction and has |normalized displacement| > 1e-6. A positive-ratio request that rounds/legalizes to zero displacement counts as not preserved.",
                "ppr_after_repair": "same directional definition on x_repair",
                "conditioned_on_realized_ppr": "the same directional PPR restricted to positive-ratio requests with nonzero x_raw displacement; reported separately as a secondary metric.",
                "magnitude_preservation": "mean min(1, |delta_final|/|delta_raw|, sign-aware) over positive-magnitude requests; zero-realized requests count as 0; reported separately",
                "exact_preservation": "fraction of positive-magnitude requests whose final value equals x_raw within tolerance",
                "vector_retention_ratio_l1": "sum |delta_final| / sum |delta_raw| over positive-magnitude requests; raw-unit ratio is auxiliary",
                "spillover": "fraction of 34 whitelist features with a repaired displacement that were not requested; list included",
                "empty_request_set": "PPR is null when there are no positive-magnitude requests; zero-magnitude entries are counted separately and do not enter the primary denominator.",
            },
        },
        "remaining_budget": {
            "semantics": "diagnostic per-feature headroom from the last executed x_final to the fixed Stage-1 L_inf ball around x0; NOT an additive budget pool, NOT consumed cumulatively across rounds, and NOT a substitute denominator for magnitude_value.",
            "formula": "used_ratio=(x_final_j-x0_j)/B_j; remaining_up=(x0_j+B_j-x_final_j)/B_j; remaining_down=(x_final_j-(x0_j-B_j))/B_j; raw-unit headroom also reported.",
            "note": "A revised strategy is re-executed from x0 with the same fixed B_j; remaining_budget is supplied because the user requires it and as diagnostic feedback.",
        },
        "feedback_conditions": {
            "B0": {
                "prompt1_initial": "frozen Stage-1 policy",
                "prompt2_rounds": 0,
                "detector_feedback_to_prompt": False,
                "constraint_feedback_to_prompt": False,
                "description": "no-feedback single-shot pure-semantic reference; Stage-1 policy is executed by the same Python executor and scored offline",
                "candidate_count_note": "B0 has one executed candidate; B1/B2 may have up to R_max revisions. B2 vs B1 is the clean detector-information contrast. B1/B2 vs B0 additionally differs in number of rounds."
            },
            "B1": {
                "prompt2_rounds": "up to max_iterations; stop on keep/abandon",
                "detector_feedback_to_prompt": False,
                "detector_feedback_value": None,
                "constraint_feedback_to_prompt": True,
                "allowed_source_of_feedback": ["semantic", "constraint_feedback"],
                "description": "constraint/repair/execution feedback only; detector outputs may be computed offline for evaluation but are never shown to Prompt 2"
            },
            "B2": {
                "prompt2_rounds": "up to max_iterations; stop on keep/abandon",
                "detector_feedback_to_prompt": True,
                "detector_feedback_value": "black-box original/variant outputs for x_final when accepted; null if no accepted variant",
                "constraint_feedback_to_prompt": True,
                "allowed_source_of_feedback": ["semantic", "constraint_feedback", "detector_feedback"],
                "description": "constraint feedback plus black-box MLP outputs; no gradient or sensitivity hint"
            },
            "B3": {"status": "not run in Stage 2", "gradient_information": False},
        },
        "iteration": {
            "max_iterations": MAX_ITERATIONS,
            "definition": "maximum number of Prompt-2 calls (policy-revision decisions) per sample after the initial frozen Prompt-1 strategy; not counting the deterministic initial execution",
            "initial_round": 0,
            "prompt1_calls_in_stage2": 0,
            "stop_conditions": ["strategy_decision=keep", "strategy_decision=abandon", "round reaches max_iterations", "API failure", "strict JSON/schema/consistency failure"],
            "do_not_stop_on": ["accepted status", "detector flip", "detector non-flip", "predicted class"],
            "schema_consistency_checks": [
                "attack_type matches input",
                "keep/abandon require empty strategy_changes",
                "keep requires previous execution accepted",
                "revise requires at least one executable change; reason-only changes are invalid",
                "revise empty allowed only to delete all previous executable changes",
                "source_of_feedback must be allowed for the condition",
                "no duplicate features; all features in whitelist",
            ],
        },
        "pilot_run_plan": {
            "B0": "execute frozen Stage-1 policies; one candidate per sample",
            "B1": "execute initial Stage-1 policy, then up to 2 Prompt-2 revisions with constraint feedback only",
            "B2": "same pipeline and max rounds as B1, but Prompt-2 also receives detector feedback",
            "smoke": "before official runs, use one sample (E5-PS-02) for B1 and B2 to validate prompt/schema/executor; smoke logs separate and not included in the 12-sample summaries",
            "raw_logs": "every Prompt-2 request/response, full prompt input, requested/returned model, usage, latency, and schema/consistency result is retained",
        },
        "outputs": {
            "base": "05_NIDS/outputs/E5",
            "b0_executions": "05_NIDS/outputs/E5/metrics/stage2_B0_executions.jsonl",
            "b0_final": "05_NIDS/outputs/E5/metrics/stage2_B0_final.jsonl",
            "b0_summary": "05_NIDS/outputs/E5/metrics/stage2_B0_summary.json",
            "b1_raw": "05_NIDS/outputs/E5/raw_responses/stage2_prompt2_B1.jsonl",
            "b2_raw": "05_NIDS/outputs/E5/raw_responses/stage2_prompt2_B2.jsonl",
            "b1_decisions": "05_NIDS/outputs/E5/metrics/stage2_B1_decisions.jsonl",
            "b2_decisions": "05_NIDS/outputs/E5/metrics/stage2_B2_decisions.jsonl",
            "b1_executions": "05_NIDS/outputs/E5/metrics/stage2_B1_executions.jsonl",
            "b2_executions": "05_NIDS/outputs/E5/metrics/stage2_B2_executions.jsonl",
            "b1_final": "05_NIDS/outputs/E5/metrics/stage2_B1_final.jsonl",
            "b2_final": "05_NIDS/outputs/E5/metrics/stage2_B2_final.jsonl",
            "b1_summary": "05_NIDS/outputs/E5/metrics/stage2_B1_summary.json",
            "b2_summary": "05_NIDS/outputs/E5/metrics/stage2_B2_summary.json",
            "b1_per_sample_csv": "05_NIDS/outputs/E5/metrics/stage2_B1_per_sample.csv",
            "b2_per_sample_csv": "05_NIDS/outputs/E5/metrics/stage2_B2_per_sample.csv",
        },
        "stage_boundary": {
            "in_scope": ["Prompt 2 schema", "auditable Python executor", "B0/B1/B2 pilot12", "constraint feedback", "black-box detector feedback", "policy/repair metrics", "per-round raw logs"],
            "out_of_scope": ["Prompt 3", "Stage 3 end-to-end final execution/review", "gradient B3", "dev48/dev60 formal comparison", "RF/XGB", "M3", "test set", "main report edits"],
            "test_set_generated_or_evaluated": False,
        },
    }
    STAGE2_CONFIG.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", STAGE2_CONFIG)
    print("prompt2_sha256", config["prompt2"]["template_sha256"])
    print("max_iterations", MAX_ITERATIONS)
    print("conditions", list(config["feedback_conditions"].keys()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if STAGE2_CONFIG.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {STAGE2_CONFIG} without --force")
    build()


if __name__ == "__main__":
    main()
