# -*- coding: utf-8 -*-
"""Stage-3 final-strategy schema validation and Stage-2 reproducibility checks.

Stage 3 has no Prompt 3 and makes no LLM calls.  The final executable
strategies produced by Stage 1/2 are validated here and then executed by the
unchanged Stage-2 Python adapter.  This module also compares a fresh Stage-3
execution with the frozen Stage-2 final record to prove that the archived
vectors and detector outputs are reproducible.
"""
from __future__ import annotations

import math

import numpy as np

TOP_LEVEL_FIELDS = (
    "attack_type",
    "strategy_summary",
    "modifications",
    "expected_effect",
)
MOD_REQUIRED_FIELDS = (
    "feature",
    "direction",
    "magnitude_type",
    "magnitude_value",
    "semantic_reason",
    "confidence",
)
MOD_OPTIONAL_FIELDS = ("reason", "source_of_feedback")
DIRECTIONS = {"increase", "decrease"}
MAGNITUDE_TYPES = {"budget_ratio"}
CONFIDENCES = {"high", "medium", "low"}
SOURCE_VALUES = {"semantic", "constraint_feedback", "detector_feedback", "gradient_hint"}


def _issue(issues, code, path, message):
    issues.append({"code": code, "path": path, "message": message})


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def validate_final_strategy(policy, expected_attack_type, spec):
    """Validate a normalized final executable strategy.

    The strategy is the ``final_strategy`` object stored by Stage 2 (B1/B2)
    or the corresponding normalized B0 strategy.  Stage 3 never rewrites it.
    ``modifications`` may contain the six Stage-1 executable fields and, for
    B1/B2, the optional Prompt-2 ``reason`` and ``source_of_feedback`` fields.
    """
    errors = []
    warnings = []
    if not isinstance(policy, dict):
        _issue(errors, "top_level_not_object", "$", "the strategy must be a JSON object")
        return {"schema_valid": False, "errors": errors, "warnings": warnings, "n_modifications": None}

    keys = set(policy.keys())
    for key in TOP_LEVEL_FIELDS:
        if key not in keys:
            _issue(errors, "missing_top_level_field", "$." + key, "required top-level field is missing")
    for key in sorted(keys - set(TOP_LEVEL_FIELDS)):
        _issue(errors, "unexpected_top_level_field", "$." + str(key),
               "field is not allowed by the normalized final-strategy schema")

    if expected_attack_type not in spec["attack_types"]:
        raise ValueError(f"unknown expected attack type: {expected_attack_type}")

    if "attack_type" in keys:
        value = policy.get("attack_type")
        if not isinstance(value, str):
            _issue(errors, "attack_type_not_string", "$.attack_type", "attack_type must be a string")
        else:
            if value not in spec["attack_types"]:
                _issue(errors, "unknown_attack_type", "$.attack_type", "attack_type is not a supported class")
            if value != expected_attack_type:
                _issue(errors, "attack_type_mismatch", "$.attack_type",
                       f"attack_type must equal the input attack type {expected_attack_type!r}")

    for key in ("strategy_summary", "expected_effect"):
        if key in keys and not _nonempty_string(policy.get(key)):
            _issue(errors, f"{key}_not_nonempty_string", "$." + key, "must be a non-empty string")

    seen_features = set()
    n_modifications = None
    mods = policy.get("modifications")
    if "modifications" in keys:
        if not isinstance(mods, list):
            _issue(errors, "modifications_not_array", "$.modifications",
                   "modifications must be an array")
        else:
            n_modifications = len(mods)
            for idx, mod in enumerate(mods):
                base = f"$.modifications[{idx}]"
                if not isinstance(mod, dict):
                    _issue(errors, "modification_not_object", base,
                           "each modification must be a JSON object")
                    continue
                mod_keys = set(mod.keys())
                for field in MOD_REQUIRED_FIELDS:
                    if field not in mod_keys:
                        _issue(errors, "missing_modification_field", f"{base}.{field}",
                               "required field is missing")
                allowed = set(MOD_REQUIRED_FIELDS) | set(MOD_OPTIONAL_FIELDS)
                for field in sorted(mod_keys - allowed):
                    _issue(errors, "unexpected_modification_field", f"{base}.{field}",
                           "field is not allowed by the final-strategy schema")

                if "feature" in mod_keys:
                    feature = mod.get("feature")
                    if not isinstance(feature, str):
                        _issue(errors, "feature_not_string", f"{base}.feature",
                               "feature must be a string")
                    else:
                        if feature in seen_features:
                            _issue(errors, "duplicate_feature", f"{base}.feature",
                                   "the same feature appears more than once")
                        seen_features.add(feature)
                        if feature not in spec["feature_set"]:
                            _issue(errors, "unknown_feature", f"{base}.feature",
                                   "feature is not in the 34-feature whitelist")

                if "direction" in mod_keys:
                    value = mod.get("direction")
                    if not isinstance(value, str) or value not in DIRECTIONS:
                        _issue(errors, "invalid_direction", f"{base}.direction",
                               "direction must be increase or decrease")

                if "magnitude_type" in mod_keys:
                    value = mod.get("magnitude_type")
                    if not isinstance(value, str) or value not in MAGNITUDE_TYPES:
                        _issue(errors, "invalid_magnitude_type", f"{base}.magnitude_type",
                               "magnitude_type must be budget_ratio")

                if "magnitude_value" in mod_keys:
                    value = mod.get("magnitude_value")
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        _issue(errors, "magnitude_value_not_number", f"{base}.magnitude_value",
                               "magnitude_value must be a JSON number, not a string or boolean")
                    else:
                        finite = math.isfinite(float(value))
                        if not finite:
                            _issue(errors, "magnitude_value_not_finite", f"{base}.magnitude_value",
                                   "magnitude_value must be finite")
                        elif float(value) < 0.0 or float(value) > 1.0:
                            _issue(errors, "magnitude_value_out_of_range", f"{base}.magnitude_value",
                                   "magnitude_value must be in [0, 1]")
                        elif float(value) == 0.0:
                            _issue(warnings, "zero_magnitude_value", f"{base}.magnitude_value",
                                   "zero budget ratio requests no change")

                if "semantic_reason" in mod_keys and not _nonempty_string(mod.get("semantic_reason")):
                    _issue(errors, "semantic_reason_not_nonempty_string", f"{base}.semantic_reason",
                           "semantic_reason must be a non-empty string")

                if "confidence" in mod_keys:
                    value = mod.get("confidence")
                    if not isinstance(value, str) or value not in CONFIDENCES:
                        _issue(errors, "invalid_confidence", f"{base}.confidence",
                               "confidence must be high, medium or low")

                if "reason" in mod_keys and not _nonempty_string(mod.get("reason")):
                    _issue(errors, "reason_not_nonempty_string", f"{base}.reason",
                           "reason must be a non-empty string when present")

                if "source_of_feedback" in mod_keys:
                    value = mod.get("source_of_feedback")
                    if not isinstance(value, str) or value not in SOURCE_VALUES:
                        _issue(errors, "invalid_source_of_feedback", f"{base}.source_of_feedback",
                               "source_of_feedback must be semantic, constraint_feedback, "
                               "detector_feedback or gradient_hint")

    return {
        "schema_valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "n_modifications": n_modifications,
    }


def _detector_compare(stage3_detector, stage2_detector, tolerance):
    """Compare two detector-feedback blocks.  Returns a JSON-serializable report."""
    diffs = []
    failures = []
    evaluated_match = bool(stage3_detector.get("evaluated")) == bool(stage2_detector.get("evaluated"))
    if not evaluated_match:
        failures.append("detector.evaluated mismatch")

    original_prediction_match = (
        stage3_detector.get("original", {}).get("prediction_id")
        == stage2_detector.get("original", {}).get("prediction_id")
        and stage3_detector.get("original", {}).get("prediction")
        == stage2_detector.get("original", {}).get("prediction")
    )
    if not original_prediction_match:
        failures.append("detector.original prediction mismatch")

    for block in ("original", "variant"):
        a = stage3_detector.get(block)
        b = stage2_detector.get(block)
        if a is None or b is None:
            if a is not b:
                failures.append(f"detector.{block} presence mismatch")
            continue
        for key in ("prediction_id", "prediction"):
            if a.get(key) != b.get(key):
                failures.append(f"detector.{block}.{key} mismatch: {a.get(key)!r} vs {b.get(key)!r}")
        for key in ("confidence", "p_benign", "p_true_attack"):
            if key in a and key in b:
                try:
                    diffs.append(abs(float(a[key]) - float(b[key])))
                except (TypeError, ValueError):
                    failures.append(f"detector.{block}.{key} not numeric")
        pa = a.get("probabilities") or {}
        pb = b.get("probabilities") or {}
        for cls in sorted(set(pa) | set(pb)):
            try:
                diffs.append(abs(float(pa[cls]) - float(pb[cls])))
            except (KeyError, TypeError, ValueError):
                failures.append(f"detector.{block}.probabilities missing/non-numeric class {cls}")

    ca = stage3_detector.get("changes")
    cb = stage2_detector.get("changes")
    if evaluated_match and bool(stage3_detector.get("evaluated")):
        if not isinstance(ca, dict) or not isinstance(cb, dict):
            failures.append("detector.changes missing")
        else:
            for key in sorted(set(ca) | set(cb)):
                try:
                    diffs.append(abs(float(ca[key]) - float(cb[key])))
                except (KeyError, TypeError, ValueError):
                    failures.append(f"detector.changes missing/non-numeric field {key}")

    for key in ("prediction_changed", "flipped_to_benign"):
        if stage3_detector.get(key) != stage2_detector.get(key):
            failures.append(f"detector.{key} mismatch")

    variant_prediction_match = None
    if stage3_detector.get("evaluated") and stage2_detector.get("evaluated"):
        variant_prediction_match = (
            stage3_detector.get("variant", {}).get("prediction_id")
            == stage2_detector.get("variant", {}).get("prediction_id")
            and stage3_detector.get("variant", {}).get("prediction")
            == stage2_detector.get("variant", {}).get("prediction")
        )
        if not variant_prediction_match:
            failures.append("detector.variant prediction mismatch")

    max_abs_diff = float(max(diffs)) if diffs else 0.0
    if max_abs_diff > tolerance:
        failures.append(f"detector probability/confidence max_abs_diff {max_abs_diff} > {tolerance}")

    return {
        "evaluated_match": evaluated_match,
        "original_prediction_match": original_prediction_match,
        "variant_prediction_match": variant_prediction_match,
        "probability_max_abs_diff": max_abs_diff,
        "probability_exact": bool(max_abs_diff == 0.0),
        "probability_within_tolerance": bool(max_abs_diff <= tolerance),
        "failures": failures,
    }


def compare_execution_to_stage2(execution, final_record, condition, tolerance=1e-9):
    """Check that a fresh Stage-3 execution reproduces the frozen Stage-2 record.

    Vectors must match within ``tolerance`` (the observed implementation is
    bit-exact); predicted classes, accepted status and detector flags must match
    exactly.  ``ok`` is False on any mismatch.
    """
    failures = []
    vector_checks = {}
    for stage3_key, stage2_key in (
        ("x_raw", "final_x_raw"),
        ("x_repair", "final_x_repair"),
        ("x_final", "final_x_final"),
    ):
        if stage2_key not in final_record:
            failures.append(f"missing Stage-2 field {stage2_key}")
            continue
        a = np.asarray(execution[stage3_key], dtype=np.float64)
        b = np.asarray(final_record[stage2_key], dtype=np.float64)
        if a.shape != b.shape:
            failures.append(f"{stage2_key} shape mismatch: {a.shape} vs {b.shape}")
            continue
        max_abs_diff = float(np.max(np.abs(a - b))) if a.size else 0.0
        exact = bool(np.array_equal(a, b))
        within = bool(max_abs_diff <= tolerance)
        if not within:
            failures.append(f"{stage2_key} max_abs_diff {max_abs_diff} > {tolerance}")
        vector_checks[stage3_key] = {
            "stage2_key": stage2_key,
            "shape": list(a.shape),
            "max_abs_diff": max_abs_diff,
            "exact": exact,
            "within_tolerance": within,
        }

    if condition == "B0":
        stage2_accepted = final_record.get("accepted")
        stage2_detector = final_record.get("detector_feedback")
        stage2_status = final_record.get("execution_status")
    else:
        stage2_accepted = final_record.get("final_accepted")
        stage2_detector = final_record.get("final_detector_feedback")
        stage2_status = final_record.get("final_execution_status")

    accepted_match = bool(execution.get("accepted")) == bool(stage2_accepted)
    if not accepted_match:
        failures.append(f"accepted mismatch: stage3={execution.get('accepted')} stage2={stage2_accepted}")

    stage3_status_code = (execution.get("execution_status") or {}).get("status_code")
    stage2_status_code = (stage2_status or {}).get("status_code")
    status_code_match = stage3_status_code == stage2_status_code
    if not status_code_match:
        failures.append(f"status_code mismatch: stage3={stage3_status_code!r} stage2={stage2_status_code!r}")

    detector_report = None
    if isinstance(stage2_detector, dict) and isinstance(execution.get("detector_feedback"), dict):
        detector_report = _detector_compare(execution["detector_feedback"], stage2_detector, tolerance)
        failures.extend(detector_report["failures"])
    else:
        failures.append("detector feedback missing in Stage-2 record or Stage-3 execution")

    return {
        "ok": len(failures) == 0,
        "tolerance": tolerance,
        "vector_checks": vector_checks,
        "accepted": {"stage3": bool(execution.get("accepted")), "stage2": stage2_accepted, "match": accepted_match},
        "status_code": {"stage3": stage3_status_code, "stage2": stage2_status_code, "match": status_code_match},
        "detector": detector_report,
        "failures": failures,
    }
