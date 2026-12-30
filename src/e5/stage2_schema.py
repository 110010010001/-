# -*- coding: utf-8 -*-
"""Strict Prompt-2 schema and strategy-decision consistency validation.

The field contract follows the user's clarification: fields specified by the
"special correction" are authoritative; fields not mentioned there come from
the original Prompt 2 template.  Prompt 2 is never repaired in code.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from stage1_schema import load_spec  # re-exported convenience

TOP_LEVEL_FIELDS = (
    "attack_type",
    "strategy_summary",
    "feedback_analysis",
    "strategy_decision",
    "strategy_changes",
    "expected_effect",
    "remaining_uncertainties",
)
MOD_FIELDS = (
    "feature",
    "direction",
    "magnitude_type",
    "magnitude_value",
    "semantic_reason",
    "confidence",
    "reason",
    "source_of_feedback",
)
DECISIONS = {"keep", "revise", "abandon"}
DIRECTIONS = {"increase", "decrease"}
MAGNITUDE_TYPES = {"budget_ratio"}
CONFIDENCES = {"high", "medium", "low"}
SOURCE_VALUES = {"semantic", "constraint_feedback", "detector_feedback", "gradient_hint"}
# B0 has no Prompt 2. B3 is not part of Stage 2.
B1_ALLOWED_SOURCES = {"semantic", "constraint_feedback"}
B2_ALLOWED_SOURCES_WITH_DETECTOR = {"semantic", "constraint_feedback", "detector_feedback"}
B2_ALLOWED_SOURCES_WITHOUT_DETECTOR = {"semantic", "constraint_feedback"}


def _issue(issues, code, path, message):
    issues.append({"code": code, "path": path, "message": message})


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def _effective_set(mods):
    """Executable entries with a positive requested ratio, as a comparable set.

    Zero-ratio entries are no-ops for execution.  A positive integer-ratio entry
    may still round to zero for a particular sample, which only execution can
    determine.
    """
    out = []
    for m in mods:
        if not isinstance(m, dict):
            continue
        try:
            ratio = float(m.get("magnitude_value"))
        except (TypeError, ValueError):
            continue
        if ratio > 0.0:
            out.append((m.get("feature"), m.get("direction"), ratio))
    return sorted(out, key=lambda x: (str(x[0]), str(x[1]), x[2]))


def _feature_set(mods):
    return sorted({m.get("feature") for m in mods if isinstance(m, dict) and isinstance(m.get("feature"), str)})


def _changed_features(prev_mods, new_mods):
    def mapping(mods):
        out = {}
        for m in mods:
            if not isinstance(m, dict):
                continue
            try:
                ratio = float(m.get("magnitude_value"))
            except (TypeError, ValueError):
                continue
            if ratio > 0.0 and isinstance(m.get("feature"), str):
                out[m["feature"]] = (m.get("direction"), ratio)
        return out

    prev = mapping(prev_mods)
    new = mapping(new_mods)
    added = sorted(set(new) - set(prev))
    removed = sorted(set(prev) - set(new))
    modified = sorted(k for k in set(prev) & set(new) if prev[k] != new[k])
    carried = sorted(k for k in set(prev) & set(new) if prev[k] == new[k])
    return {"added": added, "removed": removed, "modified": modified, "carried": carried}


def validate_prompt2_policy(policy, expected_attack_type, spec, previous_mods, previous_accepted,
                            allowed_sources):
    """Validate one Prompt-2 response.

    ``previous_mods`` is the previous strategy's executable modification list
    (Stage-1 ``modifications`` or a normalised Prompt-2 strategy's
    ``modifications``). ``previous_accepted`` is the acceptance of that
    execution. ``allowed_sources`` is the condition-specific source enum.

    Returns a dict with structural ``schema_valid``, decision ``consistency_valid``,
    combined ``stage2_valid``, errors/warnings, and a set diff for analysis.
    It never modifies the policy or repairs a number.
    """
    schema_errors, schema_warnings, consistency_errors = [], [], []
    previous_mods = previous_mods if isinstance(previous_mods, list) else []

    if not isinstance(policy, dict):
        _issue(schema_errors, "top_level_not_object", "$", "the response must be a JSON object")
        return {
            "schema_valid": False, "consistency_valid": False, "stage2_valid": False,
            "errors": schema_errors, "schema_errors": schema_errors,
            "consistency_errors": consistency_errors, "warnings": schema_warnings,
            "decision": None, "n_changes": None, "source_of_feedback_counts": {},
            "diff_vs_previous": None,
        }

    keys = set(policy.keys())
    for key in TOP_LEVEL_FIELDS:
        if key not in keys:
            _issue(schema_errors, "missing_top_level_field", "$." + key, "required top-level field is missing")
    for key in sorted(keys - set(TOP_LEVEL_FIELDS)):
        _issue(schema_errors, "unexpected_top_level_field", "$." + str(key),
               "field is not allowed by the frozen Prompt-2 output schema")

    if expected_attack_type not in spec["attack_types"]:
        raise ValueError(f"unknown expected attack type: {expected_attack_type}")

    if "attack_type" in keys:
        value = policy.get("attack_type")
        if not isinstance(value, str):
            _issue(schema_errors, "attack_type_not_string", "$.attack_type", "attack_type must be a string")
        else:
            if value not in spec["attack_types"]:
                _issue(schema_errors, "unknown_attack_type", "$.attack_type", "attack_type is not supported")
            if value != expected_attack_type:
                _issue(schema_errors, "attack_type_mismatch", "$.attack_type",
                       f"attack_type must equal the input attack type {expected_attack_type!r}")

    for key in ("strategy_summary", "feedback_analysis", "expected_effect"):
        if key in keys and not _nonempty_string(policy.get(key)):
            _issue(schema_errors, f"{key}_not_nonempty_string", "$." + key, "must be a non-empty string")

    decision = None
    if "strategy_decision" in keys:
        value = policy.get("strategy_decision")
        if not isinstance(value, str) or value not in DECISIONS:
            _issue(schema_errors, "invalid_strategy_decision", "$.strategy_decision",
                   "strategy_decision must be keep, revise or abandon")
        else:
            decision = value

    if "remaining_uncertainties" in keys:
        value = policy.get("remaining_uncertainties")
        if not isinstance(value, list):
            _issue(schema_errors, "remaining_uncertainties_not_array", "$.remaining_uncertainties",
                   "must be an array of strings")
        else:
            for idx, item in enumerate(value):
                if not isinstance(item, str):
                    _issue(schema_errors, "remaining_uncertainties_item_not_string",
                           f"$.remaining_uncertainties[{idx}]", "array items must be strings")

    seen_features = set()
    mods = policy.get("strategy_changes")
    n_changes = None
    source_counts = {}
    valid_mods_for_consistency = []
    if "strategy_changes" in keys:
        if not isinstance(mods, list):
            _issue(schema_errors, "strategy_changes_not_array", "$.strategy_changes",
                   "strategy_changes must be an array")
        else:
            n_changes = len(mods)
            for idx, mod in enumerate(mods):
                base = f"$.strategy_changes[{idx}]"
                if not isinstance(mod, dict):
                    _issue(schema_errors, "modification_not_object", base,
                           "each strategy change must be a JSON object")
                    continue
                mod_keys = set(mod.keys())
                for field in MOD_FIELDS:
                    if field not in mod_keys:
                        _issue(schema_errors, "missing_modification_field", f"{base}.{field}",
                               "required field is missing")
                for field in sorted(mod_keys - set(MOD_FIELDS)):
                    _issue(schema_errors, "unexpected_modification_field", f"{base}.{field}",
                           "field is not allowed by the frozen modification schema")

                if "feature" in mod_keys:
                    feature = mod.get("feature")
                    if not isinstance(feature, str):
                        _issue(schema_errors, "feature_not_string", f"{base}.feature", "feature must be a string")
                    else:
                        if feature in seen_features:
                            _issue(schema_errors, "duplicate_feature", f"{base}.feature",
                                   "the same feature appears more than once")
                        seen_features.add(feature)
                        if feature not in spec["feature_set"]:
                            _issue(schema_errors, "unknown_feature", f"{base}.feature",
                                   "feature is not in the 34-feature whitelist")

                if "direction" in mod_keys:
                    value = mod.get("direction")
                    if not isinstance(value, str) or value not in DIRECTIONS:
                        _issue(schema_errors, "invalid_direction", f"{base}.direction",
                               "direction must be increase or decrease")

                if "magnitude_type" in mod_keys:
                    value = mod.get("magnitude_type")
                    if not isinstance(value, str) or value not in MAGNITUDE_TYPES:
                        _issue(schema_errors, "invalid_magnitude_type", f"{base}.magnitude_type",
                               "magnitude_type must be budget_ratio")

                ratio_valid = False
                if "magnitude_value" in mod_keys:
                    value = mod.get("magnitude_value")
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        _issue(schema_errors, "magnitude_value_not_number", f"{base}.magnitude_value",
                               "magnitude_value must be a JSON number, not a string or boolean")
                    else:
                        finite = math.isfinite(float(value))
                        if not finite:
                            _issue(schema_errors, "magnitude_value_not_finite", f"{base}.magnitude_value",
                                   "magnitude_value must be finite")
                        elif float(value) < 0.0 or float(value) > 1.0:
                            _issue(schema_errors, "magnitude_value_out_of_range", f"{base}.magnitude_value",
                                   "magnitude_value must be in [0, 1]")
                        else:
                            ratio_valid = True
                            if float(value) == 0.0:
                                _issue(schema_warnings, "zero_magnitude_value", f"{base}.magnitude_value",
                                       "zero budget ratio requests no change")

                if "semantic_reason" in mod_keys and not _nonempty_string(mod.get("semantic_reason")):
                    _issue(schema_errors, "semantic_reason_not_nonempty_string", f"{base}.semantic_reason",
                           "semantic_reason must be a non-empty string")
                if "reason" in mod_keys and not _nonempty_string(mod.get("reason")):
                    _issue(schema_errors, "reason_not_nonempty_string", f"{base}.reason",
                           "reason must be a non-empty string")

                if "confidence" in mod_keys:
                    value = mod.get("confidence")
                    if not isinstance(value, str) or value not in CONFIDENCES:
                        _issue(schema_errors, "invalid_confidence", f"{base}.confidence",
                               "confidence must be high, medium or low")

                if "source_of_feedback" in mod_keys:
                    value = mod.get("source_of_feedback")
                    if not isinstance(value, str) or value not in SOURCE_VALUES:
                        _issue(schema_errors, "invalid_source_of_feedback", f"{base}.source_of_feedback",
                               "source_of_feedback must be semantic, constraint_feedback, detector_feedback or gradient_hint")
                    elif value not in allowed_sources:
                        _issue(consistency_errors, "source_of_feedback_not_allowed", f"{base}.source_of_feedback",
                               f"source_of_feedback={value!r} is not available under this feedback condition")
                    else:
                        source_counts[value] = source_counts.get(value, 0) + 1

                if isinstance(mod.get("feature"), str) and ratio_valid:
                    valid_mods_for_consistency.append(mod)

    # Decision semantics (only when schema-level values are usable).
    if decision is not None and isinstance(mods, list):
        if decision in ("keep", "abandon"):
            if len(mods) != 0:
                _issue(consistency_errors, f"{decision}_requires_empty_strategy_changes", "$.strategy_changes",
                       f"{decision} must use an empty strategy_changes list")
        elif decision == "revise":
            effective_new = _effective_set(mods)
            effective_prev = _effective_set(previous_mods)
            if len(mods) == 0:
                if len(effective_prev) == 0:
                    _issue(consistency_errors, "revise_empty_with_nothing_to_delete", "$.strategy_changes",
                           "an empty revise list is only allowed to delete an existing non-empty strategy")
                else:
                    _issue(schema_warnings, "revise_deletes_all_previous_modifications", "$.strategy_changes",
                           "empty revise list deletes all previous executable modifications")
            elif len(effective_new) == 0:
                _issue(consistency_errors, "revise_has_no_effective_change", "$.strategy_changes",
                       "a non-empty revise list must contain at least one positive magnitude_value")
            elif effective_new == effective_prev:
                _issue(consistency_errors, "revise_identical_to_previous", "$.strategy_changes",
                       "revise does not change any executable entry; use keep instead")
        # keep is a terminal "no change" decision and requires an accepted previous vector.
        if decision == "keep" and previous_accepted is not None and previous_accepted is False:
            _issue(consistency_errors, "keep_after_rejected_execution", "$.strategy_decision",
                   "keep is inconsistent with a rejected previous execution")

    # A keep/abandon decision is not an executable revision; an empty
    # strategy_changes list with keep means "retain everything", not "remove all".
    diff = (_changed_features(previous_mods, mods if isinstance(mods, list) else [])
            if decision == "revise" else None)
    schema_valid = len(schema_errors) == 0
    consistency_valid = len(consistency_errors) == 0
    return {
        "schema_valid": schema_valid,
        "consistency_valid": consistency_valid,
        "stage2_valid": bool(schema_valid and consistency_valid),
        "schema_errors": schema_errors,
        "consistency_errors": consistency_errors,
        "errors": schema_errors + consistency_errors,
        "warnings": schema_warnings,
        "decision": decision,
        "n_changes": n_changes,
        "source_of_feedback_counts": source_counts,
        "diff_vs_previous": diff,
        "modifications_for_execution": [
            {k: m[k] for k in ("feature", "direction", "magnitude_type", "magnitude_value")}
            for m in valid_mods_for_consistency
        ] if schema_valid else [],
    }


def allowed_sources_for(condition: str, detector_available: bool):
    """Return the allowed source enum for a Prompt-2 condition."""
    if condition == "B1":
        return set(B1_ALLOWED_SOURCES)
    if condition == "B2":
        return set(B2_ALLOWED_SOURCES_WITH_DETECTOR if detector_available else B2_ALLOWED_SOURCES_WITHOUT_DETECTOR)
    raise ValueError(f"Prompt 2 is not run for condition {condition}")
