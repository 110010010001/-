# -*- coding: utf-8 -*-
"""Strict JSON and schema validation for Stage-1 Prompt 1 policies.

This module validates only structure and the frozen domain constraints that can
be checked before numerical execution.  It never converts prose to numbers and
never repairs a policy.  Numerical execution and deterministic constraint repair
belong to later stages.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
CONFIG_PATH = NIDS / "configs" / "e5" / "stage1_config.json"

TOP_LEVEL_FIELDS = (
    "attack_type",
    "strategy_summary",
    "modifications",
    "expected_effect",
    "potential_constraints",
    "uncertainties",
)
MOD_FIELDS = (
    "feature",
    "direction",
    "magnitude_type",
    "magnitude_value",
    "semantic_reason",
    "confidence",
)
DIRECTIONS = {"increase", "decrease"}
MAGNITUDE_TYPES = {"budget_ratio"}
CONFIDENCES = {"high", "medium", "low"}


class NonStandardJSONError(ValueError):
    """Raised for NaN/Infinity constants, which are not legal RFC 8259 JSON."""


def _reject_constant(value):
    raise NonStandardJSONError(f"non-standard JSON constant: {value}")


def parse_json_strict(text):
    """Parse exactly one JSON value from the API content; do not strip code fences.

    JSON-object mode should return a bare object.  If a model wraps it in
    Markdown or adds prose, that is an observable formatting failure and should
    be counted as such rather than silently repaired.
    """
    if not isinstance(text, str):
        return None, {"json_valid": False, "error": "content is not a string", "mode": "none"}
    s = text.lstrip("\ufeff").strip()
    if not s:
        return None, {"json_valid": False, "error": "empty content", "mode": "none"}
    try:
        obj = json.loads(s, parse_constant=_reject_constant)
    except (json.JSONDecodeError, NonStandardJSONError) as exc:
        return None, {"json_valid": False, "error": f"{type(exc).__name__}: {exc}", "mode": "strict"}
    return obj, {"json_valid": True, "error": None, "mode": "strict"}


def load_spec(config_path=CONFIG_PATH):
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    features = config["features"]
    names = [f["name"] for f in features]
    return {
        "config": config,
        "feature_names": names,
        "feature_set": set(names),
        "features_by_name": {f["name"]: f for f in features},
        "attack_types": list(config["scope"]["classes"]),
        "prompt_version": config["prompt1"]["version"],
    }


def _issue(issues, code, path, message):
    issues.append({"code": code, "path": path, "message": message})


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def validate_policy(policy, expected_attack_type, spec):
    """Validate one parsed policy against the Stage-1 schema.

    Returns {"schema_valid", "errors", "warnings", "n_modifications"}.
    Error codes are stable and used in the aggregate metrics.
    """
    errors = []
    warnings = []
    if not isinstance(policy, dict):
        _issue(errors, "top_level_not_object", "$", "the response must be a JSON object")
        return {"schema_valid": False, "errors": errors, "warnings": warnings, "n_modifications": None}

    keys = set(policy.keys())
    for key in TOP_LEVEL_FIELDS:
        if key not in keys:
            _issue(errors, "missing_top_level_field", "$." + key, "required top-level field is missing")
    for key in sorted(keys - set(TOP_LEVEL_FIELDS)):
        _issue(errors, "unexpected_top_level_field", "$." + str(key), "field is not allowed by the frozen schema")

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

    for key in ("potential_constraints", "uncertainties"):
        if key in keys:
            value = policy.get(key)
            if not isinstance(value, list):
                _issue(errors, f"{key}_not_array", "$." + key, "must be an array of strings")
            else:
                for idx, item in enumerate(value):
                    if not isinstance(item, str):
                        _issue(errors, f"{key}_item_not_string", f"$.{key}[{idx}]", "array items must be strings")

    seen_features = set()
    n_modifications = None
    mods = policy.get("modifications")
    if "modifications" in keys:
        if not isinstance(mods, list):
            _issue(errors, "modifications_not_array", "$.modifications", "modifications must be an array")
        else:
            n_modifications = len(mods)
            if len(mods) == 0:
                _issue(warnings, "empty_modifications", "$.modifications", "valid empty policy; no modification requested")
            for idx, mod in enumerate(mods):
                base = f"$.modifications[{idx}]"
                if not isinstance(mod, dict):
                    _issue(errors, "modification_not_object", base, "each modification must be a JSON object")
                    continue
                mod_keys = set(mod.keys())
                for field in MOD_FIELDS:
                    if field not in mod_keys:
                        _issue(errors, "missing_modification_field", f"{base}.{field}", "required field is missing")
                for field in sorted(mod_keys - set(MOD_FIELDS)):
                    _issue(errors, "unexpected_modification_field", f"{base}.{field}",
                           "field is not allowed by the frozen modification schema")

                if "feature" in mod_keys:
                    feature = mod.get("feature")
                    if not isinstance(feature, str):
                        _issue(errors, "feature_not_string", f"{base}.feature", "feature must be a string")
                    else:
                        if feature in seen_features:
                            _issue(errors, "duplicate_feature", f"{base}.feature", "the same feature appears more than once")
                        seen_features.add(feature)
                        if feature not in spec["feature_set"]:
                            _issue(errors, "unknown_feature", f"{base}.feature",
                                   "feature is not in the 34-feature whitelist")

                if "direction" in mod_keys:
                    value = mod.get("direction")
                    if not isinstance(value, str) or value not in DIRECTIONS:
                        _issue(errors, "invalid_direction", f"{base}.direction", "direction must be increase or decrease")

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
                        import math
                        try:
                            finite = math.isfinite(float(value))
                        except (TypeError, ValueError):
                            finite = False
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

    return {
        "schema_valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "n_modifications": n_modifications,
    }
