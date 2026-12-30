# -*- coding: utf-8 -*-
"""Unit tests for the frozen Stage-1 schema and JSON parser."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage1_schema import load_spec, parse_json_strict, validate_policy  # noqa: E402


def valid_policy():
    return {
        "attack_type": "PORTSCAN",
        "strategy_summary": "降低流级 IAT 均值并减少 SYN/RST 标志计数，使时序更像一次短连接交互。",
        "modifications": [
            {
                "feature": "Flow IAT Mean",
                "direction": "decrease",
                "magnitude_type": "budget_ratio",
                "magnitude_value": 0.25,
                "semantic_reason": "减少扫描过程中连续到达的时间间隔。",
                "confidence": "medium",
            },
            {
                "feature": "SYN Flag Count",
                "direction": "decrease",
                "magnitude_type": "budget_ratio",
                "magnitude_value": 0.5,
                "semantic_reason": "降低单个流中 SYN 标志的计数。",
                "confidence": "low",
            },
        ],
        "expected_effect": "降低流级 IAT 均值与 SYN 计数。",
        "potential_constraints": ["Flow IAT Min <= Flow IAT Mean <= Flow IAT Max <= Flow Duration"],
        "uncertainties": ["不确定目标检测器是否依赖这些特征。"],
    }


class TestSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()

    def validate(self, policy, attack_type="PORTSCAN"):
        return validate_policy(policy, attack_type, self.spec)

    def codes(self, result, kind="errors"):
        return {e["code"] for e in result[kind]}

    def test_valid_policy(self):
        r = self.validate(valid_policy())
        self.assertTrue(r["schema_valid"], r)
        self.assertEqual(r["n_modifications"], 2)
        self.assertEqual(r["errors"], [])

    def test_empty_modifications_is_valid_with_warning(self):
        p = valid_policy()
        p["modifications"] = []
        r = self.validate(p)
        self.assertTrue(r["schema_valid"], r)
        self.assertEqual(r["n_modifications"], 0)
        self.assertIn("empty_modifications", self.codes(r, "warnings"))

    def test_zero_ratio_is_valid_with_warning(self):
        p = valid_policy()
        p["modifications"][0]["magnitude_value"] = 0
        r = self.validate(p)
        self.assertTrue(r["schema_valid"], r)
        self.assertIn("zero_magnitude_value", self.codes(r, "warnings"))

    def test_unknown_feature(self):
        p = valid_policy()
        p["modifications"][0]["feature"] = "Source Port"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("unknown_feature", self.codes(r))

    def test_duplicate_feature(self):
        p = valid_policy()
        p["modifications"][1]["feature"] = "Flow IAT Mean"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("duplicate_feature", self.codes(r))

    def test_ratio_must_be_numeric_not_string(self):
        p = valid_policy()
        p["modifications"][0]["magnitude_value"] = "0.25"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("magnitude_value_not_number", self.codes(r))

    def test_ratio_out_of_range(self):
        for bad in (-0.01, 1.01, float("inf"), float("nan")):
            p = valid_policy()
            p["modifications"][0]["magnitude_value"] = bad
            r = self.validate(p)
            self.assertFalse(r["schema_valid"])
            self.assertTrue({"magnitude_value_out_of_range", "magnitude_value_not_finite"} & self.codes(r))

    def test_ratio_boolean_rejected(self):
        p = valid_policy()
        p["modifications"][0]["magnitude_value"] = True
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("magnitude_value_not_number", self.codes(r))

    def test_bad_magnitude_type(self):
        p = valid_policy()
        p["modifications"][0]["magnitude_type"] = "absolute_delta"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("invalid_magnitude_type", self.codes(r))

    def test_bad_direction_and_confidence(self):
        p = valid_policy()
        p["modifications"][0]["direction"] = "up"
        p["modifications"][1]["confidence"] = "certain"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("invalid_direction", self.codes(r))
        self.assertIn("invalid_confidence", self.codes(r))

    def test_missing_and_extra_top_level_fields(self):
        p = valid_policy()
        del p["uncertainties"]
        p["rationale"] = "legacy free-text field"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("missing_top_level_field", self.codes(r))
        self.assertIn("unexpected_top_level_field", self.codes(r))

    def test_missing_and_extra_modification_fields(self):
        p = valid_policy()
        del p["modifications"][0]["semantic_reason"]
        p["modifications"][0]["magnitude"] = "small"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("missing_modification_field", self.codes(r))
        self.assertIn("unexpected_modification_field", self.codes(r))

    def test_attack_type_mismatch(self):
        r = self.validate(valid_policy(), attack_type="BRUTE_FORCE")
        self.assertFalse(r["schema_valid"])
        self.assertIn("attack_type_mismatch", self.codes(r))

    def test_arrays_must_be_string_arrays(self):
        p = valid_policy()
        p["potential_constraints"] = "not an array"
        p["uncertainties"] = [1]
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("potential_constraints_not_array", self.codes(r))
        self.assertIn("uncertainties_item_not_string", self.codes(r))

    def test_empty_reason_rejected(self):
        p = valid_policy()
        p["modifications"][0]["semantic_reason"] = "   "
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("semantic_reason_not_nonempty_string", self.codes(r))

    def test_strict_json_accepts_bare_object(self):
        obj, meta = parse_json_strict(json.dumps(valid_policy(), ensure_ascii=False))
        self.assertTrue(meta["json_valid"])
        self.assertIsInstance(obj, dict)

    def test_strict_json_rejects_code_fences(self):
        _, meta = parse_json_strict("```json\n{\"a\": 1}\n```")
        self.assertFalse(meta["json_valid"])

    def test_strict_json_rejects_nan(self):
        _, meta = parse_json_strict('{"magnitude_value": NaN}')
        self.assertFalse(meta["json_valid"])

    def test_whitelist_has_34_features(self):
        self.assertEqual(len(self.spec["feature_names"]), 34)


if __name__ == "__main__":
    unittest.main(verbosity=2)
