# -*- coding: utf-8 -*-
"""Unit tests for the merged Prompt-2 schema and decision consistency."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage1_schema import load_spec, parse_json_strict  # noqa: E402
from stage2_schema import allowed_sources_for, validate_prompt2_policy  # noqa: E402


def previous_mods():
    return [
        {
            "feature": "Flow IAT Mean", "direction": "decrease", "magnitude_type": "budget_ratio",
            "magnitude_value": 0.1, "semantic_reason": "shorten scanning intervals", "confidence": "medium",
        },
        {
            "feature": "SYN Flag Count", "direction": "increase", "magnitude_type": "budget_ratio",
            "magnitude_value": 0.25, "semantic_reason": "strengthen scan attempt", "confidence": "low",
        },
    ]


def change(feature="Flow IAT Mean", direction="decrease", ratio=0.15, confidence="medium",
           source="constraint_feedback"):
    return {
        "feature": feature,
        "direction": direction,
        "magnitude_type": "budget_ratio",
        "magnitude_value": ratio,
        "semantic_reason": "behavioural-semantic basis for the direction",
        "confidence": confidence,
        "reason": "adjust this round based on the supplied feedback",
        "source_of_feedback": source,
    }


def valid_revise():
    return {
        "attack_type": "PORTSCAN",
        "strategy_summary": "Revise the IAT modification and drop the SYN increase.",
        "feedback_analysis": "Constraint analysis: ... Detector analysis: not provided. Previous strategy weaknesses: ...",
        "strategy_decision": "revise",
        "strategy_changes": [change()],
        "expected_effect": "A changed timing profile, pending validation.",
        "remaining_uncertainties": ["Detector sensitivity is unknown."],
    }


class TestPrompt2Schema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.prev = previous_mods()

    def validate(self, policy, prev=None, accepted=True, condition="B1", detector=False):
        if prev is None:
            prev = self.prev
        return validate_prompt2_policy(policy, "PORTSCAN", self.spec, prev, accepted,
                                       allowed_sources_for(condition, detector))

    def codes(self, result, key="errors"):
        return {e["code"] for e in result[key]}

    def test_valid_revise(self):
        r = self.validate(valid_revise())
        self.assertTrue(r["stage2_valid"], r)
        self.assertEqual(r["decision"], "revise")
        self.assertEqual(r["n_changes"], 1)
        self.assertEqual(r["modifications_for_execution"][0]["feature"], "Flow IAT Mean")
        self.assertIn("SYN Flag Count", r["diff_vs_previous"]["removed"])

    def test_valid_keep_after_accepted(self):
        p = valid_revise()
        p["strategy_decision"] = "keep"
        p["strategy_changes"] = []
        r = self.validate(p)
        self.assertTrue(r["stage2_valid"], r)

    def test_keep_after_rejected_is_invalid(self):
        p = valid_revise()
        p["strategy_decision"] = "keep"
        p["strategy_changes"] = []
        r = self.validate(p, accepted=False)
        self.assertIn("keep_after_rejected_execution", self.codes(r, "consistency_errors"))

    def test_keep_with_changes_is_invalid(self):
        p = valid_revise()
        p["strategy_decision"] = "keep"
        r = self.validate(p)
        self.assertIn("keep_requires_empty_strategy_changes", self.codes(r, "consistency_errors"))

    def test_abandon_empty_is_valid(self):
        p = valid_revise()
        p["strategy_decision"] = "abandon"
        p["strategy_changes"] = []
        r = self.validate(p)
        self.assertTrue(r["stage2_valid"], r)

    def test_abandon_with_changes_is_invalid(self):
        p = valid_revise()
        p["strategy_decision"] = "abandon"
        r = self.validate(p)
        self.assertIn("abandon_requires_empty_strategy_changes", self.codes(r, "consistency_errors"))

    def test_revise_identical_set_is_invalid(self):
        p = valid_revise()
        p["strategy_changes"] = [change(feature="Flow IAT Mean", ratio=0.1),
                                 change(feature="SYN Flag Count", direction="increase", ratio=0.25)]
        r = self.validate(p)
        self.assertIn("revise_identical_to_previous", self.codes(r, "consistency_errors"))

    def test_revise_reordered_identical_set_is_invalid(self):
        p = valid_revise()
        p["strategy_changes"] = [change(feature="SYN Flag Count", direction="increase", ratio=0.25),
                                 change(feature="Flow IAT Mean", ratio=0.1)]
        r = self.validate(p)
        self.assertIn("revise_identical_to_previous", self.codes(r, "consistency_errors"))

    def test_revise_empty_deleting_all_is_valid_with_warning(self):
        p = valid_revise()
        p["strategy_changes"] = []
        r = self.validate(p)
        self.assertTrue(r["stage2_valid"], r)
        self.assertIn("revise_deletes_all_previous_modifications", self.codes(r, "warnings"))

    def test_revise_empty_when_previous_empty_is_invalid(self):
        p = valid_revise()
        p["strategy_changes"] = []
        r = self.validate(p, prev=[])
        self.assertIn("revise_empty_with_nothing_to_delete", self.codes(r, "consistency_errors"))

    def test_revise_all_zero_entries_is_invalid(self):
        p = valid_revise()
        p["strategy_changes"] = [change(ratio=0.0)]
        r = self.validate(p)
        self.assertIn("revise_has_no_effective_change", self.codes(r, "consistency_errors"))

    def test_old_magnitude_field_is_rejected(self):
        p = valid_revise()
        p["strategy_changes"][0]["magnitude"] = "small"
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("unexpected_modification_field", self.codes(r, "schema_errors"))

    def test_feedback_analysis_must_be_string(self):
        p = valid_revise()
        p["feedback_analysis"] = {"constraint_analysis": "x"}
        r = self.validate(p)
        self.assertFalse(r["schema_valid"])
        self.assertIn("feedback_analysis_not_nonempty_string", self.codes(r, "schema_errors"))

    def test_source_rules_b1(self):
        p = valid_revise()
        p["strategy_changes"][0]["source_of_feedback"] = "detector_feedback"
        r = self.validate(p, condition="B1", detector=False)
        self.assertTrue(r["schema_valid"])
        self.assertFalse(r["consistency_valid"])
        self.assertIn("source_of_feedback_not_allowed", self.codes(r, "consistency_errors"))

    def test_source_rules_b2_with_and_without_detector(self):
        p = valid_revise()
        p["strategy_changes"][0]["source_of_feedback"] = "detector_feedback"
        allowed = self.validate(p, condition="B2", detector=True)
        self.assertTrue(allowed["stage2_valid"], allowed)
        unavailable = self.validate(p, condition="B2", detector=False)
        self.assertFalse(unavailable["stage2_valid"])
        self.assertIn("source_of_feedback_not_allowed", self.codes(unavailable, "consistency_errors"))

    def test_gradient_hint_is_never_allowed(self):
        p = valid_revise()
        p["strategy_changes"][0]["source_of_feedback"] = "gradient_hint"
        r = self.validate(p, condition="B2", detector=True)
        self.assertFalse(r["stage2_valid"])
        self.assertIn("source_of_feedback_not_allowed", self.codes(r, "consistency_errors"))

    def test_magnitude_value_types_and_range(self):
        for bad, expected in [("0.2", "magnitude_value_not_number"), (True, "magnitude_value_not_number"),
                              (-0.1, "magnitude_value_out_of_range"), (1.01, "magnitude_value_out_of_range")]:
            p = valid_revise()
            p["strategy_changes"][0]["magnitude_value"] = bad
            r = self.validate(p)
            self.assertFalse(r["schema_valid"])
            self.assertIn(expected, self.codes(r, "schema_errors"))

    def test_unknown_and_duplicate_feature(self):
        p = valid_revise()
        p["strategy_changes"][0]["feature"] = "Source Port"
        r = self.validate(p)
        self.assertIn("unknown_feature", self.codes(r, "schema_errors"))
        p = valid_revise()
        p["strategy_changes"].append(copy.deepcopy(p["strategy_changes"][0]))
        r = self.validate(p)
        self.assertIn("duplicate_feature", self.codes(r, "schema_errors"))

    def test_attack_type_mismatch(self):
        p = valid_revise()
        p["attack_type"] = "BRUTE_FORCE"
        r = self.validate(p)
        self.assertIn("attack_type_mismatch", self.codes(r, "schema_errors"))

    def test_missing_fields(self):
        p = valid_revise()
        del p["strategy_decision"]
        del p["strategy_changes"][0]["reason"]
        r = self.validate(p)
        self.assertIn("missing_top_level_field", self.codes(r, "schema_errors"))
        self.assertIn("missing_modification_field", self.codes(r, "schema_errors"))

    def test_decision_enum(self):
        p = valid_revise()
        p["strategy_decision"] = "stop"
        r = self.validate(p)
        self.assertIn("invalid_strategy_decision", self.codes(r, "schema_errors"))

    def test_strict_json_parser_rejects_fences(self):
        p = valid_revise()
        _, meta = parse_json_strict("```json\n" + json.dumps(p) + "\n```")
        self.assertFalse(meta["json_valid"])

    def test_diff_added_modified_removed_carried(self):
        p = valid_revise()
        p["strategy_changes"] = [
            change(feature="Flow IAT Mean", ratio=0.1),  # carried (same direction/ratio)
            change(feature="Fwd IAT Mean", ratio=0.1),   # added
            change(feature="SYN Flag Count", direction="increase", ratio=0.25),  # carried
        ]
        r = self.validate(p)
        self.assertTrue(r["stage2_valid"], r)
        self.assertEqual(r["diff_vs_previous"]["added"], ["Fwd IAT Mean"])
        self.assertEqual(r["diff_vs_previous"]["carried"], ["Flow IAT Mean", "SYN Flag Count"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
