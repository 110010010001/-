# -*- coding: utf-8 -*-
"""Unit tests for Stage-3 final-strategy validation and reproducibility checks."""
from __future__ import annotations

import copy
import unittest

from stage1_schema import load_spec
from stage3_validate import compare_execution_to_stage2, validate_final_strategy


def base_policy():
    return {
        "attack_type": "PORTSCAN",
        "strategy_summary": "test policy",
        "modifications": [
            {
                "feature": "Fwd IAT Mean",
                "direction": "increase",
                "magnitude_type": "budget_ratio",
                "magnitude_value": 0.1,
                "semantic_reason": "test semantic reason",
                "confidence": "medium",
            }
        ],
        "expected_effect": "test expected effect",
    }


def detector_block(p_benign=0.1, pred_id=4, pred="PORTSCAN"):
    probs = {"BENIGN": p_benign, "BRUTE_FORCE": 0.0, "DOS": 0.0, "DDOS": 0.0, "PORTSCAN": 1 - p_benign}
    return {
        "prediction_id": pred_id,
        "prediction": pred,
        "confidence": 1 - p_benign if pred_id != 0 else p_benign,
        "p_benign": p_benign,
        "p_true_attack": 1 - p_benign,
        "probabilities": probs,
    }


def execution_and_record():
    execution = {
        "x_raw": [1.0, 2.0],
        "x_repair": [1.5, 2.0],
        "x_final": [1.5, 2.0],
        "accepted": True,
        "execution_status": {"status_code": "accepted"},
        "detector_feedback": {
            "evaluated": True,
            "original": detector_block(0.1),
            "variant": detector_block(0.05),
            "changes": {"p_benign_delta": -0.05, "p_true_attack_delta": 0.05, "confidence_delta": 0.0},
            "prediction_changed": False,
            "flipped_to_benign": False,
        },
    }
    final_record = {
        "final_x_raw": [1.0, 2.0],
        "final_x_repair": [1.5, 2.0],
        "final_x_final": [1.5, 2.0],
        "accepted": True,
        "execution_status": {"status_code": "accepted"},
        "detector_feedback": copy.deepcopy(execution["detector_feedback"]),
    }
    return execution, final_record


class TestFinalStrategySchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()

    def validate(self, policy, attack="PORTSCAN"):
        return validate_final_strategy(policy, attack, self.spec)

    def test_valid_stage1_shaped_policy(self):
        res = self.validate(base_policy())
        self.assertTrue(res["schema_valid"], res["errors"])
        self.assertEqual(res["n_modifications"], 1)

    def test_valid_prompt2_normalized_policy_with_optional_fields(self):
        p = base_policy()
        p["modifications"][0]["reason"] = "constraint feedback"
        p["modifications"][0]["source_of_feedback"] = "constraint_feedback"
        res = self.validate(p)
        self.assertTrue(res["schema_valid"], res["errors"])

    def test_not_object(self):
        self.assertFalse(self.validate([])["schema_valid"])

    def test_missing_top_level_field(self):
        p = base_policy(); del p["expected_effect"]
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_extra_top_level_field(self):
        p = base_policy(); p["extra"] = 1
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_attack_type_mismatch(self):
        p = base_policy(); p["attack_type"] = "BRUTE_FORCE"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_unknown_feature(self):
        p = base_policy(); p["modifications"][0]["feature"] = "Not A Feature"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_duplicate_feature(self):
        p = base_policy(); p["modifications"].append(copy.deepcopy(p["modifications"][0]))
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_invalid_direction(self):
        p = base_policy(); p["modifications"][0]["direction"] = "up"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_invalid_magnitude_type(self):
        p = base_policy(); p["modifications"][0]["magnitude_type"] = "percent"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_magnitude_value_invalid_types_and_range(self):
        for bad in (True, "0.1", -0.01, 1.01, float("nan")):
            with self.subTest(bad=bad):
                p = base_policy(); p["modifications"][0]["magnitude_value"] = bad
                self.assertFalse(self.validate(p)["schema_valid"])

    def test_missing_modification_field(self):
        p = base_policy(); del p["modifications"][0]["semantic_reason"]
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_extra_modification_field(self):
        p = base_policy(); p["modifications"][0]["magnitude"] = "large"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_invalid_confidence(self):
        p = base_policy(); p["modifications"][0]["confidence"] = "certain"
        self.assertFalse(self.validate(p)["schema_valid"])

    def test_zero_magnitude_is_valid_with_warning(self):
        p = base_policy(); p["modifications"][0]["magnitude_value"] = 0.0
        res = self.validate(p)
        self.assertTrue(res["schema_valid"], res["errors"])
        self.assertTrue(any(w["code"] == "zero_magnitude_value" for w in res["warnings"]))

    def test_empty_modifications_is_valid(self):
        p = base_policy(); p["modifications"] = []
        res = self.validate(p)
        self.assertTrue(res["schema_valid"], res["errors"])
        self.assertEqual(res["n_modifications"], 0)


class TestReproducibility(unittest.TestCase):
    def test_b0_exact_match(self):
        ex, rec = execution_and_record()
        rep = compare_execution_to_stage2(ex, rec, "B0")
        self.assertTrue(rep["ok"], rep["failures"])
        self.assertTrue(all(v["exact"] for v in rep["vector_checks"].values()))

    def test_b1_final_keys_match(self):
        ex, rec = execution_and_record()
        rec = {
            "final_x_raw": rec["final_x_raw"],
            "final_x_repair": rec["final_x_repair"],
            "final_x_final": rec["final_x_final"],
            "final_accepted": True,
            "final_execution_status": {"status_code": "accepted"},
            "final_detector_feedback": rec["detector_feedback"],
        }
        rep = compare_execution_to_stage2(ex, rec, "B1")
        self.assertTrue(rep["ok"], rep["failures"])

    def test_vector_mismatch_detected(self):
        ex, rec = execution_and_record()
        rec["final_x_final"] = [1.5, 2.5]
        rep = compare_execution_to_stage2(ex, rec, "B0")
        self.assertFalse(rep["ok"])
        self.assertTrue(any("final_x_final" in f for f in rep["failures"]))

    def test_detector_probability_mismatch_detected(self):
        ex, rec = execution_and_record()
        rec["detector_feedback"]["variant"]["p_benign"] = 0.06
        rec["detector_feedback"]["variant"]["probabilities"]["BENIGN"] = 0.06
        rep = compare_execution_to_stage2(ex, rec, "B0")
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["detector"]["probability_within_tolerance"])

    def test_accepted_mismatch_detected(self):
        ex, rec = execution_and_record()
        rec["accepted"] = False
        rep = compare_execution_to_stage2(ex, rec, "B0")
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["accepted"]["match"])


if __name__ == "__main__":
    unittest.main()
