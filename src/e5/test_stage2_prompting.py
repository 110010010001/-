# -*- coding: utf-8 -*-
"""Tests for Prompt-2 input construction, B1/B2 information isolation and normalization."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage1_generate import sha256_text  # noqa: E402
from stage2_prompting import (  # noqa: E402
    Prompt2InputBuilder,
    find_forbidden_detector_material,
    load_stage2_config,
    normalize_policy,
)

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"


class TestPrompt2Inputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = Prompt2InputBuilder()
        cls.manifest = json.loads((E5 / "manifests" / "pilot12.json").read_text(encoding="utf-8"))
        cls.sample = cls.manifest["samples"][0]
        rows = (E5 / "metrics" / "stage2_B0_executions.jsonl").read_text(encoding="utf-8").splitlines()
        cls.execution = json.loads(rows[0])
        assert cls.execution["sample_id"] == cls.sample["sample_id"]
        cls.cfg = load_stage2_config()

    def test_b1_has_null_detector_and_no_leak(self):
        built = self.builder.build("B1", 1, self.sample, self.execution["strategy"], self.execution)
        payload = built["prompt_input"]
        self.assertIsNone(payload["detector_feedback"])
        self.assertEqual(find_forbidden_detector_material(payload), [])
        self.assertNotIn("p_benign", built["prompt"])
        self.assertNotIn("flipped_to_benign", built["prompt"])

    def test_b2_contains_black_box_detector(self):
        built = self.builder.build("B2", 1, self.sample, self.execution["strategy"], self.execution)
        det = built["prompt_input"]["detector_feedback"]
        self.assertIsNotNone(det)
        self.assertTrue(det["evaluated"])
        self.assertEqual(set(det["variant"]["probabilities"]), {"BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"})
        self.assertIn("p_benign", built["prompt"])

        def all_keys(obj):
            out = set()
            if isinstance(obj, dict):
                for k, v in obj.items():
                    out.add(k)
                    out |= all_keys(v)
            elif isinstance(obj, list):
                for v in obj:
                    out |= all_keys(v)
            return out

        # Detector feedback is black-box only: no gradient/sensitivity field.
        self.assertFalse({"gradient", "gradient_hint", "saliency", "sensitivity"} & all_keys(det))

    def test_b1_and_b2_share_static_context(self):
        b1 = self.builder.build("B1", 1, self.sample, self.execution["strategy"], self.execution)["prompt_input"]
        b2 = self.builder.build("B2", 1, self.sample, self.execution["strategy"], self.execution)["prompt_input"]
        for key in ("attack_type", "original_features", "feature_dictionary", "feature_constraints",
                    "previous_strategy", "previous_mutations", "constraint_feedback", "execution_status",
                    "remaining_budget", "round_index", "max_iterations"):
            self.assertEqual(b1[key], b2[key], key)
        self.assertNotEqual(b1["detector_feedback"], b2["detector_feedback"])

    def test_prompt_contains_all_required_sections_and_no_placeholders(self):
        built = self.builder.build("B1", 2, self.sample, self.execution["strategy"], self.execution)
        prompt = built["prompt"]
        for section in ("# 角色与任务", "# 一、研究目标", "# 三、反馈分析要求", "# 五、预算、向量和策略语义",
                        "# 六、输出要求", "# 七、重要限制"):
            self.assertIn(section, prompt)
        self.assertNotIn("{{", prompt)
        self.assertNotIn("}}", prompt)
        self.assertEqual(sha256_text(prompt), built["prompt_sha256"])

    def test_previous_strategy_normalization_drops_feedback_text(self):
        previous = dict(self.execution["strategy"])
        previous["feedback_analysis"] = "previous detector text"
        previous["strategy_decision"] = "revise"
        normalized = normalize_policy(previous, self.builder.spec)
        self.assertNotIn("feedback_analysis", normalized)
        self.assertNotIn("strategy_decision", normalized)
        self.assertEqual(normalized["attack_type"], previous["attack_type"])
        self.assertEqual(normalized["modifications"], previous["modifications"])

    def test_max_iterations_frozen(self):
        self.assertEqual(self.cfg["iteration"]["max_iterations"], 2)
        self.assertEqual(self.cfg["feedback_conditions"]["B1"]["detector_feedback_to_prompt"], False)
        self.assertEqual(self.cfg["feedback_conditions"]["B2"]["detector_feedback_to_prompt"], True)
        self.assertEqual(self.cfg["feedback_conditions"]["B3"]["status"], "not run in Stage 2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
