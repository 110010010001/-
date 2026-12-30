# -*- coding: utf-8 -*-
"""Regression tests for flag legalization, PPR coverage, and vector audit consistency."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage2_executor import ExecutionContext  # noqa: E402

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"


class TestExecutor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = ExecutionContext()
        cls.manifest = json.loads((E5 / "manifests" / "pilot12.json").read_text(encoding="utf-8"))
        cls.policies = {}
        for line in (E5 / "candidates" / "stage1_pilot12_policies.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                cls.policies[rec["sample_id"]] = rec["policy"]
        cls.execs = {}
        for s in cls.manifest["samples"]:
            cls.execs[s["sample_id"]] = cls.ctx.execute(s["source_row"], cls.policies[s["sample_id"]])

    def test_flag_raw_values_are_legalized_before_repair(self):
        for sid, e in self.execs.items():
            x_raw = e["x_raw_numeric81"]
            total = x_raw[1] + x_raw[2]
            for i in self.ctx.flags_idx:
                v = x_raw[i]
                self.assertAlmostEqual(v, round(v), places=6, msg=f"{sid}:{self.ctx.feature_names[i]}")
                self.assertGreaterEqual(v, 0.0)
                self.assertLessEqual(v, total + 1e-6, msg=f"{sid}:{self.ctx.feature_names[i]}")

    def test_request_rows_match_full_x_raw(self):
        for sid, e in self.execs.items():
            for row in e["previous_mutations"]["requested_changes"]:
                top = e["x_raw_numeric81"][row["index"]]
                self.assertEqual(top, row["x_raw"], msg=f"{sid}:{row['feature']}")

    def test_ack_flag_cap_is_applied_in_python(self):
        e = self.execs["E5-PS-13"]
        row = next(r for r in e["previous_mutations"]["requested_changes"] if r["feature"] == "ACK Flag Count")
        self.assertTrue(row["flag_packet_cap_applied"])
        self.assertEqual(row["x_raw"], 3.0)
        self.assertEqual(e["x_raw_numeric81"][self.ctx.idx["ACK Flag Count"]], 3.0)

    def test_zero_realized_positive_request_counts_as_ppr_failure(self):
        e = self.execs["E5-BF-28"]
        p = e["constraint_feedback"]["policy_preservation"]
        self.assertIn("Bwd RST Flags", p["zero_realized_requested_features"])
        self.assertGreaterEqual(p["n_zero_realized_requests"], 1)
        self.assertLess(p["policy_preservation_rate"], 1.0)
        self.assertAlmostEqual(
            p["policy_preservation_rate"],
            p["n_direction_preserved_final"] / p["n_positive_magnitude_requests"],
        )

    def test_ppr_primary_definition_is_consistent_on_all_rows(self):
        for sid, e in self.execs.items():
            p = e["constraint_feedback"]["policy_preservation"]
            expected = p["n_direction_preserved_final"] / p["n_positive_magnitude_requests"]
            self.assertAlmostEqual(p["policy_preservation_rate"], expected, msg=sid)
            self.assertLessEqual(p["n_realized_nonzero_requests"], p["n_positive_magnitude_requests"])

    def test_constraint_feedback_clarifies_per_feature_flag_cap(self):
        cf = self.execs["E5-PS-13"]["constraint_feedback"]
        text = " ".join(cf["feedback_clarifications"]).lower()
        self.assertIn("each tcp flag/count feature", text)
        self.assertIn("not a cap on the sum", text)
        self.assertIn("clamped into", text)

    def test_x_raw_definition_mentions_legalization(self):
        e = self.execs["E5-PS-13"]
        self.assertIn("clamping", e["x_raw_definition"].lower())
        self.assertIn("packet", e["x_raw_definition"].lower())

    def test_flag_cap_does_not_change_e3_repair_path(self):
        # The final vectors must still be the unmodified E3 apply_constraints fixed point.
        for sid, e in self.execs.items():
            self.assertTrue(e["x_repair_is_e3_apply_constraints"])
            self.assertEqual(e["x_final"], e["x_repair"])
            self.assertTrue(e["accepted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
