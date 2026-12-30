# -*- coding: utf-8 -*-
"""Auditable Stage-2 execution adapter for E5 strategies.

This module does not modify E3.  It imports E3's deterministic
``apply_constraints`` and wraps it with:
  * LLM strategy -> deterministic raw-unit target conversion;
  * integer rounding for flag/count features;
  * x_raw -> x_repair -> x_final tracking;
  * explicit pre/post constraint and budget checks;
  * policy preservation and repair-distance metrics;
  * seed0 MLP black-box predictions on original and final candidates.

No gradient is computed or consumed here.  Prompt 2 iteration and API calls are
handled by separate modules.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
sys.path.insert(0, str(NIDS / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from e3_attack import apply_constraints, load_mlp  # noqa: E402
from stage1_schema import load_spec  # noqa: E402

CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]
TRAIN_HI_PATH = NIDS / "outputs" / "E5" / "source" / "train_hi_seed0.npy"
EPS = 2.0
TOL = 1e-5

# Keeping definitions here explicit makes the log self-describing.
VECTOR_SPACE = (
    "E5 model input: 85 float32 values = 81 numeric flow features + 4 protocol "
    "one-hot columns (Protocol_6, Protocol_17, Protocol_0, Protocol_1). "
    "Prompt-1/2 strategies only change numeric indices 0..80 within the 34-index whitelist."
)
X_RAW_DEFINITION = (
    "x_raw is the vector after deterministic Python conversion of the LLM strategy: "
    "target_j = x0_j + sign_j * magnitude_value_j * B_j for every requested feature, "
    "then nearest-integer rounding (numpy.rint, ties-to-even) and clamping into "
    "[0, Total Fwd Packet + Total Bwd packets] for TCP flag/count features (the Stage-1 "
    "contract's Python legalization). No E3 envelope/group-order repair is applied in x_raw. "
    "Unrequested features remain at x0."
)
X_REPAIR_DEFINITION = (
    "x_repair = E3 apply_constraints(x_raw; whitelist=timing_flags, train_hi=train 99.99th envelope) "
    "using the unmodified E3 function. The repair is deterministic and receives no gradient/prediction."
)
X_FINAL_DEFINITION = (
    "x_final = x_repair if it satisfies every domain constraint and the L_inf<=2.0 normalized budget "
    "from the original sample; otherwise x_final = x_original (E3-style rejection)."
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class ExecutionContext:
    def __init__(self, device=None):
        self.spec = load_spec()
        self.config = self.spec["config"]
        self.features = self.config["features"]
        self.whitelist_names = list(self.spec["feature_names"])
        self.wl = [int(f["index"]) for f in self.features]
        self.wl_set = set(self.wl)
        self.idx = {f["name"]: int(f["index"]) for f in self.features}
        self.by_idx = {int(f["index"]): f for f in self.features}
        self.flags_idx = [int(f["index"]) for f in self.features if f["data_type"] == "integer_count"]
        self.continuous_idx = [int(f["index"]) for f in self.features if f["data_type"] == "continuous"]
        self.flags_set = set(self.flags_idx)
        self.flag_names = {int(f["index"]): f["name"] for f in self.features if f["data_type"] == "integer_count"}
        self.feature_names = json.loads(
            (NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))
        if len(self.feature_names) != 81:
            raise SystemExit(f"unexpected numeric feature count {len(self.feature_names)}")
        for i, name in zip(self.wl, [f["name"] for f in self.features]):
            if self.feature_names[i] != name:
                raise SystemExit(f"processed feature name differs from spec at {i}: {self.feature_names[i]} vs {name}")
        if [self.feature_names[i] for i in self.wl] != self.whitelist_names:
            raise SystemExit("whitelist names do not match spec order")
        self.n_features = len(self.feature_names)

        self.X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
        self.protocol = np.load(NIDS / "data" / "processed" / "protocol.npy")
        self.y = np.load(NIDS / "data" / "processed" / "y.npy")
        self.splits = np.load(NIDS / "data" / "splits" / "split_seed0.npz")
        self.train_hi = np.asarray(np.load(TRAIN_HI_PATH), dtype=np.float64)
        if self.train_hi.shape != (81,):
            raise SystemExit(f"unexpected train_hi shape {self.train_hi.shape}")
        expected_hi_sha = self.config["data"]["train_envelope_sha256"]
        actual_hi_sha = sha256_file(TRAIN_HI_PATH)
        if actual_hi_sha != expected_hi_sha:
            raise SystemExit("train_hi_seed0.npy does not match frozen Stage-1 config hash")
        self.eps = float(self.config["constraints"]["budget"]["normalized_linf_epsilon"])
        if self.eps != EPS:
            raise SystemExit(f"unexpected eps {self.eps}")

        self.model, self.scaler, self.ckpt = load_mlp(0)
        self.model.eval()
        if device is None:
            device = "cuda" if torch.cuda.is_available() else "cpu"
        self.device = device
        self.model.to(self.device)
        self.e3_cfg = {"name": self.config["scope"]["whitelist_name"], "wl": self.wl}

        self.group_specs = []
        for g in self.config["constraints"]["group_order_constraints"]:
            self.group_specs.append({
                "group": g["group"],
                "min": self.idx[g["min"]],
                "mean": self.idx[g["mean"]],
                "max": self.idx[g["max"]],
                "std": self.idx[g["std"]],
            })
        self.duration_idx = self.feature_names.index("Flow Duration")
        self.fwd_packet_idx = self.feature_names.index("Total Fwd Packet")
        self.bwd_packet_idx = self.feature_names.index("Total Bwd packets")

    # ------------------------------------------------------------------
    # vector conversion and model prediction
    # ------------------------------------------------------------------
    def numeric_array(self, row: int) -> np.ndarray:
        return np.asarray(self.X[int(row)], dtype=np.float32).copy()

    def full85(self, row: int, numeric81: np.ndarray) -> np.ndarray:
        proto = np.asarray(self.protocol[int(row)], dtype=np.int64)
        if proto < 0 or proto > 3:
            raise SystemExit(f"invalid protocol code at row {row}: {proto}")
        return np.hstack([
            np.asarray(numeric81, dtype=np.float32).reshape(81),
            np.eye(4, dtype=np.float32)[proto],
        ]).astype(np.float32)

    def predict_full(self, full85: np.ndarray):
        with torch.no_grad():
            x = torch.from_numpy(self.scaler.transform(full85.reshape(1, 85)).astype(np.float32)).to(self.device)
            probs = torch.softmax(self.model(x), dim=1).cpu().numpy()[0]
        pred_id = int(np.argmax(probs))
        return pred_id, probs

    # ------------------------------------------------------------------
    # explicit constraint checks (feedback, not a replacement for E3)
    # ------------------------------------------------------------------
    def domain_check(self, numeric81: np.ndarray, original81: np.ndarray):
        x = np.asarray(numeric81, dtype=np.float64)
        x0 = np.asarray(original81, dtype=np.float64)
        v = {
            "nonfinite": [],
            "negative": [],
            "envelope_exceeded": [],
            "fixed_feature_changed": [],
            "group_order_violated": [],
            "flag_not_integer": [],
            "flag_exceeds_packet_total": [],
        }
        for i in self.wl:
            name = self.feature_names[i]
            val = float(x[i])
            if not math.isfinite(val):
                v["nonfinite"].append(name)
                continue
            if val < -1e-6:
                v["negative"].append({"feature": name, "value": val})
            hi = float(self.train_hi[i])
            if val > hi + 1e-5:
                v["envelope_exceeded"].append({"feature": name, "value": val, "train_envelope_max": hi})
        for i in range(81):
            if i in self.wl_set:
                continue
            if not math.isfinite(float(x[i])) or abs(float(x[i]) - float(x0[i])) > 1e-6:
                v["fixed_feature_changed"].append(self.feature_names[i])

        duration = float(x[self.duration_idx])
        for g in self.group_specs:
            mn, mean, mx = g["min"], g["mean"], g["max"]
            vals = (float(x[mn]), float(x[mean]), float(x[mx]))
            bad = []
            if not all(math.isfinite(z) for z in vals) or not math.isfinite(duration):
                bad.append("nonfinite")
            else:
                if vals[0] > vals[1] + TOL:
                    bad.append("min>mean")
                if vals[1] > vals[2] + TOL:
                    bad.append("mean>max")
                if vals[2] > duration + TOL:
                    bad.append("max>Flow Duration")
            if bad:
                v["group_order_violated"].append({
                    "group": g["group"],
                    "min": self.feature_names[mn],
                    "mean": self.feature_names[mean],
                    "max": self.feature_names[mx],
                    "values": [vals[0], vals[1], vals[2]],
                    "violations": bad,
                })

        total_packets = float(x[self.fwd_packet_idx]) + float(x[self.bwd_packet_idx])
        for i in self.flags_idx:
            name = self.feature_names[i]
            val = float(x[i])
            if not math.isfinite(val):
                continue
            if abs(val - float(np.rint(val))) > 1e-6:
                v["flag_not_integer"].append({"feature": name, "value": val})
            if val > total_packets + 1e-5:
                v["flag_exceeds_packet_total"].append({
                    "feature": name, "value": val, "total_packets": total_packets,
                })
        return {"valid": all(len(z) == 0 for z in v.values()), "violations": v}

    def budget_check(self, row: int, numeric81: np.ndarray, original81: np.ndarray):
        f0 = self.full85(row, original81)
        f1 = self.full85(row, numeric81)
        z0 = self.scaler.transform(f0.reshape(1, 85)).astype(np.float64)
        z1 = self.scaler.transform(f1.reshape(1, 85)).astype(np.float64)
        deltas = np.abs(z1[0, self.wl] - z0[0, self.wl])
        per = [
            {"feature": self.feature_names[i], "normalized_abs_delta": float(deltas[k])}
            for k, i in enumerate(self.wl) if deltas[k] > self.eps + 1e-5
        ]
        return {
            "valid": bool(np.all(deltas <= self.eps + 1e-5)),
            "linf_normalized": float(np.max(deltas)) if deltas.size else 0.0,
            "features_over_budget": per,
        }

    # ------------------------------------------------------------------
    # execution
    # ------------------------------------------------------------------
    def execute(self, row: int, policy: dict):
        """Execute a schema-valid policy from the original sample.

        ``policy`` uses Stage-1-shaped modifications: feature/direction/
        magnitude_type/magnitude_value. Extra Prompt-2 fields are ignored.
        Returns one fully auditable execution record.
        """
        row = int(row)
        x0 = self.numeric_array(row)
        x0_full = self.full85(row, x0)
        mods = policy.get("modifications")
        if not isinstance(mods, list):
            raise ValueError("policy has no modification list")

        x_raw = x0.copy()
        total_packets = float(x0[self.fwd_packet_idx]) + float(x0[self.bwd_packet_idx])
        requested = []
        for mod in mods:
            name = mod["feature"]
            if name not in self.idx:
                raise ValueError(f"unknown whitelist feature: {name}")
            i = self.idx[name]
            f = self.by_idx[i]
            direction = mod["direction"]
            if direction not in ("increase", "decrease"):
                raise ValueError(f"invalid direction: {direction}")
            r = float(mod["magnitude_value"])
            if not (0.0 <= r <= 1.0):
                raise ValueError(f"magnitude_value out of [0,1]: {r}")
            sign = 1.0 if direction == "increase" else -1.0
            budget = float(f["budget_B_j"])
            raw_delta = sign * r * budget
            target_float = float(x0[i]) + raw_delta
            packet_cap_applied = False
            if f["data_type"] == "integer_count":
                rounded = float(np.rint(target_float))
                target_raw = float(np.clip(rounded, 0.0, max(0.0, total_packets)))
                packet_cap_applied = not math.isclose(target_raw, rounded, rel_tol=0.0, abs_tol=1e-9)
            else:
                target_raw = target_float
            x_raw[i] = target_raw
            stored_x_raw = float(x_raw[i])
            requested.append({
                "feature": name,
                "index": int(i),
                "data_type": f["data_type"],
                "unit": f["unit"],
                "direction": direction,
                "magnitude_type": mod.get("magnitude_type", "budget_ratio"),
                "magnitude_value": r,
                "budget_B_j": budget,
                "requested_delta_raw": raw_delta,
                "target_float_before_discretization": target_float,
                "x_raw": stored_x_raw,
                "integer_rounded": bool(f["data_type"] == "integer_count"),
                "integer_legalized_to_packet_bounds": bool(f["data_type"] == "integer_count"),
                "flag_packet_cap_applied": bool(packet_cap_applied),
                "x_raw_storage_dtype": "float32",
            })
        requested_names = {r["feature"] for r in requested}
        requested_idx = {r["index"] for r in requested}

        x_raw_full = self.full85(row, x_raw)
        x_repair = np.asarray(
            apply_constraints(x_raw.reshape(1, 81).astype(np.float32), self.e3_cfg, self.train_hi),
            dtype=np.float32,
        )[0].copy()
        x_repair_full = self.full85(row, x_repair)

        dom_raw = self.domain_check(x_raw, x0)
        dom_rep = self.domain_check(x_repair, x0)
        bud_raw = self.budget_check(row, x_raw, x0)
        bud_rep = self.budget_check(row, x_repair, x0)
        accepted = bool(dom_rep["valid"] and bud_rep["valid"])
        x_final = x_repair.copy() if accepted else x0.copy()
        x_final_full = self.full85(row, x_final)

        # Raw -> repair distance. Normalized values are comparable across units.
        z_raw = self.scaler.transform(x_raw_full.reshape(1, 85)).astype(np.float64)[0]
        z_rep = self.scaler.transform(x_repair_full.reshape(1, 85)).astype(np.float64)[0]
        z_fin = self.scaler.transform(x_final_full.reshape(1, 85)).astype(np.float64)[0]
        z0 = self.scaler.transform(x0_full.reshape(1, 85)).astype(np.float64)[0]
        repair_delta_norm = np.abs(z_rep[self.wl] - z_raw[self.wl])
        repair_delta_raw = np.abs(x_repair[self.wl].astype(np.float64) - x_raw[self.wl].astype(np.float64))
        changed_repair_idx = [i for i in self.wl if abs(float(x_repair[i]) - float(x_raw[i])) > 1e-9]
        changed_repair_names = [self.feature_names[i] for i in changed_repair_idx]
        collateral_idx = [i for i in changed_repair_idx if i not in requested_idx]
        collateral_changes = [{
            "feature": self.feature_names[i],
            "x_original": float(x0[i]),
            "x_raw": float(x_raw[i]),
            "x_repair": float(x_repair[i]),
            "x_final": float(x_final[i]),
            "delta_repair_raw": float(x_repair[i] - x_raw[i]),
            "note": "unrequested whitelist feature changed by deterministic group/envelope repair",
        } for i in collateral_idx]

        # Per-request retention and final mutation table.
        request_rows = []
        positive_req = []
        nonzero_req = []
        exact_flags = []
        dir_repair_flags = []
        dir_final_flags = []
        dir_repair_flags_nonzero = []
        dir_final_flags_nonzero = []
        mag_repair_vals = []
        mag_final_vals = []
        mag_repair_nonzero = []
        mag_final_nonzero = []
        req_delta_abs_sum = 0.0
        final_delta_abs_sum = 0.0
        for r in requested:
            i = r["index"]
            d_req = float(x_raw[i] - x0[i])
            d_rep = float(x_repair[i] - x0[i])
            d_fin = float(x_final[i] - x0[i])
            positive = float(r["magnitude_value"]) > 0.0
            realized = bool(abs(d_req) > 1e-9)
            retained_repair = None
            retained_final = None
            exact = None
            direction_preserved_repair = None
            direction_preserved_final = None
            norm_rep = d_rep / float(self.scaler.scale_[i])
            norm_fin = d_fin / float(self.scaler.scale_[i])
            if positive:
                # A positive-ratio request that rounds/legalizes to no displacement
                # is counted as NOT preserved in the primary PPR. This avoids
                # inflating PPR by dropping failed requests from the denominator.
                exact = bool(abs(d_fin - d_req) <= 1e-6 + 1e-6 * abs(d_req))
                if realized:
                    direction_preserved_repair = bool(
                        d_rep != 0.0 and (d_rep > 0) == (d_req > 0) and abs(norm_rep) > 1e-6)
                    direction_preserved_final = bool(
                        d_fin != 0.0 and (d_fin > 0) == (d_req > 0) and abs(norm_fin) > 1e-6)
                    if d_rep == 0.0 or (d_rep > 0) != (d_req > 0):
                        retained_repair = 0.0
                    else:
                        retained_repair = float(min(1.0, abs(d_rep) / abs(d_req)))
                    if d_fin == 0.0 or (d_fin > 0) != (d_req > 0):
                        retained_final = 0.0
                    else:
                        retained_final = float(min(1.0, abs(d_fin) / abs(d_req)))
                    nonzero_req.append(r["feature"])
                    dir_repair_flags_nonzero.append(direction_preserved_repair)
                    dir_final_flags_nonzero.append(direction_preserved_final)
                    mag_repair_nonzero.append(retained_repair)
                    mag_final_nonzero.append(retained_final)
                else:
                    direction_preserved_repair = False
                    direction_preserved_final = False
                    retained_repair = 0.0
                    retained_final = 0.0
                exact_flags.append(exact)
                dir_repair_flags.append(direction_preserved_repair)
                dir_final_flags.append(direction_preserved_final)
                mag_repair_vals.append(retained_repair)
                mag_final_vals.append(retained_final)
                req_delta_abs_sum += abs(d_req)
                final_delta_abs_sum += abs(d_fin)
                positive_req.append(r["feature"])
            request_row = dict(r)
            request_row.update({
                "x_original": float(x0[i]),
                "x_repair": float(x_repair[i]),
                "x_final": float(x_final[i]),
                "delta_repair_raw": float(x_repair[i] - x_raw[i]),
                "delta_final_raw": d_fin,
                "normalized_delta_after_repair": float(norm_rep),
                "normalized_delta_final": float(norm_fin),
                "direction_preserved_after_repair": direction_preserved_repair,
                "direction_preserved_final": direction_preserved_final,
                "retained_fraction_after_repair": retained_repair,
                "retained_fraction_of_realized_request": retained_final,
                "exact_retention": exact,
                "positive_magnitude_request": positive,
                "realized_nonzero_request": realized,
            })
            request_rows.append(request_row)

        ppr_repair = float(np.mean(dir_repair_flags)) if dir_repair_flags else None
        ppr_final = float(np.mean(dir_final_flags)) if dir_final_flags else None
        ppr_repair_nonzero = float(np.mean(dir_repair_flags_nonzero)) if dir_repair_flags_nonzero else None
        ppr_final_nonzero = float(np.mean(dir_final_flags_nonzero)) if dir_final_flags_nonzero else None
        mag_repair = float(np.mean(mag_repair_vals)) if mag_repair_vals else None
        mag_final = float(np.mean(mag_final_vals)) if mag_final_vals else None
        mag_repair_nonzero_rate = float(np.mean(mag_repair_nonzero)) if mag_repair_nonzero else None
        mag_final_nonzero_rate = float(np.mean(mag_final_nonzero)) if mag_final_nonzero else None
        exact_rate = float(np.mean(exact_flags)) if exact_flags else None
        zero_realized = [r["feature"] for r in request_rows
                         if r["positive_magnitude_request"] and not r["realized_nonzero_request"]]
        zero_magnitude = [r["feature"] for r in request_rows if not r["positive_magnitude_request"]]
        ppr_info = {
            "definition": (
                "PPR (policy preservation rate, primary) is the fraction of positive-magnitude requested features "
                "whose final displacement keeps the requested direction and has |normalized displacement|>1e-6. "
                "A positive-ratio request that rounds/legalizes to zero displacement counts as NOT preserved. "
                "PPR_after_repair uses x_repair; PPR_final uses x_final. The conditioned-on-realized version "
                "(ppr_direction_conditioned_on_realized) excludes zero-realized requests and is reported separately. "
                "Continuous amplitude preservation min(1,|delta_final|/|delta_raw|, sign-aware) and exact-value "
                "retention are also reported. These are over requested features only; spillover is separate."
            ),
            "policy_preservation_rate": ppr_final,
            "ppr_direction_after_repair": ppr_repair,
            "ppr_direction_final": ppr_final,
            "ppr_direction_after_repair_conditioned_on_realized": ppr_repair_nonzero,
            "ppr_direction_final_conditioned_on_realized": ppr_final_nonzero,
            "magnitude_preservation_rate_after_repair": mag_repair,
            "magnitude_preservation_rate_final": mag_final,
            "magnitude_preservation_rate_after_repair_conditioned_on_realized": mag_repair_nonzero_rate,
            "magnitude_preservation_rate_final_conditioned_on_realized": mag_final_nonzero_rate,
            "exact_preservation_rate": exact_rate,
            "vector_retention_ratio_l1": (float(final_delta_abs_sum / req_delta_abs_sum)
                                           if req_delta_abs_sum > 0 else None),
            "n_requested": len(request_rows),
            "n_positive_magnitude_requests": len(positive_req),
            "n_realized_nonzero_requests": len(nonzero_req),
            "n_zero_realized_requests": len(zero_realized),
            "zero_realized_requested_features": zero_realized,
            "n_zero_magnitude_requests": len(zero_magnitude),
            "zero_magnitude_requested_features": zero_magnitude,
            "n_exactly_preserved": int(sum(exact_flags)),
            "n_direction_preserved_after_repair": int(sum(dir_repair_flags)),
            "n_direction_preserved_final": int(sum(dir_final_flags)),
        }

        raw_rows = []
        for i in self.wl:
            raw_rows.append({
                "feature": self.feature_names[i],
                "x_original": float(x0[i]),
                "x_raw": float(x_raw[i]),
                "x_repair": float(x_repair[i]),
                "x_final": float(x_final[i]),
                "changed_raw": float(x_raw[i] - x0[i]),
                "changed_repair": float(x_repair[i] - x0[i]),
                "changed_final": float(x_final[i] - x0[i]),
                "requested": self.feature_names[i] in requested_names,
            })

        final_changed = [self.feature_names[i] for i in self.wl
                         if abs(float(x_final[i]) - float(x0[i])) > 1e-9]
        final_changed_idx = [i for i in self.wl if abs(float(x_final[i]) - float(x0[i])) > 1e-9]

        failure_reasons = []
        for key, val in dom_rep["violations"].items():
            if val:
                failure_reasons.append("after_repair:" + key)
        if not bud_rep["valid"]:
            failure_reasons.append("after_repair:linf_budget_exceeded")
        if accepted:
            status_code = "accepted"
        elif not dom_rep["valid"]:
            status_code = "rejected_constraint"
        else:
            status_code = "rejected_budget"

        # Detector: black-box probabilities only. No logit/gradient is stored.
        # If execution is rejected, x_final is reset to x_original, so there is no
        # accepted variant to score; do not present a baseline score as a variant.
        orig_pred_id, orig_probs = self.predict_full(x0_full)
        attack_label_id = int(self.y[row])
        original_block = {
            "prediction_id": orig_pred_id,
            "prediction": CLASSES[orig_pred_id],
            "confidence": float(orig_probs[orig_pred_id]),
            "p_benign": float(orig_probs[0]),
            "p_true_attack": float(orig_probs[attack_label_id]),
            "probabilities": {CLASSES[k]: float(orig_probs[k]) for k in range(5)},
        }
        if accepted:
            var_pred_id, var_probs = self.predict_full(x_final_full)
            detector_feedback = {
                "evaluated": True,
                "evaluated_on": "x_final",
                "model": "seed0 MLP (classification model from E0-E1)",
                "model_input": "85-dimensional RobustScaler-normalized features",
                "class_order": CLASSES,
                "original_label": {"id": attack_label_id, "name": CLASSES[attack_label_id]},
                "original": original_block,
                "variant": {
                    "prediction_id": var_pred_id,
                    "prediction": CLASSES[var_pred_id],
                    "confidence": float(var_probs[var_pred_id]),
                    "p_benign": float(var_probs[0]),
                    "p_true_attack": float(var_probs[attack_label_id]),
                    "probabilities": {CLASSES[k]: float(var_probs[k]) for k in range(5)},
                },
                "changes": {
                    "p_benign_delta": float(var_probs[0] - orig_probs[0]),
                    "p_true_attack_delta": float(var_probs[attack_label_id] - orig_probs[attack_label_id]),
                    "confidence_delta": float(var_probs[var_pred_id] - orig_probs[orig_pred_id]),
                },
                "prediction_changed": bool(var_pred_id != orig_pred_id),
                "flipped_to_benign": bool(var_pred_id == 0 and orig_pred_id != 0),
                "note": "Black-box outputs only: predicted class and class probabilities. No gradients, logits, or weights are exposed to Prompt 2.",
            }
        else:
            detector_feedback = {
                "evaluated": False,
                "evaluated_on": None,
                "model": "seed0 MLP (classification model from E0-E1)",
                "model_input": "85-dimensional RobustScaler-normalized features",
                "class_order": CLASSES,
                "original_label": {"id": attack_label_id, "name": CLASSES[attack_label_id]},
                "original": original_block,
                "variant": None,
                "changes": None,
                "prediction_changed": None,
                "flipped_to_benign": False,
                "note": "Execution was rejected and x_final reverted to x_original; there is no accepted variant to evaluate. The original block is a baseline diagnostic, not a variant result.",
            }

        execution_status = {
            "status": "success" if accepted else "rejected",
            "status_code": status_code,
            "accepted": bool(accepted),
            "final_vector_source": "x_repair" if accepted else "x_original",
            "failure_reasons": failure_reasons,
            "no_op": bool(len(final_changed_idx) == 0),
            "message": ("constraints and L_inf budget satisfied; x_final=x_repair" if accepted else
                        "post-repair feasibility or L_inf budget failed; x_final reset to x_original"),
        }

        constraint_feedback = {
            "definitions": {
                "constraint_valid_before_repair": "All domain constraints hold on x_raw (nonnegative values, training envelope, IAT/Active/Idle group order, integer flags/packet caps, non-whitelist unchanged). TCP flags/counts were already integer-rounded and clamped to [0, total packets] during Python legalization; this check verifies that and the remaining domain rules. L_inf budget is reported separately.",
                "constraint_valid_after_repair": "The same domain checks on x_repair.",
                "budget_valid": "Every whitelist feature is within |delta normalized| <= 2.0 from the original.",
                "accepted": "domain valid after repair AND budget valid after repair; else x_final is reset to x_original.",
                "x_raw": X_RAW_DEFINITION,
                "x_repair": X_REPAIR_DEFINITION,
                "x_final": X_FINAL_DEFINITION,
            },
            "constraint_valid_before_repair": bool(dom_raw["valid"]),
            "constraint_valid_after_repair": bool(dom_rep["valid"]),
            "budget_valid_before_repair": bool(bud_raw["valid"]),
            "budget_valid_after_repair": bool(bud_rep["valid"]),
            "accepted": bool(accepted),
            "failure_reasons": failure_reasons,
            "violations_before_repair": dom_raw["violations"],
            "violations_after_repair": dom_rep["violations"],
            "linf_normalized_before_repair": float(bud_raw["linf_normalized"]),
            "linf_normalized_after_repair": float(bud_rep["linf_normalized"]),
            "features_over_budget_before_repair": bud_raw["features_over_budget"],
            "features_over_budget_after_repair": bud_rep["features_over_budget"],
            "repair_applied": bool(len(changed_repair_idx) > 0),
            "repair_changed_feature_count": len(changed_repair_idx),
            "repair_changed_features": changed_repair_names,
            "spillover_feature_count": len(collateral_idx),
            "spillover_rate_over_whitelist": float(len(collateral_idx) / len(self.wl)),
            "collateral_changes": collateral_changes,
            "unmodifiable_features_changed": dom_raw["violations"]["fixed_feature_changed"],
            "raw_to_repair": {
                "linf_normalized": float(np.max(repair_delta_norm)) if repair_delta_norm.size else 0.0,
                "l1_normalized": float(np.sum(repair_delta_norm)),
                "l2_normalized": float(np.sqrt(np.sum(repair_delta_norm ** 2))),
                "linf_raw": float(np.max(repair_delta_raw)) if repair_delta_raw.size else 0.0,
                "l1_raw": float(np.sum(repair_delta_raw)),
                "l2_raw": float(np.sqrt(np.sum(repair_delta_raw ** 2))),
                "n_changed_whitelist_features": len(changed_repair_idx),
            },
            "raw_to_final": {
                "linf_normalized": float(np.max(np.abs(z_fin[self.wl] - z_raw[self.wl]))),
                "l1_normalized": float(np.sum(np.abs(z_fin[self.wl] - z_raw[self.wl]))),
                "l2_normalized": float(np.sqrt(np.sum((z_fin[self.wl] - z_raw[self.wl]) ** 2))),
                "rejection_reset_to_original": bool(not accepted),
            },
            "policy_preservation": ppr_info,
            "policy_erased_after_repair": bool(positive_req and ppr_repair == 0.0),
            "policy_erased_final": bool(positive_req and ppr_final == 0.0),
            "feedback_clarifications": [
                "The total-packet bound is enforced independently for each TCP flag/count feature. It is not a cap on the sum of several flag fields; directional flags and total flag counts are never added together by the executor.",
                "Before E3 repair, TCP flag/count targets in x_raw are integer-rounded and clamped into [0, Total Fwd Packet + Total Bwd packets]. Nonnegativity, training-envelope, and min/mean/max group-order constraints for other features are applied by E3 apply_constraints in x_repair.",
                "Only the frozen constraints listed above are enforced. Any additional joint constraint inferred by the model is not applied; do not present it as an executor rule.",
            ],
            "note": "The repair is E3 apply_constraints and never sees model gradients or predictions.",
        }

        previous_mutations = {
            "definition": "Requested changes after deterministic conversion to x_raw (integer rounding and packet-bound legalization for flags/counts), plus repaired and final values. Unrequested features changed during E3 repair are listed separately.",
            "n_requested": len(request_rows),
            "n_positive_magnitude_requests": len(positive_req),
            "n_realized_nonzero_requests": len(nonzero_req),
            "n_zero_realized_requests": len(zero_realized),
            "requested_changes": request_rows,
            "collateral_changes": collateral_changes,
            "final_changed_features": final_changed,
            "n_final_changed_features": len(final_changed_idx),
            "note": "x_raw/x_repair/x_final for full 85-dimensional vectors are in the execution record. x_raw is not the raw JSON and must not be described as the LLM's unmodified vector.",
        }

        remaining_budget = self.remaining_budget(row, x_final)
        result = {
            "schema_version": "e5.stage2.execution.v1",
            "row": row,
            "source_row": row,
            "vector_space": VECTOR_SPACE,
            "x_original": [float(v) for v in x0_full],
            "x_raw": [float(v) for v in x_raw_full],
            "x_repair": [float(v) for v in x_repair_full],
            "x_final": [float(v) for v in x_final_full],
            "x_raw_numeric81": [float(v) for v in x_raw],
            "x_repair_numeric81": [float(v) for v in x_repair],
            "x_final_numeric81": [float(v) for v in x_final],
            "accepted": bool(accepted),
            "execution_status": execution_status,
            "constraint_feedback": constraint_feedback,
            "previous_mutations": previous_mutations,
            "remaining_budget": remaining_budget,
            "detector_feedback": detector_feedback,
            "x_raw_definition": X_RAW_DEFINITION,
            "x_repair_definition": X_REPAIR_DEFINITION,
            "x_final_definition": X_FINAL_DEFINITION,
            "x_repair_is_e3_apply_constraints": True,
            "e3_source": "05_NIDS/src/e3_attack.py:apply_constraints",
            "no_gradient_used": True,
            "requested_features": [r["feature"] for r in request_rows],
            "whitelist": [self.feature_names[i] for i in self.wl],
            "mutations": raw_rows,
            "final_changed_features": final_changed,
        }
        return result

    def remaining_budget(self, row: int, current81: np.ndarray):
        """Direction-aware headroom inside the fixed L_inf ball around x0.

        The raw-unit radius is B_j in each direction. A later revision is still
        a complete strategy expressed from the original with |r|<=1; this
        headroom is diagnostic for how much further the current point can move
        before leaving the same fixed ball.
        """
        x0 = self.numeric_array(row)
        x = np.asarray(current81, dtype=np.float64)
        rows = []
        max_used = 0.0
        for f in self.features:
            i = int(f["index"])
            b = float(f["budget_B_j"])
            delta = float(x[i] - x0[i])
            used = delta / b if b > 0 else 0.0
            up_raw = (float(x0[i]) + b) - float(x[i])
            down_raw = float(x[i]) - (float(x0[i]) - b)
            max_used = max(max_used, abs(used))
            rows.append({
                "feature": f["name"],
                "unit": f["unit"],
                "budget_B_j": b,
                "current_delta_from_original_raw": delta,
                "used_budget_ratio": used,
                "remaining_increase_raw": up_raw,
                "remaining_decrease_raw": down_raw,
                "remaining_increase_ratio_of_Bj": up_raw / b if b > 0 else None,
                "remaining_decrease_ratio_of_Bj": down_raw / b if b > 0 else None,
            })
        return {
            "definition": (
                "remaining_budget is the per-feature, direction-aware headroom from the last executed x_final "
                "to the fixed L_inf ball [x_original-B_j, x_original+B_j]. Positive ratio means further movement "
                "in that direction is possible before reaching that boundary. The ball is not enlarged by extra "
                "rounds; a revised strategy is applied as a complete strategy from x_original, and magnitude_value "
                "remains an absolute fraction of B_j (not an increment). Constraint feasibility may be tighter than "
                "this perturbation-budget headroom."
            ),
            "reference": "original sample x0 and frozen Stage-1 B_j/L_inf=2.0 ball",
            "current_state": "last executed x_final",
            "n_features": len(rows),
            "max_abs_used_budget_ratio": float(max_used),
            "mean_abs_used_budget_ratio": float(np.mean([abs(r["used_budget_ratio"]) for r in rows])),
            "per_feature": rows,
            "note": "Headroom is computed after rounding and repair on x_final; it is not an independent extra budget and does not guarantee domain-feasibility.",
        }
