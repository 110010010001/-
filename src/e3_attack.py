# -*- coding: utf-8 -*-
"""E3: constrained feature-space evasion simulation against the MLP.

The experiment is intentionally labelled as a feature-space simulation. It does
not produce packet-level attack traffic and does not claim to do so.

Threat model examples (choose via --whitelist):
  timing  : flow / forward / backward IAT + active / idle timing statistics
            (nonnegative; iat/active/idle min <= mean <= max; iat max <= flow duration)
  flags   : forward/backward PSH/URG/RST flags + TCP flag counts (integer counts)
  all81   : all 81 flow features (only for an upper-bound diagnostic; not a
            realistic attack claim when used alone)

Usage examples:
  python src/e3_attack.py --split dev --whitelist timing --eps 0.1 --steps 20
  python src/e3_attack.py --split test --whitelist timing --eps 0.1 --steps 20 --final
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import accuracy_score, classification_report, f1_score

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
PROC = ROOT / "data" / "processed"
SPL = ROOT / "data" / "splits"
MODELS = ROOT / "results" / "models"
OUTJ = ROOT / "results" / "json"
OUTT = ROOT / "results" / "tables"
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def load_mlp(seed=0):
    ck = torch.load(MODELS / f"mlp_seed{seed}.pt", map_location="cpu", weights_only=False)
    model = nn.Sequential(
        nn.Linear(ck["in_dim"], ck["hidden"][0]), nn.ReLU(), nn.Dropout(0.2),
        nn.Linear(ck["hidden"][0], ck["hidden"][1]), nn.ReLU(), nn.Dropout(0.2),
        nn.Linear(ck["hidden"][1], 5),
    )
    model.load_state_dict(ck["state_dict"])
    model.eval()
    scaler = joblib.load(MODELS / f"mlp_scaler_seed{seed}.joblib")
    return model, scaler, ck


def build_feature_matrix(X, p, sp, dp, idx):
    x = np.asarray(X[idx], dtype=np.float32)
    oh = np.eye(4, dtype=np.float32)[p[idx]]
    return np.hstack([x, oh]).astype(np.float32)


def timing_group_indices():
    # IAT groups and active/idle groups; include min/mean/max/std only
    return [15, 16, 17, 18, 20, 21, 22, 23, 25, 26, 27, 28, 70, 71, 72, 73, 74, 75, 76, 77]


def flags_indices():
    return [29, 30, 31, 32, 33, 34, 44, 45, 46, 47, 48, 49, 50, 51]


def whitelist_indices(name):
    if name == "timing":
        return timing_group_indices()
    if name == "flags":
        return flags_indices()
    if name == "timing_flags":
        return sorted(set(timing_group_indices() + flags_indices()))
    if name == "duration":
        return [0]
    if name == "duration_timing":
        return sorted(set([0] + timing_group_indices()))
    if name == "duration_flags":
        return sorted(set([0] + flags_indices()))
    if name == "duration_timing_flags":
        return sorted(set([0] + timing_group_indices() + flags_indices()))
    if name == "all81":
        return list(range(81))
    if name == "length":
        return [5, 6, 7, 8, 9, 10, 11, 12, 39, 40, 41, 42]
    raise ValueError(name)


def apply_constraints(x_orig, cfg, train_hi):
    """Project attacked numeric features to basic, explainable feasibility bounds."""
    wl = cfg["wl"]
    x = x_orig.copy()
    if 0 in wl:
        # Flow Duration must stay positive; rates are derived from it below.
        x[:, 0] = np.maximum(x[:, 0], 1.0)
    # training-set upper bounds and nonnegativity
    x[:, wl] = np.clip(x[:, wl], 0.0, train_hi[wl])
    if any(c in wl for c in flags_indices()):
        # TCP flag counts/flags: nonnegative integers; coarse upper bound
        flag_cols = flags_indices()
        for c in flag_cols:
            x[:, c] = np.round(x[:, c])
        # total flags counts may not exceed total packets (allow fwd+bwd sum)
        total_pk = x[:, 1] + x[:, 2]
        for c in [29, 30, 31, 32, 33, 34, 44, 45, 46, 47, 48, 49, 50, 51]:
            # flags counters: cap by total packet count (loose but meaningful bound)
            if c in wl:
                x[:, c] = np.minimum(x[:, c], np.maximum(total_pk, 0))
    if any(c in wl for c in timing_group_indices()):
        duration = x[:, 0]
        for (mn, mean, mx) in [(18, 15, 17), (23, 20, 22), (28, 25, 27),
                              (73, 70, 72), (77, 74, 76)]:
            if all(c in wl for c in (mn, mean, mx)):
                # mean must remain within [min, max]; all nonnegative
                x[:, mean] = np.clip(x[:, mean], x[:, mn], x[:, mx])
                x[:, mn] = np.minimum(x[:, mn], x[:, mean])
                x[:, mx] = np.maximum(x[:, mx], x[:, mean])
                # IAT / active / idle cannot exceed flow duration
                x[:, mx] = np.minimum(x[:, mx], np.maximum(duration, 0))
                x[:, mean] = np.minimum(x[:, mean], x[:, mx])
                x[:, mn] = np.minimum(x[:, mn], x[:, mean])
    if any(c in wl for c in [5, 6, 7, 8, 9, 10, 11, 12, 39, 40, 41, 42]):
        for (mn, mean, mx) in [(6, 7, 5), (10, 11, 9), (39, 41, 40)]:
            if all(c in wl for c in (mn, mean, mx)):
                x[:, mean] = np.clip(x[:, mean], x[:, mn], x[:, mx])
                x[:, mn] = np.minimum(x[:, mn], x[:, mean])
                x[:, mx] = np.maximum(x[:, mx], x[:, mean])
    if 0 in wl:
        # Duration must cover the observed IAT/active/idle maxima.
        x[:, 0] = np.maximum(x[:, 0], np.maximum.reduce(
            [x[:, 17], x[:, 22], x[:, 27], x[:, 72], x[:, 76], np.ones(len(x), dtype=x.dtype)]))
        # CICFlowMeter formulas verified exactly on the data:
        # Flow Bytes/s = (Fwd bytes + Bwd bytes) * 1e6 / Duration
        # Flow Packets/s = (Fwd packets + Bwd packets) * 1e6 / Duration
        dur_s = np.maximum(x[:, 0], 1.0) / 1e6
        x[:, 13] = (x[:, 3] + x[:, 4]) / dur_s
        x[:, 14] = (x[:, 1] + x[:, 2]) / dur_s
        x[:, 37] = x[:, 1] / dur_s
        x[:, 38] = x[:, 2] / dur_s
    return x


def attack_batch(model, scaler, x0_full, wl, eps, steps, alpha, cfg, train_hi, device="cuda"):
    """Targeted PGD reducing CE toward BENIGN.

    Returns (prediction, accepted_mask, final_81_features). Samples whose
    feasible projection would violate the epsilon budget or leave the
    training-set envelope are rejected and reset to their original features.
    """
    x0 = x0_full.copy()
    x0_s = scaler.transform(x0).astype(np.float32)
    mask = np.zeros(x0.shape[1], dtype=np.float32)
    mask[wl] = 1.0
    dependent = [13, 14, 37, 38] if 0 in wl else []
    mask_t = torch.from_numpy(mask).to(device)
    x0_s_t = torch.from_numpy(x0_s).to(device)
    x = x0_s_t.clone()
    y0 = torch.zeros(len(x0), dtype=torch.long, device=device)
    for t in range(steps):
        x = x.detach().clone().requires_grad_(True)
        logits = model(x)
        loss = nn.functional.cross_entropy(logits, y0)
        grad = torch.autograd.grad(loss, x)[0]
        # targeted PGD: lower BENIGN loss
        with torch.no_grad():
            x = x - alpha * torch.sign(grad) * mask_t
            # L_inf ball around original in normalized space
            x = torch.maximum(torch.minimum(x, x0_s_t + eps), x0_s_t - eps)
            # only whitelist should move
            x = torch.where(mask_t.bool(), x, x0_s_t)
            # map back to original units and apply constraints
            orig = scaler.inverse_transform(x.cpu().numpy())
            orig_num = orig[:, :81].copy()
            keep_cols = np.array(sorted(set(wl) | set(dependent)) if dependent else wl)
            reset_cols = np.setdiff1d(np.arange(81), keep_cols)
            orig_num[:, reset_cols] = x0[:, :81][:, reset_cols]
            orig_num = apply_constraints(orig_num, cfg, train_hi)
            full = np.hstack([orig_num, x0[:, 81:]]).astype(np.float32)
            xs = scaler.transform(full).astype(np.float32)
            # re-project to L_inf ball after original-space projection
            xs[:, wl] = np.clip(xs[:, wl], x0_s[:, wl] - eps, x0_s[:, wl] + eps)
            x = torch.from_numpy(xs).to(device)
    with torch.no_grad():
        x = x.detach()
        full = scaler.inverse_transform(x.cpu().numpy())
        orig_num = full[:, :81].copy()
        keep_cols = np.array(sorted(set(wl) | set(dependent)) if dependent else wl)
        reset_cols = np.setdiff1d(np.arange(81), keep_cols)
        orig_num[:, reset_cols] = x0[:, :81][:, reset_cols]
        # final feasibility projection (priority: constraints over final epsilon)
        orig_num = apply_constraints(orig_num, cfg, train_hi)
        full = np.hstack([orig_num, x0[:, 81:]]).astype(np.float32)
        xf = scaler.transform(full).astype(np.float32)
        x0f = scaler.transform(x0).astype(np.float32)
        disp = np.abs(xf[:, wl] - x0f[:, wl]).max(axis=1)
        # training envelope for all perturbed/dependent numeric features
        check_cols = sorted(set(wl) | ({13, 14, 37, 38} if 0 in wl else set()))
        within = np.isfinite(orig_num[:, check_cols]).all(axis=1)
        within &= (orig_num[:, check_cols] >= -1e-6).all(axis=1)
        within &= (orig_num[:, check_cols] <= train_hi[check_cols] + 1e-5).all(axis=1)
        accepted = (disp <= eps + 1e-5) & within
        pred_adv = model(torch.from_numpy(xf).to(device)).argmax(1).cpu().numpy()
        pred_orig = model(torch.from_numpy(x0f).to(device)).argmax(1).cpu().numpy()
        pred = np.where(accepted, pred_adv, pred_orig)
        orig_num = np.where(accepted[:, None], orig_num, x0[:, :81])
    return pred, accepted, orig_num.astype(np.float32)


def predict(model, scaler, X, batch=8192, device="cuda"):
    model.eval()
    outs = []
    with torch.no_grad():
        for i in range(0, len(X), batch):
            xb = torch.from_numpy(scaler.transform(X[i:i + batch]).astype(np.float32)).to(device)
            outs.append(model(xb).argmax(1).cpu().numpy())
    return np.concatenate(outs)


def metrics(y_true, pred):
    rep = classification_report(y_true, pred, labels=[0, 1, 2, 3, 4], target_names=CLASSES,
                                output_dict=True, zero_division=0)
    return {"accuracy": float(accuracy_score(y_true, pred)),
            "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(y_true, pred, average="weighted", zero_division=0)),
            "benign_fpr": float((pred[y_true == 0] != 0).mean()),
            "per_class_recall": {c: float(rep[c]["recall"]) for c in CLASSES},
            "per_class_f1": {c: float(rep[c]["f1-score"]) for c in CLASSES}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--split", default="dev", choices=["dev", "test"])
    ap.add_argument("--whitelist", default="timing", choices=["timing", "flags", "timing_flags", "length",
                                                               "duration", "duration_timing", "duration_flags",
                                                               "duration_timing_flags", "all81"])
    ap.add_argument("--eps", type=float, default=0.1)
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--alpha", type=float, default=None, help="PGD step in scaled space (default eps/4)")
    ap.add_argument("--max-per-class", type=int, default=300)
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--tag", default=None)
    ap.add_argument("--batch", type=int, default=4096)
    args = ap.parse_args()
    device = "cuda" if torch.cuda.is_available() else "cpu"
    X = np.load(PROC / "X_flow.npy", mmap_mode="r")
    p = np.load(PROC / "protocol.npy")
    y = np.load(PROC / "y.npy")
    sp = np.load(PROC / "src_port.npy")
    dp = np.load(PROC / "dst_port.npy")
    split = np.load(SPL / f"split_seed{args.seed}.npz")
    idx = split[args.split]
    model, scaler, ck = load_mlp(args.seed)
    model.to(device)
    Xs_all = build_feature_matrix(X, p, sp, dp, idx)
    pred0 = predict(model, scaler, Xs_all, device=device)
    y0 = y[idx].astype(np.int64)
    mal = (y0 != 0)
    correct = mal & (pred0 == y0)
    # select cap per class from correct malicious rows (for dev tuning)
    rng = np.random.default_rng(args.seed)
    sel = []
    for ci in range(1, 5):
        ids = np.flatnonzero(correct & (y0 == ci))
        if len(ids) == 0:
            continue
        if args.max_per_class and len(ids) > args.max_per_class:
            ids = rng.choice(ids, size=args.max_per_class, replace=False)
        sel.append(ids)
    sel = np.sort(np.concatenate(sel))
    print(f"split={args.split} total={len(idx)} malicious={int(mal.sum())} originally_correct_attack={int(correct.sum())} selected={len(sel)}", flush=True)
    Xsel = Xs_all[sel]
    ysel = y0[sel]
    # training range for bounds (not test statistics)
    Xtrain = build_feature_matrix(X, p, sp, dp, split["train"])
    train_hi = np.percentile(Xtrain[:, :81], 99.99, axis=0)
    cfg = {"name": args.whitelist, "wl": whitelist_indices(args.whitelist)}
    alpha = args.alpha if args.alpha is not None else args.eps / 4.0
    print("config", args.whitelist, "eps", args.eps, "steps", args.steps, "alpha", alpha, "whitelist n", len(cfg["wl"]), flush=True)
    pred_a = []
    accepted = []
    advs = []
    t0 = time.time()
    for i in range(0, len(sel), args.batch):
        xb = Xsel[i:i + args.batch]
        pa, acc, fa = attack_batch(model, scaler, xb, cfg["wl"], args.eps, args.steps, alpha, cfg, train_hi, device=device)
        pred_a.append(pa); advs.append(fa); accepted.append(acc)
    pred_a = np.concatenate(pred_a)
    advs = np.concatenate(advs)
    accepted = np.concatenate(accepted)
    # ASR on originally correctly classified attack samples: flipped to BENIGN
    asr = float((pred_a == 0).mean())
    asr_accepted = float((pred_a[accepted] == 0).mean()) if accepted.any() else None
    by_class = {}
    for ci in range(1, 5):
        m = ysel == ci
        if m.any():
            by_class[CLASSES[ci]] = {"n": int(m.sum()), "asr": float((pred_a[m] == 0).mean()),
                                     "accepted": int((accepted & m).sum())}
    adv_pred_full = pred0.copy()
    adv_pred_full[sel] = pred_a
    clean_metrics = metrics(y0, pred0)
    adv_metrics = metrics(y0, adv_pred_full)
    # actual normalized-space displacement on the free whitelist features
    x0s = scaler.transform(Xsel)
    advs_s = scaler.transform(np.hstack([advs, Xsel[:, 81:]]))
    linf = np.abs(advs_s[:, cfg["wl"]] - x0s[:, cfg["wl"]])
    displacement = {"mean_linf": float(linf.mean()), "max_linf": float(linf.max()),
                    "p95_linf": float(np.percentile(linf, 95)), "budget_eps": float(args.eps)}
    res = {"seed": args.seed, "split": args.split, "final": bool(args.final), "whitelist": args.whitelist,
           "whitelist_features": [json.load(open(PROC / "feature_names.json", encoding="utf-8"))[i] for i in cfg["wl"]],
           "dependent_features": ["Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"] if 0 in cfg["wl"] else [],
           "eps": args.eps, "steps": args.steps, "alpha": alpha, "train_n": int(len(split["train"])),
           "malicious_total": int(mal.sum()), "originally_correct_attack": int(correct.sum()),
           "selected": int(len(sel)), "asr": asr, "asr_by_class": by_class,
           "accepted": int(accepted.sum()), "rejected": int((~accepted).sum()),
           "acceptance_rate": float(accepted.mean()), "asr_accepted": asr_accepted,
           "clean_metrics": clean_metrics, "adversarial_metrics": adv_metrics,
           "displacement": displacement,
           "attack_time_sec": round(time.time() - t0, 1), "device": device,
           "constraint_note": "All perturbed samples were projected back to nonnegativity, training upper bounds, integer flag counts, and basic IAT/length min<=mean<=max constraints; this is a feature-space simulation, not a packet-level attack."}
    tag = args.tag or f"{args.whitelist}_eps{args.eps}_steps{args.steps}_{args.split}"
    with open(OUTJ / f"E3_attack_{tag}.json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: res[k] for k in ["whitelist", "eps", "steps", "selected", "accepted", "rejected",
                                          "acceptance_rate", "asr", "asr_accepted", "asr_by_class", "attack_time_sec"]},
                     ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
