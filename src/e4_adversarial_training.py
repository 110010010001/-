# -*- coding: utf-8 -*-
"""E4: adversarial-training defense with M0/M1/M2 fair comparisons (seed0).

M0: standard MLP (loaded from the frozen E1 seed0 model)
M1: random perturbation augmentation on the same whitelist / feasibility set
M2: targeted PGD adversarial augmentation generated online from the current model

Only training-set samples are augmented. dev is used for early stopping. test is
never used to update a model.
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
from torch.utils.data import TensorDataset, DataLoader
from sklearn.metrics import accuracy_score, classification_report, f1_score

from e3_attack import (CLASSES, apply_constraints, attack_batch, whitelist_indices,
                       build_feature_matrix, load_mlp, predict)

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
PROC = ROOT / "data" / "processed"
SPL = ROOT / "data" / "splits"
MODELS = ROOT / "results" / "models"
OUTJ = ROOT / "results" / "json"
CLASS_NAMES = CLASSES


def get_split(seed=0):
    sp = np.load(SPL / f"split_seed{seed}.npz")
    # same benign cap as E1 seed0
    rng = np.random.default_rng(seed + 1000)
    benign = sp["train"][np.load(PROC / "y.npy")[sp["train"]] == 0]
    attack = sp["train"][np.load(PROC / "y.npy")[sp["train"]] != 0]
    tr = np.sort(np.concatenate([rng.choice(benign, 300000, replace=False), attack]))
    return {"train": tr, "dev": sp["dev"], "test": sp["test"]}


def make_mlp(indim=85):
    return nn.Sequential(
        nn.Linear(indim, 256), nn.ReLU(), nn.Dropout(0.2),
        nn.Linear(256, 128), nn.ReLU(), nn.Dropout(0.2),
        nn.Linear(128, 5),
    )


def metrics(y, pred):
    rep = classification_report(y, pred, labels=[0, 1, 2, 3, 4], target_names=CLASSES,
                                output_dict=True, zero_division=0)
    return {"accuracy": float(accuracy_score(y, pred)),
            "macro_f1": float(f1_score(y, pred, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(y, pred, average="weighted", zero_division=0)),
            "benign_fpr": float((pred[y == 0] != 0).mean()),
            "per_class": {c: {"precision": float(rep[c]["precision"]),
                              "recall": float(rep[c]["recall"]),
                              "f1": float(rep[c]["f1-score"])} for c in CLASSES}}


def finalize_adv(x0_full, wl, eps, cfg, scaler, train_hi, rng=None, random_noise=False):
    """Return accepted mask and feasible adversarial full features (numpy)."""
    x0s = scaler.transform(x0_full).astype(np.float32)
    if random_noise:
        noise = rng.uniform(-eps, eps, size=(len(x0_full), len(wl))).astype(np.float32)
        xs = x0s.copy()
        xs[:, wl] = x0s[:, wl] + noise
    else:
        raise ValueError
    xs[:, wl] = np.clip(xs[:, wl], x0s[:, wl] - eps, x0s[:, wl] + eps)
    orig = scaler.inverse_transform(xs)
    orig_num = orig[:, :81].copy()
    # preserve non-whitelist features (no dependent rates in timing_flags)
    keep = set(wl)
    for c in range(81):
        if c not in keep:
            orig_num[:, c] = x0_full[:, c]
    orig_num = apply_constraints(orig_num, cfg, train_hi)
    full = np.hstack([orig_num, x0_full[:, 81:]]).astype(np.float32)
    xf = scaler.transform(full).astype(np.float32)
    x0f = x0s
    disp = np.abs(xf[:, wl] - x0f[:, wl]).max(axis=1)
    within = np.isfinite(orig_num[:, wl]).all(axis=1) & (orig_num[:, wl] >= -1e-6).all(axis=1)
    within &= (orig_num[:, wl] <= train_hi[wl] + 1e-5).all(axis=1)
    accepted = (disp <= eps + 1e-5) & within
    full = np.where(accepted[:, None], full, x0_full)
    return accepted, full.astype(np.float32)


def train_model(model, scaler, Xtr, ytr, Xdv, ydv, class_w, wl, cfg, train_hi,
                mode, lam, eps, steps, alpha, epochs, device, seed, log_every=1):
    """mode: 'clean' | 'random' | 'adv'. Returns best state / stats."""
    rng = np.random.default_rng(seed)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-5)
    lossf = nn.CrossEntropyLoss(weight=torch.tensor(class_w, dtype=torch.float32, device=device))
    ds = TensorDataset(torch.from_numpy(Xtr), torch.from_numpy(ytr.astype(np.int64)))
    dl = DataLoader(ds, batch_size=4096, shuffle=True, num_workers=0)
    Xdv_s = scaler.transform(Xdv).astype(np.float32)
    Xdv_t = torch.from_numpy(Xdv_s).to(device); ydv_t = torch.from_numpy(ydv.astype(np.int64)).to(device)
    best_state = None; best_f1 = -1; best_ep = -1
    t0 = time.time(); accepted_total = 0; aug_total = 0
    for ep in range(epochs):
        model.train()
        for xb_s, yb in dl:
            xb_s = xb_s.to(device); yb = yb.to(device)
            logits = model(xb_s)
            loss_clean = lossf(logits, yb)
            if mode == "clean":
                loss = loss_clean
            else:
                # augment only malicious samples (the E3 threat model is malicious->BENIGN)
                mal = (yb != 0)
                # reconstruct full features from the scaled batch
                xb_full = scaler.inverse_transform(xb_s.detach().cpu().numpy()).astype(np.float32)
                if mal.any():
                    xm = xb_full[mal.cpu().numpy()]
                    ym = yb[mal]
                    if mode == "random":
                        acc, xa = finalize_adv(xm, wl, eps, cfg, scaler, train_hi, rng=rng, random_noise=True)
                    else:
                        # targeted PGD against the current model; target BENIGN
                        xm_cpu = xm
                        model.eval()
                        preds, acc, advnum = attack_batch(model, scaler, xm_cpu, wl, eps, steps, alpha,
                                                          cfg, train_hi, device=device)
                        model.train()
                        xa = np.hstack([advnum, xm[:, 81:]]).astype(np.float32)
                    accepted_total += int(acc.sum()); aug_total += len(acc)
                    # IMPORTANT: the model consumes RobustScaler-scaled features.
                    xa = torch.from_numpy(scaler.transform(xa).astype(np.float32)).to(device)
                    logits_adv = model(xa)
                    loss_adv = lossf(logits_adv, ym)
                    loss = (1.0 - lam) * loss_clean + lam * loss_adv
                else:
                    loss = loss_clean
            opt.zero_grad(); loss.backward(); opt.step()
        model.eval()
        with torch.no_grad():
            pv = []
            for i in range(0, len(Xdv_t), 8192):
                pv.append(model(Xdv_t[i:i + 8192]).argmax(1).cpu().numpy())
            pv = np.concatenate(pv)
        f1 = f1_score(ydv, pv, average="macro", zero_division=0)
        if log_every and (ep % log_every == 0 or ep == epochs - 1):
            print(f"mode={mode} lam={lam} epoch={ep} dev_macro_f1={f1:.5f}", flush=True)
        if f1 > best_f1:
            best_f1 = f1; best_ep = ep
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state); model.to(device); model.eval()
    stats = {"mode": mode, "lambda": lam, "best_epoch": int(best_ep),
             "best_dev_macro_f1": float(best_f1), "train_time_sec": round(time.time() - t0, 1),
             "aug_acceptance": float(accepted_total / aug_total) if aug_total else None}
    return model, stats


def attack_evaluate(model, scaler, Xte_full, yte, wl, cfg, train_hi, eps, steps, alpha,
                    device="cuda"):
    pred0 = predict(model, scaler, Xte_full, device=device)
    clean = metrics(yte, pred0)
    mal = (yte != 0) & (pred0 == yte)
    sel = np.flatnonzero(mal)
    pred_a = []; accs = []; advs = []
    for i in range(0, len(sel), 4096):
        xb = Xte_full[sel[i:i + 4096]]
        pa, acc, fa = attack_batch(model, scaler, xb, wl, eps, steps, alpha, cfg, train_hi, device=device)
        pred_a.append(pa); accs.append(acc); advs.append(fa)
    pred_a = np.concatenate(pred_a); accs = np.concatenate(accs); advs = np.concatenate(advs)
    adv_pred = pred0.copy(); adv_pred[sel] = pred_a
    adv = metrics(yte, adv_pred)
    by_class = {}
    for ci in range(1, 5):
        m = yte[sel] == ci
        if m.any():
            by_class[CLASSES[ci]] = {"n": int(m.sum()), "asr": float((pred_a[m] == 0).mean()),
                                     "accepted": int((accs & m).sum())}
    return {"clean": clean, "adversarial": adv,
            "asr_all_originally_correct": float((pred_a == 0).mean()),
            "asr_accepted": float((pred_a[accs] == 0).mean()) if accs.any() else None,
            "accepted": int(accs.sum()), "rejected": int((~accs).sum()),
            "acceptance_rate": float(accs.mean()), "asr_by_class": by_class,
            "selected_originally_correct_attack": int(len(sel))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--lam", type=float, default=0.5)
    ap.add_argument("--eps", type=float, default=2.0)
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--alpha", type=float, default=0.5)
    ap.add_argument("--epochs", type=int, default=15)
    ap.add_argument("--only", nargs="+", default=["m0", "m1", "m2"])
    args = ap.parse_args()
    device = "cuda" if torch.cuda.is_available() else "cpu"
    rng_seed = args.seed
    torch.manual_seed(rng_seed); np.random.seed(rng_seed)
    X = np.load(PROC / "X_flow.npy", mmap_mode="r")
    p = np.load(PROC / "protocol.npy"); y = np.load(PROC / "y.npy")
    sp = np.load(PROC / "src_port.npy"); dp = np.load(PROC / "dst_port.npy")
    splits = get_split(args.seed)
    tr, dv, te = splits["train"], splits["dev"], splits["test"]
    Xtr = build_feature_matrix(X, p, sp, dp, tr)
    Xdv = build_feature_matrix(X, p, sp, dp, dv)
    Xte = build_feature_matrix(X, p, sp, dp, te)
    ytr = y[tr].astype(np.int64); ydv = y[dv].astype(np.int64); yte = y[te].astype(np.int64)
    scaler = joblib.load(MODELS / f"mlp_scaler_seed{args.seed}.joblib")
    Xtr_s = scaler.transform(Xtr).astype(np.float32)
    train_hi = np.percentile(np.asarray(X[splits["train"]], dtype=np.float32), 99.99, axis=0)
    counts = np.bincount(ytr, minlength=5).astype(np.float64)
    class_w = (counts.sum() / (5 * np.maximum(counts, 1))).astype(np.float32)
    cfg = {"name": "timing_flags", "wl": whitelist_indices("timing_flags")}
    results = {"seed": args.seed, "lambda": args.lam, "eps": args.eps, "steps": args.steps,
               "alpha": args.alpha, "whitelist": "timing_flags", "whitelist_features":
               [json.load(open(PROC / "feature_names.json", encoding="utf-8"))[i] for i in cfg["wl"]],
               "train_n": int(len(tr)), "dev_n": int(len(dv)), "test_n": int(len(te)),
               "class_weights": class_w.tolist(), "models": {}}
    # M0 frozen baseline
    if "m0" in args.only:
        m0_model, _, _ = load_mlp(args.seed); m0_model.to(device)
        res = attack_evaluate(m0_model, scaler, Xte, yte, cfg["wl"], cfg, train_hi,
                              args.eps, args.steps, args.alpha, device=device)
        res["notes"] = "frozen E1 MLP seed0 baseline"
        results["models"]["M0"] = res
        print("M0", {k: res[k] for k in ["asr_all_originally_correct", "asr_accepted", "acceptance_rate"]}, flush=True)
    # M1 random augmentation
    if "m1" in args.only:
        m1_model = make_mlp(Xtr_s.shape[1]).to(device)
        m1_model, stats = train_model(m1_model, scaler, Xtr_s, ytr, Xdv, ydv, class_w,
                                      cfg["wl"], cfg, train_hi, "random", args.lam,
                                      args.eps, args.steps, args.alpha, args.epochs, device, args.seed)
        res = attack_evaluate(m1_model, scaler, Xte, yte, cfg["wl"], cfg, train_hi,
                              args.eps, args.steps, args.alpha, device=device)
        res["training"] = stats
        results["models"]["M1"] = res
        torch.save({"state_dict": m1_model.state_dict(), "in_dim": Xtr_s.shape[1],
                    "hidden": [256, 128], "seed": args.seed, "kind": "M1_random_aug",
                    "lambda": args.lam, "eps": args.eps, "steps": args.steps},
                   MODELS / f"mlp_E4_M1_seed{args.seed}.pt")
        print("M1", {k: res[k] for k in ["asr_all_originally_correct", "asr_accepted", "acceptance_rate"]},
              "train", stats, flush=True)
    # M2 adversarial training
    if "m2" in args.only:
        m2_model = make_mlp(Xtr_s.shape[1]).to(device)
        m2_model, stats = train_model(m2_model, scaler, Xtr_s, ytr, Xdv, ydv, class_w,
                                      cfg["wl"], cfg, train_hi, "adv", args.lam,
                                      args.eps, args.steps, args.alpha, args.epochs, device, args.seed)
        res = attack_evaluate(m2_model, scaler, Xte, yte, cfg["wl"], cfg, train_hi,
                              args.eps, args.steps, args.alpha, device=device)
        res["training"] = stats
        results["models"]["M2"] = res
        torch.save({"state_dict": m2_model.state_dict(), "in_dim": Xtr_s.shape[1],
                    "hidden": [256, 128], "seed": args.seed, "kind": "M2_adversarial",
                    "lambda": args.lam, "eps": args.eps, "steps": args.steps},
                   MODELS / f"mlp_E4_M2_seed{args.seed}.pt")
        print("M2", {k: res[k] for k in ["asr_all_originally_correct", "asr_accepted", "acceptance_rate"]},
              "train", stats, flush=True)
    with open(OUTJ / f"E4_adversarial_training_seed{args.seed}.json", "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print("saved", OUTJ / f"E4_adversarial_training_seed{args.seed}.json", flush=True)


if __name__ == "__main__":
    main()
