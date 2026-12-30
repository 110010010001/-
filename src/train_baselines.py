# -*- coding: utf-8 -*-
"""E1 baseline models on improved CICIDS2017 (F1 flow features + protocol).

Usage:
  python src/train_baselines.py --models lr rf xgb mlp --seed 0 --benign-cap 300000
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix, f1_score)
from sklearn.preprocessing import RobustScaler

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
PROC = ROOT / "data" / "processed"
SPL = ROOT / "data" / "splits"
OUTJ = ROOT / "results" / "json"
OUTT = ROOT / "results" / "tables"
OUTP = ROOT / "results" / "predictions"
for d in (OUTJ, OUTT, OUTP):
    d.mkdir(parents=True, exist_ok=True)
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def load_arrays():
    X = np.load(PROC / "X_flow.npy", mmap_mode="r")
    p = np.load(PROC / "protocol.npy")
    y = np.load(PROC / "y.npy")
    sp = np.load(PROC / "src_port.npy")
    dp = np.load(PROC / "dst_port.npy")
    return X, p, y, sp, dp


def build_features(X, p, sp, dp, idx, mode="F1"):
    x = np.asarray(X[idx], dtype=np.float32)
    oh = np.eye(4, dtype=np.float32)[p[idx]]
    parts = [x, oh]
    if mode == "F2":
        parts += [sp[idx].astype(np.float32)[:, None], dp[idx].astype(np.float32)[:, None]]
    return np.hstack(parts).astype(np.float32)


def names_for(mode="F1"):
    names = json.load(open(PROC / "feature_names.json", encoding="utf-8"))
    names = names + ["Protocol_6", "Protocol_17", "Protocol_0", "Protocol_1"]
    if mode == "F2":
        names += ["Src Port", "Dst Port"]
    return names


def cap_training(idx, y, cap, seed):
    if cap is None:
        return idx
    rng = np.random.default_rng(seed + 1000)
    benign = idx[y[idx] == 0]
    attack = idx[y[idx] != 0]
    if len(benign) <= cap:
        return np.sort(idx)
    keep = rng.choice(benign, size=cap, replace=False)
    return np.sort(np.concatenate([keep, attack]))


def evaluate(y_true, pred, model, seed, feat_mode, train_n, t_train):
    report = classification_report(y_true, pred, labels=list(range(5)), target_names=CLASSES,
                                   output_dict=True, zero_division=0)
    cm = confusion_matrix(y_true, pred, labels=list(range(5)))
    out = {
        "model": model, "seed": int(seed), "feature_mode": feat_mode,
        "train_n": int(train_n), "test_n": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, pred)),
        "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, pred, average="weighted", zero_division=0)),
        "benign_fpr": float((pred[y_true == 0] != 0).mean()),
        "per_class": {c: {k: float(v) for k, v in report[c].items()} for c in CLASSES},
        "confusion_matrix": cm.tolist(),
        "train_time_sec": round(t_train, 1),
    }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+", default=["lr", "rf", "xgb", "mlp"])
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--benign-cap", type=int, default=300000)
    ap.add_argument("--epochs", type=int, default=15)
    ap.add_argument("--rf-trees", type=int, default=150)
    ap.add_argument("--save-model", action="store_true")
    args = ap.parse_args()
    X, p, y, sp, dp = load_arrays()
    split = np.load(SPL / f"split_seed{args.seed}.npz")
    tr = cap_training(split["train"], y, args.benign_cap, args.seed)
    dv = split["dev"]
    te = split["test"]
    print("train", len(tr), "dev", len(dv), "test", len(te), "class train", np.bincount(y[tr]).tolist(), flush=True)
    mode = "F1"
    fnames = names_for(mode)
    Xtr = build_features(X, p, sp, dp, tr, mode)
    Xdv = build_features(X, p, sp, dp, dv, mode)
    Xte = build_features(X, p, sp, dp, te, mode)
    ytr, ydv, yte = y[tr].astype(np.int64), y[dv].astype(np.int64), y[te].astype(np.int64)
    print("X shapes", Xtr.shape, Xdv.shape, Xte.shape, flush=True)
    # scale (fit on train only); robust scaling helps heavy-tailed flow features
    scaler = RobustScaler(quantile_range=(10, 90))
    Xtr_s = scaler.fit_transform(Xtr).astype(np.float32)
    Xdv_s = scaler.transform(Xdv).astype(np.float32)
    Xte_s = scaler.transform(Xte).astype(np.float32)
    counts = np.bincount(ytr, minlength=5).astype(np.float64)
    class_w = counts.sum() / (5 * np.maximum(counts, 1))
    sample_w = class_w[ytr].astype(np.float32)
    print("class weights", class_w.tolist(), flush=True)
    for model in args.models:
        t0 = time.time()
        if model == "lr":
            from sklearn.linear_model import LogisticRegression
            clf = LogisticRegression(max_iter=1000, solver="lbfgs", class_weight="balanced",
                                     n_jobs=1, random_state=args.seed)
            clf.fit(Xtr_s, ytr)
            pred = clf.predict(Xte_s)
            train_n = len(tr)
        elif model == "rf":
            from sklearn.ensemble import RandomForestClassifier
            clf = RandomForestClassifier(n_estimators=args.rf_trees, n_jobs=-1, random_state=args.seed,
                                         min_samples_leaf=1, class_weight="balanced_subsample")
            clf.fit(Xtr, ytr)
            pred = clf.predict(Xte)
            train_n = len(tr)
        elif model == "xgb":
            from xgboost import XGBClassifier
            clf = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8,
                                colsample_bytree=0.8, tree_method="hist", n_jobs=8,
                                random_state=args.seed, eval_metric="mlogloss")
            clf.fit(Xtr, ytr, sample_weight=sample_w)
            pred = clf.predict(Xte)
            train_n = len(tr)
        elif model == "mlp":
            import torch
            import torch.nn as nn
            from torch.utils.data import TensorDataset, DataLoader
            torch.manual_seed(args.seed); np.random.seed(args.seed)
            dev = "cuda" if torch.cuda.is_available() else "cpu"
            def to_t(a, dtype=torch.float32):
                return torch.from_numpy(np.ascontiguousarray(a)).to(dtype=dtype, device=dev)
            ds_tr = TensorDataset(to_t(Xtr_s), to_t(ytr, torch.long))
            dl_tr = DataLoader(ds_tr, batch_size=4096, shuffle=True, num_workers=0)
            # dev tensors for early stopping
            Xdv_t = to_t(Xdv_s); ydv_t = to_t(ydv, torch.long)
            Xte_t = to_t(Xte_s); yte_t = to_t(yte, torch.long)
            model_t = nn.Sequential(
                nn.Linear(Xtr_s.shape[1], 256), nn.ReLU(), nn.Dropout(0.2),
                nn.Linear(256, 128), nn.ReLU(), nn.Dropout(0.2),
                nn.Linear(128, 5),
            ).to(dev)
            opt = torch.optim.Adam(model_t.parameters(), lr=1e-3, weight_decay=1e-5)
            lossf = nn.CrossEntropyLoss(weight=to_t(class_w))
            best_state = None; best_f1 = -1; best_epoch = -1
            for ep in range(args.epochs):
                model_t.train()
                for xb, yb in dl_tr:
                    opt.zero_grad(); out = model_t(xb); loss = lossf(out, yb); loss.backward(); opt.step()
                model_t.eval()
                preds = []
                with torch.no_grad():
                    for i in range(0, len(Xdv_t), 8192):
                        preds.append(model_t(Xdv_t[i:i+8192]).argmax(1).cpu().numpy())
                pv = np.concatenate(preds)
                f1 = f1_score(ydv, pv, average="macro", zero_division=0)
                print(f"mlp epoch {ep} dev_macro_f1 {f1:.4f}", flush=True)
                if f1 > best_f1:
                    best_f1 = f1; best_epoch = ep
                    best_state = {k: v.detach().cpu().clone() for k, v in model_t.state_dict().items()}
            if best_state is not None:
                model_t.load_state_dict(best_state); model_t.to(dev)
            preds = []
            model_t.eval()
            with torch.no_grad():
                for i in range(0, len(Xte_t), 8192):
                    preds.append(model_t(Xte_t[i:i+8192]).argmax(1).cpu().numpy())
            pred = np.concatenate(preds)
            train_n = len(tr)
            res_extra = {"best_dev_macro_f1": float(best_f1), "best_epoch": int(best_epoch), "device": dev}
            if args.save_model:
                import joblib
                mdl_dir = ROOT / "results" / "models"
                mdl_dir.mkdir(parents=True, exist_ok=True)
                torch.save({
                    "state_dict": best_state,
                    "in_dim": int(Xtr_s.shape[1]),
                    "hidden": [256, 128],
                    "classes": CLASSES,
                    "feature_mode": mode,
                    "class_weights": class_w.tolist(),
                    "best_epoch": int(best_epoch),
                    "best_dev_macro_f1": float(best_f1),
                    "seed": int(args.seed),
                }, mdl_dir / f"mlp_seed{args.seed}.pt")
                joblib.dump(scaler, mdl_dir / f"mlp_scaler_seed{args.seed}.joblib")
                with open(mdl_dir / f"mlp_seed{args.seed}.json", "w", encoding="utf-8") as f:
                    json.dump({"feature_names": fnames, "feature_mode": mode,
                               "seed": int(args.seed), "train_n": int(len(tr)),
                               "best_epoch": int(best_epoch), "best_dev_macro_f1": float(best_f1)},
                              f, ensure_ascii=False, indent=2)
            print("mlp best", res_extra, flush=True)
        else:
            raise ValueError(model)
        res = evaluate(yte, pred, model, args.seed, mode, train_n, time.time() - t0)
        if model == "mlp":
            res.update(res_extra)
        with open(OUTJ / f"E1_baseline_{model}_seed{args.seed}.json", "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
        # save test prediction distribution / predictions for seed0
        if args.seed == 0:
            np.save(OUTP / f"{model}_test_pred_seed0.npy", pred.astype(np.int8))
        print(model, json.dumps({k: res[k] for k in ["accuracy", "macro_f1", "weighted_f1", "benign_fpr", "train_time_sec"]}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
