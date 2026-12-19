"""Leave-one-repository-out evaluation of the FP classifier.

Why: the shipped v3_real metrics come from a stratified RANDOM split of
222 labeled findings. Rows from the same repo land in train and test, so
the model can memorize repo style instead of learning real-vs-FP. This
script retrains the same XGBoost config holding out one whole repository
at a time and reports pooled + per-rule precision/recall, false
negatives (missed REAL findings -- the dangerous error if a verdict ever
hid a finding), and Wilson 95% intervals.

Dataset: datasets/day8/real_findings.csv (222 rows, 38 REAL / 184 FP,
14 repos). No new labels, no synthetic rows.

Run: python evaluate_repo_split.py   (needs pandas, scikit-learn, xgboost)
"""
import math
import os
from collections import defaultdict

import pandas as pd
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from feature_schema import FEATURE_COLS, safe_encode_series

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "datasets", "day8", "real_findings.csv")
# Production decision rule (predict.py): REAL if P(real) >= threshold.
THRESHOLD = 0.70  # thresholds.json default (v2 calibration)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - m), min(1.0, c + m))


def train(X, y):
    n_real, n_fp = int((y == 1).sum()), int((y == 0).sum())
    spw = (n_fp / n_real) if n_real else 1.0
    m = XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1,
                      min_child_weight=1, subsample=0.8,
                      scale_pos_weight=spw, eval_metric="logloss",
                      random_state=42)
    m.fit(X, y)
    return m


def encode(train_df, df):
    out = df.copy()
    for raw, enc in (("rule_id", "rule_id_enc"), ("cwe_id", "cwe_id_enc")):
        le = LabelEncoder().fit(train_df[raw].astype(str))
        out[enc] = safe_encode_series(le, out[raw].astype(str))
    return out


def report(name, y_true, y_pred):
    tp = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 0)
    fp = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 1)
    tn = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    plo, phi = wilson(tp, tp + fp)
    rlo, rhi = wilson(tp, tp + fn)
    acc = (tp + tn) / len(y_true) if y_true else 0.0
    print(f"{name}: n={len(y_true)} REAL={tp + fn} FP={tn + fp} "
          f"TP={tp} FN={fn} FP_err={fp} TN={tn} acc={acc:.3f} "
          f"precision={prec:.3f} [{plo:.3f},{phi:.3f}] "
          f"recall={rec:.3f} [{rlo:.3f},{rhi:.3f}]")
    return tp, fn, fp, tn


def main():
    df = pd.read_csv(DATA)
    df["label"] = df["label"].astype(int)
    repos = sorted(df["source_repo"].unique())
    print(f"dataset: {len(df)} rows, {int(df.label.sum())} REAL / "
          f"{int((1 - df.label).sum())} FP, {len(repos)} repos, "
          f"threshold={THRESHOLD}")
    # Label purity per repo is itself the headline caveat.
    for repo in repos:
        sub = df[df.source_repo == repo]
        print(f"  {repo.split('/')[-1].replace('.git', '')}: "
              f"n={len(sub)} REAL={int(sub.label.sum())} "
              f"FP={int((1 - sub.label).sum())}")

    y_true, y_pred, rules = [], [], []
    for repo in repos:
        test = df[df.source_repo == repo]
        train_df = df[df.source_repo != repo]
        if train_df.label.nunique() < 2:
            print(f"skip {repo}: train split single-class")
            continue
        model = train(encode(train_df, train_df)[FEATURE_COLS],
                      train_df["label"])
        proba = model.predict_proba(encode(train_df, test)[FEATURE_COLS])[:, 1]
        pred = [1 if p >= THRESHOLD else 0 for p in proba]
        y_true += list(test["label"])
        y_pred += pred
        rules += list(test["rule_id"].astype(str))

    print("\nleave-one-repo-out pooled:")
    report("ALL", y_true, y_pred)
    by_rule = defaultdict(lambda: ([], []))
    for r, a, b in zip(rules, y_true, y_pred):
        by_rule[r][0].append(a)
        by_rule[r][1].append(b)
    for rule in sorted(by_rule):
        report(f"rule {rule}", *by_rule[rule])


if __name__ == "__main__":
    main()
