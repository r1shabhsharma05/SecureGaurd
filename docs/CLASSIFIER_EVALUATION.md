# Classifier evaluation — honest numbers

Date: 2026-12-20. Model: `v3_real` (XGBoost, service v2.2.1).
Policy since 2026-12-20: **suggestion-only**. The classifier verdict is
attached to a finding as `ml_prediction`/`ml_confidence`; it never sets
status, never hides or drops a finding. Only a human marks
`ignored`/`false_positive`. This page is why.

## Dataset

222 expert-labeled real findings (38 REAL / 184 FP) from 14 public Node
repos, 0 synthetic rows. Rules covered: `sqli-concat` 218 rows,
`xss-unescaped` 4 rows (0 REAL). Nothing else is evaluated — every other
rule the scanner emits has zero labeled evidence.

Label distribution is repo-confounded: sequelize (90), apostrophe (51)
and knex (28) contribute 169 rows, all FP; the REAL rows come mostly
from deliberately-vulnerable apps (juice-shop, cleartime, blog,
iMessageWebClient, Nodejs-Express-Mysql). A model can score well by
learning "which repo does this look like", not "is this exploitable".

## Random split (shipped numbers, do not quote as production accuracy)

Stratified random 60/20/20 split, test n=45 with only 8 REAL:
first-pass accuracy 0.9556 (precision/recall 0.875, 1 missed REAL).
Second-pass 1.0 reused the same test split after feedback retraining —
not a clean held-out result. Same-repo rows in train and test inflate
both numbers. Thresholds are still the v2 calibration (default 0.70).

## Leave-one-repository-out (2026-12-20)

Script: `backend/services/fp-classifier/evaluate_repo_split.py` — same
XGBoost config and 0.70 decision threshold as production, retrained
holding out one whole repo at a time, pooled over all 222 rows.

| Scope | n | REAL | TP | FN (missed REAL) | FP err | TN | Accuracy | Precision [95% Wilson] | Recall [95% Wilson] |
|---|---|---|---|---|---|---|---|---|---|
| All | 222 | 38 | 24 | **14** | 9 | 175 | 0.896 | 0.727 [0.558, 0.849] | 0.632 [0.473, 0.766] |
| sqli-concat | 218 | 38 | 24 | **14** | 9 | 171 | 0.894 | 0.727 [0.558, 0.849] | 0.632 [0.473, 0.766] |
| xss-unescaped | 4 | 0 | 0 | 0 | 0 | 4 | 1.000 | n/a (no REAL, no positive predictions) | n/a |

Reading: on a repository the model has never seen, it misses **14 of 38
real findings (37%)** at the production threshold. If FALSE_POSITIVE
verdicts auto-ignored findings, roughly a third of real SQL-injection
findings in a new codebase would silently disappear. That is the
evidence for suggestion-only.

Uncertainty is wide: recall's interval spans 0.47–0.77. 38 REAL rows
cannot pin down production performance, and these labels are one
labeling pass over public repos, not independent adjudication.

## What would earn auto-hide back

1. Independently labeled data (second labeler / adjudicated), with REAL
   and FP rows from the *same* repositories so repo identity is not the
   signal.
2. Repo-split evaluation as the headline metric, per rule, with false
   negatives near zero at the chosen threshold and intervals reported.
3. Coverage beyond sqli-concat before any other rule is suppressed.
4. Recalibrated thresholds for the current model (still v2 calibration).

Until then: ranking/suggestion signal only. Counts, alerts and CI
verdicts include ML-suggested FPs until a human triages them.
