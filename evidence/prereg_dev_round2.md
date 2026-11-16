# TrustGuard development round 2 - pre-registration (written before any candidate is scored)
Date: 2026-11-06. Frozen final run of 200 trials (phase7-frozen) is reclassified as DEVELOPMENT data.

## Data roles
- SELECT set: Phase 7 pilot (100 attack / 80 benign). Candidates and thresholds chosen here only.
- CHECK set: former final run (99 attack / 99 benign). Used once, to check the chosen candidate; never to choose.
- FINAL: a fresh run of 500 trials (250 attack, 25 per scenario; 250 benign), new seed, after freezing.

## Fixes applied to every detector (robustness, not tuning)
- F1 Time-based policy rules count windows, not seconds (sustained-for-H = 2 consecutive windows),
     removing millisecond timing sensitivity found on 2026-11-06.

## Candidates (fusion of evidence; all use the same frozen models and features)
- C0 current: T = a(1-A_IF_all8) + (1-a)(1-D_LSTM)
- C1 layer-min: T = min(1-A_kernel, 1-A_app, 1-D_LSTM)         (alert if any layer is anomalous)
- C2 layer-weighted: T = w_k(1-A_kernel) + w_a(1-A_app) + w_d(1-D_LSTM), w on a 0.1 grid summing to 1
- C3 kernel-anchored: T = min(1-A_kernel, a(1-A_IF_all8) + (1-a)(1-D_LSTM))
- C4 kernel-only ablation and C5 app-only ablation are re-selected with the SAME rule for comparison.
Search per candidate: normalisation {minmax, quantile} x escalation {sustained, 2/3, 2/4, 3/4, 3/5}
x theta_high 0.40-0.95 step 0.01 (x weights/alpha where the candidate has them).

## Selection rule (fixed)
Primary: highest pilot TPR with pilot FPR <= 0.05 at theta AND theta+0.01 (robust rule, stricter budget).
Tie-break: lower pilot FPR, then fewer parameters.
A new candidate replaces C0 only if its out-of-bag bootstrap TPR at FPR <= 5% on the SELECT set
exceeds C0's by >= 0.05. Otherwise C0 is kept (with fix F1).

## Reporting
Every candidate's SELECT and CHECK results are reported in the development history, including losers.
The FINAL run is executed once and reported in full whatever it shows.
