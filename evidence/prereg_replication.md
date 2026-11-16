# TrustGuard round-2 REPLICATION block - pre-registration (2026-11-13, before the first trial)
Requested by the supervisor. Purpose: a confirmatory test of performance on a healthy host, replacing reliance on
the post-hoc segment-2 exclusion.
System: round2-frozen unchanged (C2 fusion, theta_high 0.80, 2-of-3, window clock; ablations kernel 0.58, app 0.54).
Only change: trial seed 20261112. Design: 100 attack (10 x scenarios 1-10) + 100 benign, interleaved, order seed 1112.
Gates before EVERY trial: containers up >= 90 min; TrustGuard up >= 1900 s; status fresh; and FEATURE-HEALTH GATE:
median f4 over the last 15 min of non-grace windows (all agents, >= 200 windows) <= 0.10. Threshold fixed from
Table 4.11 (healthy f4 ~0.035, faulty segment 0.244). If the health gate holds trials, the host is rebooted; trials
are never excluded after the fact for health reasons. Exclusions (fixed): invalid trials; soft-lockup overlap.
Analysis (fixed): identical to prereg_final_round2.md (frozen-point TPR/FPR with Wilson CIs, McNemar, out-of-bag
matched-FPR, AUC, TTD). Confirmatory claims: (a) TrustGuard FPR at the frozen point <= 0.10 (upper Wilson bound
reported); (b) TrustGuard minus kernel-only out-of-bag TPR at FPR <= 10% has a 95% CI above 0.
Reporting: this block is reported in full whatever it shows, as a separate confirmatory block next to the 500-trial
primary result (never pooled into it, and the 500-trial result is never removed).
