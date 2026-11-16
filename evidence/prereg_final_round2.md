# TrustGuard round-2 FINAL evaluation - pre-registration (2026-11-07, before the first trial)
System: tag round2-frozen. C2 layer-weighted fusion T = 0.2(1-A_kernel) + 0.2(1-A_app) + 0.6(1-D_LSTM), min-max;
policy 2-of-3 escalation, theta_high 0.80, theta_low 0.35, policy clock in windows (fix F1); enforcement observe-only.
Ablations (same rule, same pilot, fix F1): kernel-only min-max sustained theta 0.58; app-only min-max sustained theta 0.54.
Selected on the Phase 7 pilot only (prereg_dev_round2.md); live/replay equivalence verified on 30 trials (100%).

Design: 250 attack (25 x scenarios 1-10) + 250 benign = 500 trials, interleaved, order seed 1107, trial seed 20261107.
Observation window 300 s. Run once. On interruption: resume with the same order; interruption logged.
Gates before every trial: containers up >= 90 min; TrustGuard up >= 1900 s (cold-start grace); status fresh.
Exclusions (fixed): invalid trials (harness readiness failure); trials overlapping a kernel soft lockup.

Primary outcomes: TrustGuard = live audit-log judgement; ablations = live baseline_tiers.jsonl, same judging window.
Analysis (fixed): TPR/FPR with Wilson 95% CIs; precision; F1; exact McNemar vs each ablation for detections and
false positives (Bonferroni alpha = 0.0125); TPR at matched FPR <= 5/10/15/20% with out-of-bag stratified bootstrap
(2000 resamples, seed 20261110) and paired differences; threshold-free trial-level AUC (1 - min 3-window rolling
trust) with bootstrap CI and paired difference; TTD from attack injection (Chapter 3 definition) and from infection;
per-scenario detection (descriptive); CPU and memory overhead re-measured on the frozen system.
Hypothesis decisions: H1/H2 'supported' only if BOTH the frozen-point McNemar (detections) is significant AND the
matched-FPR <= 10% out-of-bag difference has a 95% CI above 0. One without the other = 'partially supported'.
H3 supported if TrustGuard CPU <= 10% (and reported against the < 5% target, with denominators stated).
Everything is reported as measured, including the former 200-trial run as development history.
