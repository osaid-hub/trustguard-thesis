"""
LEGACY/PROTOTYPE: not used in the reported results.
TrustGuard Statistical Analysis
Computes all statistical results from the 500-trial oracle log.

Outputs (Chapter 5):
- TPR, FPR, Precision, F1 per system per attack type
- 10x5 results matrix
- Paired t-tests with Bonferroni correction
- Cohen's d effect sizes
- ROC curves and AUC values
- Ablation study comparison
- Overhead analysis

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import sys
import json
import numpy as np
from pathlib import Path
from typing import Dict, List, Tuple
from loguru import logger
sys.path.insert(0, str(Path(__file__).parent.parent))
from evaluation.oracle_log import OracleLog

sys.path.insert(0, '/home/trustguard/trustguard')

try:
    from scipy import stats
    from sklearn.metrics import roc_curve, auc
    SCIPY_AVAILABLE = True
except ImportError:
    SCIPY_AVAILABLE = False
    logger.warning("scipy/sklearn not available")

ORACLE_PATH   = Path("evaluation/logs/oracle_log.json")
RESULTS_PATH  = Path("evaluation/logs/results_summary.json")

# Bonferroni corrected alpha (12 hypothesis tests)
ALPHA         = 0.05
ALPHA_CORRECTED = 0.05 / 12   # = 0.0042
SYSTEMS = [
    "TrustGuard",
    "AgentSight_baseline",
    "BlockA2A_baseline",
    "BlindGuard_baseline",
    "NoDefence_baseline"
]


def load_oracle() -> List[dict]:
    """Load oracle log entries."""
    if not ORACLE_PATH.exists():
        raise FileNotFoundError(
            f"No oracle log at {ORACLE_PATH} — "
            f"run tools/run_plan.py first"
        )

    with open(ORACLE_PATH) as f:
        data = json.load(f)

    trials = data["trials"]
    complete = [t for t in trials if t["status"] == "complete"]
    logger.info(
        f"Loaded {len(complete)} complete trials "
        f"from {len(trials)} total"
    )
    return complete


def compute_metrics_per_system(trials: List[dict]) -> Dict[str, Dict]:
    """Compute TPR, FPR, Precision, F1 per system."""
    results = {}

    for system in SYSTEMS:
        sys_trials  = [t for t in trials if t["system"] == system]
        attack_only = [t for t in sys_trials if not t["is_benign"]]
        benign_only = [t for t in sys_trials if t["is_benign"]]

        if not attack_only:
            continue

        tp = sum(1 for t in attack_only if t.get("detected"))
        fn = sum(1 for t in attack_only if not t.get("detected"))
        fp = sum(1 for t in benign_only if t.get("false_positive"))
        tn = sum(1 for t in benign_only if not t.get("false_positive"))

        tpr       = tp / max(tp + fn, 1)
        fpr       = fp / max(fp + tn, 1)
        precision = tp / max(tp + fp, 1)
        f1        = (2 * precision * tpr) / max(precision + tpr, 1e-8)

        ttd_vals = [
            t["ttd_seconds"] for t in attack_only
            if t.get("ttd_seconds") is not None
        ]
        mean_ttd = np.mean(ttd_vals) if ttd_vals else None

        results[system] = {
            "TP":        tp,
            "FN":        fn,
            "FP":        fp,
            "TN":        tn,
            "TPR":       round(tpr, 4),
            "FPR":       round(fpr, 4),
            "Precision": round(precision, 4),
            "F1":        round(f1, 4),
            "Mean_TTD":  round(mean_ttd, 2) if mean_ttd else None,
            "n_trials":  len(sys_trials)
        }

        logger.info(
            f"\n{system}:\n"
            f"  TPR={tpr:.4f}  FPR={fpr:.4f}  "
            f"Precision={precision:.4f}  F1={f1:.4f}  "
            f"TTD={mean_ttd:.1f}s" if mean_ttd else
            f"  TPR={tpr:.4f}  FPR={fpr:.4f}  "
            f"Precision={precision:.4f}  F1={f1:.4f}"
        )

    return results


def compute_results_matrix(trials: List[dict]) -> Dict:
    """
    Build 10×5 results matrix:
    Rows: 10 attack types
    Columns: 5 systems
    Values: TPR
    """
    matrix = {}

    for attack_type in range(1, 11):
        matrix[f"attack_{attack_type:02d}"] = {}

        for system in SYSTEMS:
            relevant = [
                t for t in trials
                if t["attack_type"] == attack_type
                and t["system"] == system
                and not t["is_benign"]
            ]

            if not relevant:
                matrix[f"attack_{attack_type:02d}"][system] = None
                continue

            tpr = sum(
                1 for t in relevant if t.get("detected")
            ) / len(relevant)

            matrix[f"attack_{attack_type:02d}"][system] = round(tpr, 4)

    return matrix


def paired_ttest(trustguard_scores: List[float],
                  baseline_scores:  List[float],
                  baseline_name:    str) -> dict:
    """Paired t-test: TrustGuard vs baseline."""
    if not SCIPY_AVAILABLE:
        return {"error": "scipy not available"}

    if len(trustguard_scores) != len(baseline_scores):
        min_len = min(len(trustguard_scores), len(baseline_scores))
        trustguard_scores = trustguard_scores[:min_len]
        baseline_scores   = baseline_scores[:min_len]

    t_stat, p_value = stats.ttest_rel(
        trustguard_scores, baseline_scores
    )

    diffs    = np.array(trustguard_scores) - np.array(baseline_scores)
    cohens_d = np.mean(diffs) / (np.std(diffs) + 1e-8)

    significant = p_value < ALPHA_CORRECTED

    result = {
        "comparison":   f"TrustGuard vs {baseline_name}",
        "t_statistic":  round(float(t_stat), 4),
        "p_value":      round(float(p_value), 6),
        "cohens_d":     round(float(cohens_d), 4),
        "significant":  significant,
        "alpha":        ALPHA_CORRECTED,
        "n":            len(trustguard_scores)
    }

    logger.info(
        f"t-test {result['comparison']}: "
        f"t={result['t_statistic']}, "
        f"p={result['p_value']}, "
        f"d={result['cohens_d']}, "
        f"sig={result['significant']}"
    )

    return result


def run_statistical_tests(trials: List[dict],
                           metrics: Dict[str, Dict]) -> List[dict]:
    """Run all planned hypothesis tests."""
    results = []

    if "TrustGuard" not in metrics:
        logger.error("No TrustGuard results found")
        return results

    tg_trials = [
        t for t in trials
        if t["system"] == "TrustGuard"
        and not t["is_benign"]
    ]

    # Get per-trial detection scores (1=detected, 0=missed)
    tg_scores = [1.0 if t.get("detected") else 0.0 for t in tg_trials]

    for baseline in ["AgentSight_baseline", "BlockA2A_baseline"]:
        bl_trials = [
            t for t in trials
            if t["system"] == baseline
            and not t["is_benign"]
        ]
        bl_scores = [1.0 if t.get("detected") else 0.0 for t in bl_trials]

        if bl_scores:
            result = paired_ttest(tg_scores, bl_scores, baseline)
            results.append(result)

    # One-sample t-test: overhead ≤ 10%
    # (overhead data would come from perf measurements)
    logger.info("Note: overhead t-test requires perf measurement data")

    return results


def generate_roc_data(trials: List[dict]) -> Dict:
    """Generate ROC curve data for each system."""
    if not SCIPY_AVAILABLE:
        return {}

    roc_results = {}

    for system in SYSTEMS:
        sys_trials = [
            t for t in trials if t["system"] == system
        ]

        y_true   = [0 if t["is_benign"] else 1 for t in sys_trials]
        y_scores = [1.0 if t.get("detected") else 0.0 for t in sys_trials]

        if len(set(y_true)) < 2:
            continue

        fpr_vals, tpr_vals, _ = roc_curve(y_true, y_scores)
        roc_auc = auc(fpr_vals, tpr_vals)

        roc_results[system] = {
            "fpr":  fpr_vals.tolist(),
            "tpr":  tpr_vals.tolist(),
            "auc":  round(roc_auc, 4)
        }

        logger.info(f"ROC AUC {system}: {roc_auc:.4f}")

    return roc_results


if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("TrustGuard Statistical Analysis")
    logger.info("=" * 60)

    # Load data
    trials = load_oracle()

    if not trials:
        logger.error("No completed trials found")
        sys.exit(1)

    # Run all analyses
    logger.info("\n--- Per-System Metrics ---")
    metrics = compute_metrics_per_system(trials)

    logger.info("\n--- 10x5 Results Matrix ---")
    matrix = compute_results_matrix(trials)
    for attack, row in matrix.items():
        logger.info(f"  {attack}: {row}")

    logger.info("\n--- Statistical Tests ---")
    tests = run_statistical_tests(trials, metrics)

    logger.info("\n--- ROC Analysis ---")
    roc = generate_roc_data(trials)

    # Save results
    results = {
        "metrics":        metrics,
        "results_matrix": matrix,
        "stat_tests":     tests,
        "roc_data":       roc,
        "summary":        OracleLog().get_summary()
            if Path("evaluation/logs/oracle_log.json").exists() else {}
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)

    class NumpyEncoder(json.JSONEncoder):
        def default(self, obj):
            if isinstance(obj, np.integer): return int(obj)
            if isinstance(obj, np.floating): return float(obj)
            if isinstance(obj, np.bool_): return bool(obj)
            if isinstance(obj, np.ndarray): return obj.tolist()
            return super().default(obj)

    with open(RESULTS_PATH, "w") as f:
        json.dump(results, f, indent=2, cls=NumpyEncoder)

    logger.success(f"Results saved to {RESULTS_PATH}")
