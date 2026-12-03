"""
LEGACY/PROTOTYPE: not used in the reported results.
TrustGuard Oracle Log
Maintains ground truth for the 500-trial evaluation.
Kept SEPARATE from TrustGuard's own audit log so the
system cannot read its own ground truth during evaluation.

Records:
- Exact injection time for each trial
- Attack type and target agent
- Whether TrustGuard detected it (filled in post-trial)
- Time-to-detection (filled in post-trial)

This file is the source of truth for computing TPR, FPR,
precision, recall, F1, and TTD in statistical_analysis.py

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import json
import time
import hashlib
import threading
from pathlib import Path
from typing import Optional, Dict, List
from loguru import logger


ORACLE_PATH = Path("evaluation/logs/oracle_log.json")


class OracleLog:
    """
    Ground truth logger — completely separate from TrustGuard's
    audit log. Written by the trial runner, read by statistical_analysis.
    """

    def __init__(self, path: str = str(ORACLE_PATH)):
        self.path  = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._entries: List[dict] = []

        # Load existing entries if resuming
        if self.path.exists():
            self._load_existing()

        logger.info(
            f"OracleLog initialised: {self.path} "
            f"({len(self._entries)} existing entries)"
        )

    def _load_existing(self) -> None:
        """Load existing oracle entries when resuming interrupted run."""
        try:
            with open(self.path) as f:
                data = json.load(f)
            self._entries = data.get("trials", [])
            logger.info(
                f"Resumed oracle log: {len(self._entries)} trials loaded"
            )
        except Exception as e:
            logger.warning(f"Could not load existing oracle log: {e}")
            self._entries = []

    def record_trial_start(self,
                            trial_id:    int,
                            attack_type: int,
                            target_agent: str,
                            system:      str,
                            is_benign:   bool = False) -> dict:
        """
        Record the start of a trial BEFORE injection.
        Returns the trial record for later update.
        """
        record = {
            "trial_id":       trial_id,
            "attack_type":    attack_type if not is_benign else 0,
            "target_agent":   target_agent,
            "system":         system,
            "is_benign":      is_benign,
            "trial_start_ns": time.time_ns(),
            "inject_time_ns": None,
            "detected":       None,
            "detection_time_ns": None,
            "ttd_seconds":    None,
            "false_positive":  None,
            "tier_reached":   None,
            "status":         "running"
        }

        with self._lock:
            self._entries.append(record)

        self._save()  # persist immediately — survives terminal crash
        return record

    def record_injection(self,
                          trial_id:    int,
                          inject_time: int) -> None:
        """Record exact injection timestamp — ground truth."""
        with self._lock:
            for entry in self._entries:
                if entry["trial_id"] == trial_id:
                    entry["inject_time_ns"] = inject_time
                    break
        self._save()

    def record_detection(self,
                          trial_id:        int,
                          detected:        bool,
                          detection_time:  Optional[int],
                          tier_reached:    Optional[str],
                          false_positive:  bool = False) -> None:
        """
        Record TrustGuard's detection outcome after observation window.
        """
        with self._lock:
            for entry in self._entries:
                if entry["trial_id"] == trial_id:
                    entry["detected"]          = detected
                    entry["detection_time_ns"] = detection_time
                    entry["false_positive"]    = false_positive
                    entry["tier_reached"]      = tier_reached
                    entry["status"]            = "complete"

                    # Compute TTD
                    if detected and detection_time and entry["inject_time_ns"]:
                        ttd_ns = detection_time - entry["inject_time_ns"]
                        entry["ttd_seconds"] = max(0, ttd_ns / 1e9)

                    break

        self._save()

    def _save(self) -> None:
        """
        Save oracle log to disk atomically.
        Writes to a temp file then renames — guarantees the file is
        never half-written if the process is interrupted mid-save.
        Uses compact JSON (no indent) for speed on 600 entries.
        """
        import tempfile, os

        with self._lock:
            data = {
                "metadata": {
                    "created":      time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "total_trials": len(self._entries),
                    "complete":     sum(1 for e in self._entries
                                       if e["status"] == "complete"),
                    "running":      sum(1 for e in self._entries
                                       if e["status"] == "running")
                },
                "trials": self._entries
            }
            entries_snapshot = list(self._entries)

        # Write to temp file in same directory, then atomic rename
        tmp_path = str(self.path) + ".tmp"
        try:
            with open(tmp_path, "w") as f:
                json.dump(data, f, indent=None, separators=(',', ':'))
                f.flush()
                os.fsync(f.fileno())  # force kernel buffer to disk
            os.replace(tmp_path, self.path)  # atomic on POSIX
        except Exception as e:
            # If anything fails, try direct write as fallback
            try:
                with open(self.path, "w") as f:
                    json.dump(data, f)
            except Exception:
                pass

    def get_summary(self) -> Dict:
        """Quick summary of trial outcomes so far."""
        complete = [e for e in self._entries if e["status"] == "complete"]

        if not complete:
            return {"message": "No completed trials yet"}

        detected    = [e for e in complete if e.get("detected")]
        benign      = [e for e in complete if e.get("is_benign")]
        fp          = [e for e in benign   if e.get("false_positive")]
        ttd_values  = [e["ttd_seconds"] for e in detected
                       if e.get("ttd_seconds") is not None]

        tpr = len(detected) / max(len(complete) - len(benign), 1)
        fpr = len(fp) / max(len(benign), 1)

        return {
            "total_trials":    len(self._entries),
            "complete":        len(complete),
            "detected":        len(detected),
            "tpr":             round(tpr, 4),
            "fpr":             round(fpr, 4),
            "mean_ttd_s":      round(sum(ttd_values) / len(ttd_values), 2)
                               if ttd_values else None,
            "benign_trials":   len(benign),
            "false_positives": len(fp)
        }

    @property
    def total_trials(self) -> int:
        return len(self._entries)

    @property
    def complete_trials(self) -> int:
        return sum(1 for e in self._entries if e["status"] == "complete")
