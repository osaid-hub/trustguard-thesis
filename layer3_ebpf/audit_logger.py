"""
TrustGuard Audit Logger
Writes tamper-resistant, chained JSON audit logs.
Each entry contains a SHA-256 hash of the previous entry,
creating an immutable chain — consistent with EU AI Act Article 61
forensic audit trail requirements.
Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Dict, Optional
from loguru import logger


class AuditLogger:
    """
    Writes append-only, hash-chained audit logs to JSON.
    Thread-safe — multiple layers can log concurrently.
    """

    def __init__(self, log_path: str = "logs/audit_log.json"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._previous_hash = "genesis"
        self._entry_count = 0

        # Resume chain if log exists
        if self.log_path.exists():
            self._resume_chain()

        logger.info(f"AuditLogger initialised: {self.log_path}")
        logger.info(f"Chain starts at entry #{self._entry_count}")

    def _resume_chain(self) -> None:
        """Read last entry to resume the hash chain."""
        try:
            with open(self.log_path, "r") as f:
                lines = f.readlines()
            if lines:
                last = json.loads(lines[-1])
                self._previous_hash = last.get("hash", "genesis")
                self._entry_count   = last.get("entry_id", 0)
                logger.info(f"Resuming audit chain from entry #{self._entry_count}")
        except Exception as e:
            logger.warning(f"Could not resume chain: {e} — starting fresh")

    def log_trust_event(self,
                        agent_id:  str,
                        ns_id:     int,
                        T_score:   float,
                        A_IF:      float,
                        D_LSTM:    float,
                        tier:      str,
                        alpha:     float = 0.5) -> str:
        """
        Log a trust scoring event.
        Called by Layer 2 every 10 seconds per agent.
        Returns the hash of this entry.
        """
        entry = {
            "entry_id":       self._entry_count + 1,
            "event_type":     "TRUST_SCORE",
            "timestamp_ns":   time.time_ns(),
            "timestamp_iso":  time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "agent_id":       agent_id,
            "ns_id":          ns_id,
            "T_score":        round(T_score, 6),
            "A_IF":           round(A_IF, 6),
            "D_LSTM":         round(D_LSTM, 6),
            "alpha":          alpha,
            "tier":           tier,
            "previous_hash":  self._previous_hash
        }
        return self._write_entry(entry)

    def log_enforcement_event(self,
                               agent_id:   str,
                               ns_id:      int,
                               from_tier:  str,
                               to_tier:    str,
                               T_score:    float,
                               reason:     str = "") -> str:
        """
        Log an enforcement tier change.
        Called whenever PolicyTranslator changes an agent's tier.
        """
        entry = {
            "entry_id":      self._entry_count + 1,
            "event_type":    "ENFORCEMENT_CHANGE",
            "timestamp_ns":  time.time_ns(),
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "agent_id":      agent_id,
            "ns_id":         ns_id,
            "from_tier":     from_tier,
            "to_tier":       to_tier,
            "T_score":       round(T_score, 6),
            "reason":        reason,
            "previous_hash": self._previous_hash
        }
        return self._write_entry(entry)

    def log_attack_injection(self,
                              trial_id:    int,
                              attack_type: int,
                              agent_id:    str,
                              inject_time: int) -> str:
        """
        Log attack injection events — for oracle log only.
        Written separately so TrustGuard cannot read its own
        ground truth during evaluation.
        """
        entry = {
            "entry_id":      self._entry_count + 1,
            "event_type":    "ATTACK_INJECTION",
            "timestamp_ns":  time.time_ns(),
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "trial_id":      trial_id,
            "attack_type":   attack_type,
            "target_agent":  agent_id,
            "inject_time_ns": inject_time,
            "previous_hash": self._previous_hash
        }
        return self._write_entry(entry)

    def log_system_event(self,
                          event_type: str,
                          details:    Dict) -> str:
        """Log system-level events (startup, shutdown, errors)."""
        entry = {
            "entry_id":      self._entry_count + 1,
            "event_type":    event_type,
            "timestamp_ns":  time.time_ns(),
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "details":       details,
            "previous_hash": self._previous_hash
        }
        return self._write_entry(entry)

    def _write_entry(self, entry: Dict) -> str:
        """Write entry to log with hash chain. Thread-safe."""
        with self._lock:
            # Compute hash of this entry
            entry_str = json.dumps(entry, sort_keys=True)
            entry_hash = hashlib.sha256(entry_str.encode()).hexdigest()
            entry["hash"] = entry_hash

            # Write to file
            with open(self.log_path, "a") as f:
                f.write(json.dumps(entry) + "\n")

            # Update chain state
            self._previous_hash = entry_hash
            self._entry_count   = entry["entry_id"]

            return entry_hash

    def verify_chain(self) -> bool:
        """
        Verify the entire audit log chain has not been tampered with.
        Returns True if chain is intact, False if any entry was modified.
        """
        logger.info("Verifying audit log chain integrity...")

        try:
            with open(self.log_path, "r") as f:
                lines = f.readlines()

            prev_hash = "genesis"

            for i, line in enumerate(lines):
                entry = json.loads(line)
                stored_hash = entry.pop("hash")

                if entry.get("previous_hash") != prev_hash:
                    logger.error(
                        f"Chain broken at entry #{i+1}: "
                        f"previous_hash mismatch"
                    )
                    return False

                computed = hashlib.sha256(
                    json.dumps(entry, sort_keys=True).encode()
                ).hexdigest()

                if computed != stored_hash:
                    logger.error(
                        f"Hash mismatch at entry #{i+1}: "
                        f"entry was modified"
                    )
                    return False

                prev_hash = stored_hash

            logger.success(
                f"Audit chain verified: {len(lines)} entries intact"
            )
            return True

        except Exception as e:
            logger.error(f"Chain verification failed: {e}")
            return False

    def get_recent_events(self, n: int = 50) -> list:
        """Return the last n audit log entries — for dashboard."""
        try:
            with open(self.log_path, "r") as f:
                lines = f.readlines()
            return [json.loads(line) for line in lines[-n:]]
        except Exception:
            return []

    @property
    def entry_count(self) -> int:
        return self._entry_count
