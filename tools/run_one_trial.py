#!/usr/bin/env python3
"""Run ONE real trial. Usage: run_one_trial.py <scenario 1-10 | benign> [trial_id]"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, ".")
from evaluation.config_loader import load
from evaluation.trial_runner import TrialRunner

cfg = load()
scen = None if sys.argv[1] == "benign" else int(sys.argv[1])
tid = sys.argv[2] if len(sys.argv) > 2 else f"smoke_{sys.argv[1]}_{int(time.time())}"
rec = TrialRunner(cfg).run_trial(tid, scen)
out = Path(cfg.get("run.output_dir", str)) / cfg.get("run.name", str)
out.mkdir(parents=True, exist_ok=True)
(out / f"{tid}.json").write_text(json.dumps(rec, indent=2, default=str))
print(json.dumps({k: rec.get(k) for k in ["trial_id", "valid", "scenario", "target", "planned_delay_s",
      "detected", "ttd_s", "tier_reached", "false_positive", "false_positive_agents",
      "collateral_escalations", "invalid_attempts"]}, indent=1, default=str))
print("saved:", out / f"{tid}.json")
