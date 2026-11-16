#!/bin/bash
# Environment shakedown: 5 benign trials on the frozen system. EXCLUDED from all results.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "lock held - abort"; exit 1; }
date +%s > ~/tg_evidence/phase7_shakedown_cutoff.txt
echo "SHAKEDOWN START $(date -u +%FT%TZ)"
for i in 1 2 3 4 5; do
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  echo "=== shakedown benign $i/5 @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
date +%s > ~/tg_evidence/phase7_shakedown_end.txt
echo "SHAKEDOWN COMPLETE $(date -u +%FT%TZ)"
