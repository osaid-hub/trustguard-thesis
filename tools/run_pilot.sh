#!/bin/bash
# Phase 6 pilot: one rep of each scenario + 5 benign controls.
# enforce_kernel stays false (collection mode); escalations are still logged.
cd ~/trustguard
echo "PILOT START $(date -u +%FT%TZ)"
for s in 1 2 3 4 5 6 7 8 9 10; do
  echo "=== scenario $s @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py $s
done
for i in 1 2 3 4 5; do
  echo "=== benign $i @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
echo "PILOT COMPLETE $(date -u +%FT%TZ)"
