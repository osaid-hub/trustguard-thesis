#!/bin/bash
# Phase 5.5 pilot on the stable (frozen-calibration) detector.
cd ~/trustguard
echo "PILOT2 START $(date -u +%FT%TZ)"
for s in 1 2 3 4 5 6 7 8 9 10; do
  echo "=== scenario $s @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py $s
done
for i in $(seq 1 10); do
  echo "=== benign $i @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
echo "PILOT2 COMPLETE $(date -u +%FT%TZ)"
