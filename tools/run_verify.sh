#!/bin/bash
cd ~/trustguard
echo "VERIFY START $(date -u +%FT%TZ)"
for s in 1 2 3 4 5 6 7 8 9 10; do
  echo "=== scenario $s @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py $s
done
for i in $(seq 1 10); do
  echo "=== benign $i @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
echo "VERIFY COMPLETE $(date -u +%FT%TZ)"
