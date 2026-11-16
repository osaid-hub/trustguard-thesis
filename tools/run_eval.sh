#!/bin/bash
cd ~/trustguard
echo "EVAL START $(date -u +%FT%TZ)"
for rep in 1 2 3 4 5; do
  for s in 1 2 3 4 5 6 7 8 9 10; do
    echo "=== rep $rep scenario $s @ $(date -u +%TZ) ==="
    venv/bin/python3 tools/run_one_trial.py $s
  done
done
for i in $(seq 1 15); do
  echo "=== benign $i @ $(date -u +%TZ) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
echo "EVAL COMPLETE $(date -u +%FT%TZ)"
