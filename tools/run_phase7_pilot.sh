#!/bin/bash
# Phase 7 PILOT on the realistic workload: 10x each of scenarios 1-10 + 80 benign,
# in a fixed random interleaved order (seed 7). Pilot data only - never reported as final.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "another trial loop holds the lock - abort"; exit 1; }
date +%s > ~/tg_evidence/phase7_pilot_cutoff.txt
ORDER=$(python3 -c "
import random
L = [str(s) for s in range(1, 11) for _ in range(10)] + ['benign'] * 80
random.Random(7).shuffle(L); print(' '.join(L))")
echo "$ORDER" > ~/tg_evidence/phase7_pilot_order.txt
echo "PHASE7 PILOT START $(date -u +%FT%TZ) cutoff=$(cat ~/tg_evidence/phase7_pilot_cutoff.txt)"
i=0
for t in $ORDER; do
  i=$((i+1))
  echo "=== [$i/180] $t @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py $t
done
echo "PHASE7 PILOT COMPLETE $(date -u +%FT%TZ)"
