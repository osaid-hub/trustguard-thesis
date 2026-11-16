#!/bin/bash
# Round-2 live/replay EQUIVALENCE check (20 benign + 1x scenarios 1-10, order seed 1106).
# Not used for selection or tuning; reported in the development history only.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "lock held - abort"; exit 1; }
echo "waiting for TrustGuard cold-start grace (>= 1900 s uptime) ..."
until P=$(pgrep -f "^venv/bin/python3 main.py") && [ "$(ps -o etimes= -p $P | tr -d ' ')" -ge 1900 ]; do sleep 30; done
date +%s > ~/tg_evidence/round2_verify_cutoff.txt
ORDER=$(python3 -c "
import random
L = [str(s) for s in range(1, 11)] + ['benign'] * 20
random.Random(1106).shuffle(L); print(' '.join(L))")
echo "$ORDER" > ~/tg_evidence/round2_verify_order.txt
echo "ROUND2 VERIFY START $(date -u +%FT%TZ) cutoff=$(cat ~/tg_evidence/round2_verify_cutoff.txt)"
i=0
for t in $ORDER; do
  i=$((i+1))
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  echo "=== [$i/30] $t @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py $t
done
date +%s > ~/tg_evidence/round2_verify_end.txt
echo "ROUND2 VERIFY COMPLETE $(date -u +%FT%TZ)"
