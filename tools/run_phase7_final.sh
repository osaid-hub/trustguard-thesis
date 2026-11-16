#!/bin/bash
# Phase 7 FINAL evaluation on the FROZEN system (tag phase7-frozen, trial seed 20261103):
# 10x each of scenarios 1-10 + 100 benign, interleaved (order seed 1103). Run ONCE. Report as-is.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "another trial loop holds the lock - abort"; exit 1; }
if ! tail -n +2 ~/tg_evidence/phase7_frozen_sha256.txt | sha256sum -c --quiet; then
  echo "FROZEN-STATE CHECK FAILED - files differ from phase7-frozen. Abort."; exit 1; fi
echo "frozen-state check: OK (all hashes match phase7-frozen)"
date +%s > ~/tg_evidence/phase7_final_cutoff.txt
ORDER=$(python3 -c "
import random
L = [str(s) for s in range(1, 11) for _ in range(10)] + ['benign'] * 100
random.Random(1103).shuffle(L); print(' '.join(L))")
echo "$ORDER" > ~/tg_evidence/phase7_final_order.txt
echo "PHASE7 FINAL START $(date -u +%FT%TZ) cutoff=$(cat ~/tg_evidence/phase7_final_cutoff.txt)"
i=0
for t in $ORDER; do
  i=$((i+1))
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  echo "=== [$i/200] $t @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py $t
done
echo "PHASE7 FINAL COMPLETE $(date -u +%FT%TZ)"
