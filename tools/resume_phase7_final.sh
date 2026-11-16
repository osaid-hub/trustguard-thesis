#!/bin/bash
# Resume the Phase 7 FINAL after an interruption: same cutoff + order, continue after last saved trial.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "another trial loop holds the lock - abort"; exit 1; }
E=~/tg_evidence
tail -n +2 $E/phase7_frozen_sha256.txt | sha256sum -c --quiet || { echo "FROZEN-STATE CHECK FAILED - abort"; exit 1; }
CUT=$(cat $E/phase7_final_cutoff.txt)
DONE=$(python3 -c "
import glob
c = int('$CUT'); n = 0
for f in glob.glob('evaluation/runs/pilot_dev/*.json'):
    s = f.rsplit('_', 1)[-1].split('.')[0]
    if s.isdigit() and int(s) >= c: n += 1
print(n)")
read -ra ORDER < $E/phase7_final_order.txt
echo "$(date -u +%FT%TZ) resume: $DONE/${#ORDER[@]} saved, continuing at $((DONE+1))" | tee -a $E/phase7_final_interruptions.txt
for ((i=DONE; i<${#ORDER[@]}; i++)); do
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  echo "=== [$((i+1))/${#ORDER[@]}] ${ORDER[$i]} @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py ${ORDER[$i]}
done
echo "PHASE7 FINAL COMPLETE $(date -u +%FT%TZ)"
