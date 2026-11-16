#!/bin/bash
# Round-2 FINAL on the frozen system (tag round2-frozen, trial seed 20261107): 25x scenarios 1-10 + 250 benign,
# interleaved (order seed 1107). Run ONCE. After ANY interruption just run this script again: same cutoff, same order,
# continues after the last saved trial and logs the interruption.
cd ~/trustguard
exec 9>/tmp/tg_trials.lock
flock -n 9 || { echo "another trial loop holds the lock - abort"; exit 1; }
E=~/tg_evidence
tail -n +2 $E/round2_frozen_sha256.txt | sha256sum -c --quiet || { echo "FROZEN-STATE CHECK FAILED - abort"; exit 1; }
echo "frozen-state check: OK (all hashes match round2-frozen)"
if [ ! -f $E/round2_final_cutoff.txt ]; then
  date +%s > $E/round2_final_cutoff.txt
  python3 -c "
import random
L = [str(s) for s in range(1, 11) for _ in range(25)] + ['benign'] * 250
random.Random(1107).shuffle(L); print(' '.join(L))" > $E/round2_final_order.txt
  echo "ROUND2 FINAL START $(date -u +%FT%TZ) cutoff=$(cat $E/round2_final_cutoff.txt)"
fi
CUT=$(cat $E/round2_final_cutoff.txt)
DONE=$(python3 -c "
import glob
c = int('$CUT'); n = 0
for f in glob.glob('evaluation/runs/pilot_dev/*.json'):
    s = f.rsplit('_', 1)[-1].split('.')[0]
    if s.isdigit() and int(s) >= c: n += 1
print(n)")
read -ra ORDER < $E/round2_final_order.txt
[ "$DONE" -gt 0 ] && echo "$(date -u +%FT%TZ) resume: $DONE/${#ORDER[@]} saved, continuing at $((DONE+1))" | tee -a $E/round2_final_interruptions.txt
for ((i=DONE; i<${#ORDER[@]}; i++)); do
  until P=$(pgrep -f "^venv/bin/python3 main.py") && [ "$(ps -o etimes= -p $P | tr -d ' ')" -ge 1900 ]; do sleep 30; done
  until venv/bin/python3 tools/preflight_gate.py; do sleep 60; done
  echo "=== [$((i+1))/${#ORDER[@]}] ${ORDER[$i]} @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py ${ORDER[$i]}
done
date +%s > $E/round2_final_end.txt
echo "ROUND2 FINAL COMPLETE $(date -u +%FT%TZ)"
