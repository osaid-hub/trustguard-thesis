#!/bin/bash
# Phase 7 baseline + retrain on the realistic workload. Pilot/final data never enter.
cd ~/trustguard
CALIB=layer2_trust/models/extractor_calibration.pkl
echo "PHASE7 RETRAIN START $(date -u +%FT%TZ) - waiting for extractor calibration to freeze"
while [ ! -f "$CALIB" ]; do sleep 30; done
SINCE=$(python3 -c "import os;print(os.path.getmtime('$CALIB'))")
echo "calibration frozen at $SINCE ($(date -u +%FT%TZ)); collecting 4 h of healthy windows"
echo "$SINCE" > ~/tg_evidence/phase7_baseline_since.txt
sleep 14400
echo "building training data..."
venv/bin/python3 tools/build_training_data.py --since "$SINCE"
echo "retraining IF + LSTM..."
PYTHONPATH=. venv/bin/python3 tools/train_models.py
echo "retraining ablation IFs..."
PYTHONPATH=. venv/bin/python3 tools/train_baselines.py
echo "fitting IF quantiles (full + ablations)..."
venv/bin/python3 tools/calibrate_if_quantiles.py --lo 95 --hi 99.5
echo "variance check:"
venv/bin/python3 -c "
import numpy as np
X=np.load('logs/train_data.npz')['X_if']
n=['f1','f2','f3','f4','f5','f6','f7','f8']
print('rows',len(X))
for j in range(8): print(f'  {n[j]} mean={X[:,j].mean():.4f} std={X[:,j].std():.4f} nonzero={np.mean(X[:,j]>1e-9):.3f}')
"
echo "PHASE7 RETRAIN COMPLETE $(date -u +%FT%TZ)"
