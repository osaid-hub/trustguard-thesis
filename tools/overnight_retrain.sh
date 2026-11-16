#!/bin/bash
cd ~/trustguard
CALIB=layer2_trust/models/extractor_calibration.pkl
SINCE=$(python3 -c "import os;print(os.path.getmtime('$CALIB'))")
echo "RETRAIN START $(date -u +%FT%TZ) — collecting ~40min under frozen calibration (since=$SINCE)"
sleep 2400
echo "building training data..."
venv/bin/python3 tools/build_training_data.py --since "$SINCE"
echo "retraining IF + LSTM..."
PYTHONPATH=. venv/bin/python3 tools/train_models.py
echo "RETRAIN COMPLETE $(date -u +%FT%TZ)"
