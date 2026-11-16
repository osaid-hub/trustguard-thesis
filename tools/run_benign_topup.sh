#!/bin/bash
# Phase 7 benign PILOT top-up: more benign windows to place theta reliably.
# Pilot data only - never part of the final evaluation.
cd ~/trustguard
date +%s > ~/tg_evidence/benign_topup_cutoff.txt
echo "BENIGN TOPUP START $(date -u +%FT%TZ) cutoff=$(cat ~/tg_evidence/benign_topup_cutoff.txt)"
for i in $(seq 1 50); do
  echo "=== benign $i/50 @ $(date -u +%T) ==="
  venv/bin/python3 tools/run_one_trial.py benign
done
echo "BENIGN TOPUP COMPLETE $(date -u +%FT%TZ)"
