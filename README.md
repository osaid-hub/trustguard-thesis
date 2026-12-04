# TrustGuard: cross-layer trust framework for shadow-agent detection

MSc thesis artefact (MACS999/MDT999, Applied Cybersecurity, UOWD).
**Public research artefact accompanying the thesis.** All results are in `evidence/` and are reproduced by the scripts below. This README states no headline result values; see the thesis for results.

Thesis: TrustGuard: An Integrated eBPF and Multi-Agent Trust Framework for Real-Time Shadow Agent Detection (MSc, UOWD, 2026). Related paper accepted at IEEE MoSICom 2026.

---

## 1. What TrustGuard is

TrustGuard monitors a multi-agent system at two layers.
- **Kernel layer:** eBPF observation of system calls, TCP bytes per peer and file-open path prefixes, per agent network namespace.
- **Application layer:** inter-agent messages, response times, task outcomes and message content.

**Each 10-second window**, it does the following:
1. computes eight features per agent (f1–f8);
2. scores them with Isolation Forests on the kernel and application feature subsets, plus an LSTM next-window predictor;
3. fuses the three into a trust score T;
4. maps T to an enforcement tier (MONITOR, THROTTLE, QUARANTINE) through an EMA-smoothed, hysteresis-and-persistence policy.

The tiers are designed to be enforced by a BPF LSM program. **In every evaluated run enforcement was in collection mode** (see §8).

The evaluation compares TrustGuard with two single-layer ablations measured live on the same trials: kernel-only (f4–f6) and app-only (f1–f3, f7, f8). The ablations are same-trial stand-ins for the layer-specific systems discussed in the thesis; **they are not re-implementations of those systems.**

### Detection definitions

- **TrustGuard true positive:** counts the **target agent only**. An attack trial is detected if the target escalates (THROTTLE or QUARANTINE) at or after injection (`evaluation/trial_runner.py:243-246`).
- **Kernel-only and application-only ablations:** count **any compromised agent** (the target or an infected peer) that escalates at or after its own infection time (`judge_live` in `tools/round2_final_analysis.py` / `tools/repl_analysis.py`).
- **Time to detection (TTD):** from injection to the first escalation of any compromised agent. In the primary run this gives n = 183 TTD values against 182 TrustGuard detections (one trial in which only an infected peer escalated); in the replication both are 66.
- **LSTM drift score:** e_t is the mean squared error of the LSTM's next-window prediction over the eight features, and D_t = clip((e_t − e_lo) / (e_hi − e_lo), 0, 1), with e_lo = 0.023 (95th percentile) and e_hi = 0.120 (99.9th percentile) of the healthy training errors (`layer2_trust/lstm_model.py:95-114, 145-147`; values stored in the frozen `lstm_weights.pt`).

---

## 2. Repository map

| Path | Contents |
|---|---|
| `main.py` | Live pipeline (`TrustGuard` class): features → IF/LSTM → fusion → policy → audit log; also runs both ablations |
| `layer1_agents/` | Docker testbed: orchestrator + 4 scripted agents (`agent_base/`), `docker-compose.yml` + `.override.yml` (pins 172.18.0.2–6) |
| `layer2_trust/` | `feature_extractor.py` (f1–f8), `isolation_forest.py`, `lstm_model.py`, `trust_fusion.py`, `policy_translator.py`, `host_telemetry.py`. Models are **not** in git (release asset) |
| `layer3_ebpf/` | `observe/` (syscall / TCP / file-open probe), `enforce/` (BPF LSM tiers + test scripts), loaders, `audit_logger.py` (hash-chained audit log). `trustguard.bpf.c` and `probe/` are early prototypes |
| `config/` | `trustguard_config.yaml` (model, fusion and policy parameters), `trial_config.yaml` (trial protocol and seed), `attack_playbooks.d/` (attack scenario playbooks) |
| `evaluation/` | `trial_runner.py` (trial protocol and detection judgement), `attack_engine/` and `attack_injection/` (in-container attack execution), `runs/pilot_dev/*.json` (every trial record), `legacy_do_not_use/` (historical, superseded) |
| `tools/` | Analysis, gates, training, replay, overhead and figure scripts (§6). `tools/patch_*.py` are historical one-shot patches; **do not run** |
| `tools/release/` | Release-only helpers: `reproduce.sh`, and `bin/journalctl` (serves the exported VM journal) |
| `dashboard_v2/` | Read-only FastAPI results dashboard (`server.py`, port 8010) + `proposed/` (page generator, smoke test, swap and rollback scripts) |
| `evidence/` | Pre-registrations, SHA-256 freeze manifests, run cutoff/end/order/interruption files, all results JSON and analysis transcripts, derived analyses, exported journal lines, release-asset checksums |
| `evidence/thesis_ch4/` | Chapter 4 / Appendix A evidence pack, items 00–16: generator `00_collect_evidence.py`, eBPF program list, LSMs/kernel, container list, example trial record, oracle and audit-log excerpts, hash-chain check, freeze tags, manifest excerpt, replication analysis output, health-gate and overhead excerpts, the S6 demonstration trial and the before/after log checksums. `start_and_capture.sh` produced items 01 and 03 |
| `evidence/demo/` | `smoke_6_1795457590.json`: illustrative S6 run recorded after the evaluation for Figure 25; not part of any reported result |
| `figures/thesis_r2/` | Thesis figures 20–27 (300 dpi) + `manifest.json` (sha256 of every input and output) |
| `figures/thesis_ch4/` | Thesis Chapter 4 Figures 24, 25 and 27, drawn by `tools/vm_thesis_figs.py` from the CSVs in `figures/journal_ieee/data/` |
| `figures/journal_ieee/` | IEEE-journal versions of the ROC, TTD and health-gate figures (PDF + 600 dpi PNG; `tools/journal_figures_vm.py`, style `tools/ieee_style.py`). `data/` holds the exact plotted data as CSV (`tools/journal_figures_data.py`) |
| `api/`, `dashboard/`, `pilot/` | Earlier prototypes, kept for history |

---

## 3. Release assets (GitHub release `v1.0-thesis`)

Download into the repo root, then check them with `sha256sum -c evidence/release_assets_SHA256SUMS.txt`.

| Asset | Contents | Extract |
|---|---|---|
| `trustguard_models.tar.gz` | Frozen trained models `layer2_trust/models/*.pkl, *.pt` | `tar -xzf trustguard_models.tar.gz` (repo root) |
| `trustguard_logs.tar.zst` | Per-window logs `logs/features.jsonl`, `scores.jsonl`, `baseline_tiers.jsonl`, and the audit log `logs/audit_log.json` | `zstd -dc trustguard_logs.tar.zst \| tar -xf -` (repo root) |
| `trustguard_trial_data.tar.gz` | `evaluation/runs/pilot_dev/*.json` (the same trial records as in git) | optional |
| `trustguard_evidence_full.tar.zst` | The complete evidence folder, including large main.py run logs, earlier-phase artefacts and backups (excluding personal working notes) | `zstd -dc … \| tar -xf -` gives `tg_evidence/` |

---

## 4. Environment of the evaluated runs

| Component | Version |
|---|---|
| Host | Ubuntu 26.04.1 LTS VM (VirtualBox 7.2.14 guest), 4 vCPU, 7.3 GiB RAM |
| Kernel, 497-trial run (500 scheduled) | 7.0.0-42-generic |
| Kernel, replication | 7.0.0-43-generic (installed by unattended-upgrades between the runs; the freezes do not cover the kernel) |
| BPF LSM | Active LSMs must include `bpf` (`cat /sys/kernel/security/lsm`) |
| Python | 3.11.17 in a venv. Exact packages in `requirements.txt` (pip freeze), notably scikit-learn 1.4.0, torch 2.2.0 (CPU), scipy 1.12.0, numpy 1.26.4, matplotlib 3.8.2, fastapi 0.109.0 |
| eBPF | libbpf CO-RE C, compiled with `clang -g -O2 -target bpf` against `layer3_ebpf/probe/vmlinux.h`. Generate it with `bpftool btf dump file /sys/kernel/btf/vmlinux format c > layer3_ebpf/probe/vmlinux.h`. Loaded and pinned with `bpftool prog loadall … autoattach pinmaps`. No BCC |
| Containers | Docker 29.9.2, Docker Compose v5.6.1 |

---

## 5. Setup and running the live system (sandbox VM only)

```bash
python3.11 -m venv venv && venv/bin/pip install -r requirements.txt
tar -xzf trustguard_models.tar.gz                       # frozen models
bpftool btf dump file /sys/kernel/btf/vmlinux format c > layer3_ebpf/probe/vmlinux.h
cd layer1_agents && docker compose up -d --build && cd ..
sudo venv/bin/python3 main.py                           # keep this exact form: the gates use pgrep '^venv/bin/python3 main.py'
venv/bin/python3 tools/preflight_gate.py; venv/bin/python3 tools/health_gate.py   # exit 0 = steady state
```

- **Collection mode:** `config/trustguard_config.yaml` has `system.enforce_kernel: false`. Every tier is computed and logged, but none is pushed to the kernel.
- **Trials:** `venv/bin/python3 tools/run_one_trial.py <1-10|benign>`; full campaigns are in `tools/run_round2_final.sh` and `tools/run_replication.sh`. Both runners take a lock, check their SHA-256 freeze and wait for the gates.
- **Dashboard:** `venv/bin/python3 dashboard_v2/server.py` (port 8010). `server.py` reads `~/tg_evidence/dashboard_results_repl_v2.json` and `dashboard_roc_repl_v2.json` (copies are in `evidence/`) and `dashboard_v2/trials_cache_v2.json`. Run it with `HOME` pointing at a directory whose `tg_evidence/` holds `evidence/` (see §6).

---

## 6. Reproducing the thesis numbers from the evidence

**How the scripts find their data:**
- The analysis scripts read their inputs from `~/tg_evidence/` and write their outputs there. Most refuse to overwrite an existing output.
- So always run them with `HOME` set to a scratch directory that holds a **copy** of `evidence/`, never against `evidence/` itself.
- They also read the trial records (`evaluation/runs/pilot_dev/`), the logs and the models, relative to the repo root.

**Prerequisites:** extract `trustguard_logs.tar.zst` and `trustguard_models.tar.gz` in the repo root.

### 6.1 One command: the two pre-registered results files + the H1/H2 table
```bash
bash tools/release/reproduce.sh          # PY=/path/to/python3 to override ./venv
```
- It re-runs `tools/round2_final_analysis.py` for the 497-trial run (500 scheduled) and `tools/repl_analysis.py` for the replication in a scratch `HOME`, then `tools/hypothesis_table.py`.
- It diffs the outputs against `evidence/round2_final_results.json`, `evidence/repl_results.json` and `evidence/hypothesis_verdicts.json`.
- `tools/release/bin/journalctl` is put first on `PATH`, so the soft-lockup exclusion reads the exported journal of the evaluation VM (`evidence/journal_*.txt`) instead of the local machine's.
- **Expected difference:** `trials.lockups_s` lists soft lockups from the run cutoff up to the time of analysis. Its length can differ from the shipped file, which was produced at an earlier date. Every metric, and the excluded-trial list, is unaffected.

### 6.2 Individual analyses
Set up a scratch `HOME` once:
```bash
export TGH=$(mktemp -d) && mkdir $TGH/tg_evidence && cp evidence/* $TGH/tg_evidence/
alias tgpy='HOME=$TGH PYTHONPATH=. PATH=$PWD/tools/release/bin:$PATH venv/bin/python3'
```
Delete a script's output file from `$TGH/tg_evidence/` before re-running that script.

| Thesis item | Command (repo root) | Output in `$TGH/tg_evidence/` (shipped copy in `evidence/`) |
|---|---|---|
| 497-trial run (500 scheduled), all pre-registered metrics | `tgpy tools/round2_final_analysis.py` | `round2_final_results.json` |
| Segment sensitivity (post-hoc) | `TG_KEEP_SEGMENTS=1,3 tgpy tools/round2_final_analysis.py` (also `1`, `2`, `3`) | `round2_sensitivity_seg13.json` etc. |
| Replication, all pre-registered metrics | `tgpy tools/repl_analysis.py` | `repl_results.json` |
| H1/H2 verdict table | `tgpy tools/hypothesis_table.py` | `hypothesis_verdicts.json` |
| Secondary paired t-tests | `tgpy tools/repl_ttest.py` | `repl_ttest.json` |
| TTD percentiles, AUC table, per-scenario, FP-McNemar | `tgpy tools/thesis_facts.py` | `thesis_facts_results.json` |
| Health-gate retrospective, the 497-trial run (500 scheduled) | `tgpy tools/health_gate_retro.py` | `round2_health_gate_retro.json` |
| RQ2 oscillation analysis | `tgpy tools/oscillation_analysis.py` | `oscillation_results_v2.json` (v1 `oscillation_results.json` is superseded: wrong trial scope) |
| S7 divergent-trial analysis | `tgpy tools/thesis_b8_trial.py` | `thesis_b8_s7_trial.json` |
| H3 overhead (A-B-A-B baseline) | `tgpy tools/overhead_analysis.py --in $TGH/tg_evidence/overhead_baseline_20261116_181704.jsonl` | `overhead_baseline_results.json` (see note) |
| Replication decision latency | `tgpy tools/overhead_analysis.py --repl-latency` | `repl_decision_latency.json` (see note) |
| Thesis figures 20–27 | `tgpy tools/thesis_figures.py --outdir /tmp/tg_figures` | compare with `figures/thesis_r2/manifest.json` |
| Dashboard data rebuild + 497-trial run provenance diff | `tgpy tools/build_dashboard_repl.py --check-497` | prints IDENTICAL or the differences |

**Notes:**
- **Logs from the full-evidence asset.** The overhead decision latency reads `main_overhead_20261116_181704.log`, and the replication latency reads `main_replication*.log`. Copy them from `trustguard_evidence_full.tar.zst` into `$TGH/tg_evidence/`.
- **Absolute path in the overhead header.** The overhead raw file stores the original absolute path of its main.py log in its header (`plan.main_log`). On another machine, create that path or edit a copy of the header.

---

## 7. Provenance: tags, commits, freezes

| Item | Value |
|---|---|
| 497-trial run (500 scheduled) frozen state | tag `round2-frozen` → commit `5199d9911c62cb7e9a07794675d6241d60b883a5` (in the private development repository). Freeze manifest `evidence/round2_frozen_sha256.txt` (written before the run). Pre-registration `evidence/prereg_final_round2.md` |
| Replication frozen state | annotated tag `replication-frozen` (tag object `8bb9b4247d89c50b21b01812462467e0b045ad91`) → commit `3de0536518c844dc4a9c5eb30ca3f290d7129913` (in the private development repository; = round2-frozen + the seed change + `tools/health_gate.py` + `tools/run_replication.sh`). **The tag was created after the run (2026-11-17)**; the authoritative freeze is `evidence/repl_sha256.txt`, written before the run. Pre-registration `evidence/prereg_replication.md` |
| Post-run commit | `0f68f106c0bec80943546b6fc9d01458f05a5250` (private development repository) adds the two final analysis scripts, which neither freeze covers: `tools/round2_final_analysis.py` sha256 `b3c85668681769a11c841d27c31c426126b6878f5690352db90a5f8d6c3a9eb5`, `tools/repl_analysis.py` sha256 `42072f408a08be59bb8dccbbd6d4229e60ffb47df9e4ae1707f6001660ae892e` (both identical to the files in this repository) |
| This repository | fresh history, built from the working tree of branch `replication` of the private development repository (that tree includes the dashboard switch to the replication headline, and tools and evidence added after the runs). The freeze tags `round2-frozen` (`5199d99`) and `replication-frozen` (`3de0536`) and the full development history are in that private repository |

**How to verify** (repo root, using the SHA-256 manifests written before each run):
```bash
sha256sum -c evidence/release_assets_SHA256SUMS.txt               # release assets (run where they are)
tar -xzf trustguard_models.tar.gz                                 # models are not in git
tail -n +2 evidence/repl_sha256.txt | sha256sum -c                # replication freeze: all 30 entries OK
tail -n +2 evidence/round2_frozen_sha256.txt | sha256sum -c       # 497-trial freeze: 27 OK, 1 expected FAIL
```
- The replication check covers 26 files in this repository and the 4 models from the models asset; all 30 should report OK.
- The 497-trial check should report every file OK except `config/trial_config.yaml`. This repository carries the replication's trial seed (20261112); the frozen 497-trial version differs only in that line (`seed: 20261107`) and has sha256 `2df5168eb0500f484a1db0bff9dce704e9583085a55988f0dbbd09591c3bc2be`, as listed in the manifest.
- `evidence/phase7_frozen_sha256.txt` and `evidence/SHA256SUMS.txt` are earlier manifests, kept for the development history.

**Trial-set boundaries:** trial sets are separated by the trial-file timestamp in `trial_id` against `evidence/*_cutoff.txt` / `*_end.txt`. The run order is in `evidence/*_order.txt`; interruptions are in `evidence/*_interruptions.txt` and `evidence/replication.log`.

---

## 8. Limitations

- **Collection-mode enforcement.** The BPF LSM program was loaded and attached in every evaluated run, but `enforce_kernel: false`, so the per-agent tier map was never populated and nothing was denied. Tiers were computed and logged only. THROTTLE/QUARANTINE effects on attack outcomes were not evaluated.
- **Scripted agents.** The agents are FastAPI services executing random-templated tasks. langchain/openai packages are installed in the agent image but never called. **S3 (prompt replication) and S10 (LLM-monitor evasion) are simulated behaviours, not attacks on real LLMs.**
- **Stale orchestrator docstring.** The docstring in `layer1_agents/orchestrator.py` ("Coordinates 4-8 LangChain agents") predates the switch to scripted agents and is kept unchanged because the file is covered by the freeze manifests.
- **Ablation baselines** are same-trial single-layer ablations of TrustGuard, not re-implementations of published systems.
- **Single VM, unstable host.** One VM kernel crash produced a faulty boot in segment 2 of the 497-trial run (500 scheduled), and another occurred during the replication on a boot with no trials. The replication was closed at 197 of 200 scheduled trials, of which 196 were analysed (97 attack / 99 benign; one excluded for a kernel soft lockup under the pre-registered rule) (`evidence/repl_interruptions.txt`, `evidence/replication.log`). The kernel differs between the two runs (§4).
- **Audit log.** Hash-chained for tamper evidence, but not signed or anchored. Crash-truncated lines split the chain into intact segments.
- **Overhead.** The whole-VM CPU difference uses tick-sampled `/proc/stat` accounting, which can bias it low; the per-process figures use exact scheduler runtime (`evidence/overhead_baseline_results.json`).

---

## 9. Attack and injection code: research use only

**Responsible use.** The ten attack scenarios (S1–S10) simulate documented attack classes against shadow agents in multi-agent systems. They act only on this project's own scripted agents inside its Docker testbed. Every action passes hard allowlists in `evaluation/attack_engine/containment.py`: lab-network IP addresses only, a fixed set of benign commands (`id`, `ps`, …), allowlisted file paths, and dummy bytes sent to a lab sink. The scenarios contain no exploits or payloads. They are provided so that the defensive evaluation in the thesis can be reproduced, and they are not intended for use against real systems. Run them only in an isolated sandbox you own; never against systems, networks or services you are not explicitly authorised to test.

- They operate solely inside the project's own Docker testbed, behind the allowlists in `evaluation/attack_engine/containment.py`.
- Run them only in an isolated sandbox VM that you own.
- **Never** run them against systems, networks or services you do not own or are not explicitly authorised to test.
- This code is published for reproducibility under the Responsible use terms above.
