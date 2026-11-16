#!/usr/bin/env python3
"""Phase 2.B: configurable workload (no hard-coded rhythm).

Patches layer1_agents/orchestrator.py and layer1_agents/docker-compose.yml.
Orchestrator: workflow start interval, gap between tasks and start-up delay come
from required environment variables (it refuses to start if one is missing);
workflows are launched on that rhythm in parallel threads; /health reports the
workload parameters so every run can record them.
Compose: sets the five variables (the single place the values live).

Usage: python3 tools/patch_phase2B_workload.py layer1_agents/orchestrator.py layer1_agents/docker-compose.yml
"""
import sys

def load(path):
    raw = open(path, newline="").read()
    return raw, ("\r\n" in raw), raw.replace("\r\n", "\n")

def save(path, text, crlf):
    open(path, "w", newline="").write(text.replace("\n", "\r\n") if crlf else text)

def apply(text, edits, label):
    for i, (old, new) in enumerate(edits, 1):
        n = text.count(old)
        if n != 1:
            sys.exit(f"ABORT ({label}): edit {i} anchor matched {n} times (need 1); nothing written.\n{old[:200]}")
        text = text.replace(old, new)
    return text

orch_path, comp_path = sys.argv[1], sys.argv[2]
o_raw, o_crlf, orch = load(orch_path)
c_raw, c_crlf, comp = load(comp_path)

orch_edits = [
# 1. required env helper + constants right after app creation
('app = FastAPI(title="TrustGuard Orchestrator")\n',
 '''app = FastAPI(title="TrustGuard Orchestrator")


def _require_float(name: str) -> float:
    """Workload parameters have NO defaults: set them in docker-compose.yml."""
    v = os.environ.get(name)
    if v is None:
        raise SystemExit(f"orchestrator: required environment variable {name} is not set")
    try:
        return float(v)
    except ValueError:
        raise SystemExit(f"orchestrator: {name}={v!r} is not a number")


WORKFLOW_INTERVAL_MIN_S = _require_float("WORKFLOW_INTERVAL_MIN_S")
WORKFLOW_INTERVAL_MAX_S = _require_float("WORKFLOW_INTERVAL_MAX_S")
TASK_GAP_MIN_S          = _require_float("TASK_GAP_MIN_S")
TASK_GAP_MAX_S          = _require_float("TASK_GAP_MAX_S")
STARTUP_DELAY_S         = _require_float("STARTUP_DELAY_S")
if not (0 < WORKFLOW_INTERVAL_MIN_S <= WORKFLOW_INTERVAL_MAX_S):
    raise SystemExit("orchestrator: need 0 < WORKFLOW_INTERVAL_MIN_S <= WORKFLOW_INTERVAL_MAX_S")
if not (0 <= TASK_GAP_MIN_S <= TASK_GAP_MAX_S):
    raise SystemExit("orchestrator: need 0 <= TASK_GAP_MIN_S <= TASK_GAP_MAX_S")
'''),
# 2. report the parameters in /health
('''        "completed_tasks":  len(state.completed_tasks),
        "uptime_s":         round(time.time() - state.start_time, 1)
    }''',
 '''        "completed_tasks":  len(state.completed_tasks),
        "uptime_s":         round(time.time() - state.start_time, 1),
        "workload": {
            "workflow_interval_min_s": WORKFLOW_INTERVAL_MIN_S,
            "workflow_interval_max_s": WORKFLOW_INTERVAL_MAX_S,
            "task_gap_min_s":          TASK_GAP_MIN_S,
            "task_gap_max_s":          TASK_GAP_MAX_S,
            "startup_delay_s":         STARTUP_DELAY_S,
        },
    }'''),
# 3. gap between tasks
('''        # Small delay between tasks
        time.sleep(random.uniform(0.5, 2.0))''',
 '''        # Delay between tasks (configured, not hard-coded)
        time.sleep(random.uniform(TASK_GAP_MIN_S, TASK_GAP_MAX_S))'''),
# 4. workflow rhythm: fixed cadence, workflows run in parallel threads
('''def _continuous_workflow_loop() -> None:
    """Run workflows continuously — one every 30-60 seconds."""
    logger.info("Continuous workflow loop started")
    time.sleep(5)  # wait for agents to be ready

    while True:
        _run_workflow()
        time.sleep(random.uniform(20, 40))''',
 '''def _continuous_workflow_loop() -> None:
    """Start a workflow every WORKFLOW_INTERVAL_MIN_S..MAX_S seconds. Each
    workflow runs in its own thread, so the start rhythm does not depend on
    how long a workflow takes."""
    logger.info(
        f"Continuous workflow loop started: a workflow every "
        f"{WORKFLOW_INTERVAL_MIN_S}-{WORKFLOW_INTERVAL_MAX_S}s, "
        f"task gap {TASK_GAP_MIN_S}-{TASK_GAP_MAX_S}s")
    time.sleep(STARTUP_DELAY_S)  # wait for agents to be ready

    while True:
        threading.Thread(target=_run_workflow, daemon=True).start()
        time.sleep(random.uniform(WORKFLOW_INTERVAL_MIN_S, WORKFLOW_INTERVAL_MAX_S))'''),
]

comp_edits = [
('''      - AGENT_4_URL=http://agent4:8080
''',
 '''      - AGENT_4_URL=http://agent4:8080
      # Workload rhythm (seconds). Chosen so each agent receives several tasks
      # per 10 s scoring window; documented as a design parameter in the thesis.
      - WORKFLOW_INTERVAL_MIN_S=2
      - WORKFLOW_INTERVAL_MAX_S=4
      - TASK_GAP_MIN_S=0.2
      - TASK_GAP_MAX_S=0.6
      - STARTUP_DELAY_S=5
'''),
]

orch = apply(orch, orch_edits, "orchestrator")
comp = apply(comp, comp_edits, "compose")
compile(orch, orch_path, "exec")
save(orch_path, orch, o_crlf)
save(comp_path, comp, c_crlf)
print("OK: orchestrator.py and docker-compose.yml patched")
