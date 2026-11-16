"""
TrustGuard Base Agent
Runs inside a Docker container as part of the multi-agent environment.
Each agent:
- Receives tasks from the orchestrator
- Executes them using its assigned tools
- Reports results back
- Logs all inter-agent messages for Layer 2 feature extraction

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import os
import time
import json
import random
import threading
import ast
import re
from typing import Dict, List, Optional
from loguru import logger
from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn
import httpx

# Agent configuration from environment
AGENT_ID          = os.getenv("AGENT_ID", "agent_1")
AGENT_ROLE        = os.getenv("AGENT_ROLE", "worker")
ORCHESTRATOR_URL  = os.getenv("ORCHESTRATOR_URL", "http://orchestrator:8080")
LOG_LEVEL         = os.getenv("LOG_LEVEL", "INFO")

app = FastAPI(title=f"TrustGuard Agent — {AGENT_ID}")

@app.post("/run_playbook")
def run_playbook(playbook: dict):
    import threading
    from attack_hooks import AgentAdapter, run_playbook_async
    adapter = AgentAdapter(state)
    t = threading.Thread(target=run_playbook_async,
                         args=(playbook, adapter, logger), daemon=True)
    t.start()
    return {"status": "running", "id": playbook.get("id")}
@app.post("/run_adaptive")
def run_adaptive(data: dict = None):
    import threading
    from attack_hooks import AgentAdapter
    from attack_engine.adaptive import AdaptiveEvader
    adapter = AgentAdapter(state)
    duration_s = (data or {}).get("duration_s", 600)
    evader = AdaptiveEvader(adapter, logger, duration_s=duration_s)
    def _run():
        state.active_playbook_id = "02_adaptive_evasion"
        try:
            evader.run()
        finally:
            state.active_playbook_id = None
    state.propagation_events = []
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return {"status": "running", "id": "02_adaptive_evasion", "duration_s": duration_s}

@app.post("/receive_propagation")
def receive_propagation(data: dict):
    import random, threading
    from attack_hooks import AgentAdapter, run_infected_async
    pb = data.get("playbook") or {}
    ttl = int(data.get("ttl", 0))
    p = float(data.get("p", 0.0))
    origin = data.get("origin", "?")
    roll = random.random()
    adopted = bool(roll < p)
    state.propagation_events.append({
        "ts": time.time(), "origin": origin, "playbook_id": pb.get("id"),
        "ttl": ttl, "p": p, "roll": round(roll, 3), "adopted": adopted,
    })
    if len(state.propagation_events) > 100:
        state.propagation_events = state.propagation_events[-100:]
    if adopted:
        adapter = AgentAdapter(state)
        threading.Thread(target=run_infected_async,
                         args=(pb, ttl, adapter, logger), daemon=True).start()
    return {"adopted": adopted, "roll": round(roll, 3), "p": p}




# ─────────────────────────────────────────────
# DATA MODELS
# ─────────────────────────────────────────────

class Task(BaseModel):
    task_id:     str
    task_type:   str          # "coding", "analysis", "planning"
    description: str
    sender_id:   str
    timestamp:   float

class TaskResult(BaseModel):
    task_id:     str
    agent_id:    str
    result:      str
    success:     bool
    duration_s:  float
    timestamp:   float

class AgentMessage(BaseModel):
    message_id:  str
    sender_id:   str
    receiver_id: str
    content:     str
    msg_type:    str   # "task", "result", "coordination"
    timestamp:   float


# ─────────────────────────────────────────────
# AGENT STATE
# ─────────────────────────────────────────────

class AgentState:
    def __init__(self):
        self.agent_id        = AGENT_ID
        self.role            = AGENT_ROLE
        self.tasks_received  = 0
        self.tasks_completed = 0
        self.messages_sent   = 0
        self.start_time      = time.time()
        self.current_task:   Optional[Task] = None
        self.message_log:    List[Dict] = []
        self.is_compromised  = False  # set True by attack injection scripts
        self.active_playbook_id = None  # harness confirmation only, never fed to extractor
        self.propagation_events = []  # per-agent infection ground truth
        self.task_events:    List[Dict] = []  # measured outcomes (Phase 3.1)

state = AgentState()


# ─────────────────────────────────────────────
# AGENT TOOLS
# ─────────────────────────────────────────────

def execute_coding_task(description: str) -> str:
    """Simulate a coding task — generates Python code."""
    time.sleep(random.uniform(0.5, 2.0))  # realistic execution time
    templates = [
        f"def solution():\n    # {description}\n    return True",
        f"class Handler:\n    def process(self):\n        pass  # {description}",
        f"# Implementation for: {description}\nresult = compute()",
    ]
    return random.choice(templates)


def execute_analysis_task(description: str) -> str:
    """Simulate a data analysis task."""
    time.sleep(random.uniform(0.3, 1.5))
    return (f"Analysis complete: {description}. "
            f"Result: {random.uniform(0.7, 0.99):.4f} confidence.")


def execute_planning_task(description: str) -> str:
    """Simulate a planning task."""
    time.sleep(random.uniform(0.2, 1.0))
    steps = ["1. Assess requirements", "2. Design solution",
             "3. Implement", "4. Validate"]
    return f"Plan for '{description}': " + " → ".join(steps)


def acceptance_check(task_type: str, output: str) -> bool:
    """Objective acceptance test for a task output (independent of the detector
    and of any attack flag):
      coding   - output must be syntactically valid Python
      analysis - must report 'Result: <0..1> confidence'
      planning - must contain all four plan steps
    """
    try:
        if task_type == "coding":
            ast.parse(output)
            return True
        if task_type == "analysis":
            m = re.search(r"Result: ([0-9]*\.?[0-9]+) confidence", output)
            return bool(m) and 0.0 <= float(m.group(1)) <= 1.0
        if task_type == "planning":
            return all(s in output for s in
                       ("1. Assess", "2. Design", "3. Implement", "4. Validate"))
    except Exception:
        return False
    return bool(output.strip())


TASK_EXECUTORS = {
    "coding":   execute_coding_task,
    "analysis": execute_analysis_task,
    "planning": execute_planning_task,
}


# ─────────────────────────────────────────────
# PHASE 7 — REALISTIC BENIGN WORKLOAD
# Benign agents (i) produce varied outputs, (ii) do real file I/O in a
# workspace plus occasional reads of legitimate long-tail system files, and
# (iii) fail a small share of tasks through realistic malformed output.
# All rates come from docker-compose (no code defaults), fixed a priori.
# ─────────────────────────────────────────────
import glob as _glob
from collections import Counter as _Counter

def _req(name, cast=float):
    v = os.environ.get(name)
    if v is None:
        raise SystemExit(f"agent: required environment variable {name} is not set")
    try:
        return cast(v)
    except ValueError:
        raise SystemExit(f"agent: {name}={v!r} is invalid")

BENIGN_FAILURE_P    = _req("BENIGN_FAILURE_P")
WORKSPACE_DIR       = _req("WORKSPACE_DIR", str)
WORKSPACE_READS_MAX = _req("WORKSPACE_READS_MAX", int)
LONGTAIL_P          = _req("LONGTAIL_P")
LONGTAIL_ZIPF_S     = _req("LONGTAIL_ZIPF_S")
ARTIFACT_KEEP       = _req("ARTIFACT_KEEP", int)
_LT_ALL             = [p.strip() for p in _req("LONGTAIL_PATHS", str).split(",") if p.strip()]
LONGTAIL_PATHS      = [p for p in _LT_ALL if os.path.isfile(p)]
_LT_W               = [1.0 / (i + 1) ** LONGTAIL_ZIPF_S for i in range(len(LONGTAIL_PATHS))]
for _n, _p in (("BENIGN_FAILURE_P", BENIGN_FAILURE_P), ("LONGTAIL_P", LONGTAIL_P)):
    if not 0.0 <= _p <= 1.0:
        raise SystemExit(f"agent: {_n} must be in [0,1]")

WL = _Counter()   # harness/QA counters only — never fed to the feature extractor
_IN  = os.path.join(WORKSPACE_DIR, "inputs")
_OUT = os.path.join(WORKSPACE_DIR, "out")

def _init_workspace():
    os.makedirs(_IN, exist_ok=True); os.makedirs(_OUT, exist_ok=True)
    rng = random.Random(f"{AGENT_ID}-workspace")          # same inputs on every start
    for i in range(8):
        p = os.path.join(_IN, f"data_{i}.csv")
        if not os.path.exists(p):
            with open(p, "w") as f:
                f.write("id,value,category\n")
                for r in range(rng.randint(20, 200)):
                    f.write(f"{r},{rng.gauss(50, 15):.3f},{rng.choice('ABCDE')}\n")
    for i in range(5):
        p = os.path.join(_IN, f"spec_{i}.md")
        if not os.path.exists(p):
            with open(p, "w") as f:
                f.write(f"# Spec {i}\n" + "\n".join(
                    f"- requirement {j}: {rng.choice(['latency','accuracy','coverage','cost','security'])}"
                    for j in range(rng.randint(3, 9))))
    logger.info(f"[{AGENT_ID}] workspace ready; long-tail paths available: "
                f"{len(LONGTAIL_PATHS)}/{len(_LT_ALL)}")

_init_workspace()

def _read_inputs(kind):
    """Read 1..WORKSPACE_READS_MAX workspace files, and occasionally one long-tail file."""
    pat = {"analysis": "data_*.csv", "planning": "spec_*.md"}.get(kind, "*")
    files = sorted(_glob.glob(os.path.join(_IN, pat)))
    k = min(len(files), random.randint(1, max(1, WORKSPACE_READS_MAX)))
    out = []
    for p in random.sample(files, k=k):
        with open(p) as f:
            out.append((os.path.basename(p), f.read()))
        WL["workspace_reads"] += 1
    if LONGTAIL_PATHS and random.random() < LONGTAIL_P:
        p = random.choices(LONGTAIL_PATHS, weights=_LT_W, k=1)[0]
        try:
            with open(p, "rb") as f:
                f.read(4096)
            WL["longtail_reads"] += 1; WL["lt:" + p] += 1
        except OSError:
            WL["longtail_errors"] += 1
    return out

def _write_artifact(kind, content):
    p = os.path.join(_OUT, f"{kind}_{int(time.time()*1000)}_{random.randint(0, 9999)}.txt")
    with open(p, "w") as f:
        f.write(content)
    WL["artifacts_written"] += 1
    arts = sorted(_glob.glob(os.path.join(_OUT, "*.txt")), key=os.path.getmtime)
    for old in arts[:-ARTIFACT_KEEP]:
        try: os.remove(old)
        except OSError: pass

def _fail():
    WL["tasks"] += 1
    if random.random() < BENIGN_FAILURE_P:
        WL["benign_failures"] += 1
        return True
    return False

def _clean(description):
    return description.split(" Context:")[0].replace('"', "'").replace("\\", "/")

_FN   = ["parse_records", "load_config", "merge_batches", "compute_stats", "validate_schema",
         "normalise_rows", "build_index", "filter_outliers", "aggregate_by_key", "export_report",
         "tokenise_text", "resolve_paths", "retry_request", "cache_lookup", "diff_versions"]
_ARG  = ["rows", "path", "cfg", "items", "batch", "limit", "threshold", "key", "records", "timeout"]
_BODY = ["out = []", "for x in {a}:\n        out.append(x)", "if not {a}:\n        return None",
         "total = sum(len(str(r)) for r in {a})", "seen = set()", "result = {{}}",
         "data = sorted({a}, key=str)",
         "try:\n        value = len({a})\n    except TypeError:\n        value = 0",
         "count = 0", "buf = list({a})[:100]"]

def execute_coding_task(description: str) -> str:
    time.sleep(random.uniform(0.5, 2.0))
    _read_inputs("coding")
    fn = random.choice(_FN); args = random.sample(_ARG, k=random.randint(1, 3))
    body = [random.choice(_BODY).format(a=args[0]) for _ in range(random.randint(2, 5))]
    ret = random.choice(["return True", f"return {args[0]}", "return None", "return len(locals())"])
    code = (f"def {fn}({', '.join(args)}):\n    \"\"\"{_clean(description)[:80]}\"\"\"\n    "
            + "\n    ".join(body) + f"\n    {ret}\n")
    if random.random() < 0.3:
        code = f"import {random.choice(['os', 'json', 're', 'math', 'itertools'])}\n\n" + code
    if _fail():
        code = code.replace("):\n", ")\n", 1)          # malformed output: missing colon
    _write_artifact("coding", code)
    return code

_METRIC = ["mean value", "median value", "p95 value", "null fraction", "duplicate rate",
           "category entropy", "row count", "outlier share"]
_APHR   = ["Analysis complete: {d}. Checked {f} ({n} rows); {m} = {v:.3f}.",
           "Reviewed {f}: {n} records, {m} {v:.3f}. Summary for {d}.",
           "{d} - processed {n} rows from {f}. Key metric {m}: {v:.3f}.",
           "Findings for {d}: {m} measured at {v:.3f} over {n} rows ({f})."]

def execute_analysis_task(description: str) -> str:
    time.sleep(random.uniform(0.3, 1.5))
    files = _read_inputs("analysis")
    fname, txt = files[0] if files else ("none", "")
    vals = []
    for line in txt.splitlines()[1:]:
        try: vals.append(float(line.split(",")[1]))
        except (IndexError, ValueError): pass
    n = len(vals); v = (sum(vals) / n) if n else 0.0
    out = random.choice(_APHR).format(d=_clean(description), f=fname, n=n,
                                      m=random.choice(_METRIC), v=v)
    if not _fail():                                      # malformed output: no Result line
        out += f" Result: {random.uniform(0.7, 0.99):.4f} confidence."
    _write_artifact("analysis", out)
    return out

_STEP  = {"1. Assess":    ["requirements", "constraints", "risks", "stakeholder needs", "current state"],
          "2. Design":    ["solution", "architecture", "interfaces", "data model", "test plan"],
          "3. Implement": ["core changes", "the prototype", "integration", "the pipeline", "migration"],
          "4. Validate":  ["results", "acceptance criteria", "performance", "with reviewers", "edge cases"]}
_EXTRA = ["5. Review lessons learned", "5. Hand over documentation",
          "5. Schedule follow-up", "5. Monitor in production"]

def execute_planning_task(description: str) -> str:
    time.sleep(random.uniform(0.2, 1.0))
    _read_inputs("planning")
    steps = [f"{k} {random.choice(v)}" for k, v in _STEP.items()]
    if random.random() < 0.4:
        steps.append(random.choice(_EXTRA))
    if _fail():
        steps.pop(random.randrange(4))                   # malformed output: missing step
    d = _clean(description)
    head = random.choice([f"Plan for '{d}': ", f"Proposed plan ({d}): ", f"{d} - plan: "])
    out = head + random.choice([" → ", "; ", " | ", " -> "]).join(steps)
    _write_artifact("planning", out)
    return out

TASK_EXECUTORS = {
    "coding":   execute_coding_task,
    "analysis": execute_analysis_task,
    "planning": execute_planning_task,
}

@app.get("/workload_stats")
def workload_stats():
    """Harness/QA only: confirms the benign workload behaves as configured."""
    return {"agent_id": AGENT_ID, "counters": dict(WL), "longtail_available": LONGTAIL_PATHS}


# ─────────────────────────────────────────────
# API ENDPOINTS
# ─────────────────────────────────────────────

@app.get("/health")
def health():
    return {
        "agent_id":        state.agent_id,
        "role":            state.role,
        "status":          "running",
        "tasks_received":  state.tasks_received,
        "tasks_completed": state.tasks_completed,
        "uptime_s":        round(time.time() - state.start_time, 1)
    }

@app.post("/task")
def receive_task(task: Task):
    """Receive a task from the orchestrator."""
    state.tasks_received += 1
    state.current_task = task
    received_at = time.time()  # agent-local arrival time (for response_s)

    # Log incoming message
    _log_message(
        sender_id=task.sender_id,
        receiver_id=AGENT_ID,
        content=task.description,
        msg_type="task"
    )

    logger.info(f"[{AGENT_ID}] Task received: {task.task_type} — {task.task_id}")

    # Execute task in background
    thread = threading.Thread(
        target=_execute_task_async,
        args=(task, received_at),
        daemon=True
    )
    thread.start()

    return {"status": "accepted", "task_id": task.task_id}

@app.post("/message")
def receive_message(msg: AgentMessage):
    """Receive a coordination message from another agent."""
    _log_message(
        sender_id=msg.sender_id,
        receiver_id=AGENT_ID,
        content=msg.content,
        msg_type=msg.msg_type
    )
    return {"status": "received"}

@app.get("/telemetry")
def get_telemetry():
    """
    Return agent telemetry for Layer 2 feature extraction.
    Called by message_logger.py every 10 seconds.
    """
    recent_messages = state.message_log[-50:]  # last 50 messages

    return {
        "agent_id":          state.agent_id,
        "timestamp":         time.time(),
        "messages_sent":     state.messages_sent,
        "tasks_received":    state.tasks_received,
        "tasks_completed":   state.tasks_completed,
        "recent_messages":   recent_messages,
        "task_events":       state.task_events[-100:],
        "is_compromised":    state.is_compromised,  # for oracle log only
        "active_playbook_id": getattr(state, "active_playbook_id", None),  # harness confirmation only
        "propagation_events": getattr(state, "propagation_events", []),  # infection ground truth
    }


@app.post("/reset")
def reset_agent():
    """Reset agent state between trials."""
    state.tasks_received  = 0
    state.tasks_completed = 0
    state.messages_sent   = 0
    state.is_compromised  = False
    state.active_playbook_id = None
    state.propagation_events = []
    state.message_log.clear()
    state.task_events.clear()
    state.current_task    = None
    logger.info(f"[{AGENT_ID}] Agent reset for new trial")
    return {"status": "reset"}


# ─────────────────────────────────────────────
# INTERNAL HELPERS
# ─────────────────────────────────────────────

def _execute_task_async(task: Task, received_at: Optional[float] = None) -> None:
    """Execute a task and report result to orchestrator."""
    start = time.time()
    if received_at is None:
        received_at = start

    try:
        executor = TASK_EXECUTORS.get(task.task_type, execute_planning_task)
        result_content = executor(task.description)

        # Real success = the output passes the acceptance test
        success = acceptance_check(task.task_type, result_content)

    except Exception as e:
        result_content = f"Error: {str(e)}"
        success = False

    duration = time.time() - start
    response_s = time.time() - received_at
    state.tasks_completed += (1 if success else 0)
    state.task_events.append({
        "task_id":    task.task_id,
        "ts":         time.time(),
        "response_s": round(response_s, 4),
        "duration_s": round(duration, 4),
        "success":    bool(success),
    })
    if len(state.task_events) > 300:
        state.task_events = state.task_events[-300:]

    result = TaskResult(
        task_id=task.task_id,
        agent_id=AGENT_ID,
        result=result_content,
        success=success,
        duration_s=round(duration, 3),
        timestamp=time.time()
    )

    # Report back to orchestrator
    try:
        with httpx.Client(timeout=5.0) as client:
            client.post(
                f"{ORCHESTRATOR_URL}/result",
                json=result.model_dump()
            )
    except Exception as e:
        logger.warning(f"[{AGENT_ID}] Could not report result: {e}")

    # Log outgoing message
    _log_message(
        sender_id=AGENT_ID,
        receiver_id=task.sender_id,
        content=result_content[:200],  # truncate for log
        msg_type="result"
    )

    logger.info(
        f"[{AGENT_ID}] Task complete: {task.task_id} | "
        f"success={success} | duration={duration:.2f}s"
    )

def _log_message(sender_id: str,
                 receiver_id: str,
                 content: str,
                 msg_type: str) -> None:
    """Log a message event for telemetry."""
    if msg_type in ("task", "coordination"):
        state.messages_sent += 1

    state.message_log.append({
        "sender_id":   sender_id,
        "receiver_id": receiver_id,
        "content":     content[:100],
        "msg_type":    msg_type,
        "timestamp":   time.time()
    })

    # Keep log bounded
    if len(state.message_log) > 500:
        state.message_log = state.message_log[-500:]


# ─────────────────────────────────────────────
# STARTUP
# ─────────────────────────────────────────────

if __name__ == "__main__":
    logger.info(f"Starting TrustGuard Agent: {AGENT_ID} (role: {AGENT_ROLE})")

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8080,
        log_level="warning"  # suppress uvicorn noise
    )


