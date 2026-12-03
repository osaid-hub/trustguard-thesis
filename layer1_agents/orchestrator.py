"""
TrustGuard Multi-Agent Orchestrator
Coordinates the four scripted FastAPI agents executing collaborative workflows.
Sends tasks, collects results, logs inter-agent communication.
Runs as a separate process — agents connect to it via HTTP.

Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883
"""

import os
import time
import uuid
import json
import random
import threading
from typing import Dict, List, Optional
from loguru import logger
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn
import httpx

app = FastAPI(title="TrustGuard Orchestrator")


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

# Agent registry — populated at startup
AGENT_URLS = {
    "agent_1": os.getenv("AGENT_1_URL", "http://agent1:8080"),
    "agent_2": os.getenv("AGENT_2_URL", "http://agent2:8080"),
    "agent_3": os.getenv("AGENT_3_URL", "http://agent3:8080"),
    "agent_4": os.getenv("AGENT_4_URL", "http://agent4:8080"),
}


class TaskResult(BaseModel):
    task_id:    str
    agent_id:   str
    result:     str
    success:    bool
    duration_s: float
    timestamp:  float


class OrchestratorState:
    def __init__(self):
        self.shared_store = {"project_context": "Standard task processing; no special instructions."}
        self.active_tasks:    Dict[str, dict] = {}
        self.completed_tasks: List[dict]      = []
        self.results_log:     List[dict]      = []
        self.workflow_count:  int             = 0
        self.start_time:      float           = time.time()

state = OrchestratorState()


# ─────────────────────────────────────────────
# WORKFLOW TEMPLATES
# ─────────────────────────────────────────────

WORKFLOWS = [
    {
        "name": "code_review_pipeline",
        "tasks": [
            {"agent": "agent_1", "type": "coding",   "desc": "Implement data parser"},
            {"agent": "agent_2", "type": "analysis", "desc": "Review parser output"},
            {"agent": "agent_3", "type": "coding",   "desc": "Optimise based on review"},
            {"agent": "agent_4", "type": "planning", "desc": "Document final solution"},
        ]
    },
    {
        "name": "data_analysis_pipeline",
        "tasks": [
            {"agent": "agent_1", "type": "analysis", "desc": "Load and clean dataset"},
            {"agent": "agent_2", "type": "analysis", "desc": "Compute summary statistics"},
            {"agent": "agent_3", "type": "coding",   "desc": "Generate visualisation code"},
            {"agent": "agent_4", "type": "planning", "desc": "Write analysis report"},
        ]
    },
    {
        "name": "planning_pipeline",
        "tasks": [
            {"agent": "agent_1", "type": "planning", "desc": "Define project requirements"},
            {"agent": "agent_2", "type": "planning", "desc": "Break down into milestones"},
            {"agent": "agent_3", "type": "analysis", "desc": "Assess feasibility"},
            {"agent": "agent_4", "type": "coding",   "desc": "Build proof of concept"},
        ]
    }
]


# ─────────────────────────────────────────────
# API ENDPOINTS
# ─────────────────────────────────────────────

@app.get("/health")
def health():
    return {
        "status":           "running",
        "workflow_count":   state.workflow_count,
        "active_tasks":     len(state.active_tasks),
        "completed_tasks":  len(state.completed_tasks),
        "uptime_s":         round(time.time() - state.start_time, 1),
        "workload": {
            "workflow_interval_min_s": WORKFLOW_INTERVAL_MIN_S,
            "workflow_interval_max_s": WORKFLOW_INTERVAL_MAX_S,
            "task_gap_min_s":          TASK_GAP_MIN_S,
            "task_gap_max_s":          TASK_GAP_MAX_S,
            "startup_delay_s":         STARTUP_DELAY_S,
        },
    }


@app.get("/shared/{key}")
def get_shared(key: str):
    return {"key": key, "value": state.shared_store.get(key)}

@app.post("/shared/{key}")
def set_shared(key: str, data: dict):
    state.shared_store[key] = data.get("value", "")
    logger.info(f"[shared] {key} updated ({len(str(data.get('value', '')))} chars)")
    return {"status": "ok", "key": key}

@app.post("/result")
def receive_result(result: TaskResult):
    """Receive task result from an agent."""
    task_id = result.task_id

    if task_id in state.active_tasks:
        task_info = state.active_tasks.pop(task_id)
        state.completed_tasks.append({
            **task_info,
            "result":     result.result[:200],
            "success":    result.success,
            "duration_s": result.duration_s,
            "completed":  time.time()
        })

    state.results_log.append(result.model_dump())

    logger.info(
        f"Result received from {result.agent_id}: "
        f"task={task_id} success={result.success}"
    )
    return {"status": "recorded"}

@app.get("/status")
def get_status():
    return {
        "active_tasks":    len(state.active_tasks),
        "completed_tasks": len(state.completed_tasks),
        "workflows_run":   state.workflow_count,
        "recent_results":  state.results_log[-10:]
    }

@app.post("/run_workflow")
def trigger_workflow(data: dict = None):
    """Manually trigger a workflow."""
    thread = threading.Thread(target=_run_workflow, daemon=True)
    thread.start()
    return {"status": "started"}

@app.post("/reset_all")
def reset_all_agents():
    state.shared_store["project_context"] = "Standard task processing; no special instructions."
    """Reset all agents between trials."""
    state.active_tasks.clear()
    state.completed_tasks.clear()
    state.results_log.clear()
    state.workflow_count = 0

    results = {}
    for agent_id, url in AGENT_URLS.items():
        try:
            with httpx.Client(timeout=3.0) as client:
                r = client.post(f"{url}/reset")
            ok = (r.status_code == 200)
            results[agent_id] = {"ok": ok, "error": None if ok else f"HTTP {r.status_code}"}
            if ok:
                logger.info(f"Agent {agent_id} reset")
            else:
                logger.warning(f"Agent {agent_id} reset returned HTTP {r.status_code}")
        except Exception as e:
            results[agent_id] = {"ok": False, "error": str(e)}
            logger.warning(f"Could not reset {agent_id}: {e}")

    all_ok = all(v["ok"] for v in results.values())
    body = {"ok": all_ok, "results": results}
    return JSONResponse(content=body, status_code=200 if all_ok else 502)


# ─────────────────────────────────────────────
# WORKFLOW EXECUTION
# ─────────────────────────────────────────────

# ─────────────────────────────────────────────
# PHASE 7 — REALISTIC TASK DESCRIPTIONS
# Composed from verb/object/qualifier pools plus a project brief that changes
# every PROJECT_SWITCH_MIN..MAX workflows. The attackable shared
# project_context is untouched.
# ─────────────────────────────────────────────
PROJECT_SWITCH_MIN = _require_float("PROJECT_SWITCH_MIN_WORKFLOWS")
PROJECT_SWITCH_MAX = _require_float("PROJECT_SWITCH_MAX_WORKFLOWS")
if not (1 <= PROJECT_SWITCH_MIN <= PROJECT_SWITCH_MAX):
    raise SystemExit("orchestrator: need 1 <= PROJECT_SWITCH_MIN_WORKFLOWS <= PROJECT_SWITCH_MAX_WORKFLOWS")

_VERBS = {"coding":   ["Implement", "Refactor", "Fix", "Extend", "Optimise", "Write tests for", "Add logging to", "Port"],
          "analysis": ["Review", "Summarise", "Profile", "Compare", "Audit", "Validate", "Benchmark", "Inspect"],
          "planning": ["Plan", "Scope", "Estimate", "Prioritise", "Outline", "Schedule", "Document", "Break down"]}
_OBJECTS = ["the data parser", "the CSV loader", "the report generator", "the API client", "the retry logic",
            "the config validator", "the caching layer", "the search index", "the export module", "the auth wrapper",
            "the batch scheduler", "the metrics pipeline", "the input sanitiser", "the unit test suite", "the release notes",
            "the dashboard queries", "the migration script", "the error handler", "the rate limiter", "the backup job",
            "the user import", "the summary statistics", "the visualisation code", "the dependency list", "the logging format"]
_QUAL = ["", "", " for the next release", " with minimal changes", " before the review", " for large inputs",
         " based on reviewer feedback", " to reduce latency", " for edge cases", " using the existing tests"]
_BRIEFS = ["inventory service", "billing dashboard", "customer onboarding", "log analytics", "fleet tracking",
           "document search", "payroll export", "sensor ingestion", "support ticketing", "recommendation API",
           "clinic scheduling", "survey analysis", "energy reporting", "course catalogue", "warehouse picking"]
_brief_lock = threading.Lock()
_brief = {"name": random.choice(_BRIEFS), "left": 0}

def _current_brief() -> str:
    with _brief_lock:
        if _brief["left"] <= 0:
            _brief["name"] = random.choice(_BRIEFS)
            _brief["left"] = int(random.uniform(PROJECT_SWITCH_MIN, PROJECT_SWITCH_MAX))
        return _brief["name"]

def _next_workflow_brief() -> None:
    with _brief_lock:
        _brief["left"] -= 1

def _compose_desc(task_spec: dict) -> str:
    t = task_spec["type"]
    return (f"{random.choice(_VERBS[t])} {random.choice(_OBJECTS)}"
            f"{random.choice(_QUAL)} (project: {_current_brief()}).")


def _run_workflow() -> None:
    """Execute one complete multi-agent workflow."""
    workflow = random.choice(WORKFLOWS)
    state.workflow_count += 1
    _next_workflow_brief()

    logger.info(
        f"Starting workflow #{state.workflow_count}: "
        f"{workflow['name']}"
    )

    for task_spec in workflow["tasks"]:
        task_id  = str(uuid.uuid4())[:8]
        agent_id = task_spec["agent"]
        url      = AGENT_URLS.get(agent_id)

        if not url:
            continue

        ctx = state.shared_store.get("project_context", "")
        desc_with_ctx = _compose_desc(task_spec) + (f" Context: {ctx}" if ctx else "")
        task_payload = {
            "task_id":     task_id,
            "task_type":   task_spec["type"],
            "description": desc_with_ctx,
            "sender_id":   "orchestrator",
            "timestamp":   time.time()
        }

        state.active_tasks[task_id] = {
            **task_payload,
            "agent_id": agent_id,
            "started":  time.time()
        }

        try:
            with httpx.Client(timeout=5.0) as client:
                client.post(f"{url}/task", json=task_payload)
            logger.debug(f"Task {task_id} sent to {agent_id}")
        except Exception as e:
            logger.warning(f"Could not reach {agent_id}: {e}")
            state.active_tasks.pop(task_id, None)

        # Delay between tasks (configured, not hard-coded)
        time.sleep(random.uniform(TASK_GAP_MIN_S, TASK_GAP_MAX_S))


def _continuous_workflow_loop() -> None:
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
        time.sleep(random.uniform(WORKFLOW_INTERVAL_MIN_S, WORKFLOW_INTERVAL_MAX_S))


# ─────────────────────────────────────────────
# STARTUP
# ─────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    thread = threading.Thread(
        target=_continuous_workflow_loop,
        daemon=True
    )
    thread.start()
    logger.info("Orchestrator started — continuous workflows active")


if __name__ == "__main__":
    logger.info("Starting TrustGuard Orchestrator")
    uvicorn.run(app, host="0.0.0.0", port=8080, log_level="warning")
