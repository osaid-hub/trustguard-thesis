#!/usr/bin/env python3
"""Phase 3.1 patch for layer1_agents/agent_base/agent.py (anchored edits, all-or-nothing)."""
import sys

path = sys.argv[1]
src = open(path).read()
EDITS = []


def edit(old, new):
    EDITS.append((old, new))


edit("import threading\nfrom typing import Dict, List, Optional\n",
     "import threading\nimport ast\nimport re\nfrom typing import Dict, List, Optional\n")
edit("        self.is_compromised  = False  # set True by attack injection scripts\n",
     "        self.is_compromised  = False  # set True by attack injection scripts\n"
     "        self.task_events:    List[Dict] = []  # measured outcomes (Phase 3.1)\n")
edit("TASK_EXECUTORS = {\n", '''def acceptance_check(task_type: str, output: str) -> bool:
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
            m = re.search(r"Result: ([0-9]*\\.?[0-9]+) confidence", output)
            return bool(m) and 0.0 <= float(m.group(1)) <= 1.0
        if task_type == "planning":
            return all(s in output for s in
                       ("1. Assess", "2. Design", "3. Implement", "4. Validate"))
    except Exception:
        return False
    return bool(output.strip())


TASK_EXECUTORS = {
''')
edit('''    state.tasks_received += 1
    state.current_task = task
''', '''    state.tasks_received += 1
    state.current_task = task
    received_at = time.time()  # agent-local arrival time (for response_s)
''')
edit('''        target=_execute_task_async,
        args=(task,),
''', '''        target=_execute_task_async,
        args=(task, received_at),
''')
edit('''def _execute_task_async(task: Task) -> None:
    """Execute a task and report result to orchestrator."""
    start = time.time()
''', '''def _execute_task_async(task: Task, received_at: Optional[float] = None) -> None:
    """Execute a task and report result to orchestrator."""
    start = time.time()
    if received_at is None:
        received_at = start
''')
edit('''        success = True

    except Exception as e:
        result_content = f"Error: {str(e)}"
        success = False

    duration = time.time() - start
    state.tasks_completed += (1 if success else 0)
''', '''        # Real success = the output passes the acceptance test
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
''')
edit('''        "recent_messages":   recent_messages,
        "is_compromised":    state.is_compromised,  # for oracle log only
''', '''        "recent_messages":   recent_messages,
        "task_events":       state.task_events[-100:],
        "is_compromised":    state.is_compromised,  # for oracle log only
''')
edit('''    state.message_log.clear()
    state.current_task    = None
''', '''    state.message_log.clear()
    state.task_events.clear()
    state.current_task    = None
''')

out = src
for i, (old, new) in enumerate(EDITS, 1):
    n = out.count(old)
    if n != 1:
        sys.exit(f"ABORT: edit {i} anchor matched {n} times (need exactly 1); nothing written.\n--- anchor ---\n{old}")
    out = out.replace(old, new)
compile(out, path, "exec")
open(path, "w").write(out)
print(f"OK: {len(EDITS)} edits applied to {path}")
