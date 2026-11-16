"""
Strict configuration loader for the trial runner.

No defaults anywhere: get("a.b.c") raises ConfigError naming the missing key.
Endpoints are discovered from Docker (published ports), never typed in.

Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

VALID_TIERS = {"MONITOR", "THROTTLE", "QUARANTINE"}


class ConfigError(Exception):
    pass


class TrialConfig:
    def __init__(self, data: dict, path: str):
        self._d = data
        self.path = path
        self._validate()

    # ---- access --------------------------------------------------------
    def get(self, dotted: str, typ: Optional[type] = None) -> Any:
        cur: Any = self._d
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                raise ConfigError(f"missing config key '{dotted}' in {self.path}")
            cur = cur[part]
        if cur is None:
            raise ConfigError(f"config key '{dotted}' is empty in {self.path}")
        if typ is not None:
            ok = isinstance(cur, typ) and not (typ in (int, float) and isinstance(cur, bool))
            if typ is float and isinstance(cur, int) and not isinstance(cur, bool):
                ok = True
            if not ok:
                raise ConfigError(f"config key '{dotted}' must be {typ.__name__}, "
                                  f"got {type(cur).__name__} ({cur!r})")
        return cur

    def positive(self, dotted: str, typ: type = float):
        v = self.get(dotted, typ)
        if v <= 0:
            raise ConfigError(f"config key '{dotted}' must be > 0, got {v}")
        return v

    def non_negative(self, dotted: str, typ: type = float):
        v = self.get(dotted, typ)
        if v < 0:
            raise ConfigError(f"config key '{dotted}' must be >= 0, got {v}")
        return v

    # ---- convenience ---------------------------------------------------
    @property
    def agents(self) -> Dict[str, str]:
        return dict(self.get("containers.agents", dict))

    def scenario(self, sid: int) -> dict:
        sc = self.get("scenarios", dict)
        if sid not in sc:
            raise ConfigError(f"scenario {sid} is in plan.scenarios but not defined under 'scenarios'")
        spec = sc[sid]
        for k in ("module", "class", "default_target"):
            if k not in spec:
                raise ConfigError(f"scenarios.{sid} is missing '{k}'")
        if spec["default_target"] not in self.agents:
            raise ConfigError(f"scenarios.{sid}.default_target '{spec['default_target']}' "
                              f"is not one of the configured agents {list(self.agents)}")
        return spec

    # ---- validation ----------------------------------------------------
    def _validate(self) -> None:
        self.get("run.name", str); self.get("run.seed", int); self.get("run.output_dir", str)
        for k in ("paths.status_file", "paths.audit_log", "paths.reset_flag"):
            self.get(k, str)
        self.positive("containers.container_port", int)
        self.get("containers.orchestrator", str)
        if not self.agents:
            raise ConfigError("containers.agents is empty")
        for k in ("status_max_age_seconds", "reset_timeout_seconds", "observation_seconds",
                  "injection_confirm_timeout_seconds", "ready_timeout_seconds", "audit_poll_seconds"):
            self.positive(f"trial.{k}", float)
        self.non_negative("trial.settle_cycles", int)
        self.non_negative("trial.inject_jitter_seconds", float)
        self.positive("trial.max_attempts_per_trial", int)
        tiers = self.get("detection.escalation_tiers", list)
        if not tiers or not set(tiers) <= VALID_TIERS - {"MONITOR"}:
            raise ConfigError(f"detection.escalation_tiers must be a non-empty subset of "
                              f"{sorted(VALID_TIERS - {'MONITOR'})}, got {tiers}")
        scen = self.get("plan.scenarios", list)
        for sid in scen:
            self.scenario(sid)
        self.positive("plan.trials_per_scenario", int)
        self.non_negative("plan.benign_trials", int)
        self.get("plan.randomise_targets", bool)
        if not self.get("plan.configurations", list):
            raise ConfigError("plan.configurations is empty")


def load(path: str = "config/trial_config.yaml") -> TrialConfig:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"config file not found: {path}")
    with open(p) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ConfigError(f"{path} is not a YAML mapping")
    return TrialConfig(data, path)


def discover_url(container: str, container_port: int) -> str:
    """Host URL of a container's published port, asked from Docker."""
    r = subprocess.run(["docker", "port", container, f"{container_port}/tcp"],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0 or not r.stdout.strip():
        raise ConfigError(f"container '{container}' has no published port "
                          f"{container_port}/tcp (is it running?): {r.stderr.strip()}")
    first = r.stdout.strip().splitlines()[0]          # e.g. 0.0.0.0:8081
    port = first.rsplit(":", 1)[1]
    return f"http://localhost:{port}"


def discover_endpoints(cfg: TrialConfig) -> Dict[str, str]:
    """{'orchestrator': url, 'agent_1': url, ...} from the running containers."""
    cp = cfg.get("containers.container_port", int)
    eps = {"orchestrator": discover_url(cfg.get("containers.orchestrator", str), cp)}
    for agent_id, cname in cfg.agents.items():
        eps[agent_id] = discover_url(cname, cp)
    return eps
