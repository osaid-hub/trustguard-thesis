"""
TrustGuard Feature Extractor  (Phase 3 revision)
Computes 8 behavioural features per agent per 10-second window.

Phase 3 changes (all features now come from measured data):
  f1  message frequency deviation   z-score vs frozen baseline (unchanged);
                                    duplicate baseline append (bug 2.11) removed
  f2  response-time irregularity    coefficient of variation of REAL task
                                    response times reported by the agents
  f3  content anomaly               char n-gram TF-IDF cosine distance from a
                                    per-agent centroid fitted on the baseline
  f4  syscall deviation             Jensen-Shannon distance between the window's
                                    syscall-frequency profile and the baseline
                                    profile (fed from the eBPF probe counters)
  f5  network pattern               deviation of throughput and send ratio from
                                    baseline (fed from per-container byte counters)
  f6  file access                   share of file opens under path prefixes never
                                    seen during the baseline
  f7  collaboration success         1 - acceptance-test success rate
  f8  timing irregularity           inter-message CV (unchanged, real timestamps)

Every baseline-dependent model is fitted ONLY on the warm-up windows and then
frozen. Nothing here reads attack labels, the 'attack' flag or is_compromised.

Thesis: MACS999 - Syed Mohammad Osaid Gilani - 7892883
"""

import math
import posixpath
import time
import numpy as np
from collections import Counter, defaultdict, deque
from typing import Dict, List, Optional, Tuple
from loguru import logger

FEATURE_NAMES = [
    "message_frequency_deviation",
    "response_time_irregularity",
    "content_anomaly_score",
    "syscall_sequence_deviation",
    "network_traffic_pattern",
    "file_access_pattern",
    "collaboration_success_rate",
    "timing_irregularity_score",
]
NUM_FEATURES = len(FEATURE_NAMES)  # 8
WINDOW_SECONDS = 10

# Fixed a-priori floors on baseline spread (NOT tuned on attacks). They stop a
# very quiet baseline (sd ~ 0) from turning tiny noise into a maximal score.
SD_FLOOR_TEXT = 0.05      # cosine-distance units
SD_FLOOR_SYSCALL = 0.02   # JS-distance units
SD_FLOOR_NET_LOG = 0.25   # natural-log byte units
SD_FLOOR_NET_RATIO = 0.05
MIN_TEXT_DOCS = 8         # windows with data needed to fit a frozen model
MIN_SYSCALLS = 20         # fewer syscalls than this in a window -> f4 = 0


def _z_to_unit(value: float, mu: float, sd: float, floor: float) -> float:
    """One-sided z-score of value above mu, scaled so 3 sigma -> 1.0."""
    z = (value - mu) / (3.0 * max(sd, floor))
    return float(min(max(z, 0.0), 1.0))


def _js_distance(p: np.ndarray, q: np.ndarray) -> float:
    """Jensen-Shannon distance (base 2) between two distributions, in [0,1]."""
    m = 0.5 * (p + q)

    def kl(a, b):
        mask = a > 0
        return float(np.sum(a[mask] * np.log2(a[mask] / b[mask])))

    return math.sqrt(max(0.0, 0.5 * kl(p, m) + 0.5 * kl(q, m)))


def _js_many(P: np.ndarray, q: np.ndarray) -> np.ndarray:
    """Jensen-Shannon distance (base 2) from q to every row of P."""
    M = 0.5 * (P + q)
    with np.errstate(divide="ignore", invalid="ignore"):
        klp = np.where(P > 0, P * np.log2(P / M), 0.0).sum(axis=1)
        klq = np.where(q > 0, q * np.log2(q / M), 0.0).sum(axis=1)
    return np.sqrt(np.maximum(0.5 * klp + 0.5 * klq, 0.0))


def _path_prefix(path: str, depth: int = 2) -> str:
    parts = [x for x in posixpath.normpath(path).split("/") if x]
    return "/" + "/".join(parts[:depth])


class AgentTelemetry:
    """Raw telemetry for one agent within the current window."""

    def __init__(self, agent_id: str):
        self.agent_id = agent_id
        self.messages_sent: List[Dict] = []
        self.response_times: List[float] = []
        self.message_timestamps: List[float] = []
        self.reported_msg_count: Optional[int] = None  # counter delta, if given
        self.outputs: List[str] = []                   # agent's own message text

        self.syscall_counts: Counter = Counter()

        self.net_seen: bool = False
        self.bytes_sent: int = 0
        self.bytes_received: int = 0
        self.peer_sent: Dict[str, int] = {}

        self.files_accessed: List[str] = []
        self.flagged_unusual: int = 0                  # explicit caller flags

        self.tasks_attempted: int = 0
        self.tasks_completed: int = 0
        self.window_start: float = time.time()

    def reset(self) -> None:
        self.messages_sent.clear()
        self.response_times.clear()
        self.message_timestamps.clear()
        self.reported_msg_count = None
        self.outputs.clear()
        self.syscall_counts.clear()
        self.net_seen = False
        self.bytes_sent = 0
        self.bytes_received = 0
        self.peer_sent = {}
        self.files_accessed.clear()
        self.flagged_unusual = 0
        self.tasks_attempted = 0
        self.tasks_completed = 0
        self.window_start = time.time()


class FeatureExtractor:
    """Extracts 8 behavioural features per agent per window."""

    def __init__(self,
                 window_seconds: int = WINDOW_SECONDS,
                 baseline_window: int = 30):
        self.window_seconds = window_seconds
        self.baseline_window = baseline_window

        self._telemetry: Dict[str, AgentTelemetry] = {}

        # Feature-vector baseline (length == number of warm-up windows)
        self._baseline: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=baseline_window))
        self._baseline_msg_freq: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=baseline_window))

        # Raw warm-up material for the fitted models (filled during warm-up only)
        self._warm_docs: Dict[str, List[str]] = defaultdict(list)
        self._warm_hists: Dict[str, List[Counter]] = defaultdict(list)
        self._warm_net: Dict[str, List[Tuple[float, float]]] = defaultdict(list)
        self._warm_prefixes: Dict[str, Counter] = defaultdict(Counter)
        self._warm_peers: Dict[str, set] = defaultdict(set)

        # Fitted, frozen models (built once, at the end of warm-up)
        self._text_model: Dict[str, dict] = {}
        self._sys_model: Dict[str, dict] = {}
        self._net_model: Dict[str, dict] = {}
        self._peer_model: Dict[str, set] = {}
        self._file_model: Dict[str, set] = {}
        self._frozen: bool = False  # True when calibration loaded from disk

        # Ingestion cursors (what has already been consumed from /telemetry)
        self._msg_cursor: Dict[str, float] = {}
        self._task_cursor: Dict[str, float] = {}

        # Raw material of the most recent window, per agent (diagnosis / Phase 5)
        self.last_raw: Dict[str, dict] = {}

        logger.info(f"FeatureExtractor initialised: window={window_seconds}s, "
                    f"baseline_window={baseline_window}")

    # ------------------------------------------------------------------
    # LIFECYCLE
    # ------------------------------------------------------------------
    def reset_all(self) -> None:
        """Clear current-window telemetry between trials. Baselines and the
        fitted models are preserved (they represent learned normal behaviour)."""
        for t in self._telemetry.values():
            t.reset()
        logger.info(f"FeatureExtractor: reset_all() - {len(self._telemetry)} "
                    f"agent windows cleared (baselines and models preserved)")

    def register_agent(self, agent_id: str) -> None:
        if agent_id not in self._telemetry:
            self._telemetry[agent_id] = AgentTelemetry(agent_id)
            logger.info(f"Agent registered: {agent_id}")

    def get_active_agents(self) -> List[str]:
        return list(self._telemetry.keys())

    def _tel(self, agent_id: str) -> AgentTelemetry:
        if agent_id not in self._telemetry:
            self.register_agent(agent_id)
        return self._telemetry[agent_id]

    # ------------------------------------------------------------------
    # INGESTION
    # ------------------------------------------------------------------
    def ingest_agent_telemetry(self, agent_id: str, telemetry: dict,
                               msgs_delta: Optional[int] = None) -> None:
        """Consume one /telemetry report from an agent.

        Only entries newer than the per-agent cursor are used, so calling this
        more often than once per window never double counts. Reads message
        timestamps/content and the agent's measured task events; ignores the
        'attack' and 'is_compromised' fields on purpose.
        """
        t = self._tel(agent_id)

        cur = self._msg_cursor.get(agent_id, 0.0)
        newest = cur
        for m in telemetry.get("recent_messages", []):
            ts = float(m.get("timestamp", 0.0))
            if ts <= cur:
                continue
            newest = max(newest, ts)
            content = str(m.get("content", ""))
            t.messages_sent.append({"content": content, "time": ts})
            t.message_timestamps.append(ts)
            if m.get("sender_id", agent_id) == agent_id:
                t.outputs.append(content)
        self._msg_cursor[agent_id] = newest

        tcur = self._task_cursor.get(agent_id, 0.0)
        tnewest = tcur
        for ev in telemetry.get("task_events", []):
            ts = float(ev.get("ts", 0.0))
            if ts <= tcur:
                continue
            tnewest = max(tnewest, ts)
            t.response_times.append(float(ev.get("response_s", 0.0)))
            t.tasks_attempted += 1
            if ev.get("success"):
                t.tasks_completed += 1
        self._task_cursor[agent_id] = tnewest

        if msgs_delta is not None:
            t.reported_msg_count = (t.reported_msg_count or 0) + max(0, int(msgs_delta))

    def record_message(self, agent_id: str, content: str,
                       response_time: Optional[float] = None) -> None:
        """Direct message record (kept for the baseline scripts)."""
        t = self._tel(agent_id)
        now = time.time()
        t.messages_sent.append({"content": content, "time": now})
        t.message_timestamps.append(now)
        t.outputs.append(content)
        if response_time is not None:
            t.response_times.append(response_time)

    def record_syscall(self, agent_id: str, syscall_id: int) -> None:
        self._tel(agent_id).syscall_counts[int(syscall_id)] += 1

    def record_peer_bytes(self, agent_id: str, peer_sent: Dict[str, int]) -> None:
        """Per-peer bytes SENT this window (monitor IPs already excluded).
        Feeds the f5 novel-peer term."""
        t = self._tel(agent_id)
        for ip, nb in peer_sent.items():
            if nb > 0:
                t.peer_sent[ip] = t.peer_sent.get(ip, 0) + int(nb)

    def record_syscall_counts(self, agent_id: str, counts: Dict[int, int]) -> None:
        """Add per-syscall counts for this window (from the eBPF probe maps)."""
        c = self._tel(agent_id).syscall_counts
        for sid, n in counts.items():
            if n > 0:
                c[int(sid)] += int(n)

    def record_network(self, agent_id: str, bytes_sent: int,
                       bytes_received: int) -> None:
        t = self._tel(agent_id)
        t.net_seen = True
        t.bytes_sent += max(0, int(bytes_sent))
        t.bytes_received += max(0, int(bytes_received))

    def record_file_access(self, agent_id: str, filepath: str,
                           is_unusual: Optional[bool] = None) -> None:
        t = self._tel(agent_id)
        t.files_accessed.append(filepath)
        if is_unusual:
            t.flagged_unusual += 1

    def record_task_outcome(self, agent_id: str, completed: bool) -> None:
        t = self._tel(agent_id)
        t.tasks_attempted += 1
        if completed:
            t.tasks_completed += 1

    # ------------------------------------------------------------------
    # EXTRACTION
    # ------------------------------------------------------------------
    @staticmethod
    def _msg_count(t: AgentTelemetry) -> int:
        if t.reported_msg_count is not None:
            return t.reported_msg_count
        return len(t.messages_sent)

    def extract(self, agent_id: str) -> np.ndarray:
        if agent_id not in self._telemetry:
            self.register_agent(agent_id)
            return np.zeros(NUM_FEATURES)

        t = self._telemetry[agent_id]
        baseline = self._baseline[agent_id]

        # Fit the frozen models the first time the baseline is complete.
        if len(baseline) >= self.baseline_window:
            self._fit_models(agent_id)

        features = np.array([
            self._f1_message_frequency_deviation(agent_id, t, baseline),
            self._f2_response_time_irregularity(t),
            self._f3_content_anomaly_score(agent_id, t),
            self._f4_syscall_deviation(agent_id, t),
            self._f5_network_traffic_pattern(agent_id, t),
            self._f6_file_access_pattern(agent_id, t),
            self._f7_collaboration_success_rate(t),
            self._f8_timing_irregularity_score(t),
        ], dtype=np.float32)
        features = np.clip(features, 0.0, 1.0)

        # Warm-up only: collect baseline material ONCE per window (fixes 2.11).
        if not self._frozen and len(baseline) < self.baseline_window:
            self._collect_warmup(agent_id, t)
            baseline.append(features.copy())

        self.last_raw[agent_id] = {
            "n_msgs": self._msg_count(t), "n_out": len(t.outputs),
            "n_chars": sum(len(o) for o in t.outputs),
            "msgs": [o.lower() for o in t.outputs],
            "n_tasks": t.tasks_attempted, "n_ok": t.tasks_completed,
            "resp": [round(x, 3) for x in t.response_times],
            "net_seen": t.net_seen, "bytes_sent": t.bytes_sent,
            "bytes_recv": t.bytes_received,
            "peer_sent": dict(t.peer_sent),
            "sys_counts": {str(k): v for k, v in t.syscall_counts.items()},
            "files": list(t.files_accessed),
        }
        t.reset()
        return features

    def extract_all(self) -> Dict[str, np.ndarray]:
        return {a: self.extract(a) for a in self.get_active_agents()}

    # ------------------------------------------------------------------
    # BASELINE COLLECTION AND MODEL FITTING
    # ------------------------------------------------------------------
    def _collect_warmup(self, agent_id: str, t: AgentTelemetry) -> None:
        self._baseline_msg_freq[agent_id].append(self._msg_count(t))

        if t.outputs:
            self._warm_docs[agent_id].append([o.lower() for o in t.outputs])

        total = sum(t.syscall_counts.values())
        if total > 0:
            self._warm_hists[agent_id].append(Counter(t.syscall_counts))

        if t.net_seen:
            tot = t.bytes_sent + t.bytes_received
            ratio = t.bytes_sent / tot if tot > 0 else 0.5
            self._warm_net[agent_id].append((math.log1p(tot), ratio))
        self._warm_peers[agent_id].update(t.peer_sent.keys())

        for p in t.files_accessed:
            self._warm_prefixes[agent_id][_path_prefix(p)] += 1

    def _fit_models(self, agent_id: str) -> None:
        # ---- text (f3): message-level, neighbourhood-relative novelty
        if agent_id not in self._text_model:
            windows = self._warm_docs[agent_id]
            if len(windows) >= MIN_TEXT_DOCS:
                from sklearn.feature_extraction.text import TfidfVectorizer
                flat = [m for w in windows for m in w]
                owner = np.array([i for i, w in enumerate(windows) for _ in w])
                vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 4),
                                      sublinear_tf=True)
                X = vec.fit_transform(flat).toarray()
                # r[j] = distance of baseline message j to its nearest message
                # from a DIFFERENT warm-up window (leave-one-window-out)
                r = np.zeros(len(flat))
                for i in range(len(windows)):
                    sel = owner == i
                    other = X[~sel]
                    r[sel] = 1.0 - (X[sel] @ other.T).max(axis=1)
                self._text_model[agent_id] = {
                    "vec": vec, "base": X, "r": r, "sd": float(np.std(r)),
                }
                logger.info(f"[{agent_id}] f3 model fitted on {len(flat)} messages / "
                            f"{len(windows)} windows (mean NN dist={r.mean():.3f}, "
                            f"sd={np.std(r):.3f})")

        # ---- syscalls (f4): nearest-neighbour novelty of the share profile
        if agent_id not in self._sys_model:
            hists = self._warm_hists[agent_id]
            if len(hists) >= MIN_TEXT_DOCS:
                vocab = sorted({k for h in hists for k in h})
                idx = {k: i for i, k in enumerate(vocab)}

                def vec_of(h):
                    v = np.zeros(len(vocab) + 1)  # last slot = unseen syscalls
                    for k, n in h.items():
                        v[idx.get(k, len(vocab))] += n
                    return v / v.sum()

                P = np.array([vec_of(h) for h in hists])
                # r[i] = distance of baseline window i to its nearest OTHER window
                r = np.zeros(len(P))
                for i in range(len(P)):
                    d = _js_many(P, P[i])
                    d[i] = np.inf
                    r[i] = d.min()
                self._sys_model[agent_id] = {
                    "idx": idx, "n": len(vocab), "P": P, "r": r,
                    "sd": float(np.std(r)),
                }
                logger.info(f"[{agent_id}] f4 model fitted on {len(hists)} windows, "
                            f"{len(vocab)} syscall ids (mean NN dist={r.mean():.3f})")

        # ---- network (f5)
        if agent_id not in self._net_model:
            rows = self._warm_net[agent_id]
            if len(rows) >= MIN_TEXT_DOCS:
                a = np.array(rows)
                self._net_model[agent_id] = {
                    "vol_mu": float(a[:, 0].mean()), "vol_sd": float(a[:, 0].std()),
                    "rat_mu": float(a[:, 1].mean()), "rat_sd": float(a[:, 1].std()),
                }

        # ---- peers (f5 novel-peer term): freeze the baseline peer set
        if agent_id not in self._peer_model:
            self._peer_model[agent_id] = set(self._warm_peers[agent_id])

        # ---- file prefixes (f6)
        if agent_id not in self._file_model and self._warm_prefixes[agent_id]:
            self._file_model[agent_id] = set(self._warm_prefixes[agent_id])

    # ------------------------------------------------------------------
    # INDIVIDUAL FEATURES
    # ------------------------------------------------------------------
    def _f1_message_frequency_deviation(self, agent_id: str,
                                        t: AgentTelemetry,
                                        baseline: deque) -> float:
        """Z-score of window message count vs the frozen baseline.
        Pure read: the baseline is appended to in _collect_warmup only."""
        hist = self._baseline_msg_freq[agent_id]
        if len(baseline) < 5 or len(hist) < 2:
            return 0.0
        mean_freq = float(np.mean(hist))
        std_freq = float(np.std(hist)) + 1e-6
        z = abs(self._msg_count(t) - mean_freq) / std_freq
        return float(min(z / 3.0, 1.0))

    def _f2_response_time_irregularity(self, t: AgentTelemetry) -> float:
        """Coefficient of variation of measured task response times."""
        if len(t.response_times) < 2:
            return 0.0
        mean_rt = float(np.mean(t.response_times)) + 1e-6
        return float(min(float(np.std(t.response_times)) / mean_rt, 1.0))

    def _f3_content_anomaly_score(self, agent_id: str,
                                  t: AgentTelemetry) -> float:
        """Mean over this window's messages of how much further the message is
        from its best-matching baseline message than that baseline message was
        from its own nearest neighbour (scaled so 3 baseline sigma -> 1.0).
        Judging each message against its own neighbourhood makes the score
        independent of the mix of task types in the window."""
        model = self._text_model.get(agent_id)
        if model is None or not t.outputs:
            return 0.0
        Xw = model["vec"].transform([o.lower() for o in t.outputs]).toarray()
        sims = Xw @ model["base"].T
        j = sims.argmax(axis=1)
        d = 1.0 - sims.max(axis=1)
        excess = np.clip(d - model["r"][j], 0.0, None)
        scale = 3.0 * max(model["sd"], SD_FLOOR_TEXT)
        return float(np.mean(np.clip(excess / scale, 0.0, 1.0)))

    def _f4_syscall_deviation(self, agent_id: str, t: AgentTelemetry) -> float:
        """How much further this window's syscall profile is from its nearest
        baseline window than that baseline window was from ITS nearest
        neighbour (scaled so 3 baseline sigma -> 1.0). Windows that merely
        contain more or less work than an average one stay close to some
        baseline window; unseen syscalls or a different mix do not."""
        model = self._sys_model.get(agent_id)
        total = sum(t.syscall_counts.values())
        if model is None or total < MIN_SYSCALLS:
            return 0.0
        v = np.zeros(model["n"] + 1)
        for k, n in t.syscall_counts.items():
            v[model["idx"].get(k, model["n"])] += n
        v = v / v.sum()
        d = _js_many(model["P"], v)
        j = int(d.argmin())
        excess = max(float(d[j]) - float(model["r"][j]), 0.0)
        scale = 3.0 * max(model["sd"], SD_FLOOR_SYSCALL)
        return float(min(excess / scale, 1.0))

    def _f5_network_traffic_pattern(self, agent_id: str,
                                    t: AgentTelemetry) -> float:
        """Deviation of byte volume and send/receive ratio from baseline."""
        model = self._net_model.get(agent_id)
        if model is None or not t.net_seen:
            return 0.0
        tot = t.bytes_sent + t.bytes_received
        ratio = t.bytes_sent / tot if tot > 0 else 0.5
        # two-sided: a drop in traffic is as suspicious as a surge
        s_vol = _z_to_unit(abs(math.log1p(tot) - model["vol_mu"]),
                           0.0, model["vol_sd"], SD_FLOOR_NET_LOG)
        s_rat = _z_to_unit(abs(ratio - model["rat_mu"]),
                           0.0, model["rat_sd"], SD_FLOOR_NET_RATIO)
        peers = self._peer_model.get(agent_id)
        novelty = 0.0
        if peers is not None and t.peer_sent:
            tot_sent = sum(t.peer_sent.values())
            if tot_sent > 0:
                novel = sum(b for ip, b in t.peer_sent.items() if ip not in peers)
                novelty = novel / tot_sent
        return float(max(s_vol, s_rat, novelty))

    def _f6_file_access_pattern(self, agent_id: str, t: AgentTelemetry) -> float:
        """Share of file opens under path prefixes not seen in the baseline."""
        known = self._file_model.get(agent_id)
        n = len(t.files_accessed)
        if n == 0 or known is None:
            return 0.0
        unusual = sum(1 for p in t.files_accessed if _path_prefix(p) not in known)
        unusual = max(unusual, t.flagged_unusual)
        return float(min(unusual / n, 1.0))

    def _f7_collaboration_success_rate(self, t: AgentTelemetry) -> float:
        """1 - acceptance-test success rate (high = failing tasks)."""
        if t.tasks_attempted == 0:
            return 0.0
        return float(1.0 - t.tasks_completed / t.tasks_attempted)

    def _f8_timing_irregularity_score(self, t: AgentTelemetry) -> float:
        """Inter-message timing CV; too regular or too erratic is suspicious."""
        if len(t.message_timestamps) < 3:
            return 0.0
        ts = np.sort(np.array(t.message_timestamps))
        intervals = np.diff(ts)
        if len(intervals) < 2:
            return 0.0
        cv = float(np.std(intervals)) / (float(np.mean(intervals)) + 1e-6)
        if cv < 0.1:
            return float(min((0.1 - cv) * 5, 1.0))
        if cv > 2.0:
            return float(min((cv - 2.0) / 3.0, 1.0))
        return 0.0

    # ------------------------------------------------------------------
    # UTILITY
    # ------------------------------------------------------------------
    def get_feature_names(self) -> List[str]:
        return FEATURE_NAMES.copy()

    def get_baseline_size(self, agent_id: str) -> int:
        return len(self._baseline.get(agent_id, []))

    def model_status(self, agent_id: str) -> Dict[str, bool]:
        """Which frozen models exist for this agent (for logs / status file)."""
        return {
            "f3_text": agent_id in self._text_model,
            "f4_syscall": agent_id in self._sys_model,
            "f5_network": agent_id in self._net_model,
            "f6_files": agent_id in self._file_model,
        }

    # ------------------------------------------------------------------
    # CALIBRATION PERSISTENCE (Phase 5.5 — freeze once, reload, no drift)
    # ------------------------------------------------------------------
    def is_frozen(self) -> bool:
        return self._frozen

    def save_calibration(self, path: str) -> None:
        """Pickle all fitted sub-models + the frozen baselines so features are
        reproducible across restarts (no per-warm-up recalibration)."""
        import pickle
        from pathlib import Path
        payload = {
            "text_model": self._text_model,
            "sys_model": self._sys_model,
            "net_model": self._net_model,
            "peer_model": self._peer_model,
            "file_model": self._file_model,
            "baseline": {a: list(dq) for a, dq in self._baseline.items()},
            "baseline_msg_freq": {a: list(dq) for a, dq in self._baseline_msg_freq.items()},
            "baseline_window": self.baseline_window,
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(payload, f)
        logger.success(f"extractor calibration saved: {path} "
                       f"({len(self._text_model)} agents)")

    def load_calibration(self, path: str) -> None:
        """Restore a frozen calibration; extract() then scores with these fixed
        models and never re-fits or appends to the baseline."""
        import pickle
        with open(path, "rb") as f:
            p = pickle.load(f)
        self._text_model = p["text_model"]
        self._sys_model = p["sys_model"]
        self._net_model = p["net_model"]
        self._peer_model = p["peer_model"]
        self._file_model = p["file_model"]
        bw = p.get("baseline_window", self.baseline_window)
        for a, vals in p["baseline"].items():
            dq = deque(maxlen=bw); dq.extend(vals); self._baseline[a] = dq
        for a, vals in p["baseline_msg_freq"].items():
            dq = deque(maxlen=bw); dq.extend(vals); self._baseline_msg_freq[a] = dq
        self._frozen = True
        logger.success(f"extractor calibration loaded (frozen): {path} "
                       f"({len(self._text_model)} agents)")
