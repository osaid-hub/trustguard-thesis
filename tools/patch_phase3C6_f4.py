#!/usr/bin/env python3
"""Phase 3.C.6: f4 = nearest-neighbour novelty of the window's syscall profile."""
import sys

path = sys.argv[1]
src = open(path, newline="").read()
crlf = "\r\n" in src
s = src.replace("\r\n", "\n")

def between(text, start, end, new, label):
    if text.count(start) != 1 or text.count(end) != 1 or text.find(end) < text.find(start):
        sys.exit(f"ABORT [{label}]: block markers not unique/ordered; nothing written.")
    a, b = text.find(start), text.find(end)
    return text[:a] + new + text[b:]

def once(text, old, new, label):
    if text.count(old) != 1:
        sys.exit(f"ABORT [{label}]: anchor matched {text.count(old)} times; nothing written.")
    return text.replace(old, new)

# vectorised Jensen-Shannon distance from one profile to many
s = once(s, "def _path_prefix(path: str, depth: int = 2) -> str:\n",
'''def _js_many(P: np.ndarray, q: np.ndarray) -> np.ndarray:
    """Jensen-Shannon distance (base 2) from q to every row of P."""
    M = 0.5 * (P + q)
    with np.errstate(divide="ignore", invalid="ignore"):
        klp = np.where(P > 0, P * np.log2(P / M), 0.0).sum(axis=1)
        klq = np.where(q > 0, q * np.log2(q / M), 0.0).sum(axis=1)
    return np.sqrt(np.maximum(0.5 * klp + 0.5 * klq, 0.0))


def _path_prefix(path: str, depth: int = 2) -> str:
''', "jsmany")

s = between(s, "        # ---- syscalls (f4)\n", "        # ---- network (f5)\n", '''        # ---- syscalls (f4): nearest-neighbour novelty of the share profile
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

''', "fit")

s = between(s, "    def _f4_syscall_deviation(", "    def _f5_network_traffic_pattern(", '''    def _f4_syscall_deviation(self, agent_id: str, t: AgentTelemetry) -> float:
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

''', "score")
compile(s, path, "exec")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: f4 replaced by nearest-neighbour novelty")
