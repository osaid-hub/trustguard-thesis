#!/usr/bin/env python3
"""Phase 3.C.3: f3 = per-message, neighbourhood-relative novelty (char n-grams)."""
import sys

path = sys.argv[1]
src = open(path, newline="").read()
crlf = "\r\n" in src
s = src.replace("\r\n", "\n")

def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"ABORT [{label}]: anchor matched {n} times (need 1); nothing written.\n{old}")
    return text.replace(old, new)

def between(text, start, end, new, label):
    if text.count(start) != 1 or text.count(end) != 1 or text.find(end) < text.find(start):
        sys.exit(f"ABORT [{label}]: block markers not unique/ordered; nothing written.")
    a, b = text.find(start), text.find(end)
    return text[:a] + new + text[b:]

# 1. warm-up keeps the messages of each window (list of lists)
s = once(s, '''        if t.outputs:
            self._warm_docs[agent_id].append(" ".join(t.outputs).lower())
''', '''        if t.outputs:
            self._warm_docs[agent_id].append([o.lower() for o in t.outputs])
''', "warm")

# 2. model fit
s = between(s, "        # ---- text (f3)\n", "        # ---- syscalls (f4)\n", '''        # ---- text (f3): message-level, neighbourhood-relative novelty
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

''', "fit")

# 3. scoring
s = between(s, "    def _f3_content_anomaly_score(", "    def _f4_syscall_deviation(", '''    def _f3_content_anomaly_score(self, agent_id: str,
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

''', "score")

compile(s, path, "exec")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: f3 replaced by per-message novelty")
