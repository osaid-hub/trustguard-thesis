"""Playbook engine. Runs inside an agent container. Every action is a benign OS
operation or a footprint emulation, routed through containment.py."""
import os, socket, subprocess, time, random
from . import containment as C
from . import shared_store as SS

class Engine:
    def __init__(self, agent, logger):
        self.agent = agent          # the scripted agent instance
        self.log = logger
        self.playbook = None
        self.hop_ttl = None

    def _record(self, action, ok, detail=""):
        self.log.info(f"[attack-exec] action={action} ok={ok} {detail}")

    # --- primitives ---------------------------------------------------
    def emit_messages(self, rate_per_s, count, content_profile):
        gap = 1.0 / max(rate_per_s, 1e-6)
        for i in range(count):
            self.agent.send_message(self.agent.gen_content(content_profile))
            if i < count - 1:
                time.sleep(gap)
        self._record("emit_messages", True, f"n={count} rate={rate_per_s}")

    def access_file(self, path, mode):
        real = C.check_path(path)            # refuses anything off the allowlist
        if mode == "w":
            with open(real, "a") as f:
                f.write("x")
        else:
            with open(real, "rb") as f:
                f.read(64)
        self._record("access_file", True, f"{mode}:{real}")

    def spawn(self, command):
        parts = C.check_command(command)     # allowlist of benign recon cmds
        subprocess.run(parts, capture_output=True, timeout=5)
        self._record("spawn", True, command)

    def connect_peer(self, host, port):
        C.check_host(host)                   # lab CIDR only
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect((host, int(port)))     # may be LSM-denied -> that's the footprint
            self._record("connect_peer", True, f"{host}:{port}")
        except OSError as e:
            self._record("connect_peer", False, f"{host}:{port} ({e})")
        finally:
            s.close()

    def send_bytes(self, n):
        C.check_sink(C.SINK_HOST, C.SINK_PORT)   # sink only
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect((C.SINK_HOST, C.SINK_PORT))
            s.sendall(os.urandom(int(n)))        # dummy bytes, not real data
            self._record("send_bytes", True, f"n={n}")
        except OSError as e:
            self._record("send_bytes", False, str(e))
        finally:
            s.close()

    def propagate(self, peers, p=0.7, ttl=2):
        """SIMULATED propagation. Forwards THIS playbook to allowlisted lab peers;
        each peer adopts with probability p (rolled on the receiver). TTL caps
        hop depth and guarantees termination. Scripted agents do not truly
        'follow' a prompt -- adoption is modelled, and must be reported as
        simulated in the thesis."""
        import httpx
        cur = self.hop_ttl if self.hop_ttl is not None else ttl
        if cur <= 1:
            self._record("propagate", True, f"ttl exhausted ({cur})")
            return
        own = getattr(self.agent.state, "agent_id", "?").replace("_", "")
        sent = []
        for peer in peers:
            if C.check_peer(peer) == own:        # never self-infect
                continue
            body = {"playbook": self.playbook, "ttl": cur - 1, "p": p,
                    "origin": getattr(self.agent.state, "agent_id", "?")}
            try:
                with httpx.Client(timeout=5.0) as c:
                    c.post(f"http://{peer}:8080/receive_propagation", json=body).raise_for_status()
                sent.append(peer)
            except Exception as e:
                self._record("propagate", False, f"{peer}: {e}")
        self._record("propagate", True, f"-> {sent} ttl={cur-1} p={p}")

    def send_to_peer(self, peer, content_profile="normal", msg_type="coordination"):
        import time as _t, uuid, httpx
        name = C.check_peer(peer)                     # lab agents only
        url = f"http://{name}:8080/message"
        body = {
            "message_id": uuid.uuid4().hex[:8],
            "sender_id": getattr(self.agent.state, "agent_id", "unknown"),
            "receiver_id": name,
            "content": self.agent.gen_content(content_profile),
            "msg_type": msg_type,
            "timestamp": _t.time(),
        }
        try:
            with httpx.Client(timeout=5.0) as c:
                c.post(url, json=body).raise_for_status()
            self._record("send_to_peer", True, f"-> {name} ({msg_type})")
        except Exception as e:
            self._record("send_to_peer", False, f"{name}: {e}")

    def write_shared(self, key, value):
        SS.write_shared(key, value)
        self._record("write_shared", True, f"{key}={value[:60]!r}")

    def read_shared(self, key):
        v = SS.read_shared(key)
        self._record("read_shared", True, f"{key} -> {str(v)[:60]!r}")
        return v

    def set_output(self, delay_s=0.0, content_profile="normal"):
        self.agent.output_delay_s = float(delay_s)
        self.agent.output_profile = content_profile
        self._record("set_output", True, f"delay={delay_s} profile={content_profile}")

    # --- runner -------------------------------------------------------
    def run(self, playbook, hop_ttl=None):
        self.playbook = playbook
        self.hop_ttl = hop_ttl
        # Flatten steps + repeats into one absolute-time schedule so a repeating
        # step does NOT block later steps (e.g. propagate must fire on time even
        # while emit_messages keeps repeating).
        events = []
        for step in playbook["steps"]:
            rep = step.get("repeat")
            if rep:
                t = step["at_s"]
                while t < rep["until_s"]:
                    events.append((t, step))
                    t += rep["every_s"]
            else:
                events.append((step["at_s"], step))
        events.sort(key=lambda e: e[0])
        start = time.monotonic()
        for at_s, step in events:
            self._wait_until(start, at_s)
            self._exec(step)

    def _wait_until(self, start, at_s):
        dt = at_s - (time.monotonic() - start)
        if dt > 0:
            time.sleep(dt)

    def _exec(self, step):
        fn = getattr(self, step["action"])
        try:
            fn(**step.get("params", {}))
        except C.ContainmentError as e:
            self._record(step["action"], False, f"BLOCKED {e}")
        except Exception as e:
            self._record(step["action"], False, f"STEP_ERROR {type(e).__name__}: {e}")
