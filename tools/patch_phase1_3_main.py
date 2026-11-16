#!/usr/bin/env python3
"""Phase 1.3: dynamic namespace IDs in main.py (no hard-coded fallback)."""
import re, sys

path = sys.argv[1] if len(sys.argv) > 1 else "main.py"
src = open(path).read()

# 1. remove the hard-coded table (and its comment block)
pat_table = re.compile(r"# Hardcoded ns_ids from kernel.*?\nAGENT_NS_IDS = \{.*?\n\}\n\n?", re.S)
if len(pat_table.findall(src)) != 1:
    sys.exit("ABORT: hard-coded AGENT_NS_IDS block not found exactly once")
src = pat_table.sub("", src)

# 2. replace the whole resolver function (up to 'class TrustGuard:')
pat_func = re.compile(r"def get_container_ns_ids\(\) -> Dict\[str, int\]:.*?(?=\nclass TrustGuard:)", re.S)
if len(pat_func.findall(src)) != 1:
    sys.exit("ABORT: get_container_ns_ids() not found exactly once")
NEW_FUNC = '''def get_container_ns_ids() -> Dict[str, int]:
    """Resolve the network-namespace ID of every agent container from the
    RUNNING containers. There is deliberately no fallback: a stale ID would
    attribute kernel events to the wrong agent, so a missing container is an
    error. Needs root (reads /proc/<pid>/ns/net)."""
    from layer3_ebpf.ns_registry import NamespaceRegistry
    containers = {a: "trustguard_" + a.replace("_", "") for a in AGENT_URLS}
    registry = NamespaceRegistry(containers)
    registry.refresh()
    ns_ids = registry.as_dict()
    missing = [a for a in AGENT_URLS if a not in ns_ids]
    if missing:
        raise RuntimeError(
            f"Cannot resolve namespace IDs for {missing}: container not "
            f"running or not readable (run TrustGuard as root).")
    for a, n in ns_ids.items():
        logger.info(f"ns_id resolved: {a} -> {n}")
    return ns_ids

'''
src = pat_func.sub(lambda m: NEW_FUNC.rstrip("\n") + "\n", src)

# 3. runtime refresh method, inserted before _on_syscall_event
anchor = "    def _on_syscall_event(self, event: dict) -> None:\n"
if src.count(anchor) != 1:
    sys.exit("ABORT: _on_syscall_event anchor not found exactly once")
METHOD = '''    def refresh_ns_ids(self) -> list:
        """Re-resolve namespace IDs (a container may have been recreated).
        Updates self.ns_ids in place and audit-logs any change. Returns the
        agent_ids whose ID changed."""
        try:
            new = get_container_ns_ids()
        except RuntimeError as e:
            logger.error(f"refresh_ns_ids: {e}")
            return []
        changed = [a for a, n in new.items() if self.ns_ids.get(a) != n]
        if changed:
            self.ns_ids.update(new)
            self.audit.log_system_event("NS_IDS_CHANGED",
                                        {"changed": changed, "ns_ids": new})
            logger.warning(f"Namespace IDs changed for {changed}")
        return changed

'''
src = src.replace(anchor, METHOD + anchor)

compile(src, path, "exec")
open(path, "w").write(src)
print("OK: Phase 1.3 patch applied to", path)
