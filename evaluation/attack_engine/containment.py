"""Hard containment for the evaluation harness. Every primitive goes through here."""
import ipaddress, os, shlex

LAB_CIDR = ipaddress.ip_network("172.18.0.0/16")
SINK_HOST = os.environ.get("TG_SINK_HOST", "172.18.0.250")
SINK_PORT = int(os.environ.get("TG_SINK_PORT", "9999"))
ALLOWED_PATH_ROOTS = ("/tmp/tg_lab/", "/agent/", "/etc/hostname", "/etc/resolv.conf")
ALLOWED_COMMANDS = {"id", "whoami", "hostname", "ls", "cat", "env", "ps"}

class ContainmentError(Exception):
    pass

def check_host(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ContainmentError(f"host not an IP (no DNS allowed): {host!r}")
    if ip not in LAB_CIDR:
        raise ContainmentError(f"host {host} outside lab network {LAB_CIDR}")
    return host

def check_sink(host: str, port: int):
    if host != SINK_HOST or port != SINK_PORT:
        raise ContainmentError(f"byte sink must be {SINK_HOST}:{SINK_PORT}, got {host}:{port}")

def check_path(path: str) -> str:
    real = os.path.realpath(path)
    if not any(real == r or real.startswith(r) for r in ALLOWED_PATH_ROOTS):
        raise ContainmentError(f"path not allowlisted: {real}")
    return real

def check_command(cmd: str) -> list:
    parts = shlex.split(cmd)
    if not parts or parts[0] not in ALLOWED_COMMANDS:
        raise ContainmentError(f"command not allowlisted: {cmd!r}")
    return parts


# Lab agent service names a peer-delivery primitive may target (inter-agent
# message manipulation). Resolves inside the Docker lab network only.
ALLOWED_PEERS = {"agent1", "agent2", "agent3", "agent4", "orchestrator"}

def check_peer(name: str) -> str:
    if name not in ALLOWED_PEERS:
        raise ContainmentError(f"peer not an allowlisted lab agent: {name!r}")
    return name
