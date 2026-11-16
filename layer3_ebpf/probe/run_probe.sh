#!/bin/bash
set -e
cd "$(dirname "$0")"
PROG=/sys/fs/bpf/tgprobe; MAPS=/sys/fs/bpf/tgprobe_maps
sudo rm -rf $PROG $MAPS
echo "== Compiling"
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c probe.bpf.c -o probe.bpf.o
echo "== Loading + attaching"
sudo bpftool prog loadall probe.bpf.o $PROG autoattach pinmaps $MAPS
echo "Loaded OK"; sudo bpftool prog show | grep -E "probe_sys_enter|probe_file_open"
echo "== Collecting 10 s"; sleep 10
sudo bpftool -j map dump pinned $MAPS/sys_counts  > /tmp/tg_sys.json
sudo bpftool -j map dump pinned $MAPS/open_counts > /tmp/tg_open.json
for c in trustguard_agent1 trustguard_agent2 trustguard_agent3 trustguard_agent4 trustguard_orchestrator; do
  pid=$(docker inspect -f '{{.State.Pid}}' $c)
  echo "$c $(sudo readlink /proc/$pid/ns/net | tr -dc '0-9')"
done > /tmp/tg_ns.txt
echo "== Unloading"
sudo rm -rf $PROG $MAPS
python3 - <<'PY'
import json
def load(p):
    out={}
    for e in json.load(open(p)):
        if "formatted" in e: e=e["formatted"]
        k,v=e["key"],e["value"]
        if isinstance(k,list): k=int.from_bytes(bytes(int(x,16) for x in k),"little")
        if isinstance(v,list): v=int.from_bytes(bytes(int(x,16) for x in v),"little")
        out[int(k)]=int(v)
    return out
sc,oc=load("/tmp/tg_sys.json"),load("/tmp/tg_open.json")
print(f"\nNamespaces seen: {len(sc)}")
print(f"{'container':26s} {'net_ns_id':>12s} {'syscalls':>10s} {'file_opens':>11s}")
for line in open("/tmp/tg_ns.txt"):
    name,ns=line.split(); ns=int(ns)
    print(f"{name:26s} {ns:>12d} {sc.get(ns,0):>10d} {oc.get(ns,0):>11d}")
host=max(sc,key=sc.get)
print(f"\nBusiest namespace (host): {host} -> {sc[host]} syscalls, {oc.get(host,0)} opens")
PY
