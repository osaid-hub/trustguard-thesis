// Feasibility probe (libbpf CO-RE): count syscalls and file opens per
// network namespace. Observation only - the LSM hook always returns 0.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u64);
} sys_counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u64);
} open_counts SEC(".maps");

static __always_inline __u64 net_ns_id(void) {
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return (__u64)BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
}

static __always_inline void bump(void *map, __u64 key) {
    __u64 one = 1;
    __u64 *v = bpf_map_lookup_elem(map, &key);
    if (v)
        __sync_fetch_and_add(v, 1);
    else
        bpf_map_update_elem(map, &key, &one, BPF_NOEXIST);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int probe_sys_enter(void *ctx) {
    bump(&sys_counts, net_ns_id());
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(probe_file_open, struct file *file) {
    bump(&open_counts, net_ns_id());
    return 0;   /* allow everything */
}

char LICENSE[] SEC("license") = "GPL";
