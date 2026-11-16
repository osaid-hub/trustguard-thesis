// TrustGuard eBPF Kernel Program
// Attaches to raw_syscalls:sys_enter tracepoint
// Captures per-agent syscall telemetry and enforces policy decisions
// Thesis: MACS999 — Syed Mohammad Osaid Gilani — 7892883

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/ns_common.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// ─────────────────────────────────────────────
// DATA STRUCTURES
// ─────────────────────────────────────────────

// Syscall event sent from kernel to userspace
struct syscall_event {
    __u64 timestamp_ns;      // nanosecond precision kernel clock
    __u64 net_ns_id;         // network namespace ID — unique per container
    __u32 pid;               // process ID
    __u32 tgid;              // thread group ID
    __u32 syscall_id;        // which syscall was called
    __u32 enforcement_tier;  // current tier: 0=MONITOR 1=THROTTLE 2=QUARANTINE
    __u8  blocked;           // 1 if syscall was blocked, 0 if allowed
};

// ─────────────────────────────────────────────
// eBPF MAPS
// ─────────────────────────────────────────────

// Map 1: Per-agent enforcement state
// Key: network namespace ID (u64) — one per Docker container
// Value: enforcement tier (u32) — set by Layer 2 policy translator
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u32);
} agent_tier_map SEC(".maps");

// Map 2: Per-agent syscall counter (for rate limiting in THROTTLE)
// Key: network namespace ID
// Value: syscall count in current window
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u64);
} syscall_counter_map SEC(".maps");

// Map 3: Ring buffer — sends events to userspace Layer 2
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);  // 16MB ring buffer
} syscall_events SEC(".maps");

// Map 4: Rate limit threshold for THROTTLE tier
// Key: 0 (global), Value: max syscalls per window
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} throttle_limit_map SEC(".maps");

// ─────────────────────────────────────────────
// HELPER: Get network namespace ID of current process
// This is what uniquely identifies which Docker container
// the syscall came from
// ─────────────────────────────────────────────
static __always_inline __u64 get_net_ns_id(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct nsproxy *nsproxy;
    struct net *net_ns;
    __u64 ns_id = 0;

    // Navigate: task → nsproxy → net namespace → inum
    bpf_core_read(&nsproxy, sizeof(nsproxy), &task->nsproxy);
    if (!nsproxy)
        return 0;

    bpf_core_read(&net_ns, sizeof(net_ns), &nsproxy->net_ns);
    if (!net_ns)
        return 0;

    bpf_core_read(&ns_id, sizeof(ns_id), &net_ns->ns.inum);
    return ns_id;
}

// ─────────────────────────────────────────────
// MAIN TRACEPOINT: fires on every syscall entry
// ─────────────────────────────────────────────
SEC("tracepoint/raw_syscalls/sys_enter")
int trustguard_sys_enter(struct trace_event_raw_sys_enter *ctx) {

    // Get which container this syscall came from
    __u64 ns_id = get_net_ns_id();
    if (ns_id == 0)
        return 0;  // skip — could not identify namespace

    // Look up enforcement tier for this agent
    __u32 *tier_ptr = bpf_map_lookup_elem(&agent_tier_map, &ns_id);
    __u32 tier = tier_ptr ? *tier_ptr : 0;  // default: MONITOR (0)

    __u8 blocked = 0;

    // ── QUARANTINE (tier 2): block the syscall ──
    if (tier == 2) {
        // Only block dangerous syscalls — not everything
        // Blocking all syscalls would crash the container
        __u32 syscall_id = (__u32)ctx->id;
        if (syscall_id == 59  ||   // execve — process execution
            syscall_id == 322 ||   // execveat
            syscall_id == 41  ||   // socket — new network connections
            syscall_id == 42  ||   // connect
            syscall_id == 2   ||   // open — file access
            syscall_id == 257) {   // openat
            blocked = 1;
            // Note: returning -EPERM from tracepoint does not actually
            // block — we use LSM hooks for true blocking (Phase B Week 9)
            // For now: log as blocked, enforcement via userspace signal
        }
    }

    // ── THROTTLE (tier 1): rate limiting ──
    if (tier == 1) {
        __u64 *count = bpf_map_lookup_elem(&syscall_counter_map, &ns_id);
        if (count) {
            __u64 new_count = *count + 1;
            bpf_map_update_elem(&syscall_counter_map, &ns_id,
                                &new_count, BPF_ANY);

            // Get threshold
            __u32 key = 0;
            __u64 *limit = bpf_map_lookup_elem(&throttle_limit_map, &key);
            if (limit && new_count > *limit) {
                blocked = 1;  // rate limit exceeded
            }
        } else {
            __u64 initial = 1;
            bpf_map_update_elem(&syscall_counter_map, &ns_id,
                                &initial, BPF_ANY);
        }
    }

    // ── LOG EVENT to ring buffer → Layer 2 ──
    struct syscall_event *event = bpf_ringbuf_reserve(
        &syscall_events, sizeof(*event), 0);

    if (!event)
        return 0;  // ring buffer full — drop event

    event->timestamp_ns     = bpf_ktime_get_ns();
    event->net_ns_id        = ns_id;
    event->pid              = bpf_get_current_pid_tgid() >> 32;
    event->tgid             = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    event->syscall_id       = (__u32)ctx->id;
    event->enforcement_tier = tier;
    event->blocked          = blocked;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// ─────────────────────────────────────────────
// LSM HOOK: file_open — enforces file access in QUARANTINE
// This is Layer 3's true blocking mechanism
// ─────────────────────────────────────────────
SEC("lsm/file_open")
int BPF_PROG(trustguard_file_open, struct file *file) {
    __u64 ns_id = get_net_ns_id();
    if (ns_id == 0)
        return 0;

    __u32 *tier_ptr = bpf_map_lookup_elem(&agent_tier_map, &ns_id);
    if (!tier_ptr)
        return 0;

    if (*tier_ptr == 2) {
        // QUARANTINE: deny all file opens except read-only
        // Returns -EPERM to block the operation at kernel level
        return -1;
    }
    return 0;
}

// ─────────────────────────────────────────────
// LSM HOOK: socket_connect — enforces network in QUARANTINE
// ─────────────────────────────────────────────
SEC("lsm/socket_connect")
int BPF_PROG(trustguard_socket_connect,
             struct socket *sock,
             struct sockaddr *address,
             int addrlen) {
    __u64 ns_id = get_net_ns_id();
    if (ns_id == 0)
        return 0;

    __u32 *tier_ptr = bpf_map_lookup_elem(&agent_tier_map, &ns_id);
    if (!tier_ptr)
        return 0;

    if (*tier_ptr == 2) {
        // QUARANTINE: block all outbound network connections
        return -1;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
