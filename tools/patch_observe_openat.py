#!/usr/bin/env python3
"""Probe fix: take file opens from raw_tp/sys_enter (the syscalls:sys_enter_openat
tracepoint attaches but never fires for BPF on this kernel)."""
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

# 1. sys_enter also records file-open prefixes
s = between(s, 'SEC("raw_tp/sys_enter")', "static __always_inline void account(", '''// File-open accounting. prefix = the path up to (not including) its 3rd '/', i.e.
// two levels: /usr/lib/python3.11/x.py -> /usr/lib ; /proc/self/stat -> /proc/self
static __always_inline void count_open(__u64 ns, const char *fn)
{
    char tmp[64] = {};
    if (bpf_probe_read_user_str(tmp, sizeof(tmp), fn) <= 0)
        return;
    struct tg_file_key k = {};
    k.ns = ns;
    int slashes = 0;
    for (int i = 0; i < PREFIX_LEN - 1; i++) {
        char c = tmp[i];
        if (c == 0)
            break;
        if (c == '/' && ++slashes == 3)
            break;
        k.prefix[i] = c;
    }
    ADD_TO(&file_prefix, &k, 1);
}

SEC("raw_tp/sys_enter")
int tg_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 ns = task_ns();
    if (!watched(ns))
        return 0;
    __u32 id = (__u32)ctx->args[1];
    struct tg_sys_key k = {};
    k.ns = ns;
    k.id = id;
    ADD_TO(&sys_counts, &k, 1);

    // x86_64: open(2) filename = arg1 (di); openat(257) / openat2(437) = arg2 (si)
    if (id == 2 || id == 257 || id == 437) {
        struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
        const char *fn = (const char *)(id == 2 ? BPF_CORE_READ(regs, di)
                                                : BPF_CORE_READ(regs, si));
        count_open(ns, fn);
    }
    return 0;
}

''', "sys_enter")

# 2. drop the tracepoint program
s = between(s, 'SEC("tracepoint/syscalls/sys_enter_openat")', 'char LICENSE[]', "", "drop")

s = s.replace("//   files     tracepoint sys_enter_openat       -> file_prefix (ns, path prefix)",
              "//   files     raw_tp/sys_enter (open/openat/openat2) -> file_prefix (ns, path prefix)")
open(path, "w", newline="").write(s.replace("\n", "\r\n") if crlf else s)
print("OK: file opens now taken from raw_tp/sys_enter; tracepoint program removed")
