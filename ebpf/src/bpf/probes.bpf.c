#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct event {
    u64 timestamp;
    u32 pid;
    u32 syscall_nr;
    char comm[16];
    union {
        struct {
            char filename[256];
        } openat;
        struct {
            char buf[256];
            u32 count;
        } write;
        struct {
            u32 addr;
            u16 port;
        } connect;
    } data;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void submit_event(u32 syscall_nr) {
    struct event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = syscall_nr;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    struct event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = 257;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    const char __user *filename = (const char __user *)ctx->args[1];
    bpf_probe_read_user_str(&e->data.openat.filename, sizeof(e->data.openat.filename), filename);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int tracepoint_sys_enter_write(struct trace_event_raw_sys_enter *ctx) {
    struct event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = 1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    e->data.write.count = (u32)ctx->args[2];
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = 42;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    struct sockaddr_in *in_addr = (struct sockaddr_in *)addr;
    
    bpf_probe_read_user(&e->data.connect.addr, sizeof(u32), &in_addr->sin_addr.s_addr);
    bpf_probe_read_user(&e->data.connect.port, sizeof(u16), &in_addr->sin_port);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}
