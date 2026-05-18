#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_RULES 64
#define MAX_PATTERN_LEN 128
#define MAX_IP_RULES 64

// 拦截规则类型
enum rule_type {
    RULE_TYPE_FILE = 0,   // 文件路径拦截
    RULE_TYPE_IP = 1,     // IP 地址拦截
};

// 文件路径拦截规则
struct file_rule {
    char pattern[MAX_PATTERN_LEN];
    __u32 enabled;
};

// IP 拦截规则
struct ip_rule {
    __u32 ip;          // 网络字节序
    __u32 netmask;     // 网络字节序，用于 CIDR
    __u32 enabled;
};

// eBPF Maps - 存储拦截规则
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_RULES);
    __type(key, __u32);
    __type(value, struct file_rule);
} file_block_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_IP_RULES);
    __type(key, __u32);
    __type(value, struct ip_rule);
} ip_block_rules SEC(".maps");

// 控制拦截开关
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} block_enabled SEC(".maps");

// 事件类型
enum event_type {
    EVENT_TYPE_SYSCALL = 0,   // 普通系统调用
    EVENT_TYPE_BLOCK = 1,     // 拦截事件
};

// 通用事件结构
struct event {
    __u64 timestamp;
    __u32 pid;
    __u32 syscall_nr;
    char comm[16];
    __u32 event_type;         // enum event_type
    union {
        struct {
            char filename[256];
        } openat;
        struct {
            __u32 addr;
            __u16 port;
        } connect;
    } data;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// 简单的字符串匹配（由于 eBPF 限制，使用简单的子串匹配）
static __always_inline int str_contains(const char *haystack, const char *needle) {
    if (!needle[0]) return 0;
    
    for (int i = 0; i < 256 && haystack[i]; i++) {
        int match = 1;
        for (int j = 0; j < MAX_PATTERN_LEN && needle[j]; j++) {
            if (haystack[i + j] != needle[j]) {
                match = 0;
                break;
            }
            if (!haystack[i + j]) {
                match = 0;
                break;
            }
        }
        if (match) return 1;
    }
    return 0;
}

// 检查文件路径是否应该被拦截
static __always_inline int should_block_file(const char *filename) {
    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&block_enabled, &key);
    if (!enabled || !*enabled) {
        return 0;
    }

    for (__u32 i = 0; i < MAX_RULES; i++) {
        struct file_rule *rule = bpf_map_lookup_elem(&file_block_rules, &i);
        if (rule && rule->enabled) {
            if (str_contains(filename, rule->pattern)) {
                return 1;
            }
        }
    }
    return 0;
}

// 检查 IP 是否应该被拦截
static __always_inline int should_block_ip(__u32 ip) {
    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&block_enabled, &key);
    if (!enabled || !*enabled) {
        return 0;
    }

    for (__u32 i = 0; i < MAX_IP_RULES; i++) {
        struct ip_rule *rule = bpf_map_lookup_elem(&ip_block_rules, &i);
        if (rule && rule->enabled) {
            // CIDR 匹配
            if ((ip & rule->netmask) == (rule->ip & rule->netmask)) {
                return 1;
            }
        }
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    struct event *e;
    const char __user *filename = (const char __user *)ctx->args[1];
    char fname[256];

    // 读取文件名
    if (bpf_probe_read_user_str(fname, sizeof(fname), filename) < 0) {
        return 0;
    }

    // 检查是否需要拦截
    int blocked = should_block_file(fname);
    
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = 257;
    e->event_type = blocked ? EVENT_TYPE_BLOCK : EVENT_TYPE_SYSCALL;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->data.openat.filename, fname, sizeof(e->data.openat.filename));
    
    bpf_ringbuf_submit(e, 0);

    // 如果需要拦截，修改系统调用返回值 (通过 bpf_override_return)
    // 注意：需要附加到合适的 hook 点，或者使用 kprobe + override_return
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
    e->event_type = EVENT_TYPE_SYSCALL;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct event *e;
    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    struct sockaddr_in *in_addr = (struct sockaddr_in *)addr;
    __u32 ip_addr = 0;
    __u16 port = 0;

    bpf_probe_read_user(&ip_addr, sizeof(ip_addr), &in_addr->sin_addr.s_addr);
    bpf_probe_read_user(&port, sizeof(port), &in_addr->sin_port);

    // 检查是否需要拦截
    int blocked = should_block_ip(ip_addr);

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->syscall_nr = 42;
    e->event_type = blocked ? EVENT_TYPE_BLOCK : EVENT_TYPE_SYSCALL;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->data.connect.addr = ip_addr;
    e->data.connect.port = port;
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// 使用 LSM BPF 实现真正的系统调用拦截
SEC("lsm/path_open")
int BPF_PROG(path_open_hook, struct path *path, struct file *file, int flags) {
    char buf[256];
    const char *filename = (const char *)path->dentry->d_name.name;
    
    if (bpf_probe_read_kernel_str(buf, sizeof(buf), filename) < 0) {
        return 0;
    }

    if (should_block_file(buf)) {
        // 返回 -EPERM 表示权限拒绝
        return -1;
    }

    return 0;
}

// 使用 syscall 拦截器 (kprobe)
SEC("kprobe/sys_openat")
int BPF_KPROBE(kprobe_sys_openat, int dfd, const char __user *filename, int flags, umode_t mode) {
    char fname[256];
    if (bpf_probe_read_user_str(fname, sizeof(fname), filename) < 0) {
        return 0;
    }

    if (should_block_file(fname)) {
        // 注意：kprobe 不能直接修改返回值，需要使用 kretprobe 或其他方式
        // 这里我们只记录，实际拦截需要其他机制
    }

    return 0;
}
