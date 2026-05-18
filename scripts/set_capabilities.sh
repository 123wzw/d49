#!/bin/bash

# Linux Capabilities 设置脚本
# 为 ebpf-helper 二进制文件设置必要的 capabilities，使其无需 root 权限运行

set -e

HELPER_BIN="../target/release/ebpf-helper"

if [ "$EUID" -ne 0 ]; then 
    echo "请使用 sudo 运行此脚本"
    exit 1
fi

if [ ! -f "$HELPER_BIN" ]; then
    echo "错误: 找不到 $HELPER_BIN"
    echo "请先运行 cargo build --release -p ebpf-helper"
    exit 1
fi

echo "正在为 ebpf-helper 设置 Linux Capabilities..."

# 设置必要的 capabilities
# CAP_BPF: 允许加载 BPF 程序
# CAP_PERFMON: 允许使用 perf 性能监控
# CAP_NET_ADMIN: 允许网络相关的 BPF 操作
# CAP_SYS_ADMIN: 某些 eBPF 操作可能需要 (尽量避免，如果可以的话)
# CAP_SYS_PTRACE: 用于 kprobes/tracepoints

setcap "cap_bpf,cap_perfmon,cap_net_admin,cap_sys_ptrace=ep" "$HELPER_BIN"

echo "设置完成!"
echo ""
echo "验证设置:"
getcap "$HELPER_BIN"
echo ""
echo "现在可以无需 sudo 运行主程序了!"
