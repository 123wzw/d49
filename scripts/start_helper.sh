#!/bin/bash

# 使用 pkexec 启动 ebpf-helper
# 这样用户只需要输入一次密码，而不是以 root 运行整个 GUI 程序

SOCKET_PATH="/tmp/ebpf-helper.sock"
HELPER_BIN="./target/release/ebpf-helper"

if [ ! -f "$HELPER_BIN" ]; then
    echo "错误: 找不到 $HELPER_BIN"
    echo "请先运行 cargo build --release -p ebpf-helper"
    exit 1
fi

echo "正在使用 pkexec 启动 ebpf-helper..."
echo "您可能需要输入密码来授予 eBPF 监控权限"

pkexec "$HELPER_BIN" --socket "$SOCKET_PATH"
