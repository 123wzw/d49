# 跨平台桌面安全监控工具

基于 **Tauri + Vue 3 + eBPF 技术栈的跨平台桌面安全监控工具，实时监控系统调用并可视化展示，支持主动防御行为阻断功能。

## 🔐 安全架构
---------

### 权限分离设计 (Linux)
------------------

本项目采用了 **最小权限原则** 设计，避免将 eBPF 监控程序与前端 GUI 程序完全分离：

```
┌─────────────────────────────────────────────────────────┐
│                     GUI Application                     │
│              (Tauri + Vue 3, 普通用户权限)              │
│                                                       │
│          ┌───────────────────────────────────┐          │
│          │       Unix Domain Socket          │          │
│          │       (JSON-RPC 通信)          │          │
│          └───────────────────────────────────┘          │
│                            │                            │
│                            ▼                            │
│          ┌───────────────────────────────────┐          │
│          │       eBPF Helper            │          │
│          │    (Linux Capabilities)        │          │
│          │  仅 eBPF 相关权限，非 root)    │          │
│          └───────────────────────────────────┘          │
│                            │                            │
│                            ▼                            │
│                    Linux Kernel                     │
│                    (eBPF Programs)                  │
└─────────────────────────────────────────────────────────┘
```

### 优势
1. **主程序无需 root 权限**：普通用户即可运行
2. **最小攻击面**：只有 helper 进程拥有必要的 eBPF 权限
3. **崩溃隔离**：即使 helper 崩溃，主程序不受影响
4. **可重启**：helper 可以独立重启而不影响 GUI
5. **跨平台**：非 Linux 平台使用模拟数据

## 技术架构

### 后端核心
- **Rust**: 高性能系统编程
- **eBPF**: Linux 内核系统调用监控
- **Unix Domain Socket**: 进程间通信
- **Linux Capabilities**: 细粒度权限控制

### 桌面壳
- **Tauri 2.0**: 轻量级跨平台桌面应用框架

### 前端
- **Vue 3 + Composition API**: 现代化前端框架
- **Naive UI**: 美观的组件库
- **ECharts**: 数据可视化
- **TypeScript**: 类型安全

## ✨ 功能特性

### 基础监控功能
1. **监控开关**: 一键启动/停止系统调用监控
2. **实时图表**: 使用 ECharts 展示系统调用频率折线图
3. **操作日志**: 以表格形式展示详细的文件操作和网络连接记录
4. **跨平台**: 支持 Linux（原生 eBPF）和 Windows/macOS（模拟数据）

### 🔒 主动防御 (行为阻断)
5. **文件路径拦截**: 使用子字符串匹配，拦截对敏感文件的访问
6. **IP地址拦截**: 拦截对恶意IP地址的网络连接
7. **实时规则管理**: 动态添加/删除拦截规则，无需重启程序
8. **拦截事件通知**: 拦截发生时弹出通知，显示详细信息
9. **拦截日志**: 单独的拦截日志面板，记录所有阻断操作
10. **一键开关**: 可随时启用/禁用主动防御功能
11. **默认保护**: 默认添加 /etc/shadow 规则，保护敏感系统文件

### 🛡️ 安全架构
- **权限分离**: 主程序无需 root 权限，eBPF Helper 单独运行
- **最小攻击面**: 只有 Helper 进程拥有 eBPF 权限
- **崩溃隔离**: Helper 崩溃不影响主程序运行
- **可独立重启**: Helper 可以重启而不中断用户体验

## 项目结构

```
.
├── src/                          # Vue 3 前端源码
│   ├── App.vue                  # 主应用组件
│   ├── main.ts                  # 入口文件
│   └── vite-env.d.ts           # 类型定义
├── src-tauri/                    # Tauri Rust 后端
│   ├── src/
│   │   └── main.rs             # Tauri 主程序 (IPC 客户端)
│   └── Cargo.toml
├── ebpf-helper/                  # 独立 eBPF Helper 进程
│   ├── src/
│   │   └── main.rs            # IPC 服务器 + eBPF 加载器
│   └── Cargo.toml
├── ipc-client/                 # IPC 通信库 (Rust)
│   ├── src/
│   │   └── lib.rs
│   └── Cargo.toml
├── scripts/                     # 辅助脚本
│   ├── set_capabilities.sh     # 设置 Linux Capabilities
│   └── start_helper.sh       # 使用 pkexec 启动 helper
├── proto/                      # Protocol Buffers 定义
│   └── syscall.proto
├── package.json                 # npm 配置
├── vite.config.ts               # Vite 配置
├── tsconfig.json               # TypeScript 配置
├── tauri.conf.json            # Tauri 配置
├── Cargo.toml                 # Rust 工作空间
├── Makefile                   # Linux/Mac 构建脚本
└── build.ps1                 # Windows 构建脚本
```

## 快速开始

### 前置要求

- Node.js 18+
- Rust 1.70+
- Tauri CLI 2.0+
- Linux: libcap, libbpf (仅 Linux)

### Linux 环境准备 (推荐方式: Linux Capabilities

```bash
# 1. 构建项目
make build

# 2. 设置 eBPF Helper 的 Capabilities (只需一次，需要 sudo)
make setup-capabilities

# 3. 运行程序 (普通用户权限!)
npm run tauri dev
```

### 备选方式: 使用 pkexec

```bash
# 如果 Capabilities 不起作用时，可以使用 pkexec
make run-with-helper
```

### Windows/macOS

```bash
# 直接运行即可，自动使用模拟数据
npm install
npm run tauri dev
```

### 安装依赖

```bash
npm install
```

### 开发模式

```bash
npm run tauri dev
```

### 构建生产版本

**Linux/Mac**:
```bash
make build
```

**Windows**:
```powershell
.\build.ps1 -Target all
```

## Linux Capabilities 说明

### 必要的 Capabilities

| Capability | 用途 |
|------------|------|
| CAP_BPF | 允许加载 BPF 程序 |
| CAP_PERFMON | 允许使用 perf 性能监控 |
| CAP_NET_ADMIN | 网络相关的 BPF 操作 |
| CAP_SYS_PTRACE | kprobes/tracepoints |

### 验证 Capabilities

```bash
getcap ./target/release/ebpf-helper
```

应该输出:
```
./target/release/ebpf-helper = cap_bpf,cap_perfmon,cap_net_admin,cap_sys_ptrace=ep
```

## 使用说明

1. 启动应用后，点击右上角的"开始监控"按钮
2. 系统将自动启动 eBPF Helper 进程
3. 上方折线图实时展示 openat、write、connect 三种系统调用的频率
4. 下方表格展示详细的操作日志，包括：
   - 时间戳
   - 进程 PID
   - 进程名称
   - 系统调用类型
   - 文件路径或网络地址

## eBPF 监控说明

### Linux
在 Linux 环境下，系统会自动尝试加载真实的 eBPF 程序：
- openat 系统调用追踪文件打开
- write 系统调用追踪文件写入
- connect 系统调用追踪网络连接

### 其他平台
在 Windows 和 macOS 上，使用模拟数据进行开发和测试。

## 监控的系统调用

- **openat**: 文件打开操作
- **write**: 文件写入操作
- **connect**: 网络连接操作

## 开发说明

### 前端开发
- 使用 Vue 3 Composition API
- 组件库：Naive UI
- 图表：ECharts + vue-echarts

### 后端开发
- Tauri Commands: `start_monitoring`, `stop_monitoring`
- 事件系统：通过 `syscall-event` 事件向前端推送数据
- IPC: Unix Domain Socket + JSON 序列化

### IPC 协议

```
Tauri 主程序 (客户端)                  eBPF Helper (服务器)
       |                                     |
       |  1. 启动 Helper 进程               |
       |------------------------------------>|
       |                                     |
       |  2. 连接 Unix Socket             |
       |------------------------------------>|
       |                                     |
       |  3. 发送 StartMonitoring           |
       |------------------------------------>|
       |                                     |
       |  4. 接收事件流 (Event)            |
       |<------------------------------------|
```

## 故障排除

### Linux: 权限相关问题

如果遇到权限错误，请确保：
1. 已运行 `sudo make setup-capabilities
2. 内核支持 eBPF (Linux 5.8+)
3. `/sys/kernel/security 已挂载

### 检查 eBPF 支持

```bash
# 检查内核版本
uname -r

# 检查 BPF 文件系统
mount | grep bpf
```

## License

MIT
