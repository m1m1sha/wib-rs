# WinIPBroadcast-rs

基于 [WinIPBroadcast 1.6](https://github.com/dechamps/WinIPBroadcast/tree/winipbroadcast-1.6) C 实现的 Rust 重写版本，保留原有广播包过滤与转发语义，改为纯控制台运行模式，并对热路径做了低分配、零拷贝优化。

| 项目       | 内容                                                                                     |
| ---------- | ---------------------------------------------------------------------------------------- |
| Cargo 包名 | `wip`（见 `Cargo.toml`、`Cargo.lock`）                                                   |
| 版本       | `0.2.0`                                                                                  |
| Edition    | `2021`                                                                                   |
| 目标平台   | Windows（`src/main.rs` 在非 Windows 上打印 `WinIPBroadcast requires Windows.` 并退出 1） |
| 许可证     | GNU GPL v3.0（详见“开源协议”）                                                           |

## 项目目的

原 WinIPBroadcast 用于解决 Windows 只通过首选路由对应的网卡发送全局 IP 广播（目的地址 `255.255.255.255`）的问题。本项目用 Rust 重写其核心逻辑，在保持包过滤、路由选择、TTL 防环、UDP 校验和字节与错误文本格式一致的前提下，改进安全性、可测试性与热路径性能。

分析基准为 `dechamps/WinIPBroadcast` 的 [`WinIPBroadcast.c`](https://github.com/dechamps/WinIPBroadcast/blob/winipbroadcast-1.6/WinIPBroadcast.c)。

## 核心功能

### 转发流程

1. 在回环地址 `127.0.0.1` 上使用 RAW 套接字接收本机产生的全局广播包。
2. 按原实现顺序过滤：长度至少 28 字节、目的地址为 `255.255.255.255`。
3. 刷新 IPv4 路由表快照，只保留目的/掩码为广播地址且类型为 DIRECT 的路由。
4. 过滤外部源广播包：源地址必须出现在上述路由的下一跳中。
5. 丢弃 TTL 小于等于 1 的包，避免转发环回。
6. 跳过 loopback 与源地址对应的网卡，对其余每张网卡逐张发送：
   - 按源地址绑定套接字；
   - 设置 `SO_BROADCAST` 与 `IP_TTL=1`；
   - 重算 UDP 校验和；
   - 发送到 `255.255.255.255`，`sockaddr_in.sin_port` 为 0。

### 设计与实现要点

- `src/core.rs` 为平台无关核心，使用 `Packet<'a>` 借用接收缓冲，`PacketParts<'a>` 将 UDP 段拆为校验和字段两侧切片，避免复制 UDP 段。
- `RouteSource`、`PacketSink`、`ForwardTableApi`、`ChannelSocket`、`ChannelFactory` 等 trait 与泛型把平台实现和测试 mock 解耦；编译期单态化，无虚表调用。
- `Relay<'a, R, S>` 负责过滤、路由刷新、防环与逐网卡发送；模式匹配用于 CLI 命令、Win32 返回码与错误枚举。
- 校验和基值每包只计算一次，逐网卡仅叠加伪首部；发送采用三段 `WSABUF` 分散缓冲（UDP 前 6 字节、栈上校验和 2 字节、剩余载荷）。
- 路由表 `storage` / `routes` / `staged` 三个 Vec 初始化后复用；刷新失败时保留 last-known-good 快照并输出非致命警告。
- 发包套接字按源地址缓存为 `Channel`，带 `healthy` 标志；构造失败不缓存，发送失败或路由消失后淘汰并在下一包重建。
- 单线程事件循环，阻塞 `WSARecv` 作为同步点；无全局原子、锁或跨线程共享状态。

## 适用场景

- Windows 主机同时接入多张网卡，例如 LAN 与 VPN/虚拟网卡并存。
- 应用通过全局广播 `255.255.255.255` 做本机局域网发现，但系统只从首选路由对应的一张网卡发出，导致其他网络中的主机无法被发现。
- 需要保持原 WinIPBroadcast 包级行为（源地址选择、TTL、校验和、错误文本）的调试或兼容场景。

原始实现描述中提到的典型应用包括使用全局广播的服务器浏览器等程序。

## 主要依赖

- 第三方 crate：**无**。`Cargo.toml` 的 `[dependencies]` 为空；`Cargo.lock` 仅列出自身包 `wip 0.2.0`。
- Rust 标准库。
- Windows 系统 API，通过直接 FFI 调用：
  - `ws2_32`：Winsock 初始化、套接字创建/绑定/选项、收发与错误码调用；
  - `iphlpapi`：`GetIpForwardTable`；
  - `kernel32`：`FormatMessageW` 等。
- Rust/Cargo 版本要求：（`Cargo.toml` 仅指定 `edition = "2021"`，未声明 `rust-version`）。

## 安装与运行

### 从源码构建

在项目根目录执行：

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

`ANALYSIS.md` 第 6 节记录了上述验证命令与结果：测试 35 个全部通过，Clippy 零告警。发布版体积约 125 KB。

### 可执行文件名称

`Cargo.toml` 的 package 名为 `wip`，按 Cargo 默认约定产物应为 `wip` / `wip.exe`。

### 运行条件

- 仅 Windows。非 Windows 平台运行会打印 `wip requires Windows.` 并以 1 退出。
- 需要管理员权限创建 RAW 套接字。`ANALYSIS.md` 记录：非提权环境实测报 `WSASocket` 错误码 10013。
- 不再支持 Windows 服务安装/卸载。

### 测试

```bash
cargo test
```

测试构成：`22` 个库单元测试、`7` 个转发集成测试、`5` 个平台集成测试、`1` 个零分配测试。零分配测试通过自定义全局分配器，在预热后连续转发 10000 个包并断言堆分配次数为 0。

## 基本使用方式

程序只接受一个命令参数 `run`，大小写不敏感：

```text
usage: wip < run >
wip-rs
```

- `run`：进入控制台阻塞收发循环。
- 无参数、未知参数（包括已移除的 `install` / `remove`）：打印上述 usage 并以退出码 1 结束。
- 致命错误输出格式为 `fatal error: <func> failed with error code <code>: <message>`，随后以退出码 1 结束。
- 可恢复的路由表刷新失败以非致命警告输出，并继续使用上一份成功路由快照。

## 配置说明

代码内固定常量如下（不可通过命令行配置）：

| 常量                         | 值                | 用途                                  |
| ---------------------------- | ----------------- | ------------------------------------- |
| `IP_HEADER_SIZE`             | `20`              | 固定 IPv4 首部长度，不解析 IP options |
| `UDP_HEADER_SIZE`            | `8`               | UDP 首部长度                          |
| `UDP_CHECKSUM_POS`           | `6`               | UDP 校验和字段偏移                    |
| `BUFFER_SIZE`                | `4096`            | 接收缓冲区大小                        |
| `INITIAL_FORWARD_TABLE_SIZE` | `4096`            | 路由表初始缓冲区字节数                |
| `LOOPBACK`                   | `127.0.0.1`       | 监听地址                              |
| `BROADCAST`                  | `255.255.255.255` | 全局广播目的地址                      |
| `PROTO_UDP`                  | `17`              | IP 协议号                             |
| `MIB_IPROUTE_TYPE_DIRECT`    | `3`               | 直连路由类型                          |
| `ERROR_INSUFFICIENT_BUFFER`  | `122`             | 路由表缓冲区不足错误码                |

## 目录结构

```text
.
├── ANALYSIS.md          # 原 C 实现分析、Rust 重构设计、行为差异、验证结果
├── Cargo.toml           # 包元数据与 release profile；package 名为 wip，版本 0.2.0
├── Cargo.lock           # Cargo 生成的锁文件，仅含自身包
├── readme.md            # 本文档
├── src/
│   ├── main.rs          # 入口：仅解析 run；非 Windows 直接退出
│   ├── lib.rs           # 库入口：导出 core；Windows 下导出 win32
│   ├── core.rs          # 平台无关核心：包解析、校验和、trait、Relay、CLI 解析
│   └── win32.rs         # Win32 FFI、路由表、套接字池、监听循环、错误处理
├── tests/
│   ├── forwarding.rs    # 转发端到端、边界、错误传播、校验和逐字节对比
│   ├── platform.rs      # 路由表缓冲复用、扩容、错误与死循环防护
│   └── allocation.rs    # 热路径零堆分配断言
└── target/              # Cargo 构建输出（生成目录）
```

## 限制与已知问题

以下内容来自 `ANALYSIS.md` 的“主要行为差异”与“延续的既有局限”：

- 服务模式已移除：`install` / `remove` 不再支持；无参数或未知参数输出 usage 并退出 1。若依赖自动启动，需要另选守护方式。
- `run` 需要管理员权限创建 RAW 套接字；非提权环境会失败。
- 套接字池按源地址复用套接字；构造失败不缓存，发送失败或路由消失后淘汰并在下一包重建。
- 路由表 API 连续返回“缓冲区不足但尺寸未增长”时最多有界重试 3 次、每次 1ms 退避；仍失败则复用上一份成功快照并输出非致命警告；从未成功过时按致命错误退出。
- 源端口等于目的端口的包仍无法转发。
- 不解析 IP options。
- TTL=1 防环仍可能漏掉发送方也设置 TTL=1 的包。
- 二进制体积约 125 KB，大于原 C 版约 15 KB，差异来自 Rust 标准库静态链接。

## 验证建议

`ANALYSIS.md` 第 7 节建议重点验证以下场景：

1. 以管理员身份在控制台执行 `run`，确认 RAW 套接字创建成功且无广播时 CPU 空闲。
2. LAN + VPN/虚拟网卡并存时逐网卡抓包，确认每包一次、顺序一致、源地址正确、TTL=1。
3. 与 C 版 `computeUdpChecksum` 对比偶数/奇数长度、非零初始校验和、4096 字节满缓冲的校验和字节。
4. 运行中增删网卡或改变接口 IP，确认套接字池淘汰旧通道后仍能发送，无陈旧绑定。
5. 边界包：长度 27/28/4097、非广播目的、外部源、TTL 0/1/2、源端口等于目的端口、带 IP options。
6. 路由表动态变化：频繁插拔网卡、连续 `ERROR_INSUFFICIENT_BUFFER`、声明条目数超过缓冲区容量。
7. 错误路径：无管理员权限、无效命令、路由 API 失败；确认错误文本与退出码。
8. 长时间高包率运行，监控内存不增长、句柄数不增长。

## 开源协议

本项目基于原 WinIPBroadcast 的 GPL-3.0 授权实现；原 C 源码头部声明为 GNU General Public License **version 3 或（按用户选择）更高版本**。

- 原始版权声明：`Copyright (C) 2009 Etienne Dechamps`
- 原声明出处：[`WinIPBroadcast.c`](https://github.com/dechamps/WinIPBroadcast/blob/winipbroadcast-1.6/WinIPBroadcast.c) 第 1–16 行

## 致谢

- [WinIPBroadcast](https://github.com/dechamps/WinIPBroadcast)
