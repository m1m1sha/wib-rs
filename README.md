# WinIPBroadcast-rs

[![最新 Release](https://img.shields.io/github/v/release/m1m1sha/wib-rs?label=Release)](https://github.com/m1m1sha/wib-rs/releases/latest)
[![最新 Tag](https://img.shields.io/github/v/tag/m1m1sha/wib-rs?label=Tag)](https://github.com/m1m1sha/wib-rs/tags)
[![CI](https://github.com/m1m1sha/wib-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/m1m1sha/wib-rs/actions/workflows/ci.yml)
![平台：Windows x64](https://img.shields.io/badge/Windows-x64-0078D4)
[![许可证：GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](#许可证)

**让本机发出的 UDP 广播到达其他直连网卡。** wib 是 [WinIPBroadcast 1.6](https://github.com/dechamps/WinIPBroadcast/tree/winipbroadcast-1.6) 的 Rust 实现，适用于同时连接 Wi-Fi、以太网或虚拟网卡时的局域网设备发现。支持命令行运行，也可以作为库嵌入其他软件。

## 快速上手

从 [GitHub Releases](https://github.com/m1m1sha/wib-rs/releases/latest) 下载 Windows x64 可执行文件及对应的 `.sha256`。在**管理员 PowerShell** 中运行（若保留下载文件名，请替换命令中的文件名）：

```powershell
.\wib.exe run
```

使用 `wib --version` 查看版本；`wib --help` 显示命令总览，`wib run --help` 和 `wib list-targets --help` 显示子命令参数和示例。帮助和版本查询无需管理员权限。

从源码构建并运行：

```powershell
cargo build -p wib --release --locked
./target/release/wib.exe run
```

wib 只转发目的地址为 `255.255.255.255` 的完整 IPv4 UDP 广播，跳过回环和与原包源地址相同的直连地址。原包 TTL ≤ 1 时丢弃；转发包 TTL 设为 1，以防止环回。带 IP 选项、分片或长度不一致的报文也会丢弃。

## 开发与验证

根包 `wib` 提供 CLI、Rust 兼容入口和 C ABI。[`wib-core`](crates/wib-core/) 只处理报文、校验和与转发策略；[`wib-windows`](crates/wib-windows/) 管理套接字、路由通知和网卡。依赖方向为 `wib → wib-windows → wib-core`，根包也直接复用核心。Windows 后端内部的 [sys 模块](crates/wib-windows/src/sys.rs) 定义系统绑定。

开发时运行 `cargo test -p wib-core --locked`；集成时运行 `cargo test --workspace --locked`。开发构建沿用 Cargo 默认的增量编译；发布构建保留原优化配置。测试随所属 crate 存放。实机压测使用 [scripts/bench](scripts/bench/USAGE.md)。

动态加载 DLL 的宿主应从可信安装目录构造绝对路径，而非依赖当前工作目录搜索。静态链接无需部署 wib.dll。当前项目未使用自定义资源脚本、应用清单或安装器。

## 查询目标网卡

运行 `wib.exe list-targets` 获取当前 Windows 识别的非回环网卡快照，在线在前、离线在后。每张网卡独占一行，依次显示 Windows InterfaceGuid、是否离线（y/n）和完整接口名称；变长名称置于末列，避免中文或长名称挤动其他列。列出离线接口便于预先配置白名单，并不表示该接口现在可以发包。查询不会启动转发器。

Rust：`wib::win32::list_targets()`。C/C++：`wib_list_targets_json(buffer, capacity, &required)`；先用 `(NULL, 0, &required)` 得到 UTF-8 字节数（含结尾 NUL），再分配缓冲区读取。若返回 122，按新的长度重试。

## 按接口名称定向转发

`wib.exe run` 向所有符合条件的接口转发；`wib.exe run WLAN VPN` 只向 WLAN 和 VPN 转发。带空格的接口名请加引号，例如 `wib.exe run "vEthernet (Default Switch)"`。

Rust 调用 `Forwarder::start_directed(vec!["WLAN".into(), "VPN".into()])`；C ABI 调用 `wib_start_directed(targets, count)`，传入 UTF-8 名称指针数组，`(NULL, 0)` 表示空名单。定向模式按名称精确匹配，按首次出现的顺序去重。不存在、离线或发送失败的接口只对当前包记为 `false`；其他目标继续，上线后从新包恢复，不补发旧包。

每个合格包向标准输出写一行 JSON；宿主重定向到管道时须持续读取，以免写满管道阻塞转发或停止。下面仅为示例，包号、地址、端口来自运行时；`true` 表示本机完整提交，不代表对端已收到。

```json
{"id":1042,"type":"udp","from":"172.20.32.1:51024","to":"255.255.255.255:9997","results":[{"interface":"WLAN","success":true},{"interface":"VPN","success":false}]}
```

## 嵌入其他软件

| 宿主           | 接入方式                                                                                 |
| -------------- | ---------------------------------------------------------------------------------------- |
| Rust           | 通过 git 依赖本项目，调用 `wib::win32::Forwarder::start()`、`is_running()` 和 `stop()`。 |
| C/C++ 静态链接 | 使用 [wib.h](include/wib.h) 和 `wib.lib`，并链接 MSVC 所需的系统库。                             |
| C/C++ 动态链接 | 定义 `WIB_USE_DLL`，使用 [wib.h](include/wib.h) 和导入库 `wib.dll.lib`；运行时加载 `wib.dll`。   |

C ABI 提供 `wib_abi_version`、`wib_start`、`wib_is_running` 和 `wib_stop`。启动和停止返回 `0` 或 Windows 错误码；重复启动返回 `183`。**卸载 DLL 前先调用 `wib_stop`**，它会等待后台线程退出，可重复调用。请在普通调用线程中启停，而非在 `DllMain` 中操作。

<details>
<summary>从源码构建 MSVC 原生库</summary>

```powershell
cargo rustc -p wib --release --locked --lib --crate-type staticlib,cdylib
```

产物位于 `target/release/`。静态链接所需的系统库可用以下命令查询：

```powershell
cargo rustc -p wib --release --locked --lib --crate-type staticlib -- --print native-static-libs
```

CLI 使用路由变更通知刷新快照，注册失败时退回逐包查询。嵌入模式采用逐包查询，以便宿主安全卸载 DLL。下列压测针对 **CLI**。

</details>

## 10 分钟实机对照

在同一台 Windows 主机的专用测试 WLAN 上，wib 与原 C 版**串行运行，每版每轮 600 秒**。发送端从 vEthernet 发出 64 B UDP 广播，目标负载为 **6,000 包/秒**。以下是两轮独立实验。

### 持续负载：进程资源

| 版本                | 成功发送（包） | 发送端错误 | 进程 CPU 时间 | 结束时工作集 |
| ------------------- | -------------: | ---------: | ------------: | -----------: |
| **wib（Rust）**     |      3,600,000 |          0 | **352.55 秒** | **5.88 MiB** |
| WinIPBroadcast（C） |      3,600,000 |          0 |     592.56 秒 |     7.26 MiB |

在相同输入量下，wib 的进程 CPU 时间约少 **40.5%**，结束时工作集少 **1.38 MiB**。本轮全量抓包时，两版的抓包驱动均报告大量丢包，因此这组数据用于比较资源占用，**不用于计算实际转发率或每个成功转发包的成本**。

### 主动断线重连：转发是否恢复

第 300 秒主动断开 WLAN，约 5 秒后请求重连原配置。转发进程全程保持运行。在主负载之外，发送端每约 100 ms 向独立端口发送一个带序号的探针；本机 WLAN 只抓取 TTL=1 的出站探针。

| 版本                | 主负载成功发送（包） | 发送端错误 | 探针重复数 | 确认重连后首次观察到新探针 |
| ------------------- | -------------------: | ---------: | ---------: | -------------------------: |
| **wib（Rust）**     |            3,599,985 |          0 |          0 |               **约 62 ms** |
| WinIPBroadcast（C） |            3,599,996 |          0 |          0 |                  约 720 ms |

| 阶段               | 版本    | 探针已发 | WLAN 出站抓到 |   观察率 |
| ------------------ | ------- | -------: | ------------: | -------: |
| 断开前             | **wib** |    2,976 |         2,976 | **100%** |
| 断开前             | C 版    |    2,986 |         1,023 |    34.3% |
| 断开请求至确认重连 | **wib** |       57 |             6 |    10.5% |
| 断开请求至确认重连 | C 版    |       57 |             1 |     1.8% |
| 确认重连后         | **wib** |    2,872 |         2,872 | **100%** |
| 确认重连后         | C 版    |    2,927 |         1,021 |    34.9% |

**两版均在原进程内恢复了转发。** wib 在断开前、重连后的探针均无缺号；C 版重连后的观察率与断开前接近，其探针缺号在断开前就已出现。过渡阶段从发出断开请求开始，包含连接状态切换的时间。

## 许可证

GNU GPL v3.0 或更高版本。原版版权：Copyright (C) 2009 Etienne Dechamps。
