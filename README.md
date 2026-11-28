# wib

Windows IPv4 UDP 广播转发器，基于 [WinIPBroadcast 1.6](https://github.com/dechamps/WinIPBroadcast/tree/winipbroadcast-1.6) 的 Rust 重写。将本机发往 `255.255.255.255` 的广播重发到其他符合条件的直连网卡，适用于多网卡环境下的局域网设备发现。

## 快速上手

在 **Windows x64 的管理员终端**运行：

```powershell
./wib.exe run
```

如需从源码构建，先安装 Rust，然后运行 `cargo build --release --locked`。本项目没有第三方 crate 依赖；不提供 Windows 服务模式。也可从 [GitHub Releases](https://github.com/m1m1sha/wib-rs/releases) 获取已发布的二进制。

## 转发行为

- 跳过回环和与原包源地址相同的直连地址；转发包 TTL 设为 1，以避免环回。
- 复用发送套接字和路由快照。收到 IPv4 路由变更通知后重新读取路由表；通知注册失败时退回逐包查询。
- 只转发长度一致、无 IP 选项、无分片的 IPv4 UDP 报文；原包 TTL ≤ 1 时不转发。

架构、压测结果和后续优化建议见 [ANALYSIS.md](ANALYSIS.md)。

## 许可证

GNU GPL v3.0 或更高版本。原版版权：Copyright (C) 2009 Etienne Dechamps。
