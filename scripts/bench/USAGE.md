# Windows 压测

这些脚本会启动被测程序并发送 UDP 广播。请在专用测试网络中手动运行；CI 不运行网络压测。需要 Python 3、PowerShell 7 (`pwsh`)，抓包还需要 Wireshark、Npcap 和抓包权限。

比较两个实现时，先设置以下环境变量，再用 Git Bash 运行 `sh scripts/bench/bench_nic_both.sh`：

- `WIB_CAPTURE_INTERFACE`：用 `dumpcap -D` 找到的抓包接口编号或名称。
- `WIB_ADAPTER`：同一网卡在 `Get-NetAdapter` 中的名称，用于统计转发的广播数。
- `WIB_BIND_IP`：发送端本地 IPv4 地址。默认 `0.0.0.0` 由系统选路；要测跨网卡转发，请指定不同于抓包网卡的输入接口地址。
- `WIB_DUMPCAP`、`WIB_TSHARK`：工具可执行文件路径；默认从 PATH 查找。
- `PYTHON` 默认是 `python`；`WIB_DURATION`、`WIB_PORT` 默认是 300 秒、9997。
- `WIB_EXE` 默认指向仓库的 `target/release/wib.exe`（用 `cargo build -p wib --release` 构建）；`WIB_REFERENCE_EXE` 默认指向仓库根目录的 `WinIPBroadcast.exe`，需自行准备。

比较脚本在调用目录写入并覆盖同名的 `_fb_*` 抓包、统计和 JSON 文件；建议从空输出目录用脚本完整路径调用。

只采集进程指标时，无需 Wireshark：`python scripts/bench/stress.py target/release/wib.exe 30 1 0.01 wib 9997`。参数依次为 EXE、秒数、线程数、每包间隔（秒）、进程名、UDP 端口。发送接口同样可用 `WIB_BIND_IP` 指定，结果以 JSON 输出至标准输出。
