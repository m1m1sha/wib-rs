//! WinIPBroadcast 入口：仅控制台运行模式。
//! 包过滤、路由选择、TTL 防环与 UDP 校验和字节与 C 版 1.6 一致。

fn main() {
    #[cfg(windows)]
    {
        use wib::{core, win32};

        let mut args = std::env::args_os().skip(1);
        let Some(arg) = args.next() else {
            win32::usage();
        };
        match core::parse_command_os(&arg) {
            Some(core::Command::Run) => {
                if let Err(error) = win32::run_loop() {
                    win32::fatal(&error);
                }
            }
            None => win32::usage(),
        }
    }

    #[cfg(not(windows))]
    {
        eprintln!("wib requires Windows.");
        std::process::exit(1);
    }
}
