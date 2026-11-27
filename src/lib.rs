//! 可测试的库入口：核心逻辑与 Win32 适配层分离。

pub mod core;
#[cfg(windows)]
pub mod win32;
