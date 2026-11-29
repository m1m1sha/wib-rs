//! 转发核心及 Windows 嵌入接口。

pub mod core;
#[cfg(windows)]
pub mod ffi;
#[cfg(windows)]
pub mod win32;
