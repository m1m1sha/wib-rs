//! Win32/Winsock 适配层：仅依赖系统 DLL；热路径上的所有缓冲区与套接字均在初始化后复用。
//! CLI 用系统路由变更回调标记快照过期；托管模式不注册 DLL 外部回调，由工作线程独占 Winsock 资源。

#![cfg(windows)]

use std::ffi::{c_char, c_int, c_void};
use std::io;
use std::mem::{offset_of, size_of};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wib_core::core::{
    BROADCAST, BUFFER_SIZE, ERROR_INSUFFICIENT_BUFFER, Error, INITIAL_FORWARD_TABLE_SIZE, LOOPBACK,
    MIB_IPROUTE_TYPE_DIRECT, PacketParts, PacketSink, Result, Route, RouteSource, win32_error,
};

mod directed;
pub use directed::run_directed;
mod targets;
pub use targets::{TargetInterface, list_targets, list_targets_json};
mod lifecycle;
mod routes;
mod sockets;
mod sys;
pub use lifecycle::{Forwarder, run_loop};
pub use routes::{
    ForwardTable, ForwardTableApi, Gated, RefreshGate, RouteNotifier, TableError,
    Win32ForwardTableApi,
};
pub use sockets::{
    ChannelFactory, ChannelSocket, Listener, RawSocketSink, SendStats, Socket, Win32ChannelFactory,
};
use sys::*;

/// FormatMessage 的字符数必须按 TCHAR 计；原 C 版误用字节数，这里已修正，文本输出不变。
pub fn error_string(code: u32) -> String {
    let mut buffer = [0u16; 1024];
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            ptr::null(),
        )
    };
    if len == 0 {
        "(cannot format error message)".to_string()
    } else {
        String::from_utf16_lossy(&buffer[..len as usize])
    }
}

/// 原 C 版格式：`%serror: %s failed with error code %d: %s`，无结尾换行（消息自带换行）。
pub fn report_error(error: &Error, fatal: bool) {
    let prefix = if fatal { "fatal " } else { "" };
    match error {
        Error::Win32 { func, code } => eprint!(
            "{}error: {} failed with error code {}: {}",
            prefix,
            func,
            code,
            error_string(*code)
        ),
        other => eprint!("{}error: {}", prefix, other),
    }
}

pub fn fatal(error: &Error) -> ! {
    report_error(error, true);
    std::process::exit(1)
}
