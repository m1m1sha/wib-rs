//! 面向原生宿主的 C ABI。同一进程中的一份库映像只管理一个实例。

use crate::win32::Forwarder;
use std::io;
use std::sync::{Mutex, MutexGuard};

const ERROR_ALREADY_EXISTS: i32 = 183;
const ERROR_GEN_FAILURE: i32 = 31;
static INSTANCE: Mutex<Option<Forwarder>> = Mutex::new(None);

fn instance() -> MutexGuard<'static, Option<Forwarder>> {
    INSTANCE.lock().unwrap_or_else(|error| error.into_inner())
}

fn error_code(error: io::Error) -> i32 {
    match error.raw_os_error() {
        Some(code) if code > 0 => code,
        _ => ERROR_GEN_FAILURE,
    }
}

/// 返回 C ABI 主版本。无需创建转发器。
#[unsafe(no_mangle)]
pub extern "C" fn wib_abi_version() -> u32 {
    1
}

/// 启动后台转发；返回 0 或 Windows 错误码。
#[unsafe(no_mangle)]
pub extern "C" fn wib_start() -> i32 {
    let mut slot = instance();
    if slot.is_some() {
        // 即使线程已自行退出，也要求先调用 stop 取得其退出错误。
        return ERROR_ALREADY_EXISTS;
    }
    match Forwarder::start() {
        Ok(forwarder) => {
            *slot = Some(forwarder);
            0
        }
        Err(error) => error_code(error),
    }
}

/// 停止并等待后台线程退出；没有实例时返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn wib_stop() -> i32 {
    let mut slot = instance();
    match slot.take() {
        Some(mut forwarder) => forwarder.stop().err().map_or(0, error_code),
        None => 0,
    }
}

/// 返回 1 表示后台线程仍在运行，否则返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn wib_is_running() -> i32 {
    i32::from(instance().as_ref().is_some_and(Forwarder::is_running))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_reports_version_and_idle_state() {
        assert_eq!(wib_abi_version(), 1);
        assert_eq!(wib_is_running(), 0);
        assert_eq!(wib_stop(), 0);
        assert_eq!(wib_stop(), 0);
        assert_eq!(error_code(io::Error::from_raw_os_error(10013)), 10013);
        assert_eq!(error_code(io::Error::other("test")), ERROR_GEN_FAILURE);
    }
}
