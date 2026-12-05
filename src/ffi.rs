//! 面向原生宿主的 C ABI。同一进程中的一份库映像只管理一个实例。

use crate::win32::Forwarder;
use std::ffi::c_char;
use std::io;
use std::sync::{Mutex, MutexGuard};

const ERROR_ALREADY_EXISTS: i32 = 183;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const ERROR_GEN_FAILURE: i32 = 31;
const ERROR_INVALID_PARAMETER: i32 = 87;
const MAX_TARGETS: usize = 1024;
const MAX_NAME_BYTES: usize = 1024;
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

/// 查询或复制 UTF-8 JSON；required 以字节计，包含末尾 NUL。
///
/// # Safety
/// 非空 required 须指向可写的 usize；非空 buffer 须可写 capacity 字节，
/// 且两段内存在本次调用期间独占、不重叠。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wib_list_targets_json(
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    unsafe { list_with(buffer, capacity, required, crate::win32::list_targets_json) }
}

unsafe fn list_with(
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
    list: impl FnOnce() -> io::Result<String>,
) -> i32 {
    if required.is_null() || !required.is_aligned() || (buffer.is_null() && capacity != 0) {
        return ERROR_INVALID_PARAMETER;
    }
    let json = match list() {
        Ok(json) => json,
        Err(error) => return error_code(error),
    };
    let needed = json.len() + 1;
    unsafe { required.write(needed) };
    if buffer.is_null() {
        return 0;
    }
    if capacity < needed {
        return ERROR_INSUFFICIENT_BUFFER;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(json.as_ptr(), buffer.cast(), json.len());
        buffer.add(json.len()).write(0);
    }
    0
}

/// 启动后台转发；返回 0 或 Windows 错误码。
#[unsafe(no_mangle)]
pub extern "C" fn wib_start() -> i32 {
    start_with(Forwarder::start)
}

/// 启动定向转发。空数组表示零目标，不退回旧模式。
///
/// # Safety
/// 非空数组必须包含 count 个可读指针。每个非空名称必须可读至首个 NUL
/// 或 MAX_NAME_BYTES + 1 字节；数组及名称在调用期间须保持有效且不变。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wib_start_directed(targets: *const *const c_char, count: usize) -> i32 {
    start_with(|| {
        let names = unsafe { copy_targets(targets, count) }
            .ok_or_else(|| io::Error::from_raw_os_error(ERROR_INVALID_PARAMETER))?;
        Forwarder::start_directed(names)
    })
}

unsafe fn copy_targets(targets: *const *const c_char, count: usize) -> Option<Vec<String>> {
    if count == 0 {
        return Some(Vec::new());
    }
    if count > MAX_TARGETS || targets.is_null() || !targets.is_aligned() {
        return None;
    }
    let mut names = Vec::with_capacity(count);
    for &ptr in unsafe { std::slice::from_raw_parts(targets, count) } {
        if ptr.is_null() {
            return None;
        }
        // 不构造 MAX_NAME_BYTES 大小的切片：短名称可能恰好位于页末。
        let len = (0..=MAX_NAME_BYTES).find(|&i| unsafe { *ptr.add(i) == 0 })?;
        if len == 0 {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
        names.push(std::str::from_utf8(bytes).ok()?.to_owned());
    }
    Some(names)
}

fn start_with(start: impl FnOnce() -> io::Result<Forwarder>) -> i32 {
    let mut slot = instance();
    if slot.is_some() {
        // 即使线程已自行退出，也要求先调用 stop 取得其退出错误。
        return ERROR_ALREADY_EXISTS;
    }
    match start() {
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
    fn list_targets_query_short_and_exact_sizes() {
        let json = r#"["以太网"]"#;
        let list = || Ok(json.to_owned());
        let mut needed = 0;
        let null = std::ptr::null_mut();
        assert_eq!(unsafe { list_with(null, 0, &mut needed, list) }, 0);
        assert_eq!(needed, json.len() + 1);
        let mut bytes = vec![0xccu8; needed + 1];
        let ptr = bytes.as_mut_ptr().cast();
        for capacity in [0, json.len()] {
            needed = 0;
            assert_eq!(unsafe { list_with(ptr, capacity, &mut needed, list) }, 122);
            assert_eq!(needed, json.len() + 1);
            assert!(bytes.iter().all(|&b| b == 0xcc));
        }
        assert_eq!(unsafe { list_with(ptr, needed, &mut needed, list) }, 0);
        assert_eq!(&bytes[..json.len()], json.as_bytes());
        assert_eq!(&bytes[json.len()..], &[0, 0xcc]);
    }

    #[test]
    fn list_targets_errors_leave_outputs_alone() {
        let null = std::ptr::null_mut();
        let mut needed = 42;
        assert_eq!(unsafe { wib_list_targets_json(null, 1, &mut needed) }, 87);
        assert_eq!(unsafe { wib_list_targets_json(null, 0, null.cast()) }, 87);
        let mut byte = 99;
        let fail = || Err(io::Error::from_raw_os_error(10013));
        assert_eq!(unsafe { list_with(&mut byte, 1, &mut needed, fail) }, 10013);
        assert_eq!((byte, needed), (99, 42));
    }

    #[test]
    fn directed_targets_are_copied_without_loss() {
        let name = std::ffi::CString::new("以太网 2").unwrap();
        let ptrs = [name.as_ptr(), c"Wi-Fi".as_ptr()];
        let names = unsafe { copy_targets(ptrs.as_ptr(), ptrs.len()) }.unwrap();
        drop(name);
        assert_eq!(names, ["以太网 2", "Wi-Fi"]);
        assert_eq!(unsafe { copy_targets(std::ptr::null(), 0) }, Some(vec![]));
    }

    #[test]
    fn directed_abi_rejects_invalid_arguments_before_start() {
        let null = std::ptr::null();
        assert_eq!(
            unsafe { wib_start_directed(null, 1) },
            ERROR_INVALID_PARAMETER
        );
        let ptr = c"x".as_ptr();
        assert_eq!(
            unsafe { wib_start_directed(&ptr, usize::MAX) },
            ERROR_INVALID_PARAMETER
        );
        let mut long = vec![b'x'; MAX_NAME_BYTES + 1];
        for bad in [
            std::ptr::null(),
            c"".as_ptr(),
            c"\xff".as_ptr(),
            long.as_ptr().cast(),
        ] {
            assert_eq!(
                unsafe { wib_start_directed(&bad, 1) },
                ERROR_INVALID_PARAMETER
            );
        }
        long[MAX_NAME_BYTES] = 0;
        let valid = long.as_ptr().cast();
        assert_eq!(
            unsafe { copy_targets(&valid, 1) }.unwrap()[0].len(),
            MAX_NAME_BYTES
        );
    }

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
