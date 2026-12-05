//! Win32 适配层的可注入测试：路由表缓冲复用、扩容、错误传播。

#![cfg(windows)]

use std::cell::Cell;
use wib_core::core::{ERROR_INSUFFICIENT_BUFFER, Error, RouteSource};
use wib_windows::{ForwardTable, ForwardTableApi, TableError};

struct ScriptedApi {
    calls: Cell<usize>,
    steps: Vec<TableError>,
    repeat_last: Option<TableError>,
    deferred: Option<TableError>,
    seen_success: Cell<bool>,
}

impl ScriptedApi {
    fn new(steps: Vec<TableError>) -> Self {
        Self {
            calls: Cell::new(0),
            steps,
            repeat_last: None,
            deferred: None,
            seen_success: Cell::new(false),
        }
    }

    /// 最后一个错误永久重复，用于模拟卡住的 API。
    fn repeating(last: TableError) -> Self {
        Self {
            calls: Cell::new(0),
            steps: Vec::new(),
            repeat_last: Some(last),
            deferred: None,
            seen_success: Cell::new(false),
        }
    }

    /// steps 用尽并成功读取一次后，下一次调用返回 deferred 错误。
    fn with_deferred(steps: Vec<TableError>, deferred: TableError) -> Self {
        Self {
            calls: Cell::new(0),
            steps,
            repeat_last: None,
            deferred: Some(deferred),
            seen_success: Cell::new(false),
        }
    }
}

impl ForwardTableApi for ScriptedApi {
    fn get(&mut self, buffer: &mut [u32]) -> std::result::Result<(), TableError> {
        self.calls.set(self.calls.get() + 1);
        if let Some(error) = self.repeat_last {
            return Err(error);
        }
        if !self.steps.is_empty() {
            return Err(self.steps.remove(0));
        }
        // MIB_IPFORWARDTABLE.dwNumEntries 是首字段；0 条空表，不写任何行。
        if !self.seen_success.get() {
            self.seen_success.set(true);
            unsafe { *buffer.as_mut_ptr() = 0 };
            return Ok(());
        }
        if let Some(error) = self.deferred.take() {
            return Err(error);
        }
        unsafe { *buffer.as_mut_ptr() = 0 };
        Ok(())
    }
}

#[test]
fn route_storage_is_reused_across_many_refreshes() {
    let api = ScriptedApi::new(Vec::new());
    let mut table = ForwardTable::with_api(api, 1024);

    let capacity_before = table.route_capacity();
    let words_before = table.storage_words();
    for _ in 0..1000 {
        table.refresh().unwrap();
        assert!(table.routes().is_empty());
    }

    assert_eq!(table.route_capacity(), capacity_before);
    assert_eq!(table.storage_words(), words_before);
    assert_eq!(words_before, 1024);
}

#[test]
fn insufficient_buffer_grows_once_and_then_stabilizes() {
    let api = ScriptedApi::new(vec![TableError::Insufficient(8192)]);
    let mut table = ForwardTable::with_api(api, 1024);

    table.refresh().unwrap();
    assert_eq!(table.storage_words(), 2048);
    table.refresh().unwrap();
    assert_eq!(table.storage_words(), 2048);
}

#[test]
fn system_error_propagates_to_caller() {
    let api = ScriptedApi::new(vec![TableError::System(87)]);
    let mut table = ForwardTable::with_api(api, 1024);
    let error = table.refresh().unwrap_err();
    assert!(matches!(
        error,
        Error::Win32 {
            func: "GetIpForwardTable",
            code: 87
        }
    ));
}

#[test]
fn stalled_insufficient_buffer_is_rejected_instead_of_looping() {
    let api = ScriptedApi::repeating(TableError::Insufficient(4096));
    let mut table = ForwardTable::with_api(api, 1024);
    let error = table.refresh().unwrap_err();
    assert!(matches!(
        error,
        Error::Win32 {
            func: "GetIpForwardTable",
            code: ERROR_INSUFFICIENT_BUFFER
        }
    ));
}

#[test]
fn recoverable_failure_after_snapshot_is_exposed_as_warning() {
    let api =
        ScriptedApi::with_deferred(vec![TableError::Insufficient(8192)], TableError::System(87));
    let mut table = ForwardTable::with_api(api, 1024);

    table.refresh().unwrap();
    assert!(table.routes().is_empty());
    table.refresh().unwrap();

    assert!(matches!(
        table.take_warning().unwrap(),
        Error::Win32 { code: 87, .. }
    ));
    assert!(table.take_warning().is_none());
}
