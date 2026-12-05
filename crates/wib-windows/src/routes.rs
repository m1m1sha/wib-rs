use super::*;

/// 路由表 API 连续返回“缓冲区不足但尺寸未增长”时的有界重试参数。
const MAX_STAGNANT_RETRIES: u8 = 3;
const STAGNANT_BACKOFF: Duration = Duration::from_millis(1);
const SNAPSHOT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// 路由表 API 的零成本抽象：泛型单态化后可注入 mock，生产实现直接调用 Win32。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    System(u32),
    Insufficient(u32),
}

pub trait ForwardTableApi {
    fn get(&mut self, buffer: &mut [u32]) -> std::result::Result<(), TableError>;
}

pub struct Win32ForwardTableApi;

impl ForwardTableApi for Win32ForwardTableApi {
    fn get(&mut self, buffer: &mut [u32]) -> std::result::Result<(), TableError> {
        let mut size = size_of_val(buffer) as u32;
        let code = unsafe {
            GetIpForwardTable(buffer.as_mut_ptr() as *mut MibIpForwardTable, &mut size, 0)
        };
        match code {
            0 => Ok(()),
            ERROR_INSUFFICIENT_BUFFER => Err(TableError::Insufficient(size)),
            other => Err(TableError::System(other)),
        }
    }
}

/// 路由表快照。storage/routes/staged 三个 Vec 只分配一次，后续每包 swap + 复用；
/// 刷新失败时保留上一份成功快照，并通过 `take_warning()` 上报可恢复的异常。
pub struct ForwardTable<A = Win32ForwardTableApi> {
    storage: Vec<u32>,
    routes: Vec<Route>,
    staged: Vec<Route>,
    api: A,
    has_snapshot: bool,
    stale: bool,
    warning: Option<Error>,
}

impl ForwardTable<Win32ForwardTableApi> {
    pub fn new() -> Self {
        Self::with_api(
            Win32ForwardTableApi,
            INITIAL_FORWARD_TABLE_SIZE / size_of::<u32>(),
        )
    }
}

impl Default for ForwardTable<Win32ForwardTableApi> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: ForwardTableApi> ForwardTable<A> {
    pub fn with_api(api: A, initial_words: usize) -> Self {
        Self {
            storage: vec![0; initial_words],
            routes: Vec::with_capacity(16),
            staged: Vec::with_capacity(16),
            api,
            has_snapshot: false,
            stale: false,
            warning: None,
        }
    }

    /// 取出最近一次可恢复的刷新异常（由主循环以非致命错误输出）。
    pub fn take_warning(&mut self) -> Option<Error> {
        self.warning.take()
    }

    /// 供测试断言“热路径无重复分配”。
    pub fn route_capacity(&self) -> usize {
        self.routes.capacity()
    }

    pub fn storage_words(&self) -> usize {
        self.storage.len()
    }

    fn handle_failure(&mut self, error: Error) -> Result<()> {
        if self.has_snapshot {
            self.stale = true;
            self.warning.get_or_insert(error);
            Ok(())
        } else {
            Err(error)
        }
    }

    fn parse_snapshot(&mut self) -> Result<()> {
        self.staged.clear();
        let header = self.storage.as_ptr() as *const MibIpForwardTable;
        let entries = unsafe { (*header).num_entries } as usize;
        let row_bytes = size_of_val(self.storage.as_slice()) - offset_of!(MibIpForwardTable, table);
        let capacity = row_bytes / size_of::<MibIpForwardRow>();
        if entries > capacity {
            return Err(Error::ForwardTableOverflow { entries, capacity });
        }
        let rows = unsafe {
            (header as *const u8)
                .add(offset_of!(MibIpForwardTable, table))
                .cast::<MibIpForwardRow>()
        };
        self.staged.extend(
            (0..entries)
                .map(|index| unsafe { rows.add(index).read_unaligned() })
                .filter(|row| {
                    row.dest == u32::from_ne_bytes(BROADCAST.octets())
                        && row.mask == u32::MAX
                        && row.route_type == MIB_IPROUTE_TYPE_DIRECT
                })
                .map(|row| Route {
                    next_hop: Ipv4Addr::from(u32::to_ne_bytes(row.next_hop)),
                }),
        );
        std::mem::swap(&mut self.routes, &mut self.staged);
        Ok(())
    }
}

impl<A: ForwardTableApi> RouteSource for ForwardTable<A> {
    fn refresh(&mut self) -> Result<()> {
        let mut stagnant_retries = 0u8;
        loop {
            match self.api.get(&mut self.storage) {
                Ok(()) => {
                    return match self.parse_snapshot() {
                        Ok(()) => {
                            self.has_snapshot = true;
                            self.stale = false;
                            Ok(())
                        }
                        Err(error) => self.handle_failure(error),
                    };
                }
                Err(TableError::Insufficient(required)) => {
                    let needed_words = (required as usize).div_ceil(size_of::<u32>());
                    if needed_words > self.storage.len() {
                        // 缓冲区确实需要增长：与原行为一致，立即重试。
                        self.storage.resize(needed_words, 0);
                        stagnant_retries = 0;
                        continue;
                    }
                    // 尺寸未增长说明 API/路由表处于瞬时不一致；有界重试后启用快照回退。
                    stagnant_retries += 1;
                    if stagnant_retries <= MAX_STAGNANT_RETRIES {
                        std::thread::sleep(STAGNANT_BACKOFF);
                        continue;
                    }
                    return self.handle_failure(win32_error(
                        "GetIpForwardTable",
                        ERROR_INSUFFICIENT_BUFFER,
                    ));
                }
                Err(TableError::System(code)) => {
                    return self.handle_failure(win32_error("GetIpForwardTable", code));
                }
            }
        }
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }
}

/// 路由刷新闸门：决定当前这一包是否需要真正调用 `GetIpForwardTable`。
///
/// - `Always`：未注册变更通知（或注册失败）时的降级行为，逐包刷新，与 C 版一致。
/// - `Atomic`：已注册 `NotifyRouteChange2`，仅当系统回调置脏后才刷新。
pub enum RefreshGate {
    Always,
    Atomic(Arc<AtomicBool>),
}

impl RefreshGate {
    fn take_dirty(&self) -> bool {
        match self {
            Self::Always => true,
            // 用 `swap` 而非 `load`：判断与清理合一，原子且只碰一次缓存行；
            // 即使在刷新期间又有变化到达，回调会把标记重新置位，下一包再刷，最坏延迟一个包。
            Self::Atomic(flag) => flag.swap(false, Ordering::Relaxed),
        }
    }
}

/// 系统线程回调：只置脏标记，不做其他工作，因此不与主循环产生数据竞争。
unsafe extern "system" fn route_change_callback(
    caller_context: *const c_void,
    _row: *const c_void,
    _notification_type: i32,
) {
    // SAFETY: `caller_context` 来自 `RouteNotifier::register` 的 `Arc::into_raw`；
    // 只要通知未注销且 `RouteNotifier` 未析构，该 `Arc` 就一直持有有效分配。
    let flag = unsafe { &*(caller_context as *const AtomicBool) };
    flag.store(true, Ordering::Relaxed);
}

/// `NotifyRouteChange2` 的注册句柄。Drop 时注销通知，避免回调悬垂。
pub struct RouteNotifier {
    handle: *mut c_void,
    flag: Arc<AtomicBool>,
}

impl RouteNotifier {
    /// 注册路由变更通知。失败时返回 Win32 错误码，调用方应降级为逐包刷新。
    pub fn register() -> std::result::Result<Self, u32> {
        let flag = Arc::new(AtomicBool::new(false));
        let context = Arc::into_raw(Arc::clone(&flag)) as *const c_void;
        let mut handle: *mut c_void = ptr::null_mut();
        let code = unsafe {
            NotifyRouteChange2(
                AF_INET as u16,
                route_change_callback,
                context,
                // FALSE：首次刷新由 `Gated` 强制完成，不依赖初始通知的到达时机。
                0,
                &mut handle,
            )
        };
        if code != 0 {
            // 注册失败：回收传出去的 Arc，避免泄漏。
            unsafe { drop(Arc::from_raw(context as *const AtomicBool)) };
            return Err(code);
        }
        Ok(Self { handle, flag })
    }

    fn gate(&self) -> RefreshGate {
        RefreshGate::Atomic(Arc::clone(&self.flag))
    }
}

impl Drop for RouteNotifier {
    fn drop(&mut self) {
        unsafe {
            let code = CancelMibChangeNotify2(self.handle);
            if code == 0 {
                drop(Arc::from_raw(Arc::as_ptr(&self.flag)));
            } else {
                // 未能确认回调已停止：故意保留传给系统的那份 Arc 引用。
                use std::io::Write;
                let _ = writeln!(
                    std::io::stderr(),
                    "error: CancelMibChangeNotify2 failed: {code}"
                );
            }
        }
    }
}

/// 在路由快照前加一道闸门：未收到系统变更通知时直接复用上一份成功快照。
///
/// 收到异步通知后的下一次合格收包时刷新；失败沿用旧表，并定时重试。
pub struct Gated<A: ForwardTableApi> {
    table: ForwardTable<A>,
    gate: RefreshGate,
    first: bool,
    retry_at: Option<Instant>,
}

impl Gated<Win32ForwardTableApi> {
    pub fn new(notifier: Option<&RouteNotifier>) -> Self {
        Self {
            table: ForwardTable::new(),
            gate: match notifier {
                Some(n) => n.gate(),
                None => RefreshGate::Always,
            },
            first: true,
            retry_at: None,
        }
    }
}

impl<A: ForwardTableApi> Gated<A> {
    pub fn with_api(api: A, initial_words: usize, gate: RefreshGate) -> Self {
        Self {
            table: ForwardTable::with_api(api, initial_words),
            gate,
            first: true,
            retry_at: None,
        }
    }

    pub fn take_warning(&mut self) -> Option<Error> {
        self.table.take_warning()
    }
    fn refresh_with_clock(&mut self, now: impl Fn() -> Instant) -> Result<()> {
        if self.retry_at.is_some_and(|deadline| now() < deadline) {
            // 冷却期间不消费通知，避免变化风暴导致逐包重试。
            return Ok(());
        }
        let dirty = self.gate.take_dirty();
        if !self.first && !dirty && self.retry_at.is_none() {
            return Ok(());
        }
        self.table.refresh()?;
        self.first = false;
        self.retry_at = self.table.stale.then(|| now() + SNAPSHOT_RETRY_INTERVAL);
        Ok(())
    }
}

impl<A: ForwardTableApi> RouteSource for Gated<A> {
    fn refresh(&mut self) -> Result<()> {
        self.refresh_with_clock(Instant::now)
    }

    fn routes(&self) -> &[Route] {
        self.table.routes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Clone, Copy)]
    struct RowSpec {
        dest: Ipv4Addr,
        mask: u32,
        route_type: u32,
        next_hop: Ipv4Addr,
    }

    #[derive(Clone, Copy)]
    enum Step {
        Need(u32),
        RepeatNeed(u32),
        Fail(u32),
        Rows(&'static [RowSpec]),
        Entries(u32),
    }

    struct MockApi {
        steps: VecDeque<Step>,
    }

    impl ForwardTableApi for MockApi {
        fn get(&mut self, buffer: &mut [u32]) -> std::result::Result<(), TableError> {
            if let Some(Step::RepeatNeed(size)) = self.steps.front().copied() {
                return Err(TableError::Insufficient(size));
            }
            match self
                .steps
                .pop_front()
                .expect("mock API 步骤耗尽：测试步数与预期不一致")
            {
                Step::Need(size) => Err(TableError::Insufficient(size)),
                Step::RepeatNeed(size) => Err(TableError::Insufficient(size)),
                Step::Fail(code) => Err(TableError::System(code)),
                Step::Entries(entries) => {
                    unsafe {
                        (*(buffer.as_mut_ptr() as *mut MibIpForwardTable)).num_entries = entries;
                    }
                    Ok(())
                }
                Step::Rows(rows) => {
                    unsafe {
                        (*(buffer.as_mut_ptr() as *mut MibIpForwardTable)).num_entries =
                            rows.len() as u32;
                        let first = (buffer.as_mut_ptr() as *mut u8)
                            .add(offset_of!(MibIpForwardTable, table))
                            .cast::<MibIpForwardRow>();
                        for (index, spec) in rows.iter().enumerate() {
                            let row = &mut *first.add(index);
                            *row = std::mem::zeroed();
                            row.dest = u32::from_ne_bytes(spec.dest.octets());
                            row.mask = spec.mask;
                            row.route_type = spec.route_type;
                            row.next_hop = u32::from_ne_bytes(spec.next_hop.octets());
                        }
                    }
                    Ok(())
                }
            }
        }
    }

    fn mock(words: usize, steps: Vec<Step>) -> ForwardTable<MockApi> {
        ForwardTable::with_api(
            MockApi {
                steps: steps.into(),
            },
            words,
        )
    }

    const GOOD: RowSpec = RowSpec {
        dest: BROADCAST,
        mask: u32::MAX,
        route_type: MIB_IPROUTE_TYPE_DIRECT,
        next_hop: Ipv4Addr::new(10, 0, 0, 1),
    };
    const GOOD2: RowSpec = RowSpec {
        dest: BROADCAST,
        mask: u32::MAX,
        route_type: MIB_IPROUTE_TYPE_DIRECT,
        next_hop: Ipv4Addr::new(10, 0, 0, 2),
    };
    const INDIRECT: RowSpec = RowSpec {
        dest: BROADCAST,
        mask: u32::MAX,
        route_type: 4,
        next_hop: Ipv4Addr::new(10, 0, 0, 3),
    };
    const WRONG_DEST: RowSpec = RowSpec {
        dest: Ipv4Addr::new(192, 168, 1, 255),
        mask: u32::MAX,
        route_type: MIB_IPROUTE_TYPE_DIRECT,
        next_hop: Ipv4Addr::new(10, 0, 0, 4),
    };
    const WRONG_MASK: RowSpec = RowSpec {
        dest: BROADCAST,
        mask: 0xffff_ff00,
        route_type: MIB_IPROUTE_TYPE_DIRECT,
        next_hop: Ipv4Addr::new(10, 0, 0, 5),
    };
    const ROWS: &[RowSpec] = &[GOOD, INDIRECT, WRONG_DEST, WRONG_MASK, GOOD2];

    #[test]
    fn forward_table_filters_and_reuses_capacity() {
        let mut table = mock(1024, vec![Step::Rows(ROWS), Step::Rows(ROWS)]);
        let expected = vec![
            Route {
                next_hop: Ipv4Addr::new(10, 0, 0, 1),
            },
            Route {
                next_hop: Ipv4Addr::new(10, 0, 0, 2),
            },
        ];

        table.refresh().unwrap();
        assert_eq!(table.routes(), expected);
        let route_capacity = table.route_capacity();
        let storage_words = table.storage_words();

        table.refresh().unwrap();
        assert_eq!(table.routes(), expected);
        assert_eq!(table.route_capacity(), route_capacity);
        assert_eq!(table.storage_words(), storage_words);
    }

    #[test]
    fn forward_table_retries_when_buffer_too_small() {
        let mut table = mock(1024, vec![Step::Need(8192), Step::Rows(ROWS)]);
        table.refresh().unwrap();
        assert_eq!(table.storage_words(), 2048);
        assert_eq!(table.routes().len(), 2);
    }

    #[test]
    fn forward_table_propagates_system_error() {
        let mut table = mock(1024, vec![Step::Fail(87)]);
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
    fn forward_table_rejects_overflow_and_stalled_retry() {
        let mut overflow = mock(64, vec![Step::Entries(200)]);
        assert!(matches!(
            overflow.refresh().unwrap_err(),
            Error::ForwardTableOverflow { .. }
        ));

        let mut stalled = mock(1024, vec![Step::RepeatNeed(4096)]);
        let error = stalled.refresh().unwrap_err();
        assert!(matches!(
            error,
            Error::Win32 {
                func: "GetIpForwardTable",
                code: ERROR_INSUFFICIENT_BUFFER
            }
        ));
    }

    #[test]
    fn stale_snapshot_is_reused_with_warning() {
        let mut table = mock(1024, vec![Step::Rows(ROWS), Step::RepeatNeed(4096)]);
        table.refresh().unwrap();
        let before = table.routes().to_vec();

        table.refresh().unwrap();
        assert_eq!(table.routes(), before);
        assert!(matches!(
            table.take_warning().unwrap(),
            Error::Win32 {
                func: "GetIpForwardTable",
                code: ERROR_INSUFFICIENT_BUFFER
            }
        ));
        assert!(table.take_warning().is_none());
    }

    #[test]
    fn system_error_after_snapshot_becomes_warning() {
        let mut table = mock(1024, vec![Step::Rows(ROWS), Step::Fail(87)]);
        table.refresh().unwrap();
        table.refresh().unwrap();
        assert_eq!(table.routes().len(), 2);
        assert!(matches!(
            table.take_warning().unwrap(),
            Error::Win32 { code: 87, .. }
        ));
    }

    #[test]
    fn overflow_after_snapshot_keeps_last_good() {
        let mut table = mock(64, vec![Step::Rows(&[GOOD]), Step::Entries(200)]);
        table.refresh().unwrap();
        table.refresh().unwrap();
        assert_eq!(table.routes().len(), 1);
        assert!(matches!(
            table.take_warning().unwrap(),
            Error::ForwardTableOverflow { .. }
        ));
    }

    /// 首包必须强制刷新：此时变更通知尚未到达，空表会导致全部网卡漏转。
    #[test]
    fn gated_forces_refresh_on_first_packet() {
        let flag = Arc::new(AtomicBool::new(false));
        // 只提供一份快照：若首包没刷新，路由会为空，断言即失败。
        let api = MockApi {
            steps: vec![Step::Rows(ROWS)].into(),
        };
        let mut gated = Gated::with_api(api, 1024, RefreshGate::Atomic(Arc::clone(&flag)));
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 2, "首包应强制读取真实路由表");
    }

    /// 未置脏时不刷新：`MockApi` 步骤耗尽后一旦被调用就会 panic，
    /// 因此“不 panic 且保留旧快照”即可证明确实跳过了内核调用。
    #[test]
    fn gated_skips_refresh_when_not_dirty() {
        let flag = Arc::new(AtomicBool::new(false));
        let api = MockApi {
            steps: vec![Step::Rows(ROWS)].into(),
        };
        let mut gated = Gated::with_api(api, 1024, RefreshGate::Atomic(Arc::clone(&flag)));
        gated.refresh().unwrap(); // 首包消费唯一步骤
        let before = gated.routes().to_vec();

        // 未置脏：再刷新三次都应直接复用快照，不得触达 API（否则 panic）。
        for _ in 0..3 {
            gated.refresh().unwrap();
        }
        assert_eq!(gated.routes(), before);
    }

    /// 置脏后必须刷新，且脏标记被 `swap` 一次性消费，不会重复刷新。
    #[test]
    fn gated_refreshes_when_dirty_and_consumes_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let api = MockApi {
            steps: vec![Step::Rows(ROWS), Step::Rows(&[GOOD])].into(),
        };
        let mut gated = Gated::with_api(api, 1024, RefreshGate::Atomic(Arc::clone(&flag)));
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 2);

        flag.store(true, Ordering::Relaxed);
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 1, "置脏后应读到新快照");

        // 标记已被消费：再刷新不得触达 API（步骤耗尽会 panic）。
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 1);
    }

    /// 注册失败降级：`Always` 语义必须逐包刷新，与 C 版一致。
    #[test]
    fn gated_retries_stale_snapshot_without_new_notification() {
        let flag = Arc::new(AtomicBool::new(false));
        let api = MockApi {
            steps: vec![
                Step::Rows(ROWS),
                Step::Fail(87),
                Step::Fail(87),
                Step::Rows(&[GOOD]),
            ]
            .into(),
        };
        let mut gated = Gated::with_api(api, 1024, RefreshGate::Atomic(Arc::clone(&flag)));
        let now = Instant::now();
        gated.refresh_with_clock(|| now).unwrap();
        flag.store(true, Ordering::Relaxed);
        gated.refresh_with_clock(|| now).unwrap();
        assert!(gated.take_warning().is_some());
        gated.refresh_with_clock(|| now).unwrap();
        assert!(gated.take_warning().is_none());
        gated
            .refresh_with_clock(|| now + SNAPSHOT_RETRY_INTERVAL)
            .unwrap();
        assert!(gated.take_warning().is_some());
        assert_eq!(gated.routes().len(), 2);
        gated
            .refresh_with_clock(|| now + SNAPSHOT_RETRY_INTERVAL * 2)
            .unwrap();
        assert_eq!(gated.routes().len(), 1);
        gated
            .refresh_with_clock(|| now + SNAPSHOT_RETRY_INTERVAL * 3)
            .unwrap();
        assert!(gated.take_warning().is_none());
    }

    #[test]
    fn gated_always_gate_refreshes_every_packet() {
        let api = MockApi {
            steps: vec![Step::Rows(ROWS), Step::Rows(&[GOOD]), Step::Rows(&[GOOD2])].into(),
        };
        let mut gated = Gated::with_api(api, 1024, RefreshGate::Always);
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 2);
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 1);
        gated.refresh().unwrap();
        assert_eq!(gated.routes().len(), 1);
    }
}
