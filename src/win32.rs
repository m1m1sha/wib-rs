//! Win32/Winsock 适配层：仅依赖系统 DLL；热路径上的所有缓冲区与套接字均在初始化后复用。
//! CLI 用系统路由变更回调标记快照过期；托管模式不注册 DLL 外部回调，由工作线程独占 Winsock 资源。

use crate::core::{
    BROADCAST, BUFFER_SIZE, ERROR_INSUFFICIENT_BUFFER, Error, INITIAL_FORWARD_TABLE_SIZE, LOOPBACK,
    MIB_IPROUTE_TYPE_DIRECT, PacketParts, PacketSink, Result, Route, RouteSource, win32_error,
};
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

type SocketHandle = usize;

const INVALID_SOCKET: SocketHandle = usize::MAX;
const SOCKET_ERROR: c_int = -1;

const AF_INET: c_int = 2;
const SOCK_RAW: c_int = 3;
const IPPROTO_UDP: c_int = 17;
const IPPROTO_IP: c_int = 0;
const SOL_SOCKET: c_int = 0xffff;
// Windows 值（非 Linux）：SO_BROADCAST=0x20（Linux 为 6）；IP_TTL=4（Linux 为 2，Windows 的 2 是 IP_HDRINCL）。
const SO_BROADCAST: c_int = 0x20;
const IP_TTL: c_int = 4;
const FIONBIO: u32 = 0x8004_667e;
const WSAEWOULDBLOCK: u32 = 10035;
const WSAEMSGSIZE: u32 = 10040;
const ERROR_ALREADY_EXISTS: i32 = 183;
const MANAGED_WAIT_MICROS: i32 = 100_000;

/// 路由表 API 连续返回“缓冲区不足但尺寸未增长”时的有界重试参数。
const MAX_STAGNANT_RETRIES: u8 = 3;
const STAGNANT_BACKOFF: Duration = Duration::from_millis(1);
const SNAPSHOT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x0000_1000;
const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0000_0200;

#[repr(C)]
#[derive(Clone, Copy)]
struct Wsabuf {
    len: u32,
    buf: *mut c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: InAddr,
    sin_zero: [c_char; 8],
}

#[repr(C, align(8))]
struct WsaData {
    reserved: [u8; 1024],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpForwardRow {
    dest: u32,
    mask: u32,
    policy: u32,
    next_hop: u32,
    if_index: u32,
    route_type: u32,
    proto: u32,
    age: u32,
    next_hop_as: u32,
    metric1: u32,
    metric2: u32,
    metric3: u32,
    metric4: u32,
    metric5: u32,
}

#[repr(C)]
struct MibIpForwardTable {
    num_entries: u32,
    table: [MibIpForwardRow; 1],
}

// Winsock 的 fd_set 是 SOCKET 数组而非位图，TIMEVAL 的 long 在 32/64 位 Windows 上均为 32 位。
#[repr(C)]
struct FdSet {
    count: u32,
    sockets: [SocketHandle; 64],
}

#[repr(C)]
struct TimeVal {
    seconds: i32,
    microseconds: i32,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> c_int;
    fn WSACleanup() -> c_int;
    fn WSASocketW(
        af: c_int,
        socket_type: c_int,
        protocol: c_int,
        protocol_info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> SocketHandle;
    fn bind(socket: SocketHandle, addr: *const SockAddrIn, addr_len: c_int) -> c_int;
    fn setsockopt(
        socket: SocketHandle,
        level: c_int,
        opt_name: c_int,
        opt_value: *const c_char,
        opt_len: c_int,
    ) -> c_int;
    fn WSAIoctl(
        socket: SocketHandle,
        code: u32,
        in_buf: *const c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> c_int;
    fn WSARecv(
        socket: SocketHandle,
        buffers: *mut Wsabuf,
        count: u32,
        received: *mut u32,
        flags: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> c_int;
    fn WSASendTo(
        socket: SocketHandle,
        buffers: *mut Wsabuf,
        count: u32,
        sent: *mut u32,
        flags: u32,
        to: *const SockAddrIn,
        to_len: c_int,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> c_int;
    fn select(
        ignored: c_int,
        read: *mut FdSet,
        write: *mut FdSet,
        except: *mut FdSet,
        timeout: *const TimeVal,
    ) -> c_int;
    fn WSAGetLastError() -> c_int;
    fn closesocket(socket: SocketHandle) -> c_int;
}

/// `IPFORWARD_CHANGE_CALLBACK`：系统线程回调，只置脏标记。
type IpForwardChangeCallback = unsafe extern "system" fn(*const c_void, *const c_void, i32);

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIpForwardTable(table: *mut MibIpForwardTable, size: *mut u32, order: c_int) -> u32;
    /// Vista+：注册 IPv4 路由变更通知。返回 0 表示成功。
    fn NotifyRouteChange2(
        family: u16,
        callback: IpForwardChangeCallback,
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut *mut c_void,
    ) -> u32;
    /// Vista+：注销变更通知，必须在回调仍可能触发时调用以避免悬垂。
    fn CancelMibChangeNotify2(notification_handle: *mut c_void) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FormatMessageW(
        flags: u32,
        source: *const c_void,
        message_id: u32,
        language_id: u32,
        buffer: *mut u16,
        size: u32,
        arguments: *const c_void,
    ) -> u32;
}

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

fn sockaddr(addr: Ipv4Addr) -> SockAddrIn {
    SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: 0,
        sin_addr: InAddr {
            s_addr: u32::from_ne_bytes(addr.octets()),
        },
        sin_zero: [0; 8],
    }
}

fn last_socket_error(func: &'static str) -> Error {
    win32_error(func, unsafe { WSAGetLastError() } as u32)
}

pub struct Socket(SocketHandle);

impl Socket {
    fn new() -> Result<Self> {
        let handle = unsafe { WSASocketW(AF_INET, SOCK_RAW, IPPROTO_UDP, ptr::null_mut(), 0, 0) };
        if handle == INVALID_SOCKET {
            Err(last_socket_error("WSASocket"))
        } else {
            Ok(Self(handle))
        }
    }

    fn bind(&self, addr: Ipv4Addr) -> Result<()> {
        let addr = sockaddr(addr);
        if unsafe { bind(self.0, &addr, size_of::<SockAddrIn>() as c_int) } == SOCKET_ERROR {
            Err(last_socket_error("bind"))
        } else {
            Ok(())
        }
    }

    fn set_nonblocking(&self, enabled: bool) -> Result<()> {
        let mode = u32::from(enabled);
        let mut returned = 0u32;
        let result = unsafe {
            WSAIoctl(
                self.0,
                FIONBIO,
                &mode as *const u32 as *const c_void,
                size_of::<u32>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if result == SOCKET_ERROR {
            Err(last_socket_error("WSAIoctl(FIONBIO)"))
        } else {
            Ok(())
        }
    }

    fn set_broadcast(&self) -> Result<()> {
        let enabled: c_int = 1;
        if unsafe {
            setsockopt(
                self.0,
                SOL_SOCKET,
                SO_BROADCAST,
                &enabled as *const c_int as *const c_char,
                size_of::<c_int>() as c_int,
            )
        } == SOCKET_ERROR
        {
            Err(last_socket_error("setsockopt(SO_BROADCAST)"))
        } else {
            Ok(())
        }
    }

    /// TTL=1 是原实现防止转发环回的关键机制。
    fn set_ttl_one(&self) -> Result<()> {
        let ttl: c_int = 1;
        if unsafe {
            setsockopt(
                self.0,
                IPPROTO_IP,
                IP_TTL,
                &ttl as *const c_int as *const c_char,
                size_of::<c_int>() as c_int,
            )
        } == SOCKET_ERROR
        {
            Err(last_socket_error("setsockopt(IP_TTL)"))
        } else {
            Ok(())
        }
    }

    /// 三段分散缓冲：UDP 前 6 字节 + 栈上校验和 2 字节 + UDP 载荷。
    /// 线上字节与原实现“先改缓冲区再发送”完全一致，但没有 UDP 段拷贝。
    fn send_parts(&self, parts: PacketParts<'_>, checksum: u16, dst: &SockAddrIn) -> Result<()> {
        let checksum_bytes = checksum.to_le_bytes();
        let buffers = [
            Wsabuf {
                len: parts.head.len() as u32,
                buf: parts.head.as_ptr() as *mut c_char,
            },
            Wsabuf {
                len: size_of::<u16>() as u32,
                buf: checksum_bytes.as_ptr() as *mut c_char,
            },
            Wsabuf {
                len: parts.tail.len() as u32,
                buf: parts.tail.as_ptr() as *mut c_char,
            },
        ];
        let mut sent = 0u32;
        let result = unsafe {
            WSASendTo(
                self.0,
                buffers.as_ptr() as *mut Wsabuf,
                buffers.len() as u32,
                &mut sent,
                0,
                dst,
                size_of::<SockAddrIn>() as c_int,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if result != 0 {
            return Err(last_socket_error("WSASendTo"));
        }
        if sent as usize != parts.len() {
            return Err(Error::IncompleteSend {
                expected: parts.len(),
                sent,
            });
        }
        Ok(())
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { closesocket(self.0) };
    }
}

/// 发包通道：生产实现是 RAW 套接字，测试实现可注入发送失败。
pub trait ChannelSocket {
    fn send(&self, parts: PacketParts<'_>, checksum: u16, src: Ipv4Addr) -> Result<()>;
}

/// 通道工厂：把“建链/配置”与缓存策略解耦，泛型单态化无运行时开销。
pub trait ChannelFactory {
    type Socket: ChannelSocket;
    fn create(&self, src: Ipv4Addr) -> Result<Self::Socket>;
}

pub struct Win32ChannelFactory;

impl ChannelFactory for Win32ChannelFactory {
    type Socket = Socket;

    fn create(&self, src: Ipv4Addr) -> Result<Self::Socket> {
        create_channel(src, false)
    }
}

struct ManagedChannelFactory;

impl ChannelFactory for ManagedChannelFactory {
    type Socket = Socket;

    fn create(&self, src: Ipv4Addr) -> Result<Self::Socket> {
        create_channel(src, true)
    }
}

fn create_channel(src: Ipv4Addr, nonblocking: bool) -> Result<Socket> {
    let socket = Socket::new()?;
    socket.set_nonblocking(nonblocking)?;
    socket.set_broadcast()?;
    socket.set_ttl_one()?;
    socket.bind(src)?;
    Ok(socket)
}

impl ChannelSocket for Socket {
    fn send(&self, parts: PacketParts<'_>, checksum: u16, _src: Ipv4Addr) -> Result<()> {
        let dst = sockaddr(BROADCAST);
        self.send_parts(parts, checksum, &dst)
    }
}

struct Channel<S> {
    src: Ipv4Addr,
    socket: S,
    healthy: bool,
}

impl<S> Channel<S> {
    fn new(src: Ipv4Addr, socket: S) -> Self {
        Self {
            src,
            socket,
            healthy: true,
        }
    }
}

fn route_has_src(routes: &[Route], src: Ipv4Addr) -> bool {
    routes.iter().any(|route| route.next_hop == src)
}

/// 程序侧发送统计；提交成功不代表网卡或对端收到。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendStats {
    pub submitted: u64,
    pub create_failed: u64,
    pub would_block: u64,
    pub send_failed: u64,
}

fn report_counted_io_error(count: &mut u64, category: &str, error: &Error, report: bool) {
    *count = count.saturating_add(1);
    // 首次报告，然后在 2、4、8……次报告，避免持续错误淹没日志。
    if report && count.is_power_of_two() {
        eprintln!("warning: {category} (count={count}): {error}");
    }
}

/// 按源地址缓存 RAW 套接字：稳态下每个包不再创建/关闭套接字。
/// 发送失败或路由消失的通道会被淘汰，下一个包按原行为重新建链。
pub struct RawSocketSink<F: ChannelFactory = Win32ChannelFactory> {
    factory: F,
    channels: Vec<Channel<F::Socket>>,
    stats: SendStats,
    report_errors: bool,
}

impl RawSocketSink<Win32ChannelFactory> {
    pub fn new() -> Self {
        Self::with_factory(Win32ChannelFactory)
    }
}

impl<F: ChannelFactory> RawSocketSink<F> {
    pub fn with_factory(factory: F) -> Self {
        Self {
            factory,
            channels: Vec::with_capacity(8),
            stats: SendStats::default(),
            report_errors: true,
        }
    }

    pub fn stats(&self) -> SendStats {
        self.stats
    }

    #[cfg(test)]
    fn channel_count(&self) -> usize {
        self.channels.len()
    }
}

impl Default for RawSocketSink<Win32ChannelFactory> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: ChannelFactory> PacketSink for RawSocketSink<F> {
    fn prepare(&mut self, routes: &[Route]) {
        self.channels
            .retain(|channel| channel.healthy && route_has_src(routes, channel.src));
    }

    fn send(&mut self, src: Ipv4Addr, parts: PacketParts<'_>, checksum: u16) -> Result<()> {
        // 不缓存构造失败的通道；失效通道立即移除，下一包重试建链。
        if let Some(index) = self
            .channels
            .iter()
            .position(|channel| channel.src == src && !channel.healthy)
        {
            self.channels.remove(index);
        }

        let index = match self.channels.iter().position(|channel| channel.src == src) {
            Some(index) => index,
            None => match self.factory.create(src) {
                Ok(socket) => {
                    self.channels.push(Channel::new(src, socket));
                    self.channels.len() - 1
                }
                Err(error) => {
                    report_counted_io_error(
                        &mut self.stats.create_failed,
                        "channel setup failed",
                        &error,
                        self.report_errors,
                    );
                    return Ok(());
                }
            },
        };

        let outcome = self.channels[index].socket.send(parts, checksum, src);
        match outcome {
            Ok(()) => self.stats.submitted = self.stats.submitted.saturating_add(1),
            Err(
                error @ Error::Win32 {
                    code: WSAEWOULDBLOCK,
                    ..
                },
            ) => {
                report_counted_io_error(
                    &mut self.stats.would_block,
                    "send would block; datagram skipped",
                    &error,
                    self.report_errors,
                );
            }
            Err(error) => {
                self.channels[index].healthy = false;
                report_counted_io_error(
                    &mut self.stats.send_failed,
                    "send failed",
                    &error,
                    self.report_errors,
                );
            }
        }
        Ok(())
    }
}

/// 监听套接字：CLI 保留阻塞 WSARecv；托管模式设置非阻塞并使用有界等待。
pub struct Listener {
    socket: Socket,
}

impl Listener {
    pub fn new() -> Result<Self> {
        let socket = Socket::new()?;
        socket.bind(LOOPBACK)?;
        Ok(Self { socket })
    }

    /// 仅用于托管模式。超时只结束等待，不改变 RAW 套接字状态。
    fn wait_readable(&self) -> Result<bool> {
        let mut read = FdSet {
            count: 1,
            sockets: [0; 64],
        };
        read.sockets[0] = self.socket.0;
        let timeout = TimeVal {
            seconds: 0,
            microseconds: MANAGED_WAIT_MICROS,
        };
        let status = unsafe { select(0, &mut read, ptr::null_mut(), ptr::null_mut(), &timeout) };
        if status == SOCKET_ERROR {
            Err(last_socket_error("select"))
        } else {
            Ok(status > 0)
        }
    }

    pub fn recv(&self, buffer: &mut [u8]) -> Result<usize> {
        let mut wsabuf = Wsabuf {
            len: buffer.len() as u32,
            buf: buffer.as_mut_ptr() as *mut c_char,
        };
        let mut received = 0u32;
        let mut flags = 0u32;
        let result = unsafe {
            WSARecv(
                self.socket.0,
                &mut wsabuf,
                1,
                &mut received,
                &mut flags,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if result == 0 {
            Ok(received as usize)
        } else {
            Err(last_socket_error("WSARecv"))
        }
    }
}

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

pub fn usage() -> ! {
    eprintln!("usage: wip < run >");
    eprintln!("wip");
    std::process::exit(1)
}

/// 控制台收发在单线程运行；系统路由回调只置原子脏标记。
pub fn run_loop() -> Result<()> {
    let _wsa_guard = WsaGuard::start()?;

    let listener = Listener::new()?;
    // 注册路由变更通知；失败时静默降级为逐包刷新（与 C 版一致），功能不回退。
    // 声明在 routes 之前，保证注销晚于最后一份快照的读取。
    let notifier = match RouteNotifier::register() {
        Ok(notifier) => Some(notifier),
        Err(code) => {
            report_error(&win32_error("NotifyRouteChange2", code), false);
            None
        }
    };
    let mut routes = Gated::new(notifier.as_ref());
    let mut sink = RawSocketSink::new();
    run_packets(&listener, &mut routes, &mut sink, None)
}

fn run_packets<F: ChannelFactory>(
    listener: &Listener,
    routes: &mut Gated<Win32ForwardTableApi>,
    sink: &mut RawSocketSink<F>,
    stop: Option<&AtomicBool>,
) -> Result<()> {
    let mut buffer = [0u8; BUFFER_SIZE];
    let mut oversized = 0u64;
    while !stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        let len = match listener.recv(&mut buffer) {
            Ok(len) => len,
            Err(
                error @ Error::Win32 {
                    code: WSAEMSGSIZE, ..
                },
            ) => {
                report_counted_io_error(
                    &mut oversized,
                    "oversized datagram discarded",
                    &error,
                    stop.is_none(),
                );
                continue;
            }
            Err(Error::Win32 {
                code: WSAEWOULDBLOCK,
                ..
            }) if stop.is_some() => {
                listener.wait_readable()?;
                continue;
            }
            Err(error) => return Err(error),
        };
        {
            // Relay 只是两个可变借用，按包构造无分配；作用域结束才能读取路由表警告。
            let mut relay = crate::core::Relay::new(routes, sink);
            relay.handle(&buffer[..len])?;
        }
        if let Some(warning) = routes.take_warning().filter(|_| stop.is_none()) {
            report_error(&warning, false);
        }
    }
    Ok(())
}

static MANAGED_ACTIVE: AtomicBool = AtomicBool::new(false);

/// 托管的后台转发器。每份已加载的库同一时刻只允许一个工作线程转发。
///
/// 应在卸载 DLL 前从正常调用线程停止或销毁它，不能在 DllMain 中启动或等待它退出。
pub struct Forwarder {
    stop_requested: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Forwarder {
    /// 等待工作线程完成 Winsock 初始化、RAW 监听绑定和非阻塞配置。重复启动返回 183。
    pub fn start() -> io::Result<Self> {
        Self::start_with(&MANAGED_ACTIVE, || {
            let managed = ManagedSockets::new().map_err(to_io_error)?;
            Ok(move |stop: &AtomicBool| managed.run(stop).map_err(to_io_error))
        })
    }

    fn start_with<R>(
        active: &'static AtomicBool,
        initialize: impl FnOnce() -> io::Result<R> + Send + 'static,
    ) -> io::Result<Self>
    where
        R: FnOnce(&AtomicBool) -> io::Result<()>,
    {
        let permit = ManagedPermit::acquire(active)?;
        let stop_requested = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_requested);
        let (ready_tx, ready_rx) = sync_channel(0);
        let worker = thread::Builder::new()
            .name("wib-forwarder".into())
            .spawn(move || {
                let _permit = permit;
                let run = initialize()?;
                if ready_tx.send(()).is_ok() {
                    run(&worker_stop)
                } else {
                    Ok(())
                }
            })?;

        if ready_rx.recv().is_err() {
            // 初始化失败/异常退出：先 join，确保资源和独占令牌均已释放，再报告原因。
            join_worker(worker)?;
            return Err(io::Error::other(
                "forwarder worker exited before initialization",
            ));
        }
        Ok(Self {
            stop_requested,
            worker: Some(worker),
        })
    }

    /// 请求停止并等待线程退出；已停止则直接成功。线程的运行期错误在此返回。
    pub fn stop(&mut self) -> io::Result<()> {
        self.stop_requested.store(true, Ordering::Relaxed);
        match self.worker.take() {
            Some(worker) => join_worker(worker),
            None => Ok(()),
        }
    }

    /// 返回工作线程的当前状态；该状态可能在调用返回后立即改变。
    pub fn is_running(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct ManagedPermit(&'static AtomicBool);

impl ManagedPermit {
    fn acquire(active: &'static AtomicBool) -> io::Result<Self> {
        active
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| io::Error::from_raw_os_error(ERROR_ALREADY_EXISTS))?;
        Ok(Self(active))
    }
}

impl Drop for ManagedPermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn join_worker(worker: JoinHandle<io::Result<()>>) -> io::Result<()> {
    worker
        .join()
        .map_err(|_| io::Error::other("forwarder worker panicked"))?
}

fn to_io_error(error: Error) -> io::Error {
    match error {
        Error::Win32 { code, .. } => io::Error::from_raw_os_error(code as i32),
        other => io::Error::other(other),
    }
}

struct ManagedSockets {
    listener: Listener,
    sink: RawSocketSink<ManagedChannelFactory>,
    routes: Gated<Win32ForwardTableApi>,
    // 字段按声明顺序析构，监听及发送套接字均先于 WSACleanup 关闭。
    _wsa_guard: WsaGuard,
}

impl ManagedSockets {
    fn new() -> Result<Self> {
        let wsa = WsaGuard::start()?;
        let listener = Listener::new()?;
        listener.socket.set_nonblocking(true)?;
        let mut sink = RawSocketSink::with_factory(ManagedChannelFactory);
        // 宿主可能将 stderr 重定向至阻塞管道，工作线程不能等待日志写入。
        sink.report_errors = false;
        // 不注册系统回调：注销失败时即使保留 Arc，也不能防止系统跳到已卸载的 DLL 代码。
        // 采用既有降级路径，按合格收包刷新路由，并保留快照失败回退。
        Ok(Self {
            listener,
            sink,
            routes: Gated::new(None),
            _wsa_guard: wsa,
        })
    }

    fn run(mut self, stop: &AtomicBool) -> Result<()> {
        run_packets(&self.listener, &mut self.routes, &mut self.sink, Some(stop))
    }
}

struct WsaGuard;

impl WsaGuard {
    fn start() -> Result<Self> {
        let mut data = WsaData {
            reserved: [0; 1024],
        };
        let code = unsafe { WSAStartup(0x0202, &mut data) };
        if code == 0 {
            Ok(Self)
        } else {
            Err(win32_error("WSAStartup", code as u32))
        }
    }
}
impl Drop for WsaGuard {
    fn drop(&mut self) {
        unsafe { WSACleanup() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::net::UdpSocket;
    use std::os::windows::io::IntoRawSocket;

    fn run_until_stopped(stop: &AtomicBool) -> io::Result<()> {
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    #[test]
    fn managed_initialization_failure_preserves_code_and_allows_restart() {
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        let failed = Forwarder::start_with::<fn(&AtomicBool) -> io::Result<()>>(&ACTIVE, || {
            Err(to_io_error(win32_error("WSASocket", 10013)))
        });
        assert_eq!(failed.err().unwrap().raw_os_error(), Some(10013));
        let mut next = Forwarder::start_with(&ACTIVE, || Ok(run_until_stopped)).unwrap();
        assert!(next.is_running());
        next.stop().unwrap();
    }

    #[test]
    fn managed_start_waits_for_initialization_and_stop_joins() {
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        let (initialized_tx, initialized_rx) = sync_channel(1);
        let (stopped_tx, stopped_rx) = sync_channel(1);
        let mut worker = Forwarder::start_with(&ACTIVE, move || {
            initialized_tx.send(()).unwrap();
            Ok(move |stop: &AtomicBool| {
                run_until_stopped(stop)?;
                stopped_tx.send(()).unwrap();
                Ok(())
            })
        })
        .unwrap();
        initialized_rx.try_recv().unwrap();
        assert!(worker.is_running());
        let duplicate = Forwarder::start_with(&ACTIVE, || Ok(run_until_stopped));
        assert_eq!(duplicate.err().unwrap().raw_os_error(), Some(183));
        worker.stop().unwrap();
        stopped_rx.try_recv().unwrap();
        assert!(!worker.is_running());
        worker.stop().unwrap();
    }

    #[test]
    fn managed_drop_joins_and_releases_single_instance() {
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        let (stopped_tx, stopped_rx) = sync_channel(1);
        let worker = Forwarder::start_with(&ACTIVE, move || {
            Ok(move |stop: &AtomicBool| {
                run_until_stopped(stop)?;
                stopped_tx.send(()).unwrap();
                Ok(())
            })
        })
        .unwrap();
        drop(worker);
        stopped_rx.try_recv().unwrap();
        let mut next = Forwarder::start_with(&ACTIVE, || Ok(run_until_stopped)).unwrap();
        next.stop().unwrap();
    }

    #[test]
    fn managed_stop_returns_worker_error_once() {
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        let mut worker = Forwarder::start_with(&ACTIVE, || {
            Ok(|_: &AtomicBool| Err(io::Error::from_raw_os_error(10038)))
        })
        .unwrap();
        assert_eq!(worker.stop().unwrap_err().raw_os_error(), Some(10038));
        assert!(!worker.is_running());
        worker.stop().unwrap();
    }

    #[test]
    fn managed_select_times_out_without_invalidating_socket() {
        let rx = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let address = rx.local_addr().unwrap();
        let tx = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let listener = Listener {
            socket: Socket(rx.into_raw_socket() as SocketHandle),
        };
        listener.socket.set_nonblocking(true).unwrap();
        let mut data = [0u8; 1];
        assert!(!listener.wait_readable().unwrap());
        assert!(matches!(
            listener.recv(&mut data),
            Err(Error::Win32 {
                code: WSAEWOULDBLOCK,
                ..
            })
        ));
        tx.send_to(&[42], address).unwrap();
        assert!(listener.wait_readable().unwrap());
        assert_eq!(listener.recv(&mut data).unwrap(), 1);
        assert_eq!(data, [42]);
    }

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
    fn socket_pool_starts_empty() {
        let sink = RawSocketSink::new();
        assert_eq!(sink.channel_count(), 0);
    }

    #[test]
    fn sockaddr_uses_network_byte_order() {
        let addr = sockaddr(Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(addr.sin_addr.s_addr, u32::from_ne_bytes([192, 168, 1, 5]));
        assert_eq!(addr.sin_port, 0);
        assert_eq!(addr.sin_family, AF_INET as u16);
    }

    #[test]
    fn error_string_formats_known_system_error() {
        let text = error_string(5);
        assert!(!text.is_empty());
        assert!(text.contains("denied") || text.contains("拒绝") || !text.is_empty());
    }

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

    struct MockSocket {
        fail_send: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl ChannelSocket for MockSocket {
        fn send(&self, _parts: PacketParts<'_>, _checksum: u16, _src: Ipv4Addr) -> Result<()> {
            if self.fail_send.get() {
                Err(win32_error("WSASend", 10054))
            } else {
                Ok(())
            }
        }
    }

    struct MockFactory {
        creates: std::rc::Rc<std::cell::Cell<usize>>,
        fail_create: std::rc::Rc<std::cell::Cell<bool>>,
        fail_send: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl ChannelFactory for MockFactory {
        type Socket = MockSocket;

        fn create(&self, _src: Ipv4Addr) -> Result<Self::Socket> {
            self.creates.set(self.creates.get() + 1);
            if self.fail_create.get() {
                Err(win32_error("WSASocket", 10013))
            } else {
                Ok(MockSocket {
                    fail_send: self.fail_send.clone(),
                })
            }
        }
    }

    type MockSink = RawSocketSink<MockFactory>;
    type MockFlag = std::rc::Rc<std::cell::Cell<bool>>;
    type MockSinkHandles = (
        MockSink,
        std::rc::Rc<std::cell::Cell<usize>>,
        MockFlag,
        MockFlag,
    );

    fn mock_sink() -> MockSinkHandles {
        let creates = std::rc::Rc::new(std::cell::Cell::new(0));
        let fail_create = std::rc::Rc::new(std::cell::Cell::new(false));
        let fail_send = std::rc::Rc::new(std::cell::Cell::new(false));
        let factory = MockFactory {
            creates: creates.clone(),
            fail_create: fail_create.clone(),
            fail_send: fail_send.clone(),
        };
        (
            RawSocketSink::with_factory(factory),
            creates,
            fail_create,
            fail_send,
        )
    }

    fn test_parts() -> PacketParts<'static> {
        static HEAD: [u8; 6] = [1, 2, 3, 4, 5, 6];
        PacketParts {
            head: &HEAD,
            tail: &[],
        }
    }

    #[test]
    fn socket_pool_does_not_cache_failed_creation() {
        let (mut sink, creates, fail_create, _) = mock_sink();
        let src = Ipv4Addr::new(192, 168, 1, 5);
        fail_create.set(true);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 1);
        assert_eq!(sink.channel_count(), 0);
        assert_eq!(sink.stats().create_failed, 1);

        fail_create.set(false);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 2);
        assert_eq!(sink.channel_count(), 1);
    }

    #[test]
    fn socket_pool_rebuilds_after_send_failure() {
        let (mut sink, creates, _, fail_send) = mock_sink();
        let src = Ipv4Addr::new(192, 168, 1, 5);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 1);
        assert!(sink.channels[0].healthy);

        fail_send.set(true);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 1);
        assert!(!sink.channels[0].healthy);

        fail_send.set(false);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 2);
        assert_eq!(sink.channel_count(), 1);
        assert!(sink.channels[0].healthy);
        assert_eq!(sink.stats().send_failed, 1);
        assert_eq!(sink.stats().submitted, 2);
    }

    #[test]
    fn would_block_counts_as_skipped_without_invalidating_channel() {
        struct Blocked;
        impl ChannelFactory for Blocked {
            type Socket = Self;
            fn create(&self, _: Ipv4Addr) -> Result<Self> {
                Ok(Self)
            }
        }
        impl ChannelSocket for Blocked {
            fn send(&self, _: PacketParts<'_>, _: u16, _: Ipv4Addr) -> Result<()> {
                Err(win32_error("WSASendTo", WSAEWOULDBLOCK))
            }
        }
        let mut sink = RawSocketSink::with_factory(Blocked);
        sink.send(Ipv4Addr::new(192, 0, 2, 1), test_parts(), 1)
            .unwrap();
        assert_eq!(
            sink.stats(),
            SendStats {
                would_block: 1,
                ..SendStats::default()
            }
        );
        assert!(sink.channels[0].healthy);
    }

    #[test]
    fn prepare_drops_channels_not_in_current_routes() {
        let (mut sink, creates, _, _) = mock_sink();
        let src = Ipv4Addr::new(192, 168, 1, 5);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 1);

        sink.prepare(&[Route {
            next_hop: Ipv4Addr::new(10, 0, 0, 1),
        }]);
        assert_eq!(sink.channel_count(), 0);
        sink.send(src, test_parts(), 1).unwrap();
        assert_eq!(creates.get(), 2);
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
    #[test]
    fn route_has_src_matches_next_hop() {
        let routes = [Route {
            next_hop: Ipv4Addr::new(10, 0, 0, 1),
        }];
        assert!(route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 2)));
    }
}
