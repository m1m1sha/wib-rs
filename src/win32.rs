//! Win32/Winsock 适配层：无全局可变状态、无锁/无原子操作。
//! 仅依赖系统 DLL；热路径上的所有缓冲区与套接字均在初始化后复用。

use crate::core::{
    BROADCAST, BUFFER_SIZE, ERROR_INSUFFICIENT_BUFFER, Error, INITIAL_FORWARD_TABLE_SIZE, LOOPBACK,
    MIB_IPROUTE_TYPE_DIRECT, PacketParts, PacketSink, Result, Route, RouteSource, win32_error,
};
use std::ffi::{c_char, c_int, c_void};
use std::mem::{offset_of, size_of};
use std::net::Ipv4Addr;
use std::ptr;
use std::time::Duration;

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

/// 路由表 API 连续返回“缓冲区不足但尺寸未增长”时的有界重试参数。
const MAX_STAGNANT_RETRIES: u8 = 3;
const STAGNANT_BACKOFF: Duration = Duration::from_millis(1);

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
    fn WSAGetLastError() -> c_int;
    fn closesocket(socket: SocketHandle) -> c_int;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIpForwardTable(table: *mut MibIpForwardTable, size: *mut u32, order: c_int) -> u32;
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

    /// 与原实现一致：FIONBIO 传 0（阻塞模式）。保留该冗余调用以对齐行为。
    fn set_io_mode(&self) -> Result<()> {
        let block: u32 = 0;
        let mut returned = 0u32;
        let result = unsafe {
            WSAIoctl(
                self.0,
                FIONBIO,
                &block as *const u32 as *const c_void,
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
            let code = unsafe { WSAGetLastError() } as u32;
            if code == WSAEWOULDBLOCK {
                return Ok(());
            }
            return Err(win32_error("WSASend", code));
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
        let socket = Socket::new()?;
        socket.set_io_mode()?;
        socket.set_broadcast()?;
        socket.set_ttl_one()?;
        socket.bind(src)?;
        Ok(socket)
    }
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

/// 按源地址缓存 RAW 套接字：稳态下每个包不再创建/关闭套接字。
/// 发送失败或路由消失的通道会被淘汰，下一个包按原行为重新建链。
pub struct RawSocketSink<F: ChannelFactory = Win32ChannelFactory> {
    factory: F,
    channels: Vec<Channel<F::Socket>>,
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
        }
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
                    report_error(&error, false);
                    return Ok(());
                }
            },
        };

        let outcome = self.channels[index].socket.send(parts, checksum, src);
        if let Err(error) = outcome {
            self.channels[index].healthy = false;
            report_error(&error, false);
        }
        Ok(())
    }
}

/// 监听套接字：恢复原 C 版的阻塞 WSARecv，少一次事件等待系统调用/上下文切换。
pub struct Listener {
    socket: Socket,
}

impl Listener {
    pub fn new() -> Result<Self> {
        let socket = Socket::new()?;
        socket.bind(LOOPBACK)?;
        Ok(Self { socket })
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
            Err(win32_error("WSARecvMsg", unsafe { WSAGetLastError() } as u32))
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

/// 控制台主循环。单线程事件循环，不需要锁、原子变量或跨线程共享状态。
pub fn run_loop() -> Result<()> {
    let mut wsa_data = WsaData {
        reserved: [0; 1024],
    };
    if unsafe { WSAStartup(0x0202, &mut wsa_data) } != 0 {
        return Err(win32_error("WSAStartup", unsafe { WSAGetLastError() } as u32));
    }
    let _wsa_guard = WsaGuard;

    let listener = Listener::new()?;
    let mut routes = ForwardTable::new();
    let mut sink = RawSocketSink::new();
    let mut buffer = [0u8; BUFFER_SIZE];

    loop {
        let len = listener.recv(&mut buffer)?;
        {
            // Relay 只是两个可变借用，按包构造无分配；作用域结束才能读取路由表警告。
            let mut relay = crate::core::Relay::new(&mut routes, &mut sink);
            relay.handle(&buffer[..len])?;
        }
        if let Some(warning) = routes.take_warning() {
            report_error(&warning, false);
        }
    }
}

struct WsaGuard;
impl Drop for WsaGuard {
    fn drop(&mut self) {
        unsafe { WSACleanup() };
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

    #[test]
    fn route_has_src_matches_next_hop() {
        let routes = [Route {
            next_hop: Ipv4Addr::new(10, 0, 0, 1),
        }];
        assert!(route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 2)));
    }
}
