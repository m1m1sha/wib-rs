//! 本后端使用的 Winsock、IP Helper 和 Kernel32 原生 ABI。
use std::ffi::{c_char, c_int, c_void};

pub(super) type SocketHandle = usize;

pub(super) const INVALID_SOCKET: SocketHandle = usize::MAX;
pub(super) const SOCKET_ERROR: c_int = -1;

pub(super) const AF_INET: c_int = 2;
pub(super) const SOCK_RAW: c_int = 3;
pub(super) const IPPROTO_UDP: c_int = 17;
pub(super) const IPPROTO_IP: c_int = 0;
pub(super) const SOL_SOCKET: c_int = 0xffff;
// Windows 值（非 Linux）：SO_BROADCAST=0x20（Linux 为 6）；IP_TTL=4（Linux 为 2，Windows 的 2 是 IP_HDRINCL）。
pub(super) const SO_BROADCAST: c_int = 0x20;
pub(super) const IP_TTL: c_int = 4;
pub(super) const FIONBIO: u32 = 0x8004_667e;
pub(super) const WSAEWOULDBLOCK: u32 = 10035;
pub(super) const WSAEMSGSIZE: u32 = 10040;
pub(super) const ERROR_ALREADY_EXISTS: i32 = 183;

pub(super) const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x0000_1000;
pub(super) const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0000_0200;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Wsabuf {
    pub(super) len: u32,
    pub(super) buf: *mut c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct InAddr {
    pub(super) s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SockAddrIn {
    pub(super) sin_family: u16,
    pub(super) sin_port: u16,
    pub(super) sin_addr: InAddr,
    pub(super) sin_zero: [c_char; 8],
}

#[repr(C, align(8))]
pub(super) struct WsaData {
    pub(super) reserved: [u8; 1024],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct MibIpForwardRow {
    pub(super) dest: u32,
    pub(super) mask: u32,
    pub(super) policy: u32,
    pub(super) next_hop: u32,
    pub(super) if_index: u32,
    pub(super) route_type: u32,
    pub(super) proto: u32,
    pub(super) age: u32,
    pub(super) next_hop_as: u32,
    pub(super) metric1: u32,
    pub(super) metric2: u32,
    pub(super) metric3: u32,
    pub(super) metric4: u32,
    pub(super) metric5: u32,
}

#[repr(C)]
pub(super) struct MibIpForwardTable {
    pub(super) num_entries: u32,
    pub(super) table: [MibIpForwardRow; 1],
}

// Winsock 的 fd_set 是 SOCKET 数组而非位图，TIMEVAL 的 long 在 32/64 位 Windows 上均为 32 位。
#[repr(C)]
pub(super) struct FdSet {
    pub(super) count: u32,
    pub(super) sockets: [SocketHandle; 64],
}

#[repr(C)]
pub(super) struct TimeVal {
    pub(super) seconds: i32,
    pub(super) microseconds: i32,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    pub(super) fn WSAStartup(version: u16, data: *mut WsaData) -> c_int;
    pub(super) fn WSACleanup() -> c_int;
    pub(super) fn WSASocketW(
        af: c_int,
        socket_type: c_int,
        protocol: c_int,
        protocol_info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> SocketHandle;
    pub(super) fn bind(socket: SocketHandle, addr: *const SockAddrIn, addr_len: c_int) -> c_int;
    pub(super) fn setsockopt(
        socket: SocketHandle,
        level: c_int,
        opt_name: c_int,
        opt_value: *const c_char,
        opt_len: c_int,
    ) -> c_int;
    pub(super) fn WSAIoctl(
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
    pub(super) fn WSARecv(
        socket: SocketHandle,
        buffers: *mut Wsabuf,
        count: u32,
        received: *mut u32,
        flags: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> c_int;
    pub(super) fn WSASendTo(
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
    pub(super) fn select(
        ignored: c_int,
        read: *mut FdSet,
        write: *mut FdSet,
        except: *mut FdSet,
        timeout: *const TimeVal,
    ) -> c_int;
    pub(super) fn WSAGetLastError() -> c_int;
    pub(super) fn closesocket(socket: SocketHandle) -> c_int;
}

/// `IPFORWARD_CHANGE_CALLBACK`：系统线程回调，只置脏标记。
pub(super) type IpForwardChangeCallback =
    unsafe extern "system" fn(*const c_void, *const c_void, i32);

#[link(name = "iphlpapi")]
unsafe extern "system" {
    pub(super) fn GetIpForwardTable(
        table: *mut MibIpForwardTable,
        size: *mut u32,
        order: c_int,
    ) -> u32;
    /// Vista+：注册 IPv4 路由变更通知。返回 0 表示成功。
    pub(super) fn NotifyRouteChange2(
        family: u16,
        callback: IpForwardChangeCallback,
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut *mut c_void,
    ) -> u32;
    /// Vista+：注销变更通知，必须在回调仍可能触发时调用以避免悬垂。
    pub(super) fn CancelMibChangeNotify2(notification_handle: *mut c_void) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(super) fn FormatMessageW(
        flags: u32,
        source: *const c_void,
        message_id: u32,
        language_id: u32,
        buffer: *mut u16,
        size: u32,
        arguments: *const c_void,
    ) -> u32;
}

pub(super) const IP_UNICAST_IF: c_int = 31;
pub(super) const IF_OPER_STATUS_UP: u32 = 1;
pub(super) const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
pub(super) const ERROR_BUFFER_OVERFLOW: u32 = 111;
pub(super) const GAA_SKIP_UNUSED: u32 = 0x02 | 0x04 | 0x08; // anycast, multicast, DNS servers

// iptypes.h: 仅声明 IP_ADAPTER_ADDRESSES_LH / UNICAST_ADDRESS_LH 所需的稳定前缀。
#[repr(C, align(8))]
pub(super) struct Adapter {
    pub(super) length: u32,
    pub(super) index: u32,
    pub(super) next: *const Adapter,
    pub(super) name: *const c_char,
    pub(super) unicast: *const Unicast,
    pub(super) anycast: *const c_void,
    pub(super) multicast: *const c_void,
    pub(super) dns: *const c_void,
    pub(super) suffix: *const u16,
    pub(super) description: *const u16,
    pub(super) friendly: *const u16,
    pub(super) physical: [u8; 8],
    pub(super) physical_len: u32,
    pub(super) flags: u32,
    pub(super) mtu: u32,
    pub(super) kind: u32,
    pub(super) status: u32,
}

#[repr(C)]
pub(super) struct SocketAddress {
    pub(super) addr: *const SockAddrIn,
    pub(super) len: c_int,
}

#[repr(C, align(8))]
pub(super) struct Unicast {
    pub(super) length: u32,
    pub(super) flags: u32,
    pub(super) next: *const Unicast,
    pub(super) address: SocketAddress,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    pub(super) fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapters: *mut Adapter,
        bytes: *mut u32,
    ) -> u32;
}

#[repr(C)]
pub(super) struct Guid(
    pub(super) u32,
    pub(super) u16,
    pub(super) u16,
    pub(super) [u8; 8],
);

// netioapi.h: MIB_IF_ROW2。保持完整行宽以遍历系统分配的变长表。
#[repr(C)]
pub(super) struct IfRow {
    pub(super) luid: u64,
    pub(super) index: u32,
    pub(super) guid: Guid,
    pub(super) alias: [u16; 257],
    pub(super) description: [u16; 257],
    pub(super) physical_len: u32,
    pub(super) physical: [u8; 32],
    pub(super) permanent: [u8; 32],
    pub(super) mtu: u32,
    pub(super) kind: u32,
    pub(super) tunnel: u32,
    pub(super) media: u32,
    pub(super) physical_medium: u32,
    pub(super) access: u32,
    pub(super) direction: u32,
    pub(super) flags: u8,
    pub(super) oper_status: u32,
    pub(super) admin_status: u32,
    pub(super) media_state: u32,
    pub(super) network_guid: Guid,
    pub(super) connection_type: u32,
    pub(super) speeds_and_counters: [u64; 20],
}

#[repr(C)]
pub(super) struct IfTable {
    pub(super) count: u32,
    pub(super) rows: [IfRow; 0],
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    pub(super) fn GetIfTable2(table: *mut *mut IfTable) -> u32;
    pub(super) fn FreeMibTable(table: *mut c_void);
}
