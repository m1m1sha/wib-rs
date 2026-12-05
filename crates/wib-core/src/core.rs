//! 平台无关的低分配转发核心。
//!
//! 行为基准：`WinIPBroadcast.c` v1.6；过滤条件、路由选择、TTL 防环与 UDP 校验和字节完全一致。
//! 热路径目标：每包零堆分配、零 UDP 段拷贝、路由表只扫描一次、校验和只扫描载荷一次。

use std::ffi::OsStr;
use std::fmt;
use std::net::Ipv4Addr;

/// IPv4 固定首部长度（与原实现一致，不解析 IP options）。
pub const IP_HEADER_SIZE: usize = 20;
pub const UDP_HEADER_SIZE: usize = 8;
pub const UDP_CHECKSUM_POS: usize = 6;
pub const BUFFER_SIZE: usize = 4096;
pub const INITIAL_FORWARD_TABLE_SIZE: usize = 4096;
pub const MIB_IPROUTE_TYPE_DIRECT: u32 = 3;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

pub const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
pub const BROADCAST: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);
pub const PROTO_UDP: u8 = 17;

const IP_SRCADDR_POS: usize = 12;
const IP_DSTADDR_POS: usize = 16;
const IP_TTL_POS: usize = 8;
const IP_PROTOCOL_POS: usize = 9;
const IP_TOTAL_LENGTH_POS: usize = 2;
const IP_FRAGMENT_POS: usize = 6;
const IP_MORE_FRAGMENTS: u16 = 0x2000;
const IP_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;
const UDP_LENGTH_POS: usize = 4;

#[derive(Debug)]
pub enum Error {
    /// Win32/Winsock 调用失败；`func` 与原 C 版打印的函数名一致。
    Win32 { func: &'static str, code: u32 },
    /// Winsock 报告的发送字节数与完整 UDP 数据报不符。
    IncompleteSend { expected: usize, sent: u32 },
    /// 路由表声明的条目数超过缓冲区容量，拒绝越界读取。
    ForwardTableOverflow { entries: usize, capacity: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Win32 { func, code } => write!(f, "{} failed with error code {}", func, code),
            Error::IncompleteSend { expected, sent } => {
                write!(f, "WSASend sent {sent} bytes; expected {expected}")
            }
            Error::ForwardTableOverflow { entries, capacity } => write!(
                f,
                "GetIpForwardTable returned {} entries but buffer holds {}",
                entries, capacity
            ),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn win32_error(func: &'static str, code: u32) -> Error {
    Error::Win32 { func, code }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub next_hop: Ipv4Addr,
}

/// 路由源：刷新时复用内部存储，只通过借用切片暴露结果，避免每包分配 `Vec`。
pub trait RouteSource {
    fn refresh(&mut self) -> Result<()>;
    /// 只含“全局广播直连路由”：目的/掩码为 255.255.255.255，类型为 DIRECT。
    fn routes(&self) -> &[Route];
}

/// UDP 段被拆成校验和字段两侧的借用切片，发包端用分散/聚集 I/O 直接发送，无需拼接副本。
#[derive(Clone, Copy, Debug)]
pub struct PacketParts<'a> {
    pub head: &'a [u8],
    pub tail: &'a [u8],
}

impl<'a> PacketParts<'a> {
    pub fn len(self) -> usize {
        self.head.len() + 2 + self.tail.len()
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// 发包端抽象。`prepare` 每包至多调用一次，用于淘汰失效套接字等预处理。
pub trait PacketSink {
    fn prepare(&mut self, _routes: &[Route]) {}

    /// `checksum` 为已算好的小端序主机数值，写入线上时由实现调用 `to_le_bytes()`。
    fn send(&mut self, src: Ipv4Addr, parts: PacketParts<'_>, checksum: u16) -> Result<()>;
}

/// 从接收缓冲区借用出的包视图，不复制任何数据。
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub ttl: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub udp: &'a [u8],
}

impl<'a> Packet<'a> {
    /// 只接受完整的 IPv4 UDP 全局广播报文；拒绝 IP 选项、分片及长度不符的报文。
    pub fn parse(buffer: &'a [u8]) -> Result<Option<Self>> {
        if buffer.len() < IP_HEADER_SIZE + UDP_HEADER_SIZE {
            return Ok(None);
        }
        // 高 4 位为 IPv4 版本 4，低 4 位为固定首部长度 5（无选项）。
        if buffer[0] != 0x45 || buffer[IP_PROTOCOL_POS] != PROTO_UDP {
            return Ok(None);
        }
        let fragment = u16::from_be_bytes([buffer[IP_FRAGMENT_POS], buffer[IP_FRAGMENT_POS + 1]]);
        // MF 或非零分片偏移都表示分片；DF 不影响接受。
        if fragment & (IP_MORE_FRAGMENTS | IP_FRAGMENT_OFFSET_MASK) != 0 {
            return Ok(None);
        }
        let total_len =
            u16::from_be_bytes([buffer[IP_TOTAL_LENGTH_POS], buffer[IP_TOTAL_LENGTH_POS + 1]]);
        // 接收切片恰好对应一个 IP 报文，不接受截断或额外尾部字节。
        if usize::from(total_len) != buffer.len() {
            return Ok(None);
        }
        let udp = &buffer[IP_HEADER_SIZE..];
        let udp_len = u16::from_be_bytes([udp[UDP_LENGTH_POS], udp[UDP_LENGTH_POS + 1]]);
        if usize::from(udp_len) != udp.len() {
            return Ok(None);
        }
        let dst = Ipv4Addr::from([
            buffer[IP_DSTADDR_POS],
            buffer[IP_DSTADDR_POS + 1],
            buffer[IP_DSTADDR_POS + 2],
            buffer[IP_DSTADDR_POS + 3],
        ]);
        if dst != BROADCAST {
            return Ok(None);
        }
        let src = Ipv4Addr::from([
            buffer[IP_SRCADDR_POS],
            buffer[IP_SRCADDR_POS + 1],
            buffer[IP_SRCADDR_POS + 2],
            buffer[IP_SRCADDR_POS + 3],
        ]);
        Ok(Some(Self {
            ttl: buffer[IP_TTL_POS],
            src,
            dst,
            udp,
        }))
    }

    /// 切出校验和字段两侧；切点 6/8 均为偶数，保持 16 位字对齐。
    pub fn parts(&self) -> PacketParts<'a> {
        PacketParts {
            head: &self.udp[..UDP_CHECKSUM_POS],
            tail: &self.udp[UDP_CHECKSUM_POS + 2..],
        }
    }
}

/// Internet Checksum，按 RFC 1071 实现：16 位字的反码和（端回进位）。
///
/// 实现要点（依据 RFC 1071 第 2 节）：反码加法满足交换律与结合律，
/// 因此可先把连续字节按更宽的整型批量累加，最后统一折叠为 16 位反码和，
/// 结果与逐 16 位相加完全等价，但循环次数减少、端回进位次数大幅降低。
///
/// 字节序：网络序的 16 位字在此按 little-endian 读入主机序参与求和，
/// 最终写回时同样按 little-endian 输出，两者相互抵消，
/// 线上字节即标准 big-endian 校验和（见 RFC 1071 第 2 节关于字节序的说明）。
#[derive(Clone, Copy, Debug)]
struct Checksum(u32);

impl Checksum {
    fn new() -> Self {
        Self(0)
    }

    /// 把累加器折叠到 16 位：反复将高于 16 位的部分加回低 16 位。
    fn fold(&mut self) {
        self.0 = (self.0 & 0xffff) + (self.0 >> 16);
        self.0 = (self.0 & 0xffff) + (self.0 >> 16);
    }

    fn add_word(&mut self, word: u16) {
        self.0 += word as u32;
        if self.0 > 0xffff {
            self.fold();
        }
    }

    /// 批量累加任意字节串：先按 32 位并行求和，再处理 16 位与奇数字节尾部。
    fn add_bytes(&mut self, bytes: &[u8]) {
        let (quads, rest) = bytes.as_chunks::<4>();

        // 32 位批量读取，但仍按两个 16 位字分别累加：
        // RFC 1071 定义的是 16 位字的和，直接把 4 字节合并成 u32 会改变
        // 进位传播方式，得到错误结果。这里一次读 4 字节只为减少边界检查。
        // u64 累加器保证最大缓冲（4096 字节 = 1024 个 quad）下不会溢出。
        let mut wide: u64 = 0;
        for [b0, b1, b2, b3] in quads {
            wide += u16::from_le_bytes([*b0, *b1]) as u64;
            wide += u16::from_le_bytes([*b2, *b3]) as u64;
        }
        if wide != 0 {
            self.0 += (wide & 0xffff) as u32;
            self.0 += ((wide >> 16) & 0xffff) as u32;
            self.0 += (wide >> 32) as u32;
            self.fold();
        }

        // 剩余 0~3 字节：先 16 位，再可能的单个奇数字节。
        let (pairs, tail) = rest.as_chunks::<2>();
        for [low, high] in pairs {
            self.0 += u16::from_le_bytes([*low, *high]) as u32;
        }
        if let [odd] = tail {
            self.0 += *odd as u32;
        }
    }

    fn add_pseudo_header(&mut self, src: Ipv4Addr, dst: Ipv4Addr, udp_len: u16) {
        let s = src.octets();
        let d = dst.octets();
        self.add_word(u16::from_le_bytes([s[0], s[1]]));
        self.add_word(u16::from_le_bytes([s[2], s[3]]));
        self.add_word(u16::from_le_bytes([d[0], d[1]]));
        self.add_word(u16::from_le_bytes([d[2], d[3]]));
        self.add_word((PROTO_UDP as u16).swap_bytes());
        self.add_word(udp_len.swap_bytes());
    }

    fn finish(mut self) -> u16 {
        self.fold();
        !(self.0 as u16)
    }
}

/// 校验和基值：校验和字段按 0 参与求和；同一包向 N 张网卡转发时只扫一次载荷。
#[derive(Clone, Copy, Debug)]
pub struct ChecksumBase {
    sum: u32,
    udp_len: u16,
}

impl ChecksumBase {
    pub fn of_parts(parts: PacketParts<'_>) -> Self {
        debug_assert_eq!(parts.head.len(), UDP_CHECKSUM_POS);
        debug_assert!(parts.len() <= u16::MAX as usize);
        let mut sum = Checksum::new();
        sum.add_bytes(parts.head);
        sum.add_word(0);
        sum.add_bytes(parts.tail);
        Self {
            sum: sum.0,
            udp_len: parts.len() as u16,
        }
    }

    pub fn finish_with(&self, src: Ipv4Addr, dst: Ipv4Addr) -> u16 {
        let mut sum = Checksum(self.sum);
        sum.add_pseudo_header(src, dst, self.udp_len);
        sum.finish()
    }
}

/// 直接计算完整 UDP 校验和；不分配，供外部与测试使用。
pub fn compute_udp_checksum(segment: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> u16 {
    assert!(segment.len() >= UDP_HEADER_SIZE);
    let parts = PacketParts {
        head: &segment[..UDP_CHECKSUM_POS],
        tail: &segment[UDP_CHECKSUM_POS + 2..],
    };
    ChecksumBase::of_parts(parts).finish_with(src, dst)
}

/// 泛型转发器：路由源与发包器在编译期单态化，无虚调用、无锁、无原子操作。
pub struct Relay<'a, R: RouteSource + ?Sized, S: PacketSink + ?Sized> {
    routes: &'a mut R,
    sink: &'a mut S,
}

impl<'a, R: RouteSource + ?Sized, S: PacketSink + ?Sized> Relay<'a, R, S> {
    pub fn new(routes: &'a mut R, sink: &'a mut S) -> Self {
        Self { routes, sink }
    }

    /// 处理一个原始包：过滤 -> 刷新路由 -> 防环 -> 逐网卡发送。
    pub fn handle(&mut self, buffer: &[u8]) -> Result<()> {
        let Some(packet) = Packet::parse(buffer)? else {
            return Ok(());
        };
        debug_assert_eq!(packet.dst, BROADCAST);

        self.routes.refresh()?;
        let routes = self.routes.routes();

        // 与原 C 版保持一致：此处**不做**源地址过滤。
        // 原实现只在逐网卡发送时跳过 loopback 与源地址本身，
        // 若在此额外要求"源地址必须是某条路由的下一跳"，会错误丢弃合法广播包
        // （实测：从 vEthernet 发出的全局广播，回环到 127.0.0.1 时源地址会被
        //  改写为首选路由的网关地址，该地址并不出现在广播路由的下一跳中）。
        //
        // TTL <= 1 是原实现的防环机制。
        if packet.ttl <= 1 {
            return Ok(());
        }

        self.sink.prepare(routes);
        let parts = packet.parts();
        let base = ChecksumBase::of_parts(parts);

        for route in routes
            .iter()
            .filter(|route| route.next_hop != LOOPBACK && route.next_hop != packet.src)
        {
            let checksum = base.finish_with(route.next_hop, BROADCAST);
            self.sink.send(route.next_hop, parts, checksum)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Run,
}

/// 仅识别 ASCII 大小写且只检查第一个参数；不再接受 install/remove。
pub fn parse_command(arg: &str) -> Option<Command> {
    parse_command_bytes(arg.as_bytes())
}

/// 不经过 `to_string_lossy` 分配，直接检查 `OsStr` 的编码字节。
pub fn parse_command_os(arg: &OsStr) -> Option<Command> {
    parse_command_bytes(arg.as_encoded_bytes())
}

fn parse_command_bytes(bytes: &[u8]) -> Option<Command> {
    if bytes.eq_ignore_ascii_case(b"run") {
        Some(Command::Run)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRoutes {
        routes: Vec<Route>,
        refresh_calls: usize,
        fail: bool,
    }

    impl MockRoutes {
        fn new(routes: Vec<Route>) -> Self {
            Self {
                routes,
                refresh_calls: 0,
                fail: false,
            }
        }
    }

    impl RouteSource for MockRoutes {
        fn refresh(&mut self) -> Result<()> {
            self.refresh_calls += 1;
            if self.fail {
                Err(win32_error("GetIpForwardTable", 5))
            } else {
                Ok(())
            }
        }

        fn routes(&self) -> &[Route] {
            &self.routes
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        sends: Vec<(Ipv4Addr, Vec<u8>)>,
        prepare_calls: usize,
        last_route_count: usize,
        fail: bool,
    }

    impl PacketSink for RecordingSink {
        fn prepare(&mut self, routes: &[Route]) {
            self.prepare_calls += 1;
            self.last_route_count = routes.len();
        }

        fn send(&mut self, src: Ipv4Addr, parts: PacketParts<'_>, checksum: u16) -> Result<()> {
            if self.fail {
                return Err(win32_error("WSASend", 10054));
            }
            let mut segment = Vec::with_capacity(parts.len());
            segment.extend_from_slice(parts.head);
            segment.extend_from_slice(&checksum.to_le_bytes());
            segment.extend_from_slice(parts.tail);
            self.sends.push((src, segment));
            Ok(())
        }
    }

    fn make_packet(src: Ipv4Addr, ttl: u8, udp: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; IP_HEADER_SIZE];
        packet[0] = 0x45;
        let total_len = u16::try_from(IP_HEADER_SIZE + udp.len()).unwrap();
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[IP_TTL_POS] = ttl;
        packet[9] = PROTO_UDP;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&BROADCAST.octets());
        packet.extend_from_slice(udp);
        let udp_len = u16::try_from(udp.len()).unwrap();
        packet[IP_HEADER_SIZE + 4..IP_HEADER_SIZE + 6].copy_from_slice(&udp_len.to_be_bytes());
        packet
    }

    fn pseudo_random_udp(len: usize, seed: &mut u32) -> Vec<u8> {
        let mut udp = Vec::with_capacity(len);
        for _ in 0..len {
            *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            udp.push((*seed >> 24) as u8);
        }
        udp
    }

    /// RFC 1071 参照实现：独立于生产代码的朴素写法，仅用于等价性交叉验证。
    ///
    /// 结构上与生产实现刻意不同：使用 `chunks` 迭代器逐 16 位字累加到 u64，
    /// 循环内不做端回进位，末尾一次性折叠。生产实现则按 4 字节批量读取。
    /// 两者若结果一致，说明批量优化未改变 RFC 语义。
    fn rfc1071_reference(segment: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> u16 {
        let mut sum: u64 = 0;

        // 伪首部：源地址 2 字 + 目的地址 2 字 + 协议号 + UDP 长度
        let s = src.octets();
        let d = dst.octets();
        for word in [
            u16::from_le_bytes([s[0], s[1]]),
            u16::from_le_bytes([s[2], s[3]]),
            u16::from_le_bytes([d[0], d[1]]),
            u16::from_le_bytes([d[2], d[3]]),
            (PROTO_UDP as u16).swap_bytes(),
            (segment.len() as u16).swap_bytes(),
        ] {
            sum += word as u64;
        }

        // 数据段：校验和字段按 0 参与求和
        for (index, chunk) in segment.chunks(2).enumerate() {
            if index * 2 == UDP_CHECKSUM_POS {
                continue;
            }
            let low = chunk[0] as u64;
            let high = chunk.get(1).copied().unwrap_or(0) as u64;
            sum += low | (high << 8);
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn parse_filters_short_and_non_broadcast() {
        assert!(Packet::parse(&[0u8; 27]).unwrap().is_none());
        let mut packet = make_packet(Ipv4Addr::new(192, 168, 1, 5), 64, &[0u8; 8]);
        packet[16] = 10;
        assert!(Packet::parse(&packet).unwrap().is_none());
        let packet = make_packet(Ipv4Addr::new(192, 168, 1, 5), 64, &[0u8; 8]);
        let parsed = Packet::parse(&packet).unwrap().unwrap();
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.src, Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(parsed.dst, BROADCAST);
        assert_eq!(parsed.udp, &[0, 0, 0, 0, 0, 8, 0, 0]);
    }

    #[test]
    fn packet_parts_are_borrowed_and_reconstruct_exactly() {
        let mut seed = 7;
        for len in [8usize, 9, 20, 21, 4096 - IP_HEADER_SIZE] {
            let udp = pseudo_random_udp(len, &mut seed);
            let packet = make_packet(Ipv4Addr::new(192, 168, 1, 5), 64, &udp);
            let parsed = Packet::parse(&packet).unwrap().unwrap();
            let parts = parsed.parts();
            let base = packet.as_ptr() as usize;
            assert!(parts.head.as_ptr() as usize >= base);
            assert!((parts.tail.as_ptr() as usize) <= base + packet.len());
            assert_eq!(parts.len(), len);

            let mut rebuilt = Vec::with_capacity(len);
            rebuilt.extend_from_slice(parts.head);
            rebuilt.extend_from_slice(&[0xAB, 0xCD]);
            rebuilt.extend_from_slice(parts.tail);
            rebuilt[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2].fill(0);
            let mut expected = packet[IP_HEADER_SIZE..].to_vec();
            expected[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2].fill(0);
            assert_eq!(rebuilt, expected, "len={}", len);
        }
    }

    #[test]
    fn checksum_matches_original_for_even_and_odd_lengths() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let mut seed = 0x1234_5678;
        for len in [8usize, 9, 20, 21, 128, 129, 1024, 1025, 4076] {
            let udp = pseudo_random_udp(len, &mut seed);
            let expected = rfc1071_reference(&udp, src, BROADCAST);
            assert_eq!(
                compute_udp_checksum(&udp, src, BROADCAST),
                expected,
                "len={}",
                len
            );

            let parts = PacketParts {
                head: &udp[..UDP_CHECKSUM_POS],
                tail: &udp[UDP_CHECKSUM_POS + 2..],
            };
            assert_eq!(
                ChecksumBase::of_parts(parts).finish_with(src, BROADCAST),
                expected
            );
        }
    }

    #[test]
    fn relay_filters_routes_and_keeps_order() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);
        let mut udp = pseudo_random_udp(16, &mut 42);
        udp[UDP_CHECKSUM_POS] = 0xAB;
        udp[UDP_CHECKSUM_POS + 1] = 0xCD;
        let packet = make_packet(src, 64, &udp);
        let udp = &packet[IP_HEADER_SIZE..];
        let mut routes = MockRoutes::new(vec![
            Route { next_hop: src },
            Route { next_hop: LOOPBACK },
            Route { next_hop: r1 },
            Route { next_hop: r2 },
        ]);
        let mut sink = RecordingSink::default();
        Relay::new(&mut routes, &mut sink).handle(&packet).unwrap();

        assert_eq!(routes.refresh_calls, 1);
        assert_eq!(sink.prepare_calls, 1);
        assert_eq!(sink.last_route_count, 4);
        assert_eq!(sink.sends.len(), 2);
        assert_eq!(sink.sends[0].0, r1);
        assert_eq!(sink.sends[1].0, r2);
        for (next_hop, bytes) in &sink.sends {
            assert_eq!(
                rfc1071_reference(udp, *next_hop, BROADCAST).to_le_bytes(),
                bytes[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2]
            );
            assert_eq!(bytes.len(), udp.len());
            assert_eq!(&bytes[..UDP_CHECKSUM_POS], &udp[..UDP_CHECKSUM_POS]);
            assert_eq!(&bytes[UDP_CHECKSUM_POS + 2..], &udp[UDP_CHECKSUM_POS + 2..]);
        }
    }

    /// 与原 C 版语义一致：不按源地址过滤；仅丢弃 TTL<=1，
    /// 并在逐网卡发送时跳过 loopback 与源地址本身。
    #[test]
    fn relay_drops_only_low_ttl_and_skips_loopback_and_source() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let other = Ipv4Addr::new(10, 0, 0, 1);
        let mut routes = MockRoutes::new(vec![
            Route { next_hop: LOOPBACK },
            Route { next_hop: src },
            Route { next_hop: other },
        ]);
        let mut sink = RecordingSink::default();
        {
            let mut relay = Relay::new(&mut routes, &mut sink);
            // TTL 0 与 1 丢弃
            relay.handle(&make_packet(src, 0, &[0u8; 8])).unwrap();
            relay.handle(&make_packet(src, 1, &[0u8; 8])).unwrap();
        }
        assert!(sink.sends.is_empty(), "TTL<=1 应被丢弃");

        // 外部源地址的包**应当**被转发（C 版无源地址过滤）
        sink.sends.clear();
        Relay::new(&mut routes, &mut sink)
            .handle(&make_packet(Ipv4Addr::new(8, 8, 8, 8), 64, &[0u8; 8]))
            .unwrap();
        // loopback 被跳过；src 与 other 都会被发送
        // （只跳过"与当前包源地址相同"的下一跳，此处包源是 8.8.8.8）
        assert_eq!(
            sink.sends.len(),
            2,
            "外部源应转发到所有非 loopback 直连路由"
        );
        assert!(sink.sends.iter().all(|(nh, _)| *nh != LOOPBACK));

        // 包源为 src 时，src 自身那条路由被跳过，只剩 other
        sink.sends.clear();
        Relay::new(&mut routes, &mut sink)
            .handle(&make_packet(src, 64, &[0u8; 8]))
            .unwrap();
        assert_eq!(sink.sends.len(), 1);
        assert_eq!(sink.sends[0].0, Ipv4Addr::new(10, 0, 0, 1));

        let only_self = make_packet(src, 64, &[0u8; 8]);
        let mut self_routes =
            MockRoutes::new(vec![Route { next_hop: src }, Route { next_hop: LOOPBACK }]);
        let mut other_sink = RecordingSink::default();
        Relay::new(&mut self_routes, &mut other_sink)
            .handle(&only_self)
            .unwrap();
        assert!(other_sink.sends.is_empty());
    }

    #[test]
    fn ignored_packets_do_not_refresh_routes_or_touch_sink() {
        let mut routes = MockRoutes::new(vec![Route {
            next_hop: Ipv4Addr::new(10, 0, 0, 1),
        }]);
        let mut sink = RecordingSink::default();
        let mut relay = Relay::new(&mut routes, &mut sink);

        relay.handle(&[0u8; 27]).unwrap();
        let mut non_broadcast = make_packet(Ipv4Addr::new(192, 168, 1, 5), 64, &[0u8; 8]);
        non_broadcast[19] = 1;
        relay.handle(&non_broadcast).unwrap();

        assert_eq!(routes.refresh_calls, 0);
        assert_eq!(sink.prepare_calls, 0);
        assert!(sink.sends.is_empty());
    }

    #[test]
    fn relay_propagates_route_and_sink_errors() {
        let packet = make_packet(Ipv4Addr::new(192, 168, 1, 5), 64, &[0u8; 8]);
        let target = Ipv4Addr::new(10, 0, 0, 1);
        let source = Ipv4Addr::new(192, 168, 1, 5);
        let mut routes =
            MockRoutes::new(vec![Route { next_hop: source }, Route { next_hop: target }]);
        routes.fail = true;
        let mut sink = RecordingSink::default();
        let error = Relay::new(&mut routes, &mut sink)
            .handle(&packet)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Win32 {
                func: "GetIpForwardTable",
                code: 5
            }
        ));

        let mut routes =
            MockRoutes::new(vec![Route { next_hop: source }, Route { next_hop: target }]);
        let mut sink = RecordingSink {
            fail: true,
            ..Default::default()
        };
        let error = Relay::new(&mut routes, &mut sink)
            .handle(&packet)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Win32 {
                func: "WSASend",
                code: 10054
            }
        ));
    }

    #[test]
    fn command_parsing_accepts_only_run_case_insensitively() {
        assert_eq!(parse_command("RUN"), Some(Command::Run));
        assert_eq!(parse_command("run"), Some(Command::Run));
        assert_eq!(parse_command("install"), None);
        assert_eq!(parse_command("remove"), None);
        assert_eq!(parse_command(""), None);
        assert_eq!(parse_command_os(OsStr::new("RuN")), Some(Command::Run));
        assert_eq!(parse_command_os(OsStr::new("install")), None);
    }
}
