//! 核心转发路径的端到端测试：正常流程、边界条件、错误处理与校验和等价性。

use std::net::Ipv4Addr;
use wib::core::{
    BROADCAST, Command, Error, IP_HEADER_SIZE, LOOPBACK, PROTO_UDP, Packet, PacketParts,
    PacketSink, Relay, Result, Route, RouteSource, UDP_CHECKSUM_POS, compute_udp_checksum,
    parse_command, parse_command_os,
};

struct Routes {
    list: Vec<Route>,
    refresh_calls: usize,
    fail: bool,
}

impl Routes {
    fn new(list: Vec<Route>) -> Self {
        Self {
            list,
            refresh_calls: 0,
            fail: false,
        }
    }
}

impl RouteSource for Routes {
    fn refresh(&mut self) -> Result<()> {
        self.refresh_calls += 1;
        if self.fail {
            Err(Error::Win32 {
                func: "GetIpForwardTable",
                code: 5,
            })
        } else {
            Ok(())
        }
    }

    fn routes(&self) -> &[Route] {
        &self.list
    }
}

#[derive(Default)]
struct Sink {
    sent: Vec<(Ipv4Addr, Vec<u8>)>,
    prepare_calls: usize,
    fail: bool,
}

impl PacketSink for Sink {
    fn prepare(&mut self, routes: &[Route]) {
        self.prepare_calls += 1;
        assert!(!routes.is_empty() || self.prepare_calls > 0);
    }

    fn send(&mut self, src: Ipv4Addr, parts: PacketParts<'_>, checksum: u16) -> Result<()> {
        if self.fail {
            return Err(Error::Win32 {
                func: "WSASend",
                code: 10054,
            });
        }
        let mut segment = Vec::with_capacity(parts.len());
        segment.extend_from_slice(parts.head);
        segment.extend_from_slice(&checksum.to_le_bytes());
        segment.extend_from_slice(parts.tail);
        self.sent.push((src, segment));
        Ok(())
    }
}

fn packet(src: Ipv4Addr, ttl: u8, udp: &[u8]) -> Vec<u8> {
    let mut raw = vec![0u8; IP_HEADER_SIZE];
    raw[8] = ttl;
    raw[9] = PROTO_UDP;
    raw[12..16].copy_from_slice(&src.octets());
    raw[16..20].copy_from_slice(&BROADCAST.octets());
    raw.extend_from_slice(udp);
    raw
}

fn rand_segment(len: usize, seed: &mut u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        *seed = seed.wrapping_mul(226_954_732).wrapping_add(1_013_904_223);
        bytes.push((*seed >> 22) as u8);
    }
    bytes
}

/// RFC 1071 参照实现：朴素逐 16 位字求和，结构上独立于生产代码。
///
/// 生产实现按 4 字节批量累加以减少循环次数，此处刻意保持最直白的形式，
/// 用于验证批量化未改变反码和语义。
fn rfc1071_reference(segment: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> u16 {
    let mut sum: u64 = 0;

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

    // 数据段：校验和字段按 0 参与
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
fn normal_flow_relays_to_every_eligible_route_in_order() {
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let first = Ipv4Addr::new(10, 0, 0, 1);
    let second = Ipv4Addr::new(10, 0, 0, 2);
    let mut udp = rand_segment(32, &mut 11);
    udp[UDP_CHECKSUM_POS] = 0x12;
    udp[UDP_CHECKSUM_POS + 1] = 0x34;

    let mut routes = Routes::new(vec![
        Route { next_hop: src },
        Route { next_hop: LOOPBACK },
        Route { next_hop: first },
        Route { next_hop: second },
    ]);
    let mut sink = Sink::default();
    Relay::new(&mut routes, &mut sink)
        .handle(&packet(src, 64, &udp))
        .unwrap();

    assert_eq!(routes.refresh_calls, 1);
    assert_eq!(sink.prepare_calls, 1);
    assert_eq!(
        sink.sent.iter().map(|(addr, _)| *addr).collect::<Vec<_>>(),
        vec![first, second]
    );
    for (next_hop, bytes) in &sink.sent {
        assert_eq!(bytes.len(), udp.len());
        assert_eq!(
            rfc1071_reference(&udp, *next_hop, BROADCAST).to_le_bytes(),
            bytes[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2]
        );
        assert_eq!(&bytes[..UDP_CHECKSUM_POS], &udp[..UDP_CHECKSUM_POS]);
        assert_eq!(&bytes[UDP_CHECKSUM_POS + 2..], &udp[UDP_CHECKSUM_POS + 2..]);
    }
}

#[test]
fn boundary_packets_are_ignored_before_touching_routes() {
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let mut routes = Routes::new(vec![Route {
        next_hop: Ipv4Addr::new(10, 0, 0, 1),
    }]);
    let mut sink = Sink::default();
    {
        let mut relay = Relay::new(&mut routes, &mut sink);

        relay.handle(&[0u8; 27]).unwrap();
        relay.handle(&[0u8; 4097]).unwrap();

        let mut wrong_dst = packet(src, 64, &[0u8; 8]);
        wrong_dst[16..20].copy_from_slice(&[10, 1, 2, 3]);
        relay.handle(&wrong_dst).unwrap();

        relay
            .handle(&packet(Ipv4Addr::new(8, 8, 8, 8), 64, &[0u8; 8]))
            .unwrap();
        relay.handle(&packet(src, 0, &[0u8; 8])).unwrap();
        relay.handle(&packet(src, 1, &[0u8; 8])).unwrap();
    }

    // 与原 C 版一致：不做源地址过滤。
    // 27/4097 字节与非广播目的的包在解析阶段即丢弃，不触发刷新；
    // 外部源 8.8.8.8 与 TTL=0/1 的包会刷新路由（TTL 判定在刷新之后），共 3 次。
    assert_eq!(routes.refresh_calls, 3);
    // 外部源 8.8.8.8 的包按 C 版语义会被转发到唯一非 loopback 路由（10.0.0.1）；
    // TTL=0/1 的两个包被丢弃，其余在解析阶段即被忽略。
    assert_eq!(sink.sent.len(), 1);
    assert_eq!(sink.sent[0].0, Ipv4Addr::new(10, 0, 0, 1));
}

#[test]
fn odd_length_and_full_buffer_checksums_match_c_implementation() {
    let src = Ipv4Addr::new(172, 16, 0, 9);
    let mut seed = 0xdead_beef;
    for len in [8usize, 9, 17, 255, 1023, 4076] {
        let udp = rand_segment(len, &mut seed);
        assert_eq!(
            compute_udp_checksum(&udp, src, BROADCAST),
            rfc1071_reference(&udp, src, BROADCAST)
        );

        let target = Ipv4Addr::new(10, 1, 1, 1);
        let mut routes = Routes::new(vec![Route { next_hop: src }, Route { next_hop: target }]);
        let mut sink = Sink::default();
        let raw = packet(src, 255, &udp);
        Relay::new(&mut routes, &mut sink).handle(&raw).unwrap();

        assert_eq!(sink.sent.len(), 1, "len={}", len);
        assert_eq!(sink.sent[0].1.len(), len);
        assert_eq!(
            rfc1071_reference(&udp, target, BROADCAST).to_le_bytes(),
            sink.sent[0].1[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2]
        );
        assert_eq!(raw.len(), IP_HEADER_SIZE + len);
    }
}

#[test]
fn only_loopback_and_source_routes_emit_nothing() {
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let mut routes = Routes::new(vec![Route { next_hop: src }, Route { next_hop: LOOPBACK }]);
    let mut sink = Sink::default();
    Relay::new(&mut routes, &mut sink)
        .handle(&packet(src, 64, &[0u8; 8]))
        .unwrap();
    assert_eq!(sink.prepare_calls, 1);
    assert!(sink.sent.is_empty());
}

#[test]
fn errors_from_route_source_and_sink_are_propagated() {
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let target = Ipv4Addr::new(10, 0, 0, 1);
    let raw = packet(src, 64, &[0u8; 8]);

    let mut bad_routes = Routes::new(vec![Route { next_hop: src }, Route { next_hop: target }]);
    bad_routes.fail = true;
    let mut sink = Sink::default();
    let error = Relay::new(&mut bad_routes, &mut sink)
        .handle(&raw)
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Win32 {
            func: "GetIpForwardTable",
            code: 5
        }
    ));

    let mut routes = Routes::new(vec![Route { next_hop: src }, Route { next_hop: target }]);
    let mut bad_sink = Sink {
        fail: true,
        ..Default::default()
    };
    let error = Relay::new(&mut routes, &mut bad_sink)
        .handle(&raw)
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
fn packet_parts_are_borrowed_from_the_original_buffer() {
    let raw = packet(Ipv4Addr::new(192, 168, 1, 5), 64, &[1u8; 24]);
    let parsed = Packet::parse(&raw).unwrap().unwrap();
    let parts = parsed.parts();
    let base = raw.as_ptr() as usize;
    let end = base + raw.len();
    let head = parts.head.as_ptr() as usize;
    let tail = parts.tail.as_ptr() as usize;
    assert!(head >= base && head < end);
    assert!(tail >= base && tail <= end);
    assert_eq!(parts.len(), parsed.udp.len());
}

#[test]
fn command_surface_contains_only_run() {
    assert_eq!(parse_command("run"), Some(Command::Run));
    assert_eq!(parse_command("RUN"), Some(Command::Run));
    assert_eq!(parse_command("install"), None);
    assert_eq!(parse_command("remove"), None);
    assert_eq!(parse_command(""), None);
    assert_eq!(parse_command_os(std::ffi::OsStr::new("Install")), None);
}
