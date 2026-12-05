//! 热路径分配断言：稳态转发 10000 个包不允许发生任何堆分配。

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use wib_core::core::{
    BROADCAST, IP_HEADER_SIZE, PROTO_UDP, PacketParts, PacketSink, Relay, Result, Route,
    RouteSource, UDP_CHECKSUM_POS,
};

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct Routes(Vec<Route>);

impl RouteSource for Routes {
    fn refresh(&mut self) -> Result<()> {
        Ok(())
    }

    fn routes(&self) -> &[Route] {
        &self.0
    }
}

struct Sink {
    sent: Vec<(Ipv4Addr, u16)>,
}

impl PacketSink for Sink {
    fn send(&mut self, src: Ipv4Addr, _parts: PacketParts<'_>, checksum: u16) -> Result<()> {
        self.sent.push((src, checksum));
        Ok(())
    }
}

#[test]
fn steady_state_relay_performs_zero_heap_allocations() {
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let target = Ipv4Addr::new(10, 0, 0, 1);
    let mut udp = vec![0u8; 96];
    let udp_len = u16::try_from(udp.len()).unwrap();
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[UDP_CHECKSUM_POS] = 0xAA;
    udp[UDP_CHECKSUM_POS + 1] = 0xBB;

    let mut raw = vec![0u8; IP_HEADER_SIZE + udp.len()];
    raw[0] = 0x45;
    let total_len = u16::try_from(raw.len()).unwrap();
    raw[2..4].copy_from_slice(&total_len.to_be_bytes());
    raw[8] = 64;
    raw[9] = PROTO_UDP;
    raw[12..16].copy_from_slice(&src.octets());
    raw[16..20].copy_from_slice(&BROADCAST.octets());
    raw[IP_HEADER_SIZE..].copy_from_slice(&udp);

    let mut routes = Routes(vec![Route { next_hop: src }, Route { next_hop: target }]);
    let mut sink = Sink {
        sent: Vec::with_capacity(10_000),
    };

    // 预热：确保所有内部 Vec 已完成扩容。
    Relay::new(&mut routes, &mut sink).handle(&raw).unwrap();
    sink.sent.clear();

    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..10_000 {
        Relay::new(&mut routes, &mut sink).handle(&raw).unwrap();
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);

    assert_eq!(sink.sent.len(), 10_000);
    assert_eq!(after - before, 0, "热路径不应发生堆分配");
}
