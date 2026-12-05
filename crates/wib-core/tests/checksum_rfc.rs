//! RFC 1071 校验和验证。
//!
//! 参照基准：独立的 Python 标准实现（struct.pack 网络序 + 16 位反码和），
//! 交叉验算后把结果固化为向量，不引用任何 C 源码。
//!
//! 字节序约定：`compute_udp_checksum` 返回**主机值**，
//! 其 `to_le_bytes()` 即线上网络序字节（网络序字按 little-endian 读入求和、
//! 再按 little-endian 写回，两者相互抵消）。

use std::net::Ipv4Addr;
use wib_core::core::{UDP_CHECKSUM_POS, compute_udp_checksum};

fn fill(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((s >> 33) as u8);
    }
    out
}

fn seeded_segment(n: usize) -> Vec<u8> {
    let mut seg = fill(n, n as u64 * 13 + 5);
    seg[UDP_CHECKSUM_POS] = 0;
    seg[UDP_CHECKSUM_POS + 1] = 0;
    seg
}

#[test]
fn matches_python_reference_vectors() {
    // 由独立 Python 标准实现算出的网络序值，再映射为本实现的主机返回值。
    let src = Ipv4Addr::new(172, 16, 0, 9);
    let dst = Ipv4Addr::new(255, 255, 255, 255);
    let cases: [(usize, u16); 9] = [
        (8, 18339),
        (9, 60053),
        (10, 29491),
        (11, 31755),
        (12, 34283),
        (100, 19408),
        (101, 37567),
        (102, 4031),
        (103, 29052),
    ];
    for (n, expected) in cases {
        assert_eq!(
            compute_udp_checksum(&seeded_segment(n), src, dst),
            expected,
            "长度 {n} 与 Python 参照实现不一致"
        );
    }
}

#[test]
fn known_literal_vector() {
    // 手工可验证的定值：UDP 头 + 4 字节载荷，全部为 0 以外的确定值。
    let src = Ipv4Addr::new(192, 168, 1, 5);
    let dst = Ipv4Addr::new(255, 255, 255, 255);
    let mut seg = vec![
        0x00, 0x01, 0x00, 0x02, 0x00, 0x0C, 0x00, 0x00, // src port, dst port, len, cksum
        0xDE, 0xAD, 0xBE, 0xEF, // payload
    ];
    let cksum = compute_udp_checksum(&seg, src, dst);
    seg[UDP_CHECKSUM_POS..UDP_CHECKSUM_POS + 2].copy_from_slice(&cksum.to_le_bytes());
    // 接收方重新计算（把校验和字段按 0 处理）应得到 0xFFFF 的补码 0 含义：
    // 本实现始终把该字段视为 0，所以重算会得到同一个 cksum 值。
    assert_eq!(compute_udp_checksum(&seg, src, dst), cksum);
}

#[test]
fn single_bit_flip_changes_checksum() {
    let src = Ipv4Addr::new(172, 16, 0, 9);
    let dst = Ipv4Addr::new(255, 255, 255, 255);
    let base = seeded_segment(128);
    let original = compute_udp_checksum(&base, src, dst);

    for pos in 0..base.len() {
        if pos == UDP_CHECKSUM_POS || pos == UDP_CHECKSUM_POS + 1 {
            continue;
        }
        for bit in 0..8 {
            let mut flipped = base.clone();
            flipped[pos] ^= 1 << bit;
            assert_ne!(
                compute_udp_checksum(&flipped, src, dst),
                original,
                "pos={pos} bit={bit} 单比特翻转未改变校验和"
            );
        }
    }
}

#[test]
fn length_sweep_is_stable_and_distinct() {
    // 覆盖 4 字节批量累加的所有余数分支（len % 4 == 0/1/2/3）。
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(255, 255, 255, 255);
    let mut seen = std::collections::HashSet::new();
    for len in 8..=300usize {
        let seg = seeded_segment(len);
        let v = compute_udp_checksum(&seg, src, dst);
        // 同一输入必须稳定复现
        assert_eq!(
            v,
            compute_udp_checksum(&seg, src, dst),
            "len={len} 结果不可复现"
        );
        seen.insert(v);
    }
    // 大量不同长度不应坍缩到极少数值
    assert!(seen.len() > 200, "结果过于集中，疑似实现退化");
}
