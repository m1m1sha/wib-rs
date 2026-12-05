//! 按配置名称定向处理 IPv4 UDP 全局广播；不保留数据包，不发现替代接口。
use crate::core::Packet;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Write};

pub struct Directed {
    // 原名用于发送，转义后的名字只用于日志。
    targets: Vec<(String, String)>,
    number: u64,
    line: String,
}

#[doc(hidden)]
pub fn json_name(name: &str) -> String {
    let mut out = String::from("\"");
    for c in name.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Directed {
    pub fn new(names: Vec<String>) -> Self {
        let mut seen = HashSet::new();
        let targets = names
            .into_iter()
            .filter(|s| seen.insert(s.clone()))
            .map(|s| {
                let quoted = json_name(&s);
                (s, quoted)
            })
            .collect();
        Self {
            targets,
            number: 0,
            line: String::new(),
        }
    }

    /// 每个合格包仅尝试每个指定接口一次，所有尝试结束后写一行 JSON。
    pub fn handle(
        &mut self,
        raw: &[u8],
        mut send: impl FnMut(&str, &Packet<'_>) -> bool,
        writer: &mut impl Write,
    ) -> io::Result<()> {
        let Some(packet) = Packet::parse(raw).map_err(io::Error::other)? else {
            return Ok(());
        };
        if packet.ttl <= 1 {
            return Ok(());
        }
        self.number += 1;
        let src_port = u16::from_be_bytes([packet.udp[0], packet.udp[1]]);
        let dst_port = u16::from_be_bytes([packet.udp[2], packet.udp[3]]);
        let line = &mut self.line;
        line.clear();
        write!(
            line,
            r#"{{"id":{},"type":"udp","from":"{}:{src_port}","to":"{}:{dst_port}","results":["#,
            self.number, packet.src, packet.dst
        )
        .unwrap();
        for (idx, (name, quoted)) in self.targets.iter().enumerate() {
            if idx != 0 {
                line.push(',');
            }
            let success = send(name, &packet);
            write!(line, "{{\"interface\":{quoted},\"success\":{success}}}").unwrap();
        }
        line.push_str("]}\n");
        writer.write_all(line.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw() -> [u8; 29] {
        let mut b = [0u8; 29];
        b[0] = 0x45;
        b[3] = 29;
        b[8] = 2;
        b[9] = 17;
        b[12..16].copy_from_slice(&[192, 0, 2, 1]);
        b[16..20].fill(255);
        b[20..24].copy_from_slice(&[0x12, 0x34, 0xab, 0xcd]);
        b[25] = 9;
        b
    }

    fn record(n: usize, results: &str) -> String {
        format!(
            "{{\"id\":{n},\"type\":\"udp\",\"from\":\"192.0.2.1:4660\",\"to\":\"255.255.255.255:43981\",\"results\":[{results}]}}\n"
        )
    }

    #[test]
    fn empty_list_logs_without_sending() {
        let mut log = Vec::new();
        Directed::new(vec![])
            .handle(&raw(), |_, _| panic!("unexpected interface"), &mut log)
            .unwrap();
        assert_eq!(log, record(1, "").as_bytes());
    }

    #[test]
    fn missing_failed_and_working_names_are_exact_and_ordered() {
        let mut d = Directed::new(
            ["Missing", "eth", "ETH", "eth", "Missing"]
                .map(String::from)
                .to_vec(),
        );
        let mut calls = Vec::new();
        let mut log = Vec::new();
        d.handle(
            &raw(),
            |s, _| {
                calls.push(s.to_owned());
                match s {
                    "Missing" | "eth" => false,
                    "ETH" => true,
                    _ => panic!("unlisted interface"),
                }
            },
            &mut log,
        )
        .unwrap();
        assert_eq!(calls, ["Missing", "eth", "ETH"]);
        assert_eq!(log, record(1, r#"{"interface":"Missing","success":false},{"interface":"eth","success":false},{"interface":"ETH","success":true}"#).as_bytes());
    }

    #[test]
    fn recovered_interface_only_gets_current_packet() {
        let mut d = Directed::new(vec!["Wi-Fi".into()]);
        let mut seen = Vec::new();
        let mut log = Vec::new();
        for id in 1..=2 {
            let mut b = raw();
            b[28] = id;
            d.handle(
                &b,
                |s, p| {
                    assert_eq!(s, "Wi-Fi");
                    seen.push(p.udp[8]);
                    id == 2
                },
                &mut log,
            )
            .unwrap();
        }
        assert_eq!(seen, [1, 2]);
        assert_eq!(
            log,
            (record(1, r#"{"interface":"Wi-Fi","success":false}"#)
                + &record(2, r#"{"interface":"Wi-Fi","success":true}"#))
                .as_bytes()
        );
    }

    #[test]
    fn json_escapes_name_without_changing_send_argument() {
        let name = "网\"\\\n\r\t\x00\x08\x0c\x1f";
        let mut log = Vec::new();
        Directed::new(vec![name.into()])
            .handle(
                &raw(),
                |s, _| {
                    assert_eq!(s, name);
                    true
                },
                &mut log,
            )
            .unwrap();
        assert_eq!(
            log,
            record(
                1,
                r#"{"interface":"网\"\\\n\r\t\u0000\u0008\u000c\u001f","success":true}"#
            )
            .as_bytes()
        );
    }

    #[test]
    fn invalid_and_looped_packets_are_silent_and_unnumbered() {
        let mut d = Directed::new(vec!["x".into()]);
        let mut log = Vec::new();
        for (offset, value) in [
            (0, 0x46),
            (8, 0),
            (8, 1),
            (9, 6),
            (16, 10),
            (6, 0x20),
            (3, 28),
            (25, 8),
        ] {
            let mut b = raw();
            b[offset] = value;
            d.handle(&b, |_, _| panic!("invalid packet"), &mut log)
                .unwrap();
        }
        assert!(log.is_empty());
        d.handle(&raw(), |_, _| true, &mut log).unwrap();
        assert_eq!(
            log,
            record(1, r#"{"interface":"x","success":true}"#).as_bytes()
        );
    }
}
