//! 定向模式逐包取当前适配器视图，不使用旧路由或默认接口。
use super::*;
use crate::lifecycle::{MANAGED_ACTIVE, WsaGuard, to_io_error};
use crate::sockets::{create_channel, last_socket_error, sockaddr};
use wib_core::core::{ChecksumBase, Packet};
use wib_core::directed::Directed;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Target {
    index: u32,
    ip: Ipv4Addr,
}

struct AdapterBuffer(Vec<u64>);
struct Snapshot<'a>(&'a Adapter);

impl AdapterBuffer {
    fn new() -> Self {
        Self(vec![0; 15 * 1024 / 8])
    }

    fn refresh(&mut self) -> Option<Snapshot<'_>> {
        for _ in 0..3 {
            let mut bytes = u32::try_from(size_of_val(self.0.as_slice())).ok()?;
            let head = self.0.as_mut_ptr().cast();
            // SAFETY: aligned writable buffer; all returned pointers remain valid until next refresh.
            let code = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    GAA_SKIP_UNUSED,
                    ptr::null_mut(),
                    head,
                    &mut bytes,
                )
            };
            match code {
                0 => return Some(Snapshot(unsafe { &*head })),
                ERROR_BUFFER_OVERFLOW => self.0.resize((bytes as usize).div_ceil(8), 0),
                _ => break,
            }
        }
        None
    }
}

impl Snapshot<'_> {
    fn find(&self, name: &str) -> Option<Target> {
        // SAFETY: iphlpapi provides terminated lists, nul-terminated UTF-16 friendly names,
        // and native socket addresses in the buffer kept alive by Snapshot's borrow.
        unsafe {
            let mut adapter = Some(self.0);
            while let Some(row) = adapter {
                adapter = row.next.as_ref();
                if row.status != IF_OPER_STATUS_UP
                    || row.index == 0
                    || row.kind == IF_TYPE_SOFTWARE_LOOPBACK
                    || row.friendly.is_null()
                {
                    continue;
                }
                let mut p = row.friendly;
                let matches = name.encode_utf16().all(|ch| {
                    if ch == 0 || *p != ch {
                        return false;
                    }
                    p = p.add(1);
                    true
                }) && *p == 0;
                if !matches {
                    continue;
                }
                let mut unicast = row.unicast.as_ref();
                while let Some(ip) = unicast {
                    unicast = ip.next.as_ref();
                    if ip.address.len < size_of::<SockAddrIn>() as c_int {
                        continue;
                    }
                    if let Some(sa) = ip
                        .address
                        .addr
                        .as_ref()
                        .filter(|sa| sa.sin_family == AF_INET as u16)
                    {
                        let addr = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                        if !addr.is_unspecified() && !addr.is_loopback() {
                            return Some(Target {
                                index: row.index,
                                ip: addr,
                            });
                        }
                    }
                }
            }
        }
        None
    }
}

impl Target {
    fn socket(self) -> Result<Socket> {
        let socket = create_channel(self.ip, true)?;
        let index = self.index.to_be(); // IP_UNICAST_IF expects a DWORD in network byte order.
        if unsafe {
            setsockopt(
                socket.0,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&index as *const u32).cast(),
                size_of::<u32>() as c_int,
            )
        } == SOCKET_ERROR
        {
            return Err(last_socket_error("setsockopt(IP_UNICAST_IF)"));
        }
        Ok(socket)
    }

    fn submit(self, packet: &Packet<'_>) -> Result<()> {
        let socket = self.socket()?;
        let parts = packet.parts();
        let checksum = ChecksumBase::of_parts(parts).finish_with(self.ip, packet.dst);
        socket.send_parts(parts, checksum, &sockaddr(packet.dst))
    }
}

struct DirectedSockets {
    listener: Listener,
    policy: Directed,
    adapters: AdapterBuffer,
    _wsa: WsaGuard,
}

impl DirectedSockets {
    fn new(names: Vec<String>, managed: bool) -> Result<Self> {
        let wsa = WsaGuard::start()?;
        let listener = Listener::new()?;
        if managed {
            listener.socket.set_nonblocking(true)?;
        }
        Ok(Self {
            listener,
            policy: Directed::new(names),
            adapters: AdapterBuffer::new(),
            _wsa: wsa,
        })
    }

    fn run(mut self, stop: Option<&AtomicBool>) -> io::Result<()> {
        let mut raw = [0u8; BUFFER_SIZE];
        while !stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            let n = match self.listener.recv(&mut raw) {
                Ok(n) => n,
                Err(Error::Win32 {
                    code: WSAEMSGSIZE, ..
                }) => continue,
                Err(Error::Win32 {
                    code: WSAEWOULDBLOCK,
                    ..
                }) if stop.is_some() => {
                    self.listener.wait_readable().map_err(to_io_error)?;
                    continue;
                }
                Err(e) => return Err(to_io_error(e)),
            };
            // Lazy per-packet snapshot: no OS queries for filtered packets or an empty list.
            let adapters = &mut self.adapters;
            let view = std::cell::LazyCell::new(move || adapters.refresh());
            self.policy.handle(
                &raw[..n],
                |name, packet| {
                    view.as_ref()
                        .and_then(|s| s.find(name))
                        .is_some_and(|target| target.submit(packet).is_ok())
                },
                &mut io::stdout(),
            )?;
        }
        Ok(())
    }
}

impl Forwarder {
    /// 启动仅向名单内在线接口提交广播的工作线程，与旧模式共享独占令牌。
    pub fn start_directed(names: Vec<String>) -> io::Result<Self> {
        Self::start_with(&MANAGED_ACTIVE, move || {
            let sockets = DirectedSockets::new(names, true).map_err(to_io_error)?;
            Ok(move |stop: &AtomicBool| sockets.run(Some(stop)))
        })
    }
}

/// 前台定向模式，标准输出仅包含合格包的 JSON 行。
pub fn run_directed(names: Vec<String>) -> io::Result<()> {
    DirectedSockets::new(names, false)
        .map_err(to_io_error)?
        .run(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用外部监听提供的临时 UDP 端口和明确指定的网卡执行一次真实广播。
    #[test]
    #[ignore = "requires administrator, WIB_TEST_INTERFACE and WIB_TEST_PORT"]
    fn live_directed_submission() {
        let name = std::env::var("WIB_TEST_INTERFACE").unwrap();
        let port: u16 = std::env::var("WIB_TEST_PORT").unwrap().parse().unwrap();
        let _wsa = WsaGuard::start().unwrap();
        let mut adapters = AdapterBuffer::new();
        let target = adapters.refresh().unwrap().find(&name).unwrap();
        let mut udp = *b"\0\0\0\0\0\x10\0\0wib-test";
        udp[..2].copy_from_slice(&port.to_be_bytes());
        udp[2..4].copy_from_slice(&port.to_be_bytes());
        target
            .submit(&Packet {
                ttl: 32,
                src: LOOPBACK,
                dst: BROADCAST,
                udp: &udp,
            })
            .unwrap();
    }

    #[test]
    fn snapshot_requires_exact_online_ipv4_interface() {
        let name: Vec<_> = "网卡 Wi-Fi\0".encode_utf16().collect();
        let sa = sockaddr(Ipv4Addr::new(192, 0, 2, 1));
        let ip = Unicast {
            length: size_of::<Unicast>() as u32,
            flags: 0,
            next: ptr::null(),
            address: SocketAddress {
                addr: &sa,
                len: size_of::<SockAddrIn>() as i32,
            },
        };
        // All fields are integers or nullable raw pointers.
        let mut adapter: Adapter = unsafe { std::mem::zeroed() };
        adapter.index = 3;
        adapter.friendly = name.as_ptr();
        adapter.unicast = &ip;
        adapter.status = IF_OPER_STATUS_UP;
        assert_eq!(
            Snapshot(&adapter).find("网卡 Wi-Fi"),
            Some(Target {
                index: 3,
                ip: Ipv4Addr::new(192, 0, 2, 1)
            })
        );
        for wrong in ["网卡", "网卡 wi-fi", "网卡 Wi-Fi X", "网卡 Wi-Fi\0X"] {
            assert!(Snapshot(&adapter).find(wrong).is_none());
        }
        adapter.status = 2;
        assert!(Snapshot(&adapter).find("网卡 Wi-Fi").is_none());
        adapter.status = IF_OPER_STATUS_UP;
        adapter.unicast = ptr::null();
        assert!(Snapshot(&adapter).find("网卡 Wi-Fi").is_none());
    }
}
