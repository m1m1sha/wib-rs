use super::*;

const MANAGED_WAIT_MICROS: i32 = 100_000;

pub(super) fn sockaddr(addr: Ipv4Addr) -> SockAddrIn {
    SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: 0,
        sin_addr: InAddr {
            s_addr: u32::from_ne_bytes(addr.octets()),
        },
        sin_zero: [0; 8],
    }
}

pub(super) fn last_socket_error(func: &'static str) -> Error {
    win32_error(func, unsafe { WSAGetLastError() } as u32)
}

pub struct Socket(pub(super) SocketHandle);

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

    pub(super) fn set_nonblocking(&self, enabled: bool) -> Result<()> {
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
    pub(super) fn send_parts(
        &self,
        parts: PacketParts<'_>,
        checksum: u16,
        dst: &SockAddrIn,
    ) -> Result<()> {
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

pub(super) struct ManagedChannelFactory;

impl ChannelFactory for ManagedChannelFactory {
    type Socket = Socket;

    fn create(&self, src: Ipv4Addr) -> Result<Self::Socket> {
        create_channel(src, true)
    }
}

pub(super) fn create_channel(src: Ipv4Addr, nonblocking: bool) -> Result<Socket> {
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

pub(super) fn report_counted_io_error(
    count: &mut u64,
    category: &str,
    error: &Error,
    report: bool,
) {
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
    pub(super) report_errors: bool,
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
    pub(super) socket: Socket,
}

impl Listener {
    pub fn new() -> Result<Self> {
        let socket = Socket::new()?;
        socket.bind(LOOPBACK)?;
        Ok(Self { socket })
    }

    /// 仅用于托管模式。超时只结束等待，不改变 RAW 套接字状态。
    pub(super) fn wait_readable(&self) -> Result<bool> {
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::UdpSocket;
    use std::os::windows::io::IntoRawSocket;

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

    #[test]
    fn route_has_src_matches_next_hop() {
        let routes = [Route {
            next_hop: Ipv4Addr::new(10, 0, 0, 1),
        }];
        assert!(route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!route_has_src(&routes, Ipv4Addr::new(10, 0, 0, 2)));
    }
}
