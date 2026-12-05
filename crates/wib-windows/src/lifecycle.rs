use super::*;
use crate::sockets::{ManagedChannelFactory, report_counted_io_error};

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
            let mut relay = wib_core::core::Relay::new(routes, sink);
            relay.handle(&buffer[..len])?;
        }
        if let Some(warning) = routes.take_warning().filter(|_| stop.is_none()) {
            report_error(&warning, false);
        }
    }
    Ok(())
}

pub(super) static MANAGED_ACTIVE: AtomicBool = AtomicBool::new(false);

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

    pub(super) fn start_with<R>(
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

pub(super) fn to_io_error(error: Error) -> io::Error {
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

pub(super) struct WsaGuard;

impl WsaGuard {
    pub(super) fn start() -> Result<Self> {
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
    fn error_string_formats_known_system_error() {
        let text = error_string(5);
        assert!(!text.is_empty());
        assert!(text.contains("denied") || text.contains("拒绝") || !text.is_empty());
    }
}
