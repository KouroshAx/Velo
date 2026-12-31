use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

pub struct ProxyMeter {
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    upstream_http_port: Arc<AtomicU16>,
    upstream_socks_port: Arc<AtomicU16>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    active_conns: Arc<AtomicU32>,
    listen_http_port: u16,
    listen_socks_port: u16,
}

impl ProxyMeter {
    pub async fn start(
        listen_http_port: u16,
        listen_socks_port: u16,
        initial_upstream_http: u16,
        initial_upstream_socks: u16,
    ) -> Result<Self> {
        let http_listener = TcpListener::bind(("127.0.0.1", listen_http_port)).await?;
        let socks_listener = TcpListener::bind(("127.0.0.1", listen_socks_port)).await?;

        let running = Arc::new(AtomicBool::new(true));
        let stop_notify = Arc::new(Notify::new());
        let upstream_http_port = Arc::new(AtomicU16::new(initial_upstream_http));
        let upstream_socks_port = Arc::new(AtomicU16::new(initial_upstream_socks));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let active_conns = Arc::new(AtomicU32::new(0));

        spawn_accept_loop(
            http_listener,
            running.clone(),
            stop_notify.clone(),
            upstream_http_port.clone(),
            rx_bytes.clone(),
            tx_bytes.clone(),
            active_conns.clone(),
        );
        spawn_accept_loop(
            socks_listener,
            running.clone(),
            stop_notify.clone(),
            upstream_socks_port.clone(),
            rx_bytes.clone(),
            tx_bytes.clone(),
            active_conns.clone(),
        );

        Ok(Self {
            running,
            stop_notify,
            upstream_http_port,
            upstream_socks_port,
            rx_bytes,
            tx_bytes,
            active_conns,
            listen_http_port,
            listen_socks_port,
        })
    }

    pub fn listen_http_port(&self) -> u16 {
        self.listen_http_port
    }

    pub fn listen_socks_port(&self) -> u16 {
        self.listen_socks_port
    }

    pub fn swap_upstream(&self, new_http: u16, new_socks: u16) {
        self.upstream_http_port.store(new_http, Ordering::Release);
        self.upstream_socks_port.store(new_socks, Ordering::Release);
    }

    pub fn stats(&self) -> (u64, u64, u32) {
        (
            self.rx_bytes.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.active_conns.load(Ordering::Relaxed),
        )
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }
}

impl Drop for ProxyMeter {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    upstream_port: Arc<AtomicU16>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    active_conns: Arc<AtomicU32>,
) {
    tokio::spawn(async move {
        while running.load(Ordering::Acquire) {
            tokio::select! {
                _ = stop_notify.notified() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((client, _)) => {
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                            let port = upstream_port.load(Ordering::Acquire);
                            let rx = rx_bytes.clone();
                            let tx = tx_bytes.clone();
                            let conns = active_conns.clone();
                            tokio::spawn(async move {
                                let _ = client.set_nodelay(true);
                                let Ok(upstream) = TcpStream::connect(("127.0.0.1", port)).await else {
                                    return;
                                };
                                let _ = upstream.set_nodelay(true);
                                conns.fetch_add(1, Ordering::Relaxed);
                                let (mut cr, mut cw) = client.into_split();
                                let (mut ur, mut uw) = upstream.into_split();

                                let tx_c = tx.clone();
                                let c2u = tokio::spawn(async move {
                                    let mut buf = [0u8; 16 * 1024];
                                    loop {
                                        match cr.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                tx_c.fetch_add(n as u64, Ordering::Relaxed);
                                                if uw.write_all(&buf[..n]).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    let _ = uw.shutdown().await;
                                });

                                let rx_c = rx.clone();
                                let u2c = tokio::spawn(async move {
                                    let mut buf = [0u8; 16 * 1024];
                                    loop {
                                        match ur.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                rx_c.fetch_add(n as u64, Ordering::Relaxed);
                                                if cw.write_all(&buf[..n]).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    let _ = cw.shutdown().await;
                                });

                                let _ = tokio::join!(c2u, u2c);
                                conns.fetch_sub(1, Ordering::Relaxed);
                            });
                        }
                        Err(_) => {
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    });
}
