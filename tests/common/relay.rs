//! Fault-injecting relay for the connector link (client <-> server).
//!
//! Listens on one port for both TCP (TLS connector) and UDP (QUIC connector)
//! and forwards to the server's connector port. Faults can be changed while
//! connections are live:
//!
//! - one-way delay + jitter (TCP keeps byte order; UDP keeps datagram order),
//! - bandwidth cap per direction, shared by all connections (one FIFO queue;
//!   TCP data queues up to 1 s per connection, i.e. bufferbloat; UDP
//!   tail-drops past 200 ms of queue),
//! - UDP datagram loss,
//! - blackhole: stop forwarding without closing anything (a Wi-Fi drop).
//!   TCP data is held and delivered once the blackhole lifts, like the
//!   sender's retransmissions would; UDP datagrams are dropped,
//! - cut: close every relayed TCP connection with RST or FIN; for UDP it
//!   forgets the NAT mappings, so the client shows up from a new port.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{broadcast, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};

#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// One-way delay, applied in each direction.
    pub delay: Duration,
    /// Uniform extra one-way delay in `0..=jitter`.
    pub jitter: Duration,
    /// Bytes per second per direction.
    pub bandwidth: Option<u64>,
    /// UDP datagram loss probability, 0.0..=1.0.
    pub loss: f64,
}

impl Faults {
    /// Round trip `rtt` with `± jitter` spread over both directions.
    pub fn rtt(rtt: Duration, jitter: Duration) -> Self {
        Self {
            delay: (rtt / 2).saturating_sub(jitter / 2),
            jitter,
            ..Default::default()
        }
    }

    fn sample_delay(&self) -> Duration {
        if self.jitter.is_zero() {
            return self.delay;
        }
        self.delay + self.jitter.mul_f64(rand::random::<f64>())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Rst,
    Fin,
}

/// Bottleneck queue a TCP connection can fill before the relay stops reading.
const TCP_QUEUE: Duration = Duration::from_secs(1);

/// Direction index into [`Ctl::links`].
const UP: usize = 0;
const DOWN: usize = 1;

struct Ctl {
    faults: Mutex<Faults>,
    /// When the shared bottleneck in each direction is next free: one FIFO
    /// queue for every connection, like a Wi-Fi uplink.
    links: [Mutex<Instant>; 2],
    blackhole: watch::Sender<bool>,
    cut: broadcast::Sender<Cut>,
}

impl Ctl {
    fn faults(&self) -> Faults {
        self.faults.lock().unwrap().clone()
    }

    async fn wait_up(&self) {
        let mut rx = self.blackhole.subscribe();
        _ = rx.wait_for(|down| !*down).await;
    }

    fn is_down(&self) -> bool {
        *self.blackhole.borrow()
    }

    /// Queues `len` bytes on the bottleneck; returns when they have left it,
    /// or `None` if the queue already holds more than `max_queue`.
    fn reserve(&self, dir: usize, len: usize, max_queue: Option<Duration>) -> Option<Instant> {
        let now = Instant::now();
        let Some(bw) = self.faults().bandwidth else {
            return Some(now);
        };
        let mut next = self.links[dir].lock().unwrap();
        if max_queue.is_some_and(|q| *next > now + q) {
            return None;
        }
        *next = (*next).max(now) + Duration::from_secs_f64(len as f64 / bw as f64);
        Some(*next)
    }
}

pub struct Relay {
    pub addr: SocketAddr,
    ctl: Arc<Ctl>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        _ = self.ctl.cut.send(Cut::Fin);
    }
}

impl Relay {
    pub async fn start(upstream: SocketAddr) -> Relay {
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                break (tcp, udp);
            }
        };
        let addr = tcp.local_addr().unwrap();
        let ctl = Arc::new(Ctl {
            faults: Mutex::default(),
            links: [Mutex::new(Instant::now()), Mutex::new(Instant::now())],
            blackhole: watch::channel(false).0,
            cut: broadcast::channel(16).0,
        });

        let tcp_task = tokio::spawn(tcp_accept(tcp, upstream, ctl.clone()));
        let udp_task = tokio::spawn(udp_relay(Arc::new(udp), upstream, ctl.clone()));
        Relay {
            addr,
            ctl,
            tasks: vec![tcp_task, udp_task],
        }
    }

    pub fn set(&self, faults: Faults) {
        *self.ctl.faults.lock().unwrap() = faults;
    }

    pub fn blackhole(&self, down: bool) {
        self.ctl.blackhole.send_replace(down);
    }

    pub fn cut(&self, mode: Cut) {
        _ = self.ctl.cut.send(mode);
    }
}

async fn tcp_accept(listener: TcpListener, upstream: SocketAddr, ctl: Arc<Ctl>) {
    loop {
        let Ok((client, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(tcp_conn(client, upstream, ctl.clone()));
    }
}

async fn tcp_conn(client: TcpStream, upstream: SocketAddr, ctl: Arc<Ctl>) {
    let mut cut_rx = ctl.cut.subscribe();
    // The SYN/SYN-ACK round trip, and no connection while the link is down.
    let connect = async {
        ctl.wait_up().await;
        sleep(ctl.faults().sample_delay() * 2).await;
        TcpStream::connect(upstream).await
    };
    let server = tokio::select! {
        s = connect => match s {
            Ok(s) => s,
            Err(_) => return close(&[dup(&client)], Cut::Rst),
        },
        Ok(mode) = cut_rx.recv() => return close(&[dup(&client)], mode),
    };
    _ = client.set_nodelay(true);
    _ = server.set_nodelay(true);

    // Second handles on both sockets, so they can be cut while the pipes own them.
    let sockets = [dup(&client), dup(&server)];
    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();
    let mut up = tokio::spawn(pipe(cr, sw, UP, ctl.clone()));
    let mut down = tokio::spawn(pipe(sr, cw, DOWN, ctl.clone()));

    let (mut up_done, mut down_done) = (false, false);
    let mode = loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                up_done = true;
                if !matches!(r, Ok(Ok(()))) { break Cut::Rst; }
            }
            r = &mut down, if !down_done => {
                down_done = true;
                if !matches!(r, Ok(Ok(()))) { break Cut::Rst; }
            }
            Ok(mode) = cut_rx.recv() => break mode,
        }
        if up_done && down_done {
            return;
        }
    };
    close(&sockets, mode);
    up.abort();
    down.abort();
}

fn dup(s: &TcpStream) -> socket2::Socket {
    use std::os::fd::AsFd;
    socket2::Socket::from(s.as_fd().try_clone_to_owned().unwrap())
}

/// RST: linger 0, so the last close resets. FIN: shut both directions now.
fn close(sockets: &[socket2::Socket], mode: Cut) {
    for s in sockets {
        match mode {
            Cut::Rst => _ = s.set_linger(Some(Duration::ZERO)),
            Cut::Fin => _ = s.shutdown(std::net::Shutdown::Both),
        }
    }
}

/// One direction: queue on the bottleneck, delay, hold while blackholed, forward.
async fn pipe(
    mut r: OwnedReadHalf,
    mut w: OwnedWriteHalf,
    dir: usize,
    ctl: Arc<Ctl>,
) -> Result<(), ()> {
    // Unbounded: data "on the wire" (delay) is not a buffer. Backpressure only
    // comes from the bottleneck queue below, like a router's buffer.
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Option<Vec<u8>>)>();
    let reader = async {
        let mut last = Instant::now();
        let mut buf = vec![0; 16 * 1024];
        loop {
            let n = r.read(&mut buf).await.map_err(|_| ())?;
            let sent = ctl.reserve(dir, n, None).unwrap();
            let at = (sent + ctl.faults().sample_delay()).max(last);
            last = at;
            let chunk = (n > 0).then(|| buf[..n].to_vec());
            if tx.send((at, chunk)).is_err() || n == 0 {
                return Ok(());
            }
            // Stop reading while more than TCP_QUEUE is queued at the bottleneck,
            // and while the link is down (nothing would be acknowledged).
            if let Some(full_until) = sent.checked_sub(TCP_QUEUE) {
                sleep_until(full_until).await;
            }
            ctl.wait_up().await;
        }
    };
    let writer = async {
        while let Some((at, chunk)) = rx.recv().await {
            sleep_until(at).await;
            ctl.wait_up().await;
            let Some(chunk) = chunk else {
                _ = w.shutdown().await;
                return Ok(());
            };
            w.write_all(&chunk).await.map_err(|_| ())?;
        }
        Ok(())
    };
    // A failed side ends the whole connection (the caller resets both).
    tokio::try_join!(reader, writer).map(|_| ())
}

async fn udp_relay(sock: Arc<UdpSocket>, upstream: SocketAddr, ctl: Arc<Ctl>) {
    let mut cut_rx = ctl.cut.subscribe();
    // client addr -> (sender towards the server, task forwarding replies)
    let mut map: HashMap<SocketAddr, (mpsc::UnboundedSender<Vec<u8>>, JoinHandle<()>)> =
        HashMap::new();
    let mut buf = vec![0; 65536];
    loop {
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                let entry = map.entry(from).or_insert_with(|| {
                    udp_mapping(sock.clone(), from, upstream, ctl.clone())
                });
                _ = entry.0.send(buf[..n].to_vec());
            }
            Ok(_) = cut_rx.recv() => {
                for (_, (_, task)) in map.drain() {
                    task.abort();
                }
            }
        }
    }
}

/// A delayed, lossy, rate-limited datagram queue in one direction.
struct Link {
    tx: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
    dir: usize,
    last: Instant,
}

impl Link {
    /// Sends on `sock` (connected) or to `to`. Sends wait for buffer space
    /// rather than drop: with netem on loopback, datagrams it holds stay
    /// charged to the send buffer, and dropping there would be fake loss.
    fn new(
        ctl: Arc<Ctl>,
        dir: usize,
        sock: Arc<UdpSocket>,
        to: Option<SocketAddr>,
    ) -> (Self, JoinHandle<()>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let task = tokio::spawn(async move {
            while let Some((at, d)) = rx.recv().await {
                sleep_until(at).await;
                if !ctl.is_down() {
                    _ = match to {
                        Some(to) => sock.send_to(&d, to).await,
                        None => sock.send(&d).await,
                    };
                }
            }
        });
        (
            Self {
                tx,
                dir,
                last: Instant::now(),
            },
            task,
        )
    }

    fn push(&mut self, ctl: &Ctl, d: Vec<u8>) {
        if ctl.is_down() {
            return;
        }
        let f = ctl.faults();
        if f.loss > 0.0 && rand::random::<f64>() < f.loss {
            return;
        }
        // Tail drop once ~200 ms of data is queued, like a router buffer.
        let Some(sent) = ctl.reserve(self.dir, d.len(), Some(Duration::from_millis(200))) else {
            return;
        };
        let at = (sent + f.sample_delay()).max(self.last);
        self.last = at;
        _ = self.tx.send((at, d));
    }
}

fn udp_mapping(
    sock: Arc<UdpSocket>,
    client: SocketAddr,
    upstream: SocketAddr,
    ctl: Arc<Ctl>,
) -> (mpsc::UnboundedSender<Vec<u8>>, JoinHandle<()>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let task = tokio::spawn(async move {
        let Ok(up) = UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        if up.connect(upstream).await.is_err() {
            return;
        }
        let up = Arc::new(up);
        let (mut to_server, t1) = Link::new(ctl.clone(), UP, up.clone(), None);
        let (mut to_client, t2) = Link::new(ctl.clone(), DOWN, sock, Some(client));
        let _guard = AbortOnDrop(vec![t1, t2]);
        let mut buf = vec![0; 65536];
        loop {
            tokio::select! {
                d = rx.recv() => match d {
                    Some(d) => to_server.push(&ctl, d),
                    None => return,
                },
                r = up.recv(&mut buf) => {
                    if let Ok(n) = r {
                        to_client.push(&ctl, buf[..n].to_vec());
                    }
                }
            }
        }
    });
    (tx, task)
}

struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}
