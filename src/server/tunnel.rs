//! Connector and visitor listeners.

use crate::{
    panel,
    routes::{ConnectorInfo, Transport, TunnelRequest, TunnelSender},
    state::{AppState, OpenTunnelError},
    stats::{Counters, CountingStream, Side},
};
use anyhow::{Context, Result};
use axum::Router;
use fkm_proxy::{
    PROTOCOL_VERSION, get_version_str,
    utils::{
        ConnectorPacket, ConnectorPacketType, ConnectorStream, HelloPacket, HelloPacketType,
        http::write_http_resp, send_string_to_stream,
    },
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc::{self, UnboundedReceiver},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsAcceptor, rustls::pki_types};

const ERROR_HTML: &str = include_str!("./resources/error.html");
const PONG: u8 = 0x69;
const PING_INTERVAL: Duration = Duration::from_secs(10);
const PONG_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Time a visitor or connector gets to send its request/ClientHello and finish TLS.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent tunnel streams per QUIC connector (TCP connectors have no limit).
const QUIC_MAX_STREAMS: u32 = 10_000;
/// Connection-wide receive window. quinn's default is unlimited, so with
/// 10k streams an unauthenticated peer could make us buffer ~12.5 GB.
const QUIC_RECEIVE_WINDOW: u32 = 64 * 1024 * 1024;

pub struct Listeners {
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub connector: SocketAddr,
}

/// What visitor connections need besides the shared state.
struct Visitors {
    state: AppState,
    tls: TlsAcceptor,
    panel: Router,
}

pub fn spawn(
    state: AppState,
    listeners: Listeners,
    visitor_tls: TlsAcceptor,
    connector_tls: TlsAcceptor,
) {
    let visitors = Arc::new(Visitors {
        panel: panel::app(state.clone()),
        state: state.clone(),
        tls: visitor_tls,
    });
    for (addr, ssl) in [(listeners.http, false), (listeners.https, true)] {
        let visitors = visitors.clone();
        tokio::spawn(async move {
            if let Err(e) = visitor_listener(addr, ssl, visitors).await {
                tracing::error!("Visitor listener on {addr} failed: {e:#}");
            }
        });
    }

    let tcp_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = connector_listener_tcp(listeners.connector, tcp_state, connector_tls).await
        {
            tracing::error!("TCP connector listener failed: {e:#}");
        }
    });
    tokio::spawn(async move {
        if let Err(e) = connector_listener_quic(listeners.connector, state).await {
            tracing::error!("QUIC connector listener failed: {e:#}");
        }
    });
}

async fn connector_listener_tcp(addr: SocketAddr, state: AppState, tls: TlsAcceptor) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("Connector (TCP) listening on {addr}");

    loop {
        let (stream, peer) = listener.accept().await?;
        if let Err(e) = configure_connector_socket(&stream) {
            tracing::warn!("Failed to configure connector socket from {peer}: {e}");
        }

        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            let tls_stream = match accept_tls(&tls, stream).await {
                Ok(s) => s,
                Err(e) => {
                    return tracing::debug!("Connector TLS handshake from {peer} failed: {e}");
                }
            };
            let mut nonce = [0u8; 32];
            if let Err(e) =
                tls_stream
                    .get_ref()
                    .1
                    .export_keying_material(&mut nonce, b"fkm-proxy-auth", None)
            {
                return tracing::warn!("Keying material export for {peer} failed: {e}");
            }
            let stream = ConnectorStream::TcpTlsServer(Box::new(tls_stream));
            connector_handler(stream, state, nonce, peer, Transport::Tcp).await;
        });
    }
}

/// Nodelay for latency; keepalive so dead peers surface even when idle.
fn configure_connector_socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

async fn connector_listener_quic(addr: SocketAddr, state: AppState) -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.local".into()])?;
    let key = pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.into()], key.into())?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)?,
    ));
    Arc::get_mut(&mut server_config.transport)
        .context("QUIC transport config is shared")?
        .max_concurrent_uni_streams(0_u8.into())
        // Every visitor connection is a stream; quinn's default of 100 made
        // the 100th open websocket or download block all new requests.
        .max_concurrent_bidi_streams(QUIC_MAX_STREAMS.into())
        .receive_window(QUIC_RECEIVE_WINDOW.into());

    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!("Connector (QUIC) listening on {addr}");

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            let peer = incoming.remote_address();
            if let Err(e) = handle_quic_connection(incoming, state).await {
                tracing::debug!("QUIC connection from {peer} ended: {e}");
            }
        });
    }
    Ok(())
}

async fn handle_quic_connection(incoming: quinn::Incoming, state: AppState) -> Result<()> {
    let connection = incoming.await?;
    let peer = connection.remote_address();

    loop {
        let (send, recv) = match connection.accept_bi().await {
            Ok(s) => s,
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        let stream_id = u64::from(send.id()).to_le_bytes();
        let mut nonce = [0u8; 32];
        connection
            .export_keying_material(&mut nonce, b"fkm-proxy-auth", &stream_id)
            .map_err(|_| anyhow::anyhow!("QUIC keying material export failed"))?;

        let stream = ConnectorStream::Quic((send, recv));
        tokio::spawn(connector_handler(
            stream,
            state.clone(),
            nonce,
            peer,
            Transport::Quic,
        ));
    }
}

/// Authenticates a connector stream and dispatches on its hello type.
async fn connector_handler(
    mut stream: ConnectorStream,
    state: AppState,
    nonce: [u8; 32],
    peer: SocketAddr,
    transport: Transport,
) {
    let mut buf = [0u8; HelloPacket::buf_size()];
    match timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return tracing::debug!("No hello from {peer}: {e}"),
        Err(_) => {
            stream.shutdown().await;
            return tracing::debug!("No hello from {peer} within {HANDSHAKE_TIMEOUT:?}");
        }
    }
    let hello = HelloPacket::from_buf(&buf);

    let found = state.routes().find_by_hmac(&hello.token_hmac, &nonce);
    let Some((name, token)) = found else {
        tracing::debug!("Rejected connector from {peer}: wrong token");
        reject(&mut stream, "Wrong token", true).await;
        return;
    };

    match hello.hp_type {
        HelloPacketType::Connector => {
            run_connector(stream, &state, &name, token, &hello, peer, transport).await;
        }
        HelloPacketType::Tunnel => {
            if !state.complete_tunnel(hello.tunnel_id, stream) {
                tracing::debug!("Tunnel stream for {name} from {peer} arrived after timeout");
            }
        }
        HelloPacketType::Invalid => tracing::debug!("Invalid hello type from {peer}"),
    }
}

/// Sends a Close packet with `reason` and shuts the stream down.
async fn reject(stream: &mut ConnectorStream, reason: &str, exit: bool) {
    let packet = ConnectorPacket {
        packet_type: ConnectorPacketType::Close,
        exit,
        ..Default::default()
    };
    _ = stream.write_all(&packet.to_buf()).await;
    _ = send_string_to_stream(stream, reason).await;
    stream.shutdown().await;
}

async fn run_connector(
    mut stream: ConnectorStream,
    state: &AppState,
    name: &str,
    token: u128,
    hello: &HelloPacket,
    peer: SocketAddr,
    transport: Transport,
) {
    let version = get_version_str(hello.version);
    if hello.version != PROTOCOL_VERSION {
        tracing::warn!("Connector for {name} from {peer} has incompatible version {version}");
        let reason = format!(
            "Version mismatch! Client version: \"{version}\", server version: \"{}\".",
            get_version_str(PROTOCOL_VERSION)
        );
        reject(&mut stream, &reason, true).await;
        return;
    }

    let domain = state.rules.domain_of(name);
    if let Err(e) = send_welcome(&mut stream, state, &domain).await {
        return tracing::debug!("Connector for {name} from {peer} left during handshake: {e}");
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let info = ConnectorInfo {
        remote_addr: peer,
        transport,
        version,
        connected_at: crate::db::to_datetime(crate::db::now()),
        own_ssl: hello.own_ssl,
        redirect_ssl: hello.redirect_ssl,
        ssh_enabled: hello.ssh_enabled,
    };
    let attached = state.routes_mut().attach(name, token, tx, info);
    let Some((connection_id, replaced)) = attached else {
        // Deleted or rotated between authentication and now.
        reject(&mut stream, "Wrong token", true).await;
        return;
    };
    if let Some(old) = replaced {
        old.replaced();
    }
    state.mark_connected(name).await;
    tracing::info!("Connector for {domain} connected from {peer} ({transport:?})");

    let res = connector_loop(&mut stream, rx).await;
    state.routes_mut().detach(name, connection_id);
    match res {
        Ok(end) => tracing::info!("Connector for {domain} from {peer} disconnected: {end}"),
        Err(e) => tracing::warn!("Connector for {domain} from {peer} dropped: {e}"),
    }
    stream.shutdown().await;
}

async fn send_welcome(stream: &mut ConnectorStream, state: &AppState, domain: &str) -> Result<()> {
    let packet = ConnectorPacket {
        packet_type: ConnectorPacketType::ConnectorConnected,
        ..Default::default()
    };
    stream.write_all(&packet.to_buf()).await?;
    stream.write_u16(state.config.http_port).await?;
    stream.write_u16(state.config.https_port).await?;
    send_string_to_stream(stream, domain).await
}

#[derive(Debug, PartialEq, Eq)]
enum LoopEnd {
    Closed(String),
    PeerClosed,
}

impl std::fmt::Display for LoopEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoopEnd::Closed(reason) => write!(f, "{reason}"),
            LoopEnd::PeerClosed => write!(f, "connection closed by client"),
        }
    }
}

#[derive(Debug, Error)]
enum LoopError {
    #[error("no pong within {PONG_TIMEOUT:?}")]
    PongTimeout,

    #[error("write timed out")]
    WriteTimeout,

    #[error("unexpected byte {0:#x} instead of pong")]
    UnexpectedByte(u8),

    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Forwards tunnel requests and pings the connector. Never blocks waiting for
/// a pong, so requests keep flowing and a dead peer is noticed within
/// `PING_INTERVAL + PONG_TIMEOUT`. The channel must be cancel-safe inside
/// `select!` (tokio's mpsc is; kanal drops a message handed to a cancelled recv).
async fn connector_loop<S>(
    stream: &mut S,
    mut rx: UnboundedReceiver<TunnelRequest>,
) -> Result<LoopEnd, LoopError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pinger = tokio::time::interval(PING_INTERVAL);
    pinger.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Set when a ping goes unanswered; cleared by any pong.
    let mut pong_deadline: Option<Instant> = None;

    loop {
        // Biased so a pong already in the buffer wins over its deadline.
        tokio::select! {
            biased;
            req = rx.recv() => match req {
                Some(TunnelRequest::Close { reason, exit }) => {
                    let packet = ConnectorPacket {
                        packet_type: ConnectorPacketType::Close,
                        exit,
                        ..Default::default()
                    };
                    _ = write_with_timeout(stream, &packet.to_buf()).await;
                    _ = tokio::time::timeout(WRITE_TIMEOUT, send_string_to_stream(stream, &reason)).await;
                    _ = stream.flush().await;
                    return Ok(LoopEnd::Closed(reason));
                }
                Some(TunnelRequest::Request { ssl, ssh, tunnel_id }) => {
                    let packet = ConnectorPacket {
                        packet_type: ConnectorPacketType::TunnelRequest,
                        tunnel_id,
                        ssl,
                        ssh,
                        exit: false,
                    };
                    write_with_timeout(stream, &packet.to_buf()).await?;
                }
                None => return Ok(LoopEnd::Closed("tunnel removed".into())),
            },
            byte = stream.read_u8() => match byte {
                Ok(PONG) => pong_deadline = None,
                Ok(other) => return Err(LoopError::UnexpectedByte(other)),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(LoopEnd::PeerClosed),
                Err(e) => return Err(e.into()),
            },
            _ = tokio::time::sleep_until(pong_deadline.unwrap_or_else(far_future)), if pong_deadline.is_some() => {
                return Err(LoopError::PongTimeout);
            }
            sent = pinger.tick() => {
                let packet = ConnectorPacket {
                    packet_type: ConnectorPacketType::Ping,
                    ..Default::default()
                };
                write_with_timeout(stream, &packet.to_buf()).await?;
                // From the tick, not from when the write finished: a check at
                // the next tick against the later instant came out a hair short
                // and let a dead connector live for a third interval.
                pong_deadline.get_or_insert(sent + PONG_TIMEOUT);
            }
        }
    }
}

fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86400 * 365)
}

async fn write_with_timeout<S>(stream: &mut S, buf: &[u8]) -> Result<(), LoopError>
where
    S: AsyncWrite + Unpin,
{
    tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(buf))
        .await
        .map_err(|_| LoopError::WriteTimeout)??;
    Ok(())
}

async fn visitor_listener(addr: SocketAddr, ssl: bool, visitors: Arc<Visitors>) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("Visitors listening on {addr} (TLS: {ssl})");

    loop {
        let (stream, peer) = listener.accept().await?;
        _ = stream.set_nodelay(true);
        let visitors = visitors.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_visitor(stream, peer, ssl, &visitors).await {
                tracing::debug!("Visitor {peer} (TLS: {ssl}): {e:#}");
            }
        });
    }
}

/// A tunnel a visitor can be proxied to.
struct Target {
    host: String,
    sender: TunnelSender,
    counters: Arc<Counters>,
    own_ssl: bool,
    redirect_ssl: bool,
}

enum Miss {
    UnknownTunnel,
    Offline,
}

impl Miss {
    fn message(&self) -> &'static str {
        match self {
            Miss::UnknownTunnel => "This tunnel does not exist!",
            Miss::Offline => "Connector for this tunnel isn't connected!",
        }
    }
}

fn find_target(state: &AppState, host: &str) -> Result<Target, Miss> {
    let name = state.rules.name_of(host).ok_or(Miss::UnknownTunnel)?;
    let routes = state.routes();
    let route = routes.get(name).ok_or(Miss::UnknownTunnel)?;
    let connector = route.connector.as_ref().ok_or(Miss::Offline)?;
    Ok(Target {
        host: host.to_owned(),
        sender: connector.sender.clone(),
        counters: route.counters.clone(),
        own_ssl: connector.info.own_ssl,
        redirect_ssl: connector.info.redirect_ssl,
    })
}

async fn handle_visitor(
    stream: TcpStream,
    peer: SocketAddr,
    ssl: bool,
    visitors: &Visitors,
) -> Result<()> {
    let state = &visitors.state;
    let host = timeout(HANDSHAKE_TIMEOUT, peek_host(&stream, ssl))
        .await
        .context("timed out waiting for the request")??;

    if host == state.config.panel_domain {
        if ssl {
            let tls = accept_tls(&visitors.tls, stream).await?;
            panel::serve(tls, peer, visitors.panel.clone()).await;
        } else {
            panel::serve_https_redirect(stream, peer, state.config.https_port).await;
        }
        return Ok(());
    }

    let target = find_target(state, &host);
    match (ssl, target) {
        // The connector terminates TLS itself: pass the raw bytes through.
        (true, Ok(target)) if target.own_ssl => proxy(stream, target, state, true).await,
        (true, target) => {
            let tls = accept_tls(&visitors.tls, stream).await?;
            proxy_or_error(tls, target, state, true).await
        }
        (false, Ok(target)) if target.redirect_ssl => {
            panel::serve_https_redirect(stream, peer, state.config.https_port).await;
            Ok(())
        }
        (false, target) => proxy_or_error(stream, target, state, false).await,
    }
}

async fn proxy_or_error<S>(
    mut stream: S,
    target: Result<Target, Miss>,
    state: &AppState,
    ssl: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match target {
        Ok(target) => proxy(stream, target, state, ssl).await,
        Err(miss) => {
            error_page(&mut stream, miss.message()).await;
            Ok(())
        }
    }
}

async fn proxy<S>(mut stream: S, target: Target, state: &AppState, ssl: bool) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + state.config.tunnel_timeout;
    let mut sender = target.sender.clone();
    let opened = loop {
        match state.open_tunnel_until(&sender, ssl, false, deadline).await {
            Err(OpenTunnelError::ConnectorGone) => {
                // The connector dropped with our request; its client usually
                // redials within a second, so wait for that and retry.
                match replacement(state, &target.host, &sender, deadline).await {
                    Some(next) => sender = next,
                    None => break Err(OpenTunnelError::ConnectorGone),
                }
            }
            res => break res,
        }
    };
    let mut tunnel = match opened {
        Ok(tunnel) => tunnel,
        Err(e) => {
            tracing::warn!("Opening tunnel failed: {e}");
            error_page(&mut stream, &format!("Tunnel error: {e}")).await;
            return Ok(());
        }
    };

    target.counters.add_request();
    let mut visitor = CountingStream::new(stream, target.counters, Side::Visitor);
    _ = tokio::io::copy_bidirectional(&mut visitor, &mut tunnel).await;
    tunnel.shutdown().await;
    _ = visitor.shutdown().await;
    Ok(())
}

/// Waits until `host` has a connector other than `old`.
async fn replacement(
    state: &AppState,
    host: &str,
    old: &TunnelSender,
    deadline: Instant,
) -> Option<TunnelSender> {
    loop {
        if let Ok(t) = find_target(state, host)
            && !t.sender.same_channel(old)
        {
            return Some(t.sender);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn error_page<S>(stream: &mut S, message: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = ERROR_HTML.replace("{MSG}", message);
    _ = write_http_resp(stream, 404, &body, "text/html").await;
    _ = stream.shutdown().await;
}

/// TLS handshake bounded by [`HANDSHAKE_TIMEOUT`], so stalled peers can't pile up.
async fn accept_tls(
    tls: &TlsAcceptor,
    stream: TcpStream,
) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
    Ok(timeout(HANDSHAKE_TIMEOUT, tls.accept(stream))
        .await
        .context("TLS handshake timed out")??)
}

/// Reads the target host without consuming bytes: SNI for TLS, else `Host:`.
async fn peek_host(stream: &TcpStream, ssl: bool) -> Result<String> {
    let mut buf = [0; 4096];
    let n = stream.peek(&mut buf).await?;
    let buf = &buf[..n];
    if ssl {
        let sni = qls_proto_utils::tls::sni::parse_sni(buf).context("no SNI in ClientHello")?;
        Ok(sni.to_string())
    } else {
        let host = fkm_proxy::utils::read_http_host(buf)?;
        Ok(host.split(':').next().unwrap_or_default().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKET: usize = ConnectorPacket::buf_size();

    /// Delays every write by 5 ms.
    struct SlowWrites {
        inner: tokio::io::DuplexStream,
        delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }

    impl AsyncRead for SlowWrites {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SlowWrites {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let delay = self
                .delay
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            std::task::ready!(delay.as_mut().poll(cx));
            self.delay = None;
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn missing_pong_drops_connector_within_20s() {
        let (server, mut client) = tokio::io::duplex(1024);
        // Each ping write finishes a little after its tick, as on a real socket.
        let mut server = SlowWrites {
            inner: server,
            delay: None,
        };
        let (_tx, rx) = mpsc::unbounded_channel();
        let (pong_tx, pong_rx) = tokio::sync::oneshot::channel();

        let client_task = tokio::spawn(async move {
            // Answer the first ping, then go silent (the link died).
            let mut buf = [0; PACKET];
            client.read_exact(&mut buf).await.unwrap();
            client.write_u8(PONG).await.unwrap();
            pong_tx.send(Instant::now()).unwrap();
            while client.read_exact(&mut buf).await.is_ok() {}
        });

        let res = connector_loop(&mut server, rx).await;
        assert!(matches!(res, Err(LoopError::PongTimeout)), "{res:?}");
        let silent_for = pong_rx.await.unwrap().elapsed();
        assert!(
            silent_for <= Duration::from_secs(20) + Duration::from_millis(100),
            "dropped {silent_for:?} after the last pong"
        );
        drop(server);
        client_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn requests_flow_while_pong_is_pending() {
        let (mut server, mut client) = tokio::io::duplex(1024);
        let (tx, rx) = mpsc::unbounded_channel();

        let loop_task = tokio::spawn(async move { connector_loop(&mut server, rx).await });

        let mut buf = [0; PACKET];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            ConnectorPacket::from_buf(&buf).packet_type,
            ConnectorPacketType::Ping
        );

        // Pong not sent yet; a request must still go through.
        tx.send(TunnelRequest::Request {
            ssl: true,
            ssh: false,
            tunnel_id: 42,
        })
        .unwrap();
        client.read_exact(&mut buf).await.unwrap();
        let packet = ConnectorPacket::from_buf(&buf);
        assert_eq!(
            (packet.packet_type, packet.tunnel_id),
            (ConnectorPacketType::TunnelRequest, 42)
        );

        // Answering pings keeps the connector alive past the timeout.
        client.write_u8(PONG).await.unwrap();
        for _ in 0..5 {
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(
                ConnectorPacket::from_buf(&buf).packet_type,
                ConnectorPacketType::Ping
            );
            client.write_u8(PONG).await.unwrap();
        }

        tx.send(TunnelRequest::Close {
            reason: "bye".into(),
            exit: false,
        })
        .unwrap();
        assert_eq!(
            loop_task.await.unwrap().unwrap(),
            LoopEnd::Closed("bye".into())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn client_eof_ends_loop() {
        let (mut server, client) = tokio::io::duplex(1024);
        let (_tx, rx) = mpsc::unbounded_channel();
        drop(client);
        let res = connector_loop(&mut server, rx).await;
        assert!(
            matches!(res, Ok(LoopEnd::PeerClosed) | Err(LoopError::Io(_))),
            "{res:?}"
        );
    }
}
