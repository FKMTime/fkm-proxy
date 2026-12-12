use anyhow::{Result, anyhow};
use quinn::{
    ClientConfig, Connection, Endpoint, TransportConfig, crypto::rustls::QuicClientConfig,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::Instant,
};
use tokio_rustls::TlsConnector;

use crate::{
    PROTOCOL_VERSION,
    utils::{
        ConnectorPacket, ConnectorPacketType, ConnectorStream, HelloPacket, HelloPacketType,
        certs::{FingerprintVerifier, NoCertVerification, SkipQuicServerVerification},
        compute_token_hmac,
        http::write_http_resp,
        read_string_from_stream,
        ssh::{SshPacketHeader, SshPacketType},
    },
};

pub struct Options {
    pub proxy: SocketAddr,
    pub local: SocketAddr,
    pub local_ssl: Option<SocketAddr>,
    pub token: u128,
    pub redirect_ssl: bool,
    pub serve_files: bool,
    pub files_index: bool,
    pub quic: bool,
    pub ssh_cmd: Option<String>,

    pub server_fingerprint: Option<String>,

    pub consts: Consts,
}

#[derive(Debug, Clone)]
pub struct Consts {
    pub max_req_time: u128,
    pub error_html: &'static str,
    pub list_html: &'static str,
}

#[derive(Debug)]
#[allow(dead_code)]
struct TunnelSettings {
    proxy_addr: SocketAddr,
    ssl_addr: SocketAddr,
    nonssl_addr: SocketAddr,
    use_quic: bool,
    ssh_cmd: Option<String>,
    token: u128,

    serve_files: bool,
    files_index: bool,

    consts: Arc<Consts>,
}

#[derive(Clone)]
struct ConnectionOpener {
    quic_endpoint: Endpoint,
    quic_connection: Option<Connection>,
    tls_connector: Arc<TlsConnector>,
}

/// Limit for connecting and authenticating the connector, and for opening a
/// tunnel stream.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The server pings every 10 s (15 s before 0.4) and drops a connector 20 s
/// after its last pong; waiting longer than that only delays the redial.
const PING_DEADLINE: Duration = Duration::from_secs(25);

/// QUIC keep-alive from the connector. The server can only follow a NAT
/// rebinding (the connector's public port changes) once a packet arrives from
/// the new address, and an idle connector sends nothing on its own: the
/// server's pings and tunnel requests go to the dead mapping, so requests hung
/// until the server gave up on the connector. This bounds that wait.
const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(2);

async fn by<F: std::future::Future>(deadline: Instant, f: F) -> Result<F::Output> {
    tokio::time::timeout_at(deadline, f)
        .await
        .map_err(|_| anyhow!("timed out connecting to the server"))
}

pub async fn spawn_connector(options: Options) {
    loop {
        if let Err(e) = connector(&options).await {
            tracing::error!("Connector error: {e}");
        }

        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn connector(options: &Options) -> Result<()> {
    let tls_verifier: Arc<dyn tokio_rustls::rustls::client::danger::ServerCertVerifier> =
        match options.server_fingerprint.as_deref() {
            Some(fp) => FingerprintVerifier::new(fp)?,
            None => {
                tracing::warn!(
                    "No --server-fingerprint provided; TLS certificate verification is DISABLED. \
                     Set SERVER_FINGERPRINT to the SHA-256 fingerprint printed by the server at \
                     startup to enable certificate pinning."
                );
                Arc::new(NoCertVerification)
            }
        };

    let quic_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
        match options.server_fingerprint.as_deref() {
            Some(fp) => FingerprintVerifier::new(fp)?,
            None => SkipQuicServerVerification::new(),
        };

    let mut endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    let mut quic_config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(quic_verifier)
            .with_no_client_auth(),
    )?));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    quic_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(quic_config);

    let config = tokio_rustls::rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(tls_verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let mut opener = ConnectionOpener {
        quic_endpoint: endpoint,
        quic_connection: None,
        tls_connector: Arc::new(connector),
    };

    // Everything up to the welcome packet shares one deadline. Unbounded, a
    // redial during an outage sat in SYN/Initial retransmit backoff (QUIC until
    // its 30 s idle timeout) long after the network came back.
    let deadline = Instant::now() + CONNECT_TIMEOUT;

    if options.quic {
        opener.quic_connection = Some(
            by(
                deadline,
                opener.quic_endpoint.connect(options.proxy, "proxy.lan")?,
            )
            .await??,
        );
    }

    let opener = Arc::new(opener);
    let (mut stream, nonce) = if options.quic {
        let connection = opener
            .quic_connection
            .as_ref()
            .ok_or(anyhow!("Quic Connection ref get"))?;
        let quic_bi = by(deadline, connection.open_bi())
            .await?
            .map_err(|e| anyhow!("failed to open stream: {}", e))?;

        let stream_id_bytes = u64::from(quic_bi.0.id()).to_le_bytes();
        let mut nonce = [0u8; 32];
        connection
            .export_keying_material(&mut nonce, b"fkm-proxy-auth", &stream_id_bytes)
            .map_err(|_| anyhow!("Failed to export QUIC session keying material"))?;

        (ConnectorStream::Quic(quic_bi), nonce)
    } else {
        let stream = by(deadline, TcpStream::connect(&options.proxy)).await??;
        stream.set_nodelay(true)?;
        let stream = by(
            deadline,
            opener.tls_connector.connect(
                rustls::pki_types::ServerName::try_from("proxy.lan")?,
                stream,
            ),
        )
        .await??;

        let nonce: [u8; 32] =
            stream
                .get_ref()
                .1
                .export_keying_material([0u8; 32], b"fkm-proxy-auth", None)?;

        (ConnectorStream::TcpTlsClient(Box::new(stream)), nonce)
    };

    let mut buf = [0; ConnectorPacket::buf_size()];

    let hello_packet = HelloPacket {
        hp_type: HelloPacketType::Connector,
        token_hmac: compute_token_hmac(options.token, &nonce),
        own_ssl: options.local_ssl.is_some(),
        redirect_ssl: options.redirect_ssl,
        ssh_enabled: options.ssh_cmd.is_some(),
        tunnel_id: 0,
        version: PROTOCOL_VERSION,
    };

    by(deadline, stream.write_all(&hello_packet.to_buf())).await??;
    let res = by(deadline, stream.read_exact(&mut buf)).await?;
    if res.is_err() {
        tracing::error!("Connector read error: {res:?}. Closing connection.");
        return Ok(());
    }
    let packet = ConnectorPacket::from_buf(&buf);
    match packet.packet_type {
        ConnectorPacketType::ConnectorConnected => {}
        ConnectorPacketType::Close => {
            let reason = by(deadline, read_string_from_stream(&mut stream, 256)).await??;
            tracing::error!("Closing connector! Close reason: {reason}");
            if packet.exit {
                tracing::warn!("Exiting app!");
                std::process::exit(0);
            }

            return Ok(());
        }
        _ => {
            tracing::error!("Closing connector! Wrong packet response!");
            return Ok(());
        }
    }

    let nonssl_port = by(deadline, stream.read_u16()).await??;
    let ssl_port = by(deadline, stream.read_u16()).await??;
    let domain = by(deadline, read_string_from_stream(&mut stream, 256)).await??;
    tracing::info!(
        "Access through:\n - http://{domain}:{nonssl_port}\n - https://{domain}:{ssl_port}"
    );

    let mut last_ping = tokio::time::interval_at(Instant::now() + PING_DEADLINE, PING_DEADLINE);

    let consts = Arc::new(options.consts.clone());
    loop {
        tokio::select! {
            res = stream.read_exact(&mut buf) => {
                if res.is_err() {
                    tracing::error!("Connector read error: {res:?}. Closing connection.");
                    return Ok(());
                }

                let packet = ConnectorPacket::from_buf(&buf);
                if packet.packet_type == ConnectorPacketType::Ping {
                    stream.write_u8(0x69).await?;
                    last_ping.reset();

                    continue; // ping/pong
                } else if packet.packet_type == ConnectorPacketType::Close {
                    let reason = read_string_from_stream(&mut stream, 256).await?;
                    tracing::error!("Closing connector! Close reason: {reason}");
                    if packet.exit {
                        tracing::warn!("Exiting app!");
                        std::process::exit(0);
                    }
                    return Ok(());
                }

                let opener = opener.clone();
                let requested_time = Instant::now();
                let settings = TunnelSettings {
                    proxy_addr: options.proxy,
                    ssl_addr: options.local_ssl.unwrap_or(options.local),
                    nonssl_addr: options.local,
                    use_quic: options.quic,
                    ssh_cmd: options.ssh_cmd.clone(),
                    token: options.token,

                    serve_files: options.serve_files,
                    files_index: options.files_index,
                    consts: consts.clone()
                };

                let tunnel_id = packet.tunnel_id;
                tokio::task::spawn(async move {
                    let res = if packet.ssh {
                        spawn_ssh_tunnel(
                            opener,
                            settings,
                            requested_time,
                            tunnel_id
                        )
                            .await
                    } else {
                        spawn_tunnel(
                            opener,
                            settings,
                            packet.ssl,
                            requested_time,
                            tunnel_id
                        )
                            .await
                    };

                    if let Err(e) = res {
                        tracing::error!("Tunnel Error: {e}");
                    }
                });
            }
            _ = last_ping.tick() => {
                tracing::error!("No ping for {PING_DEADLINE:?}! Closing connector");
                return Ok(());
            }
        }
    }
}

async fn establish_connection(
    opener: Arc<ConnectionOpener>,
    token: u128,
    tunnel_id: u128,
    settings: &TunnelSettings,
    request_time: Instant,
) -> Result<ConnectorStream> {
    if request_time.elapsed().as_millis() > settings.consts.max_req_time {
        return Err(anyhow!("Requested time exceeded max request time."));
    }

    let (mut tunnel_stream, nonce) = if settings.use_quic {
        let connection = opener
            .quic_connection
            .as_ref()
            .ok_or(anyhow::anyhow!("Quic Connection ref get"))?;

        let quic_bi = connection
            .open_bi()
            .await
            .map_err(|e| anyhow!("failed to open stream: {}", e))?;

        let stream_id_bytes = u64::from(quic_bi.0.id()).to_le_bytes();
        let mut nonce = [0u8; 32];
        connection
            .export_keying_material(&mut nonce, b"fkm-proxy-auth", &stream_id_bytes)
            .map_err(|_| anyhow!("Failed to export QUIC session keying material"))?;

        (ConnectorStream::Quic(quic_bi), nonce)
    } else {
        let stream = TcpStream::connect(settings.proxy_addr).await?;
        stream.set_nodelay(true)?;
        let stream = opener
            .tls_connector
            .connect(
                rustls::pki_types::ServerName::try_from("proxy.lan")?,
                stream,
            )
            .await?;

        let nonce: [u8; 32] =
            stream
                .get_ref()
                .1
                .export_keying_material([0u8; 32], b"fkm-proxy-auth", None)?;

        (ConnectorStream::TcpTlsClient(Box::new(stream)), nonce)
    };

    let hello_packet = HelloPacket {
        hp_type: HelloPacketType::Tunnel,
        token_hmac: compute_token_hmac(token, &nonce),
        own_ssl: false,
        redirect_ssl: false,
        ssh_enabled: false,
        tunnel_id,
        version: PROTOCOL_VERSION,
    };
    tunnel_stream.write_all(&hello_packet.to_buf()).await?;
    Ok(tunnel_stream)
}

async fn spawn_tunnel(
    opener: Arc<ConnectionOpener>,
    settings: TunnelSettings,
    ssl: bool,
    request_time: Instant,
    tunnel_id: u128,
) -> Result<()> {
    let mut tunnel_stream = by(
        request_time + CONNECT_TIMEOUT,
        establish_connection(opener, settings.token, tunnel_id, &settings, request_time),
    )
    .await??;

    if settings.serve_files {
        _ = super::serve::serve_files(&mut tunnel_stream, settings.files_index, &settings.consts)
            .await;
        tunnel_stream.flush().await?;
        _ = tunnel_stream.shutdown().await;
        return Ok(());
    }

    let local_addr = match ssl {
        true => settings.ssl_addr,
        false => settings.nonssl_addr,
    };

    let Ok(mut local_stream) = TcpStream::connect(local_addr).await else {
        write_http_resp(
            &mut tunnel_stream,
            500,
            &settings
                .consts
                .error_html
                .replace("{MSG}", "Local server not running!"),
            "text/html",
        )
        .await?;
        _ = tunnel_stream.shutdown().await;

        return Ok(());
    };

    local_stream.set_nodelay(true)?;
    _ = tokio::io::copy_bidirectional(&mut local_stream, &mut tunnel_stream).await;
    _ = local_stream.shutdown().await;
    _ = tunnel_stream.shutdown().await;
    Ok(())
}

async fn spawn_ssh_tunnel(
    opener: Arc<ConnectionOpener>,
    settings: TunnelSettings,
    request_time: Instant,
    tunnel_id: u128,
) -> Result<()> {
    let Some(ref ssh_cmd) = settings.ssh_cmd else {
        return Err(anyhow!("Ssh tunnel not enabled by client!"));
    };

    let mut tunnel_stream = by(
        request_time + CONNECT_TIMEOUT,
        establish_connection(opener, settings.token, tunnel_id, &settings, request_time),
    )
    .await??;

    let mut header_buf = [0; SshPacketHeader::HEADER_LENGTH];
    let mut buf = [0u8; 4096];
    tunnel_stream.read_exact(&mut header_buf).await?;
    let header = SshPacketHeader::from_buf(&header_buf);

    let tunnel_user = if header.packet_type == SshPacketType::User {
        tunnel_stream
            .read_exact(&mut buf[..header.length as usize])
            .await?;

        core::str::from_utf8(&buf[..header.length as usize])?
    } else {
        return Err(anyhow!("Wrong first ssh tunnel packet!"));
    };

    let (mut pty, pts) = pty_process::open()?;
    let cmd = pty_process::Command::new(ssh_cmd).env("PROXY_USER", tunnel_user);
    let mut child = cmd.spawn(pts)?;

    loop {
        tokio::select! {
            recv = tunnel_stream.read_exact(&mut header_buf) => {
                if let Ok(n) = recv {
                    if n == 0 {
                        break;
                    }

                    let header = SshPacketHeader::from_buf(&header_buf);
                    if header.length > 4096 {
                        break;
                    }

                    match header.packet_type {
                        crate::utils::ssh::SshPacketType::PtyResize => {
                            let rows = tunnel_stream.read_u16().await?;
                            let cols = tunnel_stream.read_u16().await?;
                            pty.resize(pty_process::Size::new(rows, cols))?;
                        },
                        crate::utils::ssh::SshPacketType::Data => {
                            tunnel_stream.read_exact(&mut buf[..header.length as usize]).await?;
                            pty.write_all(&buf[..header.length as usize]).await?;

                        },
                        _ => {}
                    }
                }
            }
            res = pty.read(&mut buf) => {
                if let Ok(n) = res {
                    if n == 0 {
                        break;
                    }

                    tunnel_stream
                        .write_all(
                            &SshPacketHeader {
                                packet_type: super::ssh::SshPacketType::Data,
                                length: n as u32,
                            }
                            .to_buf(),
                        )
                        .await?;
                    tunnel_stream.write_all(&buf[..n]).await?;
                } else {
                    break;
                }
            }
            p_res = child.wait() => {
                if p_res.is_err() {
                    break;
                }

                let _p_res = p_res?;
                break;
            }
        }
    }

    _ = tunnel_stream.shutdown().await;
    Ok(())
}
