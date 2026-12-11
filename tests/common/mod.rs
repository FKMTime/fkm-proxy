//! Harness for the end-to-end tests: real server and client processes, a
//! local backend, visitor helpers and the fault-injecting relay.
#![allow(dead_code)]

pub mod netem;
pub mod relay;

use fkm_proxy::utils::certs::NoCertVerification;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, rustls};

pub const SERVER_BIN: &str = env!("CARGO_BIN_EXE_fkm-proxy-server");
pub const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_fkm-proxy-client");
pub const DOMAIN: &str = "fkm.test";
pub const PANEL: &str = "panel.fkm.test";
pub const TUNNEL: &str = "rn";
pub const HOST: &str = "rn.fkm.test";
pub const TOKEN: u128 = 0x5eed_f00d_cafe_babe_1234_5678_9abc_def0;

/// The "connector isn't connected" error page text.
pub const OFFLINE_MSG: &str = "Connector for this tunnel isn't connected!";

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A port free for both TCP and UDP (the connector listens on both).
pub fn free_dual_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Polls `f` every 50 ms until it returns true; panics after `limit`.
pub async fn wait_for<F, Fut>(what: &str, limit: Duration, mut f: F) -> Duration
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let start = Instant::now();
    loop {
        if f().await {
            return start.elapsed();
        }
        if start.elapsed() > limit {
            panic!("timed out after {limit:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn tail(path: &Path, lines: usize) -> String {
    let s = std::fs::read_to_string(path).unwrap_or_default();
    let v: Vec<&str> = s.lines().collect();
    v[v.len().saturating_sub(lines)..].join("\n")
}

// ---------------------------------------------------------------- server

pub struct Server {
    child: Child,
    pub dir: tempfile::TempDir,
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub connector: SocketAddr,
    api_key: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "---- server log (tail) ----\n{}",
                tail(&self.dir.path().join("server.log"), 80)
            );
        }
    }
}

impl Server {
    pub async fn start() -> Server {
        Self::start_with(&[]).await
    }

    pub async fn start_with(extra: &[&str]) -> Server {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("domains.json"),
            format!(r#"{{"domains":{{"{HOST}":{TOKEN}}}}}"#),
        )
        .unwrap();

        let out = Command::new(SERVER_BIN)
            .current_dir(dir.path())
            .args(["-c", ".", "create-api-key", "--name", "t", "--all-scopes"])
            .output()
            .unwrap();
        assert!(out.status.success(), "create-api-key: {out:?}");
        let api_key = String::from_utf8(out.stdout).unwrap().trim().to_owned();

        let (http, https, connector) =
            (addr(free_port()), addr(free_port()), addr(free_dual_port()));
        let log = std::fs::File::create(dir.path().join("server.log")).unwrap();
        let child = Command::new(SERVER_BIN)
            .current_dir(dir.path())
            .env("RUST_LOG", "info,fkm_proxy_server=debug")
            .args([
                "-c",
                ".",
                "-d",
                DOMAIN,
                "--panel-domain",
                PANEL,
                "--generate-cert",
            ])
            .args(["--bind-nonssl", &http.to_string()])
            .args(["--bind-ssl", &https.to_string()])
            .args(["--bind-connector", &connector.to_string()])
            .args(["--bind-ssh", &addr(free_port()).to_string()])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let server = Server {
            child,
            dir,
            http,
            https,
            connector,
            api_key,
        };
        wait_for("server API", Duration::from_secs(15), || async {
            server.api("GET", "/api/v1/health").await.is_ok()
        })
        .await;
        server
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }

    /// Plain API request on the panel domain; returns (status, JSON body).
    pub async fn api(&self, method: &str, path: &str) -> anyhow::Result<(u16, serde_json::Value)> {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {PANEL}\r\nAuthorization: Bearer {}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n",
            self.api_key
        );
        let resp = timeout(
            Duration::from_secs(5),
            request(self.https, Some(PANEL), req.as_bytes()),
        )
        .await??;
        Ok((resp.status, serde_json::from_slice(&resp.body)?))
    }

    pub async fn tunnel(&self) -> serde_json::Value {
        let (status, body) = self
            .api("GET", &format!("/api/v1/tunnels/{TUNNEL}"))
            .await
            .unwrap();
        assert_eq!(status, 200, "{body}");
        body["tunnel"].clone()
    }

    pub async fn online(&self) -> bool {
        self.tunnel().await["online"] == true
    }

    pub async fn wait_online(&self, limit: Duration) -> Duration {
        wait_for("tunnel online", limit, || self.online()).await
    }

    pub async fn wait_offline(&self, limit: Duration) -> Duration {
        wait_for("tunnel offline", limit, || async { !self.online().await }).await
    }
}

// ---------------------------------------------------------------- client

pub struct Client {
    child: Child,
    log: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Client {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("---- client log (tail) ----\n{}", tail(&self.log, 60));
        }
    }
}

impl Client {
    pub fn start(proxy: SocketAddr, local: SocketAddr, token: u128, quic: bool) -> Client {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("client.log");
        let f = std::fs::File::create(&log).unwrap();
        let mut cmd = Command::new(CLIENT_BIN);
        cmd.current_dir(dir.path())
            .env("RUST_LOG", "info")
            .args(["-p", &proxy.to_string()])
            .args(["-a", &local.to_string()])
            .args(["-t", &token.to_string()]);
        if quic {
            cmd.arg("--use-quic");
        }
        let child = cmd
            .stdout(f.try_clone().unwrap())
            .stderr(f)
            .spawn()
            .unwrap();
        Client {
            child,
            log,
            _dir: dir,
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Exit status, if the process has exited.
    pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().unwrap()
    }
}

// ---------------------------------------------------------------- backend

/// The local service behind the tunnel:
/// - `GET /hello` -> `hello`
/// - `GET /bytes/<n>` -> `n` deterministic bytes (see [`payload`])
/// - `GET /ws` with `Upgrade: websocket` -> 101, then echoes every byte
///   (the tunnel is byte-transparent, so framing doesn't matter here).
pub struct Backend {
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Backend {
    pub async fn start() -> Backend {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(backend_conn(s));
            }
        });
        Backend { addr, task }
    }
}

async fn backend_conn(mut s: TcpStream) {
    _ = s.set_nodelay(true);
    let Some(head) = read_head(&mut s).await else {
        return;
    };
    let head = String::from_utf8_lossy(&head).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    if path == "/ws" && head.to_ascii_lowercase().contains("upgrade: websocket") {
        _ = s
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await;
        let (mut r, mut w) = s.split();
        _ = tokio::io::copy(&mut r, &mut w).await;
        return;
    }
    let body: Vec<u8> = if path == "/hello" {
        b"hello".to_vec()
    } else if let Some(n) = path.strip_prefix("/bytes/") {
        payload(n.parse().unwrap_or(0))
    } else {
        _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if s.write_all(hdr.as_bytes()).await.is_ok() {
        _ = s.write_all(&body).await;
    }
    _ = s.shutdown().await;
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.ok()? == 0 || head.len() > 16384 {
            return None;
        }
        head.push(b[0]);
    }
    Some(head)
}

/// Deterministic pseudo-random bytes (xorshift), so corruption is visible.
pub fn payload(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ---------------------------------------------------------------- visitors

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn tls_connector() -> TlsConnector {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerification))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Opens a visitor connection: plain TCP, or TLS with `sni`.
pub async fn connect(addr: SocketAddr, sni: Option<&str>) -> anyhow::Result<Box<dyn Io>> {
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    Ok(match sni {
        None => Box::new(tcp),
        Some(sni) => {
            let name = rustls::pki_types::ServerName::try_from(sni.to_owned())?;
            Box::new(tls_connector().connect(name, tcp).await?)
        }
    })
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
    /// From sending the request to the first response byte.
    pub ttfb: Duration,
    /// From sending the request to the end of the body.
    pub total: Duration,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    /// The message of an error page, or the start of the body.
    pub fn error_details(&self) -> String {
        let text = self.text();
        match text.split_once("error-details\">") {
            Some((_, rest)) => rest.split('<').next().unwrap_or_default().to_owned(),
            None => text.chars().take(200).collect(),
        }
    }
}

/// Sends `req` raw and reads the response until EOF.
pub async fn request(addr: SocketAddr, sni: Option<&str>, req: &[u8]) -> anyhow::Result<Response> {
    let mut s = connect(addr, sni).await?;
    let start = Instant::now();
    s.write_all(req).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut data = Vec::new();
    let n = s.read(&mut buf).await?;
    let ttfb = start.elapsed();
    data.extend_from_slice(&buf[..n]);
    if n > 0 {
        loop {
            match s.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                // rustls reports a missing close_notify as an error; the body
                // length check below catches real truncation.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
        }
    }
    let total = start.elapsed();
    let split = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("no response head in {} bytes", data.len()))?;
    let head = String::from_utf8_lossy(&data[..split]).to_string();
    let body = data[split + 4..].to_vec();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("bad status line: {head}"))?;
    if let Some(len) = head.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(|v| v.trim().to_owned())
    }) {
        let len: usize = len.parse()?;
        anyhow::ensure!(
            body.len() == len,
            "body {} != content-length {len}",
            body.len()
        );
    }
    Ok(Response {
        status,
        head,
        body,
        ttfb,
        total,
    })
}

/// A visitor GET for `path` on the tunnel, over HTTP or HTTPS.
pub async fn visit(server: &Server, path: &str, tls: bool) -> anyhow::Result<Response> {
    visit_at(server.http, server.https, path, tls).await
}

pub async fn visit_at(
    http: SocketAddr,
    https: SocketAddr,
    path: &str,
    tls: bool,
) -> anyhow::Result<Response> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    if tls {
        request(https, Some(HOST), req.as_bytes()).await
    } else {
        request(http, None, req.as_bytes()).await
    }
}

/// Opens the websocket-style upgrade through the tunnel and returns the
/// stream after the 101 response.
pub async fn ws_open(server: &Server, tls: bool) -> anyhow::Result<Box<dyn Io>> {
    let mut s = if tls {
        connect(server.https, Some(HOST)).await?
    } else {
        connect(server.http, None).await?
    };
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let head = read_head(&mut s)
        .await
        .ok_or_else(|| anyhow::anyhow!("no upgrade response"))?;
    let head = String::from_utf8_lossy(&head);
    anyhow::ensure!(head.starts_with("HTTP/1.1 101"), "upgrade failed: {head}");
    Ok(s)
}

pub async fn ws_echo(s: &mut Box<dyn Io>, msg: &[u8]) -> anyhow::Result<()> {
    s.write_all(msg).await?;
    let mut back = vec![0; msg.len()];
    s.read_exact(&mut back).await?;
    anyhow::ensure!(back == msg, "echo mismatch");
    Ok(())
}

// ---------------------------------------------------------------- setups

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Quic,
}

/// Backend + server + relay + client, connected and online.
pub struct Env {
    pub client: Client,
    pub relay: relay::Relay,
    pub server: Server,
    pub backend: Backend,
    pub transport: Transport,
}

impl Env {
    pub async fn start(transport: Transport) -> Env {
        Self::start_with(transport, &[]).await
    }

    pub async fn start_with(transport: Transport, server_args: &[&str]) -> Env {
        Self::start_opts(transport, server_args, true).await
    }

    /// Client straight to the server; the relay exists but carries nothing.
    pub async fn start_direct(transport: Transport) -> Env {
        Self::start_opts(transport, &[], false).await
    }

    async fn start_opts(transport: Transport, server_args: &[&str], via_relay: bool) -> Env {
        let backend = Backend::start().await;
        let server = Server::start_with(server_args).await;
        let relay = relay::Relay::start(server.connector).await;
        let client = Client::start(
            if via_relay {
                relay.addr
            } else {
                server.connector
            },
            backend.addr,
            TOKEN,
            transport == Transport::Quic,
        );
        server.wait_online(Duration::from_secs(15)).await;
        Env {
            client,
            relay,
            server,
            backend,
            transport,
        }
    }

    pub fn new_client(&self) -> Client {
        Client::start(
            self.relay.addr,
            self.backend.addr,
            TOKEN,
            self.transport == Transport::Quic,
        )
    }

    pub async fn hello(&self) -> anyhow::Result<Response> {
        let r = visit(&self.server, "/hello", false).await?;
        anyhow::ensure!(
            r.status == 200 && r.body == b"hello",
            "{} {}",
            r.status,
            r.error_details()
        );
        Ok(r)
    }
}
