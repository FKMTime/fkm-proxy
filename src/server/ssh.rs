//! SSH front door: the password is a tunnel token; the session is relayed to
//! the connector, which runs the shell.

use crate::{
    state::AppState,
    stats::{CountingStream, Side},
};
use anyhow::Result;
use fkm_proxy::utils::{
    ConnectorStream,
    ssh::{SshPacketHeader, SshPacketType},
};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Pty,
    keys::PrivateKey,
    server::{Auth, ChannelOpenHandle, Handle, Msg, Server as _, Session},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const MAX_DATA_LEN: usize = 4096;

type TunnelStream = CountingStream<ConnectorStream>;

pub fn spawn(bind: SocketAddr, key: PrivateKey, state: AppState) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = run(bind, key.clone(), state.clone()).await {
                tracing::error!("SSH server on {bind} failed: {e:#}");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
}

async fn run(bind: SocketAddr, key: PrivateKey, state: AppState) -> Result<()> {
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::Password);

    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        auth_rejection_time: Duration::from_secs(3),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        keys: vec![key],
        methods,
        ..Default::default()
    });

    let socket = TcpListener::bind(bind).await?;
    tracing::info!("SSH listening on {}", socket.local_addr()?);
    Server::new(state).run_on_socket(config, &socket).await?;
    Ok(())
}

struct Server {
    state: AppState,
    stream: Option<TunnelStream>,
    pipe: Option<tokio_pipe::PipeWrite>,
}

impl Server {
    fn new(state: AppState) -> Self {
        Self {
            state,
            stream: None,
            pipe: None,
        }
    }

    /// Opens a tunnel stream for the tunnel whose token is `password`.
    async fn open(&self, user: &str, password: &str) -> Option<TunnelStream> {
        let token = password.parse().ok()?;
        let (sender, counters) = {
            let routes = self.state.routes();
            let route = routes.find_by_token(token)?;
            let connector = route.connector.as_ref().filter(|c| c.info.ssh_enabled)?;
            (connector.sender.clone(), route.counters.clone())
        };

        let stream = match self.state.open_tunnel(&sender, false, true).await {
            Ok(stream) => stream,
            Err(e) => {
                tracing::warn!("Opening SSH tunnel failed: {e}");
                return None;
            }
        };
        counters.add_request();
        let mut stream = CountingStream::new(stream, counters, Side::Connector);

        let header = SshPacketHeader {
            packet_type: SshPacketType::User,
            length: user.len() as u32,
        };
        stream.write_all(&header.to_buf()).await.ok()?;
        stream.write_all(user.as_bytes()).await.ok()?;
        Some(stream)
    }

    async fn send_to_connector(
        &mut self,
        packet_type: SshPacketType,
        data: &[u8],
    ) -> Result<(), russh::Error> {
        if let Some(pipe) = self.pipe.as_mut() {
            let header = SshPacketHeader {
                packet_type,
                length: data.len() as u32,
            };
            pipe.write_all(&header.to_buf()).await?;
            pipe.write_all(data).await?;
        }
        Ok(())
    }

    async fn send_pty_size(&mut self, cols: u32, rows: u32) -> Result<(), russh::Error> {
        let mut size = [0; 4];
        size[..2].copy_from_slice(&(rows as u16).to_be_bytes());
        size[2..].copy_from_slice(&(cols as u16).to_be_bytes());
        self.send_to_connector(SshPacketType::PtyResize, &size)
            .await
    }
}

impl russh::server::Server for Server {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        Self::new(self.state.clone())
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        tracing::debug!("SSH session error: {error}");
    }
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        match self.open(user, password).await {
            Some(stream) => {
                self.stream = Some(stream);
                Ok(Auth::Accept)
            }
            None => Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (channel_id, handle) = (channel.id(), session.handle());
        let Some(stream) = self.stream.take() else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            disconnect(&handle, "Cannot access tunnel!").await;
            return Ok(());
        };

        let (pipe_rx, pipe_tx) = tokio_pipe::pipe()?;
        self.pipe = Some(pipe_tx);
        reply.accept().await;
        tokio::spawn(relay(stream, pipe_rx, handle, channel_id));
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send_to_connector(SshPacketType::Data, data).await
    }

    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send_pty_size(col_width, row_height).await
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send_pty_size(col_width, row_height).await
    }
}

/// Copies connector output to the SSH channel and visitor input (already
/// framed, via the pipe) to the connector, until either side closes.
async fn relay(
    mut stream: TunnelStream,
    mut pipe: tokio_pipe::PipeRead,
    handle: Handle,
    channel_id: ChannelId,
) {
    let mut header_buf = [0; SshPacketHeader::HEADER_LENGTH];
    let mut buf = [0; MAX_DATA_LEN];
    let mut pipe_buf = [0; 512];

    loop {
        tokio::select! {
            res = stream.read_exact(&mut header_buf) => {
                if res.is_err() {
                    break;
                }
                let header = SshPacketHeader::from_buf(&header_buf);
                let len = header.length as usize;
                if len > MAX_DATA_LEN {
                    break;
                }
                if let SshPacketType::Data = header.packet_type {
                    if stream.read_exact(&mut buf[..len]).await.is_err() {
                        break;
                    }
                    let data = bytes::Bytes::copy_from_slice(&buf[..len]);
                    if handle.data(channel_id, data).await.is_err() {
                        break;
                    }
                }
            }
            res = pipe.read(&mut pipe_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&pipe_buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    disconnect(&handle, "Connection Lost").await;
}

async fn disconnect(handle: &Handle, reason: &str) {
    _ = handle
        .disconnect(
            Disconnect::ConnectionLost,
            reason.to_owned(),
            "en".to_owned(),
        )
        .await;
}
