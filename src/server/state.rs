use crate::{
    access::AccessVerifier,
    db::Db,
    names::NameRules,
    routes::{Routes, TunnelRequest, TunnelSender},
};
use chrono::{DateTime, Utc};
use fkm_proxy::utils::ConnectorStream;
use std::{
    collections::HashMap,
    ops::Deref,
    sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};
use thiserror::Error;
use tokio::sync::oneshot;

pub struct Config {
    pub domain: String,
    pub panel_domain: String,
    pub tunnel_timeout: Duration,
    /// Ports shown to users (may differ from bind ports behind a proxy).
    pub http_port: u16,
    pub https_port: u16,
    pub connector_port: u16,
    pub ssh_port: Option<u16>,
}

pub struct Inner {
    pub config: Config,
    pub rules: NameRules,
    pub db: Db,
    pub access: Option<AccessVerifier>,
    pub started_at: DateTime<Utc>,
    routes: RwLock<Routes>,
    /// Visitor requests waiting for the connector to open a tunnel stream.
    pending: Mutex<HashMap<u128, oneshot::Sender<ConnectorStream>>>,
    /// Serializes tunnel create/delete/rotate so the DB and `routes` stay in step.
    pub tunnel_writes: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

#[derive(Debug, Error)]
pub enum OpenTunnelError {
    #[error("connector is gone")]
    ConnectorGone,

    #[error("connector did not open the tunnel in time (ref id {0})")]
    Timeout(u128),
}

impl AppState {
    pub fn new(config: Config, db: Db, access: Option<AccessVerifier>) -> Self {
        Self(Arc::new(Inner {
            rules: NameRules::new(&config.domain, &config.panel_domain),
            config,
            db,
            access,
            started_at: Utc::now(),
            routes: RwLock::default(),
            pending: Mutex::default(),
            tunnel_writes: tokio::sync::Mutex::default(),
        }))
    }

    pub fn routes(&self) -> RwLockReadGuard<'_, Routes> {
        self.routes.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn routes_mut(&self) -> RwLockWriteGuard<'_, Routes> {
        self.routes.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn pending(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<u128, oneshot::Sender<ConnectorStream>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands a stream opened by a connector to the visitor waiting for it.
    pub fn complete_tunnel(&self, tunnel_id: u128, stream: ConnectorStream) -> bool {
        match self.pending().remove(&tunnel_id) {
            Some(tx) => tx.send(stream).is_ok(),
            None => false,
        }
    }

    /// Asks the connector for a new tunnel stream and waits for it.
    pub async fn open_tunnel(
        &self,
        sender: &TunnelSender,
        ssl: bool,
        ssh: bool,
    ) -> Result<ConnectorStream, OpenTunnelError> {
        let deadline = tokio::time::Instant::now() + self.config.tunnel_timeout;
        self.open_tunnel_until(sender, ssl, ssh, deadline).await
    }

    /// Like [`Self::open_tunnel`], with an explicit deadline. Returns
    /// [`OpenTunnelError::ConnectorGone`] as soon as the connector's loop ends:
    /// a request it took with it would otherwise wait out the whole timeout.
    pub async fn open_tunnel_until(
        &self,
        sender: &TunnelSender,
        ssl: bool,
        ssh: bool,
        deadline: tokio::time::Instant,
    ) -> Result<ConnectorStream, OpenTunnelError> {
        let tunnel_id: u128 = rand::random();
        let (tx, rx) = oneshot::channel();
        self.pending().insert(tunnel_id, tx);

        let request = TunnelRequest::Request {
            ssl,
            ssh,
            tunnel_id,
        };
        if sender.send(request).is_err() {
            self.pending().remove(&tunnel_id);
            return Err(OpenTunnelError::ConnectorGone);
        }

        let res = tokio::select! {
            biased;
            stream = rx => stream.map_err(|_| OpenTunnelError::Timeout(tunnel_id)),
            _ = sender.closed() => Err(OpenTunnelError::ConnectorGone),
            _ = tokio::time::sleep_until(deadline) => Err(OpenTunnelError::Timeout(tunnel_id)),
        };
        if res.is_err() {
            self.pending().remove(&tunnel_id);
        }
        res
    }
}
