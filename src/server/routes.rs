//! In-memory routing table: tunnel name -> token, live connector and traffic
//! counters. The database is the source of truth; this is the hot-path copy.

use crate::stats::{Counters, Rate, Totals};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;

pub enum TunnelRequest {
    /// `exit` asks the client process to stop instead of reconnecting.
    Close { reason: String, exit: bool },
    Request {
        ssl: bool,
        ssh: bool,
        tunnel_id: u128,
    },
}

pub type TunnelSender = tokio::sync::mpsc::UnboundedSender<TunnelRequest>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Quic,
}

/// Connector metadata shown in the API.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectorInfo {
    pub remote_addr: SocketAddr,
    pub transport: Transport,
    pub version: String,
    pub connected_at: DateTime<Utc>,
    pub own_ssl: bool,
    pub redirect_ssl: bool,
    pub ssh_enabled: bool,
}

#[derive(Clone)]
pub struct LiveConnector {
    /// Unique per connection, so a stale connection never detaches a newer one.
    pub id: u64,
    pub sender: TunnelSender,
    pub info: ConnectorInfo,
}

impl LiveConnector {
    /// Asks the connector loop to send a Close packet and exit.
    pub fn close(&self, reason: &str) {
        _ = self.sender.send(TunnelRequest::Close {
            reason: reason.to_owned(),
            exit: false,
        });
    }

    /// Closes a connector another client replaced. The old client must stop:
    /// if it reconnected, the two would keep replacing each other.
    pub fn replaced(&self) {
        _ = self.sender.send(TunnelRequest::Close {
            reason: "Other connector connected!".to_owned(),
            exit: true,
        });
    }
}

pub struct Route {
    pub token: u128,
    pub counters: Arc<Counters>,
    pub connector: Option<LiveConnector>,
}

#[derive(Default)]
pub struct Routes {
    by_name: HashMap<String, Route>,
    next_connection_id: u64,
}

impl Routes {
    /// `totals` is the traffic already stored for the tunnel.
    pub fn insert(&mut self, name: String, token: u128, totals: Totals) {
        self.by_name.insert(
            name,
            Route {
                token,
                counters: Arc::new(Counters::new(totals)),
                connector: None,
            },
        );
    }

    pub fn get(&self, name: &str) -> Option<&Route> {
        self.by_name.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Route)> {
        self.by_name.iter()
    }

    pub fn remove(&mut self, name: &str) -> Option<Route> {
        self.by_name.remove(name)
    }

    /// Replaces the token and returns the connector that authenticated with the old one.
    pub fn set_token(&mut self, name: &str, token: u128) -> Option<LiveConnector> {
        let route = self.by_name.get_mut(name)?;
        route.token = token;
        route.connector.take()
    }

    pub fn take_connector(&mut self, name: &str) -> Option<LiveConnector> {
        self.by_name.get_mut(name)?.connector.take()
    }

    /// Finds the tunnel whose token produced `hmac` over `nonce`.
    pub fn find_by_hmac(&self, hmac: &[u8; 32], nonce: &[u8; 32]) -> Option<(String, u128)> {
        self.by_name.iter().find_map(|(name, route)| {
            let expected = fkm_proxy::utils::compute_token_hmac(route.token, nonce);
            bool::from(expected.ct_eq(hmac)).then(|| (name.clone(), route.token))
        })
    }

    pub fn find_by_token(&self, token: u128) -> Option<&Route> {
        let token = token.to_be_bytes();
        self.by_name
            .values()
            .find(|route| bool::from(route.token.to_be_bytes().ct_eq(&token)))
    }

    /// Attaches a connector if `token` is still the tunnel's token. Returns the
    /// new connection id and the connector it replaced, if any.
    pub fn attach(
        &mut self,
        name: &str,
        token: u128,
        sender: TunnelSender,
        info: ConnectorInfo,
    ) -> Option<(u64, Option<LiveConnector>)> {
        let route = self.by_name.get_mut(name).filter(|r| r.token == token)?;
        self.next_connection_id += 1;
        let id = self.next_connection_id;
        let old = route.connector.replace(LiveConnector { id, sender, info });
        Some((id, old))
    }

    /// Detaches connection `id`; a no-op if the tunnel now has another connector.
    pub fn detach(&mut self, name: &str, id: u64) -> bool {
        match self.by_name.get_mut(name) {
            Some(route) if route.connector.as_ref().is_some_and(|c| c.id == id) => {
                route.connector = None;
                true
            }
            _ => false,
        }
    }

    /// Sum of the live rates of tunnels with a connector.
    pub fn live_rate(&self) -> Rate {
        self.by_name
            .values()
            .filter(|r| r.connector.is_some())
            .fold(Rate::default(), |acc, r| acc + r.counters.rate())
    }

    pub fn connectors_online(&self) -> usize {
        self.by_name
            .values()
            .filter(|r| r.connector.is_some())
            .count()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn info() -> ConnectorInfo {
        ConnectorInfo {
            remote_addr: "127.0.0.1:1".parse().unwrap(),
            transport: Transport::Tcp,
            version: "0.3.0".into(),
            connected_at: Utc::now(),
            own_ssl: false,
            redirect_ssl: false,
            ssh_enabled: false,
        }
    }

    fn sender() -> TunnelSender {
        tokio::sync::mpsc::unbounded_channel().0
    }

    #[test]
    fn stale_connection_does_not_detach_newer_one() {
        let mut routes = Routes::default();
        routes.insert("wls".into(), 7, Totals::default());

        let (old_id, replaced) = routes.attach("wls", 7, sender(), info()).unwrap();
        assert!(replaced.is_none());
        let (new_id, replaced) = routes.attach("wls", 7, sender(), info()).unwrap();
        assert_eq!(replaced.map(|c| c.id), Some(old_id));

        assert!(
            !routes.detach("wls", old_id),
            "old connection must not detach"
        );
        assert_eq!(
            routes.get("wls").unwrap().connector.as_ref().unwrap().id,
            new_id
        );

        assert!(routes.detach("wls", new_id));
        assert!(routes.get("wls").unwrap().connector.is_none());
        assert_eq!(routes.connectors_online(), 0);
    }

    #[test]
    fn attach_rejects_rotated_token() {
        let mut routes = Routes::default();
        routes.insert("wls".into(), 7, Totals::default());
        routes.attach("wls", 7, sender(), info()).unwrap();

        let dropped = routes.set_token("wls", 8);
        assert!(dropped.is_some());
        assert!(routes.attach("wls", 7, sender(), info()).is_none());
        assert!(routes.attach("wls", 8, sender(), info()).is_some());
    }

    #[test]
    fn find_by_hmac_and_token() {
        let mut routes = Routes::default();
        routes.insert("a".into(), 1, Totals::default());
        routes.insert("b".into(), 2, Totals::default());
        let nonce = [9u8; 32];
        let hmac = fkm_proxy::utils::compute_token_hmac(2, &nonce);

        assert_eq!(routes.find_by_hmac(&hmac, &nonce), Some(("b".into(), 2)));
        assert!(routes.find_by_hmac(&[0; 32], &nonce).is_none());
        assert_eq!(routes.find_by_token(1).map(|r| r.token), Some(1));
        assert!(routes.find_by_token(3).is_none());
    }
}
