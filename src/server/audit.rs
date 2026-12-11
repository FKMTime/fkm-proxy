use crate::db::{self, Db, DbError};
use chrono::{DateTime, Utc};
use rusqlite::params;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub enum Action {
    TunnelCreate,
    TunnelUpdate,
    TunnelDelete,
    TunnelRotateToken,
    TunnelDisconnect,
    ApiKeyCreate,
    ApiKeyDelete,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Action::TunnelCreate => "tunnel.create",
            Action::TunnelUpdate => "tunnel.update",
            Action::TunnelDelete => "tunnel.delete",
            Action::TunnelRotateToken => "tunnel.rotate_token",
            Action::TunnelDisconnect => "tunnel.disconnect",
            Action::ApiKeyCreate => "api_key.create",
            Action::ApiKeyDelete => "api_key.delete",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub ip: Option<String>,
}

/// Records a mutation. Failures are logged, not returned: the change itself
/// already happened.
pub async fn record(db: &Db, actor: &str, action: Action, target: &str, ip: Option<IpAddr>) {
    let (actor, target) = (actor.to_owned(), target.to_owned());
    let ip = ip.map(|ip| ip.to_string());
    let res = db
        .call(move |conn| {
            conn.execute(
                "INSERT INTO audit_log (at, actor, action, target, ip) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![db::now(), actor, action.as_str(), target, ip],
            )
        })
        .await;
    if let Err(e) = res {
        tracing::error!("Failed to write audit log entry {}: {e}", action.as_str());
    }
}

/// Newest first, optionally only entries older than `before`.
pub async fn list(db: &Db, limit: u32, before: Option<i64>) -> Result<Vec<Entry>, DbError> {
    db.call(move |conn| {
        conn.prepare(
            "SELECT id, at, actor, action, target, ip FROM audit_log
             WHERE ?1 IS NULL OR id < ?1 ORDER BY id DESC LIMIT ?2",
        )?
        .query_map(params![before, limit], |row| {
            Ok(Entry {
                id: row.get(0)?,
                at: db::to_datetime(row.get(1)?),
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                ip: row.get(5)?,
            })
        })?
        .collect()
    })
    .await
}
