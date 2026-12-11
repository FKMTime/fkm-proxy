//! SQLite storage. All access goes through [`Db::call`], which runs the query
//! on the blocking pool so the async runtime never waits on disk I/O.

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use std::{
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};
use thiserror::Error;

pub const DB_FILE: &str = "fkm-proxy.db";

/// Applied in order; `PRAGMA user_version` holds how many have run.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE tunnels (
    name              TEXT PRIMARY KEY,
    token             TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    last_connected_at INTEGER,
    bytes_in          INTEGER NOT NULL DEFAULT 0,
    bytes_out         INTEGER NOT NULL DEFAULT 0,
    requests          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE api_keys (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('admin', 'tunnels')),
    key_hash     BLOB NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    created_by   TEXT NOT NULL,
    last_used_at INTEGER,
    expires_at   INTEGER
);

CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    ip     TEXT
);

-- Per tunnel per minute; `online` is 1 if a connector was attached when sampled.
CREATE TABLE stats_minute (
    tunnel    TEXT NOT NULL,
    ts        INTEGER NOT NULL,
    bytes_in  INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    requests  INTEGER NOT NULL,
    online    INTEGER NOT NULL,
    PRIMARY KEY (tunnel, ts)
) WITHOUT ROWID;
CREATE INDEX stats_minute_ts ON stats_minute (ts);

CREATE TABLE stats_hour (
    tunnel    TEXT NOT NULL,
    ts        INTEGER NOT NULL,
    bytes_in  INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    requests  INTEGER NOT NULL,
    online    INTEGER NOT NULL,
    PRIMARY KEY (tunnel, ts)
) WITHOUT ROWID;
CREATE INDEX stats_hour_ts ON stats_hour (ts);

CREATE TABLE connectors_minute (
    ts                INTEGER PRIMARY KEY,
    connectors_online INTEGER NOT NULL
);

CREATE TABLE connectors_hour (
    ts                INTEGER PRIMARY KEY,
    connectors_online INTEGER NOT NULL
);
"#,
    // API key roles become scopes.
    r#"
ALTER TABLE api_keys ADD COLUMN scopes TEXT NOT NULL DEFAULT '';
UPDATE api_keys SET scopes = CASE role
    WHEN 'admin' THEN 'tunnels:read,tunnels:write,tunnels:tokens,stats:read,api_keys:manage,audit:read'
    ELSE 'tunnels:read,tunnels:write,tunnels:tokens,stats:read'
END;
ALTER TABLE api_keys DROP COLUMN role;
"#,
];

#[derive(Debug, Error)]
pub enum DbError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),

    #[error("database task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, DbError> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Direct access for synchronous tests.
    #[cfg(test)]
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    fn init(mut conn: Connection) -> Result<Self, DbError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub async fn call<R, F>(&self, f: F) -> Result<R, DbError>
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<R> + Send + 'static,
    {
        let conn = self.conn.clone();
        let res = tokio::task::spawn_blocking(move || {
            let mut conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut conn)
        })
        .await??;
        Ok(res)
    }
}

fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let applied: usize = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    for (idx, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", idx + 1)?;
        tx.commit()?;
        tracing::info!("Applied database migration {}", idx + 1);
    }
    Ok(())
}

pub fn now() -> i64 {
    Utc::now().timestamp()
}

pub fn to_datetime(ts: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(ts, 0).unwrap_or_default()
}

/// Tokens are u128 and don't fit SQLite integers, so they are stored as text.
pub fn parse_token(idx: usize, text: String) -> rusqlite::Result<u128> {
    text.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_migrate_to_scopes() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATIONS[0]).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute_batch(
            "INSERT INTO api_keys (id, name, role, key_hash, prefix, created_at, created_by)
             VALUES ('a', 'admin', 'admin', x'01', 'fkm_a', 0, 'x'),
                    ('t', 'ci', 'tunnels', x'02', 'fkm_t', 0, 'x')",
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        let rows: Vec<(String, String)> = conn
            .prepare("SELECT id, scopes FROM api_keys ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                (
                    "a".into(),
                    "tunnels:read,tunnels:write,tunnels:tokens,stats:read,api_keys:manage,audit:read"
                        .into()
                ),
                (
                    "t".into(),
                    "tunnels:read,tunnels:write,tunnels:tokens,stats:read".into()
                ),
            ]
        );
        assert!(conn.prepare("SELECT role FROM api_keys").is_err());
    }

    #[test]
    fn migrations_are_idempotent() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        let version: usize = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, MIGRATIONS.len());
    }
}
