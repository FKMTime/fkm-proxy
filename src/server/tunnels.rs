//! Tunnel management: database rows plus the matching routing entries.

use crate::{
    db::{self, Db, DbError},
    names::{NameError, NameRules},
    routes::ConnectorInfo,
    state::AppState,
    stats::{self, Rate, Totals},
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path};
use thiserror::Error;

pub const MAX_DESCRIPTION_LEN: usize = 500;

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error(transparent)]
    Name(#[from] NameError),

    #[error("Tunnel \"{0}\" already exists")]
    Exists(String),

    #[error("Tunnel \"{0}\" not found")]
    NotFound(String),

    #[error("Description is longer than {MAX_DESCRIPTION_LEN} characters")]
    DescriptionTooLong,

    #[error(transparent)]
    Db(#[from] DbError),
}

#[derive(Debug, Serialize)]
pub struct Tunnel {
    pub name: String,
    pub domain: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub last_connected_at: Option<DateTime<Utc>>,
    pub online: bool,
    pub connector: Option<ConnectorInfo>,
    pub totals: Totals,
    pub rate: Rate,
}

struct TunnelRow {
    name: String,
    description: String,
    created_at: i64,
    last_connected_at: Option<i64>,
    totals: Totals,
}

const ROW_COLUMNS: &str =
    "name, description, created_at, last_connected_at, bytes_in, bytes_out, requests";

fn read_row(row: &rusqlite::Row) -> rusqlite::Result<TunnelRow> {
    Ok(TunnelRow {
        name: row.get(0)?,
        description: row.get(1)?,
        created_at: row.get(2)?,
        last_connected_at: row.get(3)?,
        totals: stats::totals_from(row, 4)?,
    })
}

fn select_one(conn: &Connection, name: &str) -> rusqlite::Result<Option<TunnelRow>> {
    conn.query_row(
        &format!("SELECT {ROW_COLUMNS} FROM tunnels WHERE name = ?1"),
        [name],
        read_row,
    )
    .optional()
}

fn validate_description(description: &str) -> Result<(), TunnelError> {
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(TunnelError::DescriptionTooLong);
    }
    Ok(())
}

impl AppState {
    /// Fills the routing table from the database.
    pub async fn load_routes(&self) -> Result<usize, DbError> {
        let tunnels = self.db.call(load_tokens).await?;
        let count = tunnels.len();
        let mut routes = self.routes_mut();
        for (name, token, totals) in tunnels {
            routes.insert(name, token, totals);
        }
        Ok(count)
    }

    /// Joins a database row with live state. The route's counters hold the
    /// lifetime totals, flushed or not; the row is only a fallback.
    fn view(&self, row: TunnelRow) -> Tunnel {
        let routes = self.routes();
        let route = routes.get(&row.name);
        let connector = route.and_then(|r| r.connector.as_ref().map(|c| c.info.clone()));
        let totals = route.map_or(row.totals, |r| r.counters.snapshot());
        let rate = match (route, &connector) {
            (Some(r), Some(_)) => r.counters.rate(),
            _ => Rate::default(),
        };
        Tunnel {
            domain: self.rules.domain_of(&row.name),
            name: row.name,
            description: row.description,
            created_at: db::to_datetime(row.created_at),
            last_connected_at: row.last_connected_at.map(db::to_datetime),
            online: connector.is_some(),
            connector,
            totals,
            rate,
        }
    }

    pub async fn list_tunnels(&self) -> Result<Vec<Tunnel>, DbError> {
        let rows = self
            .db
            .call(|conn| {
                conn.prepare(&format!("SELECT {ROW_COLUMNS} FROM tunnels ORDER BY name"))?
                    .query_map([], read_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        Ok(rows.into_iter().map(|row| self.view(row)).collect())
    }

    pub async fn get_tunnel(&self, name: &str) -> Result<Tunnel, TunnelError> {
        let owned = name.to_owned();
        let row = self.db.call(move |conn| select_one(conn, &owned)).await?;
        let row = row.ok_or_else(|| TunnelError::NotFound(name.to_owned()))?;
        Ok(self.view(row))
    }

    pub async fn create_tunnel(
        &self,
        name: &str,
        description: &str,
    ) -> Result<(Tunnel, u128), TunnelError> {
        self.rules.validate(name)?;
        validate_description(description)?;

        let _guard = self.tunnel_writes.lock().await;
        let token: u128 = rand::random();
        let inserted = insert_tunnel(&self.db, name, token, description).await?;
        if !inserted {
            return Err(TunnelError::Exists(name.to_owned()));
        }
        self.routes_mut()
            .insert(name.to_owned(), token, Totals::default());
        Ok((self.get_tunnel(name).await?, token))
    }

    pub async fn update_description(
        &self,
        name: &str,
        description: &str,
    ) -> Result<Tunnel, TunnelError> {
        validate_description(description)?;
        let (owned, description) = (name.to_owned(), description.to_owned());
        let changed = self
            .db
            .call(move |conn| {
                conn.execute(
                    "UPDATE tunnels SET description = ?2 WHERE name = ?1",
                    params![owned, description],
                )
            })
            .await?;
        if changed == 0 {
            return Err(TunnelError::NotFound(name.to_owned()));
        }
        self.get_tunnel(name).await
    }

    /// Deletes the tunnel, its stats, and drops its live connector.
    pub async fn delete_tunnel(&self, name: &str) -> Result<(), TunnelError> {
        let _guard = self.tunnel_writes.lock().await;
        let owned = name.to_owned();
        let deleted = self
            .db
            .call(move |conn| {
                let tx = conn.transaction()?;
                let n = tx.execute("DELETE FROM tunnels WHERE name = ?1", [&owned])?;
                tx.execute("DELETE FROM stats_minute WHERE tunnel = ?1", [&owned])?;
                tx.execute("DELETE FROM stats_hour WHERE tunnel = ?1", [&owned])?;
                tx.commit()?;
                Ok(n)
            })
            .await?;
        if deleted == 0 {
            return Err(TunnelError::NotFound(name.to_owned()));
        }

        let removed = self.routes_mut().remove(name);
        if let Some(connector) = removed.and_then(|r| r.connector) {
            connector.close("Tunnel deleted");
        }
        Ok(())
    }

    pub fn tunnel_token(&self, name: &str) -> Result<u128, TunnelError> {
        self.routes()
            .get(name)
            .map(|r| r.token)
            .ok_or_else(|| TunnelError::NotFound(name.to_owned()))
    }

    /// Issues a new token; the connector using the old one is disconnected.
    pub async fn rotate_token(&self, name: &str) -> Result<u128, TunnelError> {
        let _guard = self.tunnel_writes.lock().await;
        let token: u128 = rand::random();
        let owned = name.to_owned();
        let changed = self
            .db
            .call(move |conn| {
                conn.execute(
                    "UPDATE tunnels SET token = ?2 WHERE name = ?1",
                    params![owned, token.to_string()],
                )
            })
            .await?;
        if changed == 0 {
            return Err(TunnelError::NotFound(name.to_owned()));
        }

        let dropped = self.routes_mut().set_token(name, token);
        if let Some(connector) = dropped {
            connector.close("Token rotated");
        }
        Ok(token)
    }

    /// Drops the live connector; it may reconnect with its token.
    pub fn disconnect(&self, name: &str) -> Result<(), TunnelError> {
        let mut routes = self.routes_mut();
        if routes.get(name).is_none() {
            return Err(TunnelError::NotFound(name.to_owned()));
        }
        if let Some(connector) = routes.take_connector(name) {
            connector.close("Disconnected from panel");
        }
        Ok(())
    }

    pub async fn mark_connected(&self, name: &str) {
        let (owned, now) = (name.to_owned(), db::now());
        let res = self
            .db
            .call(move |conn| {
                conn.execute(
                    "UPDATE tunnels SET last_connected_at = ?2 WHERE name = ?1",
                    params![owned, now],
                )
            })
            .await;
        if let Err(e) = res {
            tracing::warn!("Failed to update last_connected_at for {name}: {e}");
        }
    }
}

fn load_tokens(conn: &mut Connection) -> rusqlite::Result<Vec<(String, u128, Totals)>> {
    conn.prepare("SELECT name, token, bytes_in, bytes_out, requests FROM tunnels")?
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                db::parse_token(1, row.get(1)?)?,
                stats::totals_from(row, 2)?,
            ))
        })?
        .collect()
}

/// Returns `false` if a tunnel with that name already exists.
async fn insert_tunnel(
    db: &Db,
    name: &str,
    token: u128,
    description: &str,
) -> Result<bool, DbError> {
    let (name, description) = (name.to_owned(), description.to_owned());
    db.call(move |conn| {
        let res = conn.execute(
            "INSERT INTO tunnels (name, token, description, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, token.to_string(), description, db::now()],
        );
        match res {
            Ok(_) => Ok(true),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == ErrorCode::ConstraintViolation =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    })
    .await
}

/// Format of the pre-0.4 `domains.json`.
#[derive(Deserialize)]
struct LegacyDomains {
    domains: HashMap<String, u128>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<String>,
}

/// One-time import of `domains.json` into an empty database. Only entries
/// named exactly `<label>.<DOMAIN>` with a valid label are kept; the file is
/// renamed to `domains.json.imported` afterwards.
pub async fn import_legacy_domains(
    db: &Db,
    rules: &NameRules,
    path: &Path,
) -> anyhow::Result<Option<ImportReport>> {
    if !path.exists() {
        return Ok(None);
    }
    let existing: i64 = db
        .call(|conn| conn.query_row("SELECT count(*) FROM tunnels", [], |r| r.get(0)))
        .await?;
    if existing > 0 {
        tracing::warn!(
            "{} exists but the database already has tunnels; not importing it",
            path.display()
        );
        return Ok(None);
    }

    let legacy: LegacyDomains = serde_json::from_str(&tokio::fs::read_to_string(path).await?)?;
    let mut report = ImportReport::default();
    let mut valid = Vec::new();
    let mut entries: Vec<_> = legacy.domains.into_iter().collect();
    entries.sort();
    for (domain, token) in entries {
        match rules.name_of(&domain).filter(|n| rules.validate(n).is_ok()) {
            Some(name) => {
                report.imported.push(name.to_owned());
                valid.push((name.to_owned(), token));
            }
            None => {
                tracing::warn!("Skipping legacy domain {domain:?}: not a valid <name>.<DOMAIN>");
                report.skipped.push(domain);
            }
        }
    }

    // All or nothing: a partial import would block the retry on next start.
    db.call(move |conn| {
        let tx = conn.transaction()?;
        let now = db::now();
        for (name, token) in &valid {
            tx.execute(
                "INSERT INTO tunnels (name, token, description, created_at) VALUES (?1, ?2, '', ?3)",
                params![name, token.to_string(), now],
            )?;
        }
        tx.commit()
    })
    .await?;

    let mut renamed = path.as_os_str().to_owned();
    renamed.push(".imported");
    tokio::fs::rename(path, &renamed).await?;
    tracing::info!(
        "Imported {} tunnels from {} ({} skipped)",
        report.imported.len(),
        path.display(),
        report.skipped.len()
    );
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fkm-proxy-test-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn imports_only_valid_subdomains() {
        let dir = tempdir();
        let path = dir.join("domains.json");
        std::fs::write(
            &path,
            r#"{"domains":{
                "wls.fkmtime.com": 1,
                "debica.fkmtime.com": 340282366920938463463374607431768211455,
                "panel.fkmtime.com": 3,
                "127.0.0.1:5173": 4,
                "https://cfl.fkmtime.com": 5,
                "x@example.com": 6,
                "a.b.fkmtime.com": 7,
                "Upper.fkmtime.com": 8
            }}"#,
        )
        .unwrap();

        let db = Db::open_in_memory().unwrap();
        let rules = NameRules::new("fkmtime.com", "panel.fkmtime.com");
        let report = import_legacy_domains(&db, &rules, &path)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(report.imported, ["debica", "wls"]);
        assert_eq!(report.skipped.len(), 6);
        assert!(!path.exists());
        assert!(dir.join("domains.json.imported").exists());

        let tokens = db.call(load_tokens).await.unwrap();
        assert!(
            tokens
                .iter()
                .any(|(n, t, _)| n == "debica" && *t == u128::MAX)
        );

        // A second run is a no-op: the file is gone.
        assert!(
            import_legacy_domains(&db, &rules, &path)
                .await
                .unwrap()
                .is_none()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn import_skipped_when_db_has_tunnels() {
        let dir = tempdir();
        let path = dir.join("domains.json");
        std::fs::write(&path, r#"{"domains":{"wls.fkmtime.com": 1}}"#).unwrap();

        let db = Db::open_in_memory().unwrap();
        insert_tunnel(&db, "other", 2, "").await.unwrap();
        let rules = NameRules::new("fkmtime.com", "fkmtime.com");
        assert!(
            import_legacy_domains(&db, &rules, &path)
                .await
                .unwrap()
                .is_none()
        );
        assert!(path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
