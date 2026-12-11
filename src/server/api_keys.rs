//! API keys: `fkm_` + 32 random bytes (base64url), stored only as SHA-256.

use crate::db::{self, Db, DbError};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const KEY_PREFIX: &str = "fkm_";
/// `fkm_` + base64url(32 bytes) without padding.
const KEY_LEN: usize = KEY_PREFIX.len() + 43;
const DISPLAY_PREFIX_LEN: usize = 8;
const MAX_NAME_LEN: usize = 64;
/// `last_used_at` is written at most this often per key.
const LAST_USED_RESOLUTION: i64 = 60;

/// A permission an API key can hold; see docs/api.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum Scope {
    #[serde(rename = "tunnels:read")]
    #[value(name = "tunnels:read")]
    TunnelsRead,
    #[serde(rename = "tunnels:write")]
    #[value(name = "tunnels:write")]
    TunnelsWrite,
    #[serde(rename = "tunnels:tokens")]
    #[value(name = "tunnels:tokens")]
    TunnelsTokens,
    #[serde(rename = "stats:read")]
    #[value(name = "stats:read")]
    StatsRead,
    #[serde(rename = "api_keys:manage")]
    #[value(name = "api_keys:manage")]
    ApiKeysManage,
    #[serde(rename = "audit:read")]
    #[value(name = "audit:read")]
    AuditRead,
}

impl Scope {
    pub const ALL: [Scope; 6] = [
        Scope::TunnelsRead,
        Scope::TunnelsWrite,
        Scope::TunnelsTokens,
        Scope::StatsRead,
        Scope::ApiKeysManage,
        Scope::AuditRead,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::TunnelsRead => "tunnels:read",
            Scope::TunnelsWrite => "tunnels:write",
            Scope::TunnelsTokens => "tunnels:tokens",
            Scope::StatsRead => "stats:read",
            Scope::ApiKeysManage => "api_keys:manage",
            Scope::AuditRead => "audit:read",
        }
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A set of scopes; serialized as a list of scope strings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scopes(u8);

impl Scopes {
    pub fn all() -> Self {
        Scope::ALL.into_iter().collect()
    }

    pub fn contains(self, scope: Scope) -> bool {
        self.0 & scope.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn is_subset_of(self, other: Scopes) -> bool {
        self.0 & !other.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Scope> {
        Scope::ALL.into_iter().filter(move |s| self.contains(*s))
    }

    /// Stored as a comma-separated list.
    fn to_db(self) -> String {
        self.iter().map(Scope::as_str).collect::<Vec<_>>().join(",")
    }

    fn from_db(text: &str) -> Option<Self> {
        text.split(',')
            .filter(|s| !s.is_empty())
            .map(|s| Scope::ALL.into_iter().find(|scope| scope.as_str() == s))
            .collect()
    }
}

impl FromIterator<Scope> for Scopes {
    fn from_iter<I: IntoIterator<Item = Scope>>(iter: I) -> Self {
        Scopes(iter.into_iter().fold(0, |acc, s| acc | s.bit()))
    }
}

impl Serialize for Scopes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for Scopes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Vec::<Scope>::deserialize(d)?.into_iter().collect())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub scopes: Scopes,
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// What a caller chooses when creating a key.
#[derive(Debug, Clone, Deserialize)]
pub struct NewKey {
    pub name: String,
    pub scopes: Scopes,
    pub expires_at: Option<DateTime<Utc>>,
}

pub fn generate_key() -> String {
    let bytes: [u8; 32] = rand::random();
    format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub fn hash_key(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

fn looks_like_key(key: &str) -> bool {
    key.len() == KEY_LEN && key.starts_with(KEY_PREFIX)
}

const COLUMNS: &str = "id, name, scopes, prefix, created_at, created_by, last_used_at, expires_at";

fn read_key(row: &rusqlite::Row) -> rusqlite::Result<ApiKey> {
    let scopes: String = row.get(2)?;
    Ok(ApiKey {
        id: row.get(0)?,
        name: row.get(1)?,
        scopes: Scopes::from_db(&scopes).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                format!("unknown scope in {scopes:?}").into(),
            )
        })?,
        prefix: row.get(3)?,
        created_at: db::to_datetime(row.get(4)?),
        created_by: row.get(5)?,
        last_used_at: row.get::<_, Option<i64>>(6)?.map(db::to_datetime),
        expires_at: row.get::<_, Option<i64>>(7)?.map(db::to_datetime),
    })
}

impl NewKey {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() || self.name.chars().count() > MAX_NAME_LEN {
            return Err(format!("API key name must be 1-{MAX_NAME_LEN} characters"));
        }
        if self.scopes.is_empty() {
            return Err("scopes must not be empty".into());
        }
        if self.expires_at.is_some_and(|t| t <= Utc::now()) {
            return Err("expires_at must be in the future".into());
        }
        Ok(())
    }
}

/// Creates a key and returns it with the secret, which is never stored.
pub async fn create(db: &Db, new: NewKey, created_by: &str) -> Result<(ApiKey, String), DbError> {
    let secret = generate_key();
    let key = ApiKey {
        id: hex(&rand::random::<[u8; 16]>()),
        name: new.name,
        scopes: new.scopes,
        prefix: secret[..DISPLAY_PREFIX_LEN].to_owned(),
        created_at: db::to_datetime(db::now()),
        created_by: created_by.to_owned(),
        last_used_at: None,
        expires_at: new.expires_at,
    };
    let (row, hash) = (key.clone(), hash_key(&secret));
    db.call(move |conn| {
        conn.execute(
            &format!("INSERT INTO api_keys ({COLUMNS}, key_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
            params![
                row.id,
                row.name,
                row.scopes.to_db(),
                row.prefix,
                row.created_at.timestamp(),
                row.created_by,
                Option::<i64>::None,
                row.expires_at.map(|t| t.timestamp()),
                hash.as_slice(),
            ],
        )
    })
    .await?;
    Ok((key, secret))
}

pub async fn list(db: &Db) -> Result<Vec<ApiKey>, DbError> {
    db.call(|conn| {
        conn.prepare(&format!(
            "SELECT {COLUMNS} FROM api_keys ORDER BY created_at, id"
        ))?
        .query_map([], read_key)?
        .collect()
    })
    .await
}

pub async fn get(db: &Db, id: &str) -> Result<Option<ApiKey>, DbError> {
    let id = id.to_owned();
    db.call(move |conn| {
        conn.query_row(
            &format!("SELECT {COLUMNS} FROM api_keys WHERE id = ?1"),
            [id],
            read_key,
        )
        .optional()
    })
    .await
}

/// Returns the deleted key's name, or `None` if it didn't exist.
pub async fn delete(db: &Db, id: &str) -> Result<Option<String>, DbError> {
    let id = id.to_owned();
    db.call(move |conn| {
        conn.query_row(
            "DELETE FROM api_keys WHERE id = ?1 RETURNING name",
            [id],
            |r| r.get(0),
        )
        .optional()
    })
    .await
}

/// Looks a presented key up by hash, rejecting expired keys, and records use.
pub async fn authenticate(db: &Db, presented: &str) -> Result<Option<ApiKey>, DbError> {
    if !looks_like_key(presented) {
        return Ok(None);
    }
    let hash = hash_key(presented);
    let now = db::now();
    db.call(move |conn| {
        let key = conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM api_keys WHERE key_hash = ?1"),
                [hash.as_slice()],
                read_key,
            )
            .optional()?;
        let Some(key) = key.filter(|k| k.expires_at.is_none_or(|e| e.timestamp() > now)) else {
            return Ok(None);
        };
        conn.execute(
            "UPDATE api_keys SET last_used_at = ?2
             WHERE id = ?1 AND (last_used_at IS NULL OR last_used_at <= ?3)",
            params![key.id, now, now - LAST_USED_RESOLUTION],
        )?;
        Ok(Some(key))
    })
    .await
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn key_format() {
        let key = generate_key();
        assert!(looks_like_key(&key), "{key}");
        assert!(
            key[4..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_ne!(generate_key(), key);
    }

    #[test]
    fn hash_is_sha256() {
        assert_eq!(
            hex(&hash_key("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    pub fn new_key(name: &str, scopes: &[Scope]) -> NewKey {
        NewKey {
            name: name.into(),
            scopes: scopes.iter().copied().collect(),
            expires_at: None,
        }
    }

    #[test]
    fn scope_sets() {
        let read: Scopes = [Scope::TunnelsRead, Scope::StatsRead].into_iter().collect();
        assert!(read.is_subset_of(Scopes::all()));
        assert!(!Scopes::all().is_subset_of(read));
        assert!(Scopes::default().is_empty());
        assert_eq!(read.to_db(), "tunnels:read,stats:read");
        assert_eq!(Scopes::from_db(&read.to_db()), Some(read));
        assert_eq!(Scopes::from_db(""), Some(Scopes::default()));
        assert_eq!(Scopes::from_db("tunnels:read,root"), None);
        assert_eq!(
            serde_json::to_value(read).unwrap(),
            serde_json::json!(["tunnels:read", "stats:read"])
        );
        assert!(serde_json::from_str::<Scopes>(r#"["admin"]"#).is_err());
    }

    #[tokio::test]
    async fn create_authenticate_delete() {
        let db = Db::open_in_memory().unwrap();
        let (key, secret) = create(&db, new_key("ci", &[Scope::TunnelsRead]), "cli")
            .await
            .unwrap();
        assert_eq!(key.prefix, &secret[..8]);

        let found = authenticate(&db, &secret).await.unwrap().unwrap();
        assert_eq!(found.id, key.id);
        assert_eq!(found.scopes, [Scope::TunnelsRead].into_iter().collect());
        assert_eq!(get(&db, &key.id).await.unwrap().unwrap().name, "ci");
        let listed = list(&db).await.unwrap();
        assert!(listed[0].last_used_at.is_some());

        assert!(authenticate(&db, &generate_key()).await.unwrap().is_none());
        assert!(authenticate(&db, "fkm_short").await.unwrap().is_none());

        assert_eq!(delete(&db, &key.id).await.unwrap().as_deref(), Some("ci"));
        assert!(authenticate(&db, &secret).await.unwrap().is_none());
        assert!(delete(&db, &key.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_key_is_rejected() {
        let db = Db::open_in_memory().unwrap();
        let past = Utc::now() - chrono::Duration::minutes(1);
        let mut new = new_key("old", &Scope::ALL);
        new.expires_at = Some(past);
        let (_, secret) = create(&db, new, "cli").await.unwrap();
        assert!(authenticate(&db, &secret).await.unwrap().is_none());
    }
}
