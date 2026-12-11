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
/// `last_used_at` is written at most this often per key.
const LAST_USED_RESOLUTION: i64 = 60;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Tunnels,
    Admin,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Tunnels => "tunnels",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Role::Admin),
            "tunnels" => Some(Role::Tunnels),
            _ => None,
        }
    }

    /// `admin` can do everything `tunnels` can.
    pub fn allows(self, required: Role) -> bool {
        self >= required
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    pub last_used_at: Option<DateTime<Utc>>,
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

const COLUMNS: &str = "id, name, role, prefix, created_at, created_by, last_used_at, expires_at";

fn read_key(row: &rusqlite::Row) -> rusqlite::Result<ApiKey> {
    let role: String = row.get(2)?;
    Ok(ApiKey {
        id: row.get(0)?,
        name: row.get(1)?,
        role: Role::parse(&role).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                format!("unknown role {role:?}").into(),
            )
        })?,
        prefix: row.get(3)?,
        created_at: db::to_datetime(row.get(4)?),
        created_by: row.get(5)?,
        last_used_at: row.get::<_, Option<i64>>(6)?.map(db::to_datetime),
        expires_at: row.get::<_, Option<i64>>(7)?.map(db::to_datetime),
    })
}

/// Creates a key and returns it with the secret, which is never stored.
pub async fn create(
    db: &Db,
    name: &str,
    role: Role,
    expires_at: Option<DateTime<Utc>>,
    created_by: &str,
) -> Result<(ApiKey, String), DbError> {
    let secret = generate_key();
    let key = ApiKey {
        id: hex(&rand::random::<[u8; 16]>()),
        name: name.to_owned(),
        role,
        prefix: secret[..DISPLAY_PREFIX_LEN].to_owned(),
        created_at: db::to_datetime(db::now()),
        created_by: created_by.to_owned(),
        last_used_at: None,
        expires_at,
    };
    let (row, hash) = (key.clone(), hash_key(&secret));
    db.call(move |conn| {
        conn.execute(
            &format!("INSERT INTO api_keys ({COLUMNS}, key_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
            params![
                row.id,
                row.name,
                row.role.as_str(),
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
mod tests {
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

    #[test]
    fn role_ordering() {
        assert!(Role::Admin.allows(Role::Tunnels));
        assert!(Role::Admin.allows(Role::Admin));
        assert!(Role::Tunnels.allows(Role::Tunnels));
        assert!(!Role::Tunnels.allows(Role::Admin));
    }

    #[tokio::test]
    async fn create_authenticate_delete() {
        let db = Db::open_in_memory().unwrap();
        let (key, secret) = create(&db, "ci", Role::Tunnels, None, "cli").await.unwrap();
        assert_eq!(key.prefix, &secret[..8]);

        let found = authenticate(&db, &secret).await.unwrap().unwrap();
        assert_eq!(
            (found.id.as_str(), found.role),
            (key.id.as_str(), Role::Tunnels)
        );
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
        let (_, secret) = create(&db, "old", Role::Admin, Some(past), "cli")
            .await
            .unwrap();
        assert!(authenticate(&db, &secret).await.unwrap().is_none());
    }
}
