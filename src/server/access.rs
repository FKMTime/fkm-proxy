//! Cloudflare Access JWT verification (RS256 against the team's JWKS).

use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::sync::Mutex;

/// HTTPS client on the ring provider with the system trust store.
fn http_client() -> anyhow::Result<reqwest::Client> {
    let provider = Arc::new(fkm_proxy::utils::certs::crypto_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(10))
        .build()?)
}

/// Unknown `kid`s trigger a JWKS refetch at most this often.
const REFETCH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum AccessError {
    #[error("invalid Access token: {0}")]
    Invalid(#[from] jsonwebtoken::errors::Error),

    #[error("Access token signed with unknown key")]
    UnknownKey,

    #[error("Access token has no email or common_name")]
    NoIdentity,

    #[error("fetching Access certs failed: {0}")]
    Fetch(#[from] reqwest::Error),
}

#[derive(Deserialize)]
struct Claims {
    email: Option<String>,
    /// Set instead of `email` for service tokens.
    common_name: Option<String>,
}

pub struct AccessVerifier {
    jwks_url: String,
    validation: Validation,
    http: reqwest::Client,
    keys: RwLock<HashMap<String, DecodingKey>>,
    last_fetch: Mutex<Option<Instant>>,
}

impl AccessVerifier {
    pub fn new(team_domain: &str, audience: &str) -> anyhow::Result<Self> {
        let team_domain = team_domain.trim_end_matches('/');
        let team_domain = team_domain.strip_prefix("https://").unwrap_or(team_domain);
        Self::with_urls(
            format!("https://{team_domain}"),
            format!("https://{team_domain}/cdn-cgi/access/certs"),
            audience,
        )
    }

    fn with_urls(issuer: String, jwks_url: String, audience: &str) -> anyhow::Result<Self> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[issuer]);
        validation.validate_nbf = true;
        Ok(Self {
            jwks_url,
            validation,
            http: http_client()?,
            keys: RwLock::default(),
            last_fetch: Mutex::default(),
        })
    }

    /// Verifies the token and returns the identity (email) it was issued to.
    pub async fn verify(&self, token: &str) -> Result<String, AccessError> {
        let kid = jsonwebtoken::decode_header(token)?
            .kid
            .ok_or(AccessError::UnknownKey)?;
        let key = match self.key(&kid) {
            Some(key) => key,
            None => {
                self.refresh().await?;
                self.key(&kid).ok_or(AccessError::UnknownKey)?
            }
        };

        let claims = jsonwebtoken::decode::<Claims>(token, &key, &self.validation)?.claims;
        claims
            .email
            .or(claims.common_name)
            .ok_or(AccessError::NoIdentity)
    }

    fn key(&self, kid: &str) -> Option<DecodingKey> {
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        keys.get(kid).cloned()
    }

    /// Refetches the JWKS unless that happened within [`REFETCH_INTERVAL`].
    async fn refresh(&self) -> Result<(), AccessError> {
        let mut last_fetch = self.last_fetch.lock().await;
        if last_fetch.is_some_and(|at| at.elapsed() < REFETCH_INTERVAL) {
            return Ok(());
        }
        *last_fetch = Some(Instant::now());

        let jwks: JwkSet = self
            .http
            .get(&self.jwks_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let keys: HashMap<_, _> = jwks
            .keys
            .iter()
            .filter_map(|jwk| {
                let kid = jwk.common.key_id.clone()?;
                Some((kid, DecodingKey::from_jwk(jwk).ok()?))
            })
            .collect();
        tracing::info!("Loaded {} Cloudflare Access signing keys", keys.len());
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub const ISSUER: &str = "https://team.cloudflareaccess.com";
    pub const AUD: &str = "test-aud";
    pub const KID: &str = "test-kid";
    const PRIVATE_KEY: &[u8] = include_bytes!("testdata/access_test_key.pem");
    const MODULUS: &str = include_str!("testdata/access_test_key.n");

    pub fn sign(claims: serde_json::Value, kid: &str) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_owned());
        let key = EncodingKey::from_rsa_pem(PRIVATE_KEY).unwrap();
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    pub fn claims(email: &str) -> serde_json::Value {
        let now = chrono::Utc::now().timestamp();
        json!({ "email": email, "aud": [AUD], "iss": ISSUER, "iat": now, "nbf": now - 5, "exp": now + 300 })
    }

    /// Serves the test JWKS on a loopback port; returns the verifier and a fetch counter.
    pub async fn verifier() -> (AccessVerifier, Arc<AtomicUsize>) {
        let fetches = Arc::new(AtomicUsize::new(0));
        let counter = fetches.clone();
        let jwks = json!({ "keys": [{
            "kid": KID, "kty": "RSA", "alg": "RS256", "use": "sig",
            "e": "AQAB", "n": MODULUS.trim(),
        }]});
        let app = Router::new().route(
            "/certs",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                let jwks = jwks.clone();
                async move { axum::Json(jwks) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let verifier =
            AccessVerifier::with_urls(ISSUER.into(), format!("http://{addr}/certs"), AUD).unwrap();
        (verifier, fetches)
    }

    #[tokio::test]
    async fn accepts_valid_token() {
        let (v, fetches) = verifier().await;
        let token = sign(claims("a@example.com"), KID);
        assert_eq!(v.verify(&token).await.unwrap(), "a@example.com");
        assert_eq!(v.verify(&token).await.unwrap(), "a@example.com");
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "keys are cached");
    }

    #[tokio::test]
    async fn rejects_bad_claims() {
        let (v, _) = verifier().await;
        let now = chrono::Utc::now().timestamp();
        let cases = [
            ("aud", json!(["other"])),
            ("iss", json!("https://evil.cloudflareaccess.com")),
            ("exp", json!(now - 600)),
            ("nbf", json!(now + 600)),
        ];
        for (field, value) in cases {
            let mut c = claims("a@example.com");
            c[field] = value;
            let err = v.verify(&sign(c, KID)).await.unwrap_err();
            assert!(matches!(err, AccessError::Invalid(_)), "{field}: {err}");
        }
    }

    #[tokio::test]
    async fn rejects_tampered_token() {
        let (v, _) = verifier().await;
        let token = sign(claims("a@example.com"), KID);
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = sign(claims("admin@example.com"), KID);
        parts[1] = forged.split('.').nth(1).unwrap();
        assert!(v.verify(&parts.join(".")).await.is_err());
        assert!(v.verify("not-a-jwt").await.is_err());
    }

    #[tokio::test]
    async fn unknown_kid_refetch_is_rate_limited() {
        let (v, fetches) = verifier().await;
        for _ in 0..3 {
            let err = v.verify(&sign(claims("a@example.com"), "rotated")).await;
            assert!(matches!(err, Err(AccessError::UnknownKey)));
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}
