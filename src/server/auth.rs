//! Request authentication for `/api/v1`: API keys first, then Cloudflare Access.

use crate::{
    api::ApiError,
    api_keys::{self, Scope, Scopes},
    state::AppState,
};
use axum::extract::FromRequestParts;
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method, header, request::Parts};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

const ACCESS_HEADER: &str = "cf-access-jwt-assertion";
const ACCESS_COOKIE: &str = "CF_Authorization";
const CSRF_HEADER: &str = "x-requested-with";
const CSRF_VALUE: &str = "fkm-panel";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Access,
    ApiKey,
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub method: AuthMethod,
    /// Access email, or the API key's name.
    pub name: String,
    pub scopes: Scopes,
    /// Set for API keys that expire; keys they create may not outlive them.
    pub expires_at: Option<DateTime<Utc>>,
}

impl Identity {
    /// The audit log actor: the email, or `key:<name>#<id prefix>` (names aren't unique).
    pub fn actor(&self) -> String {
        match self.method {
            AuthMethod::Access => self.name.clone(),
            AuthMethod::ApiKey => format!("key:{}", self.name),
        }
    }

    pub fn require(&self, scope: Scope) -> Result<(), ApiError> {
        if self.scopes.contains(scope) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "This action needs the {} scope",
                scope.as_str()
            )))
        }
    }
}

impl FromRequestParts<AppState> for Identity {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        if let Some(value) = parts.headers.get(header::AUTHORIZATION) {
            return api_key_identity(value.to_str().ok(), state).await;
        }
        access_identity(&parts.headers, &parts.method, state).await
    }
}

async fn api_key_identity(value: Option<&str>, state: &AppState) -> Result<Identity, ApiError> {
    let presented = value
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthorized)?;
    let key = api_keys::authenticate(&state.db, presented.trim())
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(Identity {
        method: AuthMethod::ApiKey,
        name: format!("{}#{}", key.name, &key.id[..8]),
        scopes: key.scopes,
        expires_at: key.expires_at,
    })
}

async fn access_identity(
    headers: &HeaderMap,
    method: &Method,
    state: &AppState,
) -> Result<Identity, ApiError> {
    let verifier = state.access.as_ref().ok_or_else(ApiError::unauthorized)?;
    let cookies = access_cookies(headers);
    let header = headers.get(ACCESS_HEADER).and_then(|v| v.to_str().ok());
    // Several cookies can share the name (a tunnel subdomain can set one on the
    // parent domain), so a junk value must not shadow the real session.
    let mut email = None;
    for token in header.into_iter().chain(cookies.iter().copied()) {
        match verifier.verify(token).await {
            Ok(e) => {
                email = Some(e);
                break;
            }
            Err(e) => tracing::debug!("Rejected Access token: {e}"),
        }
    }
    let email = email.ok_or_else(ApiError::unauthorized)?;
    let cookie = cookies.first();

    // Cloudflare adds the header to browser requests too, so any request that
    // carries the session cookie is treated as cookie-authenticated.
    if cookie.is_some() && is_mutation(method) && !has_csrf_header(headers) {
        return Err(ApiError::forbidden(
            "Missing X-Requested-With header for cookie-authenticated request",
        ));
    }

    Ok(Identity {
        method: AuthMethod::Access,
        name: email,
        scopes: Scopes::all(),
        expires_at: None,
    })
}

fn access_cookies(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == ACCESS_COOKIE).then_some(value)
        })
        .collect()
}

fn is_mutation(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn has_csrf_header(headers: &HeaderMap) -> bool {
    headers.get(CSRF_HEADER).is_some_and(|v| v == CSRF_VALUE)
}

/// TCP peer of the panel connection, inserted by the panel server.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

/// Client IP for the audit log: `CF-Connecting-IP` (the panel host sits
/// behind Cloudflare), else the TCP peer.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub Option<IpAddr>);

impl<S: Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let forwarded = parts
            .headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let peer = parts.extensions.get::<PeerAddr>().map(|p| p.0.ip());
        Ok(ClientIp(forwarded.or(peer)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_every_access_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "a=b; CF_Authorization=junk; c=d; CF_Authorization=tok.en.x"
                .parse()
                .unwrap(),
        );
        assert_eq!(access_cookies(&headers), ["junk", "tok.en.x"]);
        headers.insert(header::COOKIE, "CF_Authorizationx=1".parse().unwrap());
        assert!(access_cookies(&headers).is_empty());
    }

    #[test]
    fn mutations_need_csrf() {
        assert!(is_mutation(&Method::POST));
        assert!(is_mutation(&Method::PATCH));
        assert!(is_mutation(&Method::DELETE));
        assert!(!is_mutation(&Method::GET));
    }
}
