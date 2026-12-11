//! Handler tests through the full panel router (auth, scopes, headers).

use crate::{
    access::{self, AccessVerifier},
    api_keys::{self, Scope, tests::new_key},
    db::Db,
    panel,
    state::{AppState, Config},
};
use axum::{Router, body::Body};
use http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

fn state(access: Option<AccessVerifier>) -> AppState {
    let config = Config {
        domain: "fkmtime.com".into(),
        panel_domain: "panel.fkmtime.com".into(),
        tunnel_timeout: Duration::from_millis(100),
        http_port: 80,
        https_port: 443,
        connector_port: 6969,
        ssh_port: Some(2222),
    };
    AppState::new(config, Db::open_in_memory().unwrap(), access)
}

async fn key(state: &AppState, name: &str, scopes: &[Scope]) -> String {
    api_keys::create(&state.db, new_key(name, scopes), "test")
        .await
        .unwrap()
        .1
}

struct Req {
    method: Method,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Option<Value>,
}

fn req(method: Method, path: &str) -> Req {
    Req {
        method,
        path: path.into(),
        headers: vec![],
        body: None,
    }
}

impl Req {
    fn bearer(mut self, key: &str) -> Self {
        self.headers
            .push(("authorization", format!("Bearer {key}")));
        self
    }

    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn json(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    async fn send(self, app: &Router) -> (StatusCode, http::HeaderMap, Value) {
        let mut builder = Request::builder().method(self.method).uri(self.path);
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        let body = match self.body {
            Some(json) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let res = app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let (parts, body) = res.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (parts.status, parts.headers, value)
    }
}

#[tokio::test]
async fn health_needs_no_auth() {
    let app = panel::app(state(None));
    let (status, _, body) = req(Method::GET, "/api/v1/health").send(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") })
    );
}

#[tokio::test]
async fn auth_required() {
    let app = panel::app(state(None));
    for r in [
        req(Method::GET, "/api/v1/tunnels"),
        req(Method::GET, "/api/v1/tunnels").bearer(&api_keys::generate_key()),
        req(Method::GET, "/api/v1/tunnels").header("authorization", "Basic abc"),
        req(Method::GET, "/api/v1/me").header("cf-access-jwt-assertion", "x.y.z"),
    ] {
        let (status, _, body) = r.send(&app).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "unauthorized");
    }
}

#[tokio::test]
async fn each_endpoint_needs_its_scope() {
    use Scope::*;
    let state = state(None);
    let app = panel::app(state.clone());
    let rows: &[(Method, &str, Option<Value>, &[Scope])] = &[
        (Method::GET, "/tunnels", None, &[TunnelsRead]),
        (Method::GET, "/tunnels/wls", None, &[TunnelsRead]),
        (
            Method::POST,
            "/tunnels",
            Some(json!({ "name": "new" })),
            &[TunnelsWrite, TunnelsTokens],
        ),
        (
            Method::PATCH,
            "/tunnels/wls",
            Some(json!({ "description": "x" })),
            &[TunnelsWrite],
        ),
        (
            Method::POST,
            "/tunnels/wls/disconnect",
            None,
            &[TunnelsWrite],
        ),
        (Method::DELETE, "/tunnels/wls", None, &[TunnelsWrite]),
        (Method::GET, "/tunnels/wls/token", None, &[TunnelsTokens]),
        (
            Method::POST,
            "/tunnels/wls/rotate-token",
            None,
            &[TunnelsTokens],
        ),
        (Method::GET, "/stats", None, &[StatsRead]),
        (Method::GET, "/tunnels/wls/stats", None, &[StatsRead]),
        (Method::GET, "/api-keys", None, &[ApiKeysManage]),
        (
            Method::POST,
            "/api-keys",
            Some(json!({ "name": "x", "scopes": ["api_keys:manage"] })),
            &[ApiKeysManage],
        ),
        (Method::DELETE, "/api-keys/{id}", None, &[ApiKeysManage]),
        (Method::GET, "/audit-log", None, &[AuditRead]),
    ];

    for (method, path, body, scope) in rows {
        _ = state.create_tunnel("wls", "").await;
        let target = new_key("target", &[ApiKeysManage]);
        let (target, _) = api_keys::create(&state.db, target, "test").await.unwrap();
        let path = format!("/api/v1{}", path.replace("{id}", &target.id));
        // Allowed with exactly the required scopes; denied when any one is missing.
        let mut cases = vec![(scope.to_vec(), true)];
        for missing in scope.iter() {
            let others = Scope::ALL.into_iter().filter(|s| s != missing).collect();
            cases.push((others, false));
        }

        for (scopes, allowed) in cases {
            let key = key(&state, "k", &scopes).await;
            let mut r = req(method.clone(), &path).bearer(&key);
            if let Some(body) = body {
                r = r.json(body.clone());
            }
            let (status, _, body) = r.send(&app).await;
            if allowed {
                assert!(
                    status.is_success(),
                    "{method} {path} with {scope:?}: {status} {body}"
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{method} {path} without {scope:?}"
                );
                assert_eq!(body["error"]["code"], "forbidden");
            }
        }
    }

    // Meta routes need only a valid key.
    let key = key(&state, "ci", &[AuditRead]).await;
    for path in ["/api/v1/me", "/api/v1/server"] {
        let (status, _, _) = req(Method::GET, path).bearer(&key).send(&app).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    let (_, _, mut body) = req(Method::GET, "/api/v1/me").bearer(&key).send(&app).await;
    assert!(body["identity"].as_str().unwrap().starts_with("ci#"));
    body["identity"] = json!("ci");
    assert_eq!(
        body,
        json!({ "auth": "api_key", "identity": "ci", "scopes": ["audit:read"] })
    );
}

#[tokio::test]
async fn keys_cannot_grant_or_revoke_beyond_their_own() {
    use Scope::*;
    let state = state(None);
    let app = panel::app(state.clone());
    let manager = key(&state, "manager", &[ApiKeysManage, TunnelsRead]).await;
    let create = |body: Value| {
        req(Method::POST, "/api/v1/api-keys")
            .bearer(&manager)
            .json(body)
    };

    for (body, status) in [
        (
            json!({ "name": "a", "scopes": ["tunnels:read"] }),
            StatusCode::CREATED,
        ),
        (
            json!({ "name": "b", "scopes": ["tunnels:write"] }),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({ "name": "c", "scopes": [] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "d", "scopes": ["admin"] }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (s, _, b) = create(body.clone()).send(&app).await;
        assert_eq!(s, status, "{body} -> {b}");
    }

    let wider = new_key("wider", &[TunnelsRead, AuditRead]);
    let (wider, _) = api_keys::create(&state.db, wider, "test").await.unwrap();
    let narrower = new_key("narrower", &[TunnelsRead]);
    let (narrower, _) = api_keys::create(&state.db, narrower, "test").await.unwrap();
    let revoke = |id: &str| req(Method::DELETE, &format!("/api/v1/api-keys/{id}")).bearer(&manager);
    assert_eq!(revoke(&wider.id).send(&app).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        revoke(&narrower.id).send(&app).await.0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn create_rotate_delete_flow() {
    let state = state(None);
    let key = key(&state, "admin", &Scope::ALL).await;
    let app = panel::app(state.clone());

    let (status, _, body) = req(Method::POST, "/api/v1/tunnels")
        .bearer(&key)
        .json(json!({ "name": "wls", "description": "Warsaw" }))
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let tunnel = &body["tunnel"];
    assert_eq!(tunnel["domain"], "wls.fkmtime.com");
    assert_eq!(tunnel["online"], false);
    assert_eq!(tunnel["connector"], Value::Null);
    assert_eq!(
        tunnel["totals"],
        json!({ "bytes_in": 0, "bytes_out": 0, "requests": 0 })
    );
    assert_eq!(tunnel["rate"], json!({ "bytes_in": 0, "bytes_out": 0 }));
    let token = body["token"].as_str().unwrap().to_owned();
    assert_eq!(state.tunnel_token("wls").unwrap().to_string(), token);

    for (name, code, status) in [
        ("wls", "tunnel_exists", StatusCode::CONFLICT),
        ("Bad_Name", "invalid_name", StatusCode::BAD_REQUEST),
        ("panel", "reserved_name", StatusCode::BAD_REQUEST),
    ] {
        let (s, _, body) = req(Method::POST, "/api/v1/tunnels")
            .bearer(&key)
            .json(json!({ "name": name }))
            .send(&app)
            .await;
        assert_eq!(
            (s, body["error"]["code"].as_str()),
            (status, Some(code)),
            "{name}"
        );
    }

    let (_, _, body) = req(Method::GET, "/api/v1/tunnels/wls/token")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(body["token"], token);

    let (status, _, body) = req(Method::POST, "/api/v1/tunnels/wls/rotate-token")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);
    let rotated = body["token"].as_str().unwrap();
    assert_ne!(rotated, token);
    assert_eq!(state.tunnel_token("wls").unwrap().to_string(), rotated);

    let (status, _, body) = req(Method::PATCH, "/api/v1/tunnels/wls")
        .bearer(&key)
        .json(json!({ "description": "Warsaw Open" }))
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["tunnel"]["description"], "Warsaw Open");

    let (status, _, body) = req(Method::GET, "/api/v1/tunnels/wls/stats?range=7d")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["bucket_seconds"], 3600);
    assert_eq!(body["series"].as_array().unwrap().len(), 168);

    let (status, _, body) = req(Method::GET, "/api/v1/stats")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["rate"], json!({ "bytes_in": 0, "bytes_out": 0 }));

    let (status, _, _) = req(Method::GET, "/api/v1/stats?range=1y")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = req(Method::DELETE, "/api/v1/tunnels/wls")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, body) = req(Method::GET, "/api/v1/tunnels/wls")
        .bearer(&key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
    assert!(state.tunnel_token("wls").is_err());

    let (_, _, body) = req(Method::GET, "/api/v1/audit-log")
        .bearer(&key)
        .send(&app)
        .await;
    let actions: Vec<_> = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let actor = e["actor"].as_str().unwrap();
            (
                e["action"].as_str().unwrap(),
                actor.split('#').next().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actions,
        [
            ("tunnel.delete", "key:admin"),
            ("tunnel.update", "key:admin"),
            ("tunnel.rotate_token", "key:admin"),
            ("tunnel.create", "key:admin"),
        ]
    );
}

#[tokio::test]
async fn api_key_management() {
    let state = state(None);
    let key = key(&state, "admin", &Scope::ALL).await;
    let app = panel::app(state);

    let (status, _, body) = req(Method::POST, "/api/v1/api-keys")
        .bearer(&key)
        .json(json!({ "name": "backend", "scopes": ["tunnels:read", "stats:read"] }))
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let new_key = body["key"].as_str().unwrap().to_owned();
    let id = body["api_key"]["id"].as_str().unwrap().to_owned();
    let created_by = body["api_key"]["created_by"].as_str().unwrap();
    assert!(created_by.starts_with("key:admin#"), "{created_by}");
    assert_eq!(body["api_key"]["prefix"], new_key[..8]);

    let (status, _, _) = req(Method::GET, "/api/v1/tunnels")
        .bearer(&new_key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = req(Method::POST, "/api/v1/api-keys")
        .bearer(&key)
        .json(json!({ "name": "x", "scopes": ["root"] }))
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let path = format!("/api/v1/api-keys/{id}");
    let (status, _, _) = req(Method::DELETE, &path).bearer(&key).send(&app).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = req(Method::GET, "/api/v1/tunnels")
        .bearer(&new_key)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn access_cookie_mutations_need_csrf_header() {
    let (verifier, _) = access::tests::verifier().await;
    let app = panel::app(state(Some(verifier)));
    let jwt = access::tests::sign(access::tests::claims("me@example.com"), access::tests::KID);
    let cookie = format!("CF_Authorization={jwt}");
    let create = |name: &str| req(Method::POST, "/api/v1/tunnels").json(json!({ "name": name }));

    let (status, _, body) = req(Method::GET, "/api/v1/me")
        .header("cookie", &cookie)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "auth": "access",
            "identity": "me@example.com",
            "scopes": Scope::ALL.map(Scope::as_str),
        })
    );

    // Cloudflare also sets the assertion header on browser requests.
    let (status, _, body) = create("a")
        .header("cookie", &cookie)
        .header("cf-access-jwt-assertion", &jwt)
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");

    let (status, _, _) = create("a")
        .header("cookie", &cookie)
        .header("x-requested-with", "fkm-panel")
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, _) = create("b")
        .header("cf-access-jwt-assertion", &jwt)
        .send(&app)
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "header-only clients need no CSRF header"
    );
}

#[tokio::test]
async fn panel_responses_have_security_headers() {
    let app = panel::app(state(None));
    for path in [
        "/",
        "/tunnels/wls",
        "/api/v1/health",
        "/api/v1/nope",
        "/api/other",
    ] {
        let (_, headers, _) = req(Method::GET, path).send(&app).await;
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .starts_with("default-src 'self'; script-src 'self';"),
            "{path}"
        );
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    let (status, headers, _) = req(Method::GET, "/tunnels/wls").send(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");

    let (status, _, body) = req(Method::GET, "/api/other").send(&app).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    let state = state(None);
    let key = key(&state, "admin", &Scope::ALL).await;
    let app = panel::app(state);
    let (status, _, _) = req(Method::POST, "/api/v1/tunnels")
        .bearer(&key)
        .json(json!({ "name": "a", "description": "x".repeat(70 * 1024) }))
        .send(&app)
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn keys_cannot_outlive_their_creator() {
    let state = state(None);
    let mut creator = new_key("short", &Scope::ALL);
    let limit = chrono::Utc::now() + chrono::Duration::hours(1);
    creator.expires_at = Some(limit);
    let (_, key) = api_keys::create(&state.db, creator, "test").await.unwrap();
    let app = panel::app(state);

    let create = |expires_at: Option<chrono::DateTime<chrono::Utc>>| {
        req(Method::POST, "/api/v1/api-keys")
            .bearer(&key)
            .json(json!({ "name": "copy", "scopes": ["tunnels:read"], "expires_at": expires_at }))
    };
    let later = limit + chrono::Duration::minutes(1);
    for expires_at in [None, Some(later)] {
        let (status, _, _) = create(expires_at).send(&app).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{expires_at:?}");
    }
    let sooner = limit - chrono::Duration::minutes(1);
    let (status, _, _) = create(Some(sooner)).send(&app).await;
    assert_eq!(status, StatusCode::CREATED);
}
