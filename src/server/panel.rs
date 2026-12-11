//! The panel host: `/api/v1` plus the embedded SvelteKit SPA, served with
//! hyper over a connection the tunnel listener already accepted.

use crate::{api, auth::PeerAddr, state::AppState};
use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    response::{IntoResponse, Response},
};
use http::{HeaderValue, Method, StatusCode, Uri, header};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rust_embed::RustEmbed;
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use tower::ServiceExt;

/// The built panel needs nothing inline.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
    connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const BODY_LIMIT: usize = 64 * 1024;
/// Also bounds idle keep-alive connections, since hyper applies it to every request.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(20);
const IMMUTABLE_PREFIX: &str = "_app/immutable/";
const NOT_BUILT_HTML: &str = "<!doctype html><title>fkm-proxy</title>\
    <p>The panel was not built into this binary. The API is available at <code>/api/v1</code>.</p>";

#[derive(RustEmbed)]
#[folder = "panel/build"]
#[allow_missing = true]
struct Assets;

pub fn app(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api::router())
        .fallback(static_file)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::map_response(with_security_headers))
        .with_state(state)
}

async fn with_security_headers(mut res: Response) -> Response {
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

fn index_html() -> String {
    Assets::get("index.html")
        .map(|f| String::from_utf8_lossy(&f.data).into_owned())
        .unwrap_or_else(|| NOT_BUILT_HTML.to_owned())
}

async fn static_file(method: Method, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return api::ApiError::not_found("No such API endpoint").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    match Assets::get(path).filter(|_| !path.is_empty()) {
        Some(file) => {
            let cache = if path.starts_with(IMMUTABLE_PREFIX) {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            (
                [
                    (header::CONTENT_TYPE, mime.as_ref()),
                    (header::CACHE_CONTROL, cache),
                ],
                file.data,
            )
                .into_response()
        }
        // SPA fallback: client-side routing handles the path.
        None => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            index_html(),
        )
            .into_response(),
    }
}

/// Serves the panel app on one accepted (TLS) connection.
pub async fn serve<S>(stream: S, peer: SocketAddr, app: Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = app.map_request(move |mut req: http::Request<_>| {
        req.extensions_mut().insert(PeerAddr(peer));
        req
    });
    let res = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(service))
        .await;
    if let Err(e) = res {
        tracing::debug!("Panel connection from {peer} ended: {e}");
    }
}

/// Answers every request on a plain-HTTP connection with a 301 to https.
pub async fn serve_https_redirect<S>(stream: S, peer: SocketAddr, https_port: u16)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let location = https_location(&req, https_port);
        async move {
            let res = Response::builder()
                .status(StatusCode::MOVED_PERMANENTLY)
                .header(header::LOCATION, location)
                .body(Body::empty());
            Ok::<_, Infallible>(res.unwrap_or_default())
        }
    });
    let res = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if let Err(e) = res {
        tracing::debug!("HTTP redirect connection from {peer} ended: {e}");
    }
}

fn https_location<B>(req: &http::Request<B>, https_port: u16) -> String {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let port = if https_port == 443 {
        String::new()
    } else {
        format!(":{https_port}")
    };
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    format!("https://{host}{port}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_location() {
        let req = http::Request::get("/a?b=1")
            .header("host", "panel.example.com:80")
            .body(())
            .unwrap();
        assert_eq!(https_location(&req, 443), "https://panel.example.com/a?b=1");
        assert_eq!(
            https_location(&req, 8443),
            "https://panel.example.com:8443/a?b=1"
        );
    }
}
