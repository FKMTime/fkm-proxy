use crate::{
    access::AccessVerifier,
    api_keys::{NewKey, Scope, Scopes},
    db::Db,
    state::{AppState, Config},
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use fkm_proxy::utils::{
    certs::{cert_from_str, compute_fingerprint, key_from_str, load_certs, load_keys},
    parse_socketaddr,
};
use rcgen::CertifiedKey;
use std::{net::SocketAddr, path::Path, path::PathBuf, sync::Arc, time::Duration};
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};
use tracing_subscriber::EnvFilter;

mod access;
mod api;
mod api_keys;
#[cfg(test)]
mod api_tests;
mod audit;
mod auth;
mod db;
mod names;
mod panel;
mod routes;
mod ssh;
mod state;
mod stats;
mod tunnel;
mod tunnels;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None, subcommand_negates_reqs = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[arg(
        short,
        long,
        default_value = "./data",
        env = "CONFIG_PATH",
        global = true
    )]
    config_path: PathBuf,

    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create an API key, print it once and exit.
    CreateApiKey(CreateApiKeyArgs),
}

#[derive(clap::Args, Debug)]
struct CreateApiKeyArgs {
    #[arg(long)]
    name: String,

    /// Repeatable, e.g. `--scope tunnels:read --scope stats:read`.
    #[arg(long = "scope", value_enum, required_unless_present = "all_scopes")]
    scopes: Vec<Scope>,

    #[arg(long, conflicts_with = "scopes")]
    all_scopes: bool,

    /// RFC 3339 timestamp, e.g. 2027-01-01T00:00:00Z.
    #[arg(long)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(clap::Args, Debug)]
struct ServeArgs {
    #[arg(long, value_parser = parse_socketaddr, default_value = "127.0.0.1:2222", env = "BIND_SSH")]
    bind_ssh: Option<SocketAddr>,

    #[arg(long, value_parser = parse_socketaddr, default_value = "127.0.0.1:80", env = "BIND_NONSSL")]
    bind_nonssl: SocketAddr,

    #[arg(long, value_parser = parse_socketaddr, default_value = "127.0.0.1:443", env = "BIND_SSL")]
    bind_ssl: SocketAddr,

    #[arg(long, env = "DISPLAY_SSL_PORT")]
    display_ssl_port: Option<u16>,

    #[arg(long, env = "DISPLAY_NONSSL_PORT")]
    display_nonssl_port: Option<u16>,

    #[arg(long, value_parser = parse_socketaddr, default_value = "0.0.0.0:6969", env = "BIND_CONNECTOR")]
    bind_connector: SocketAddr,

    #[arg(short, long, env = "DOMAIN", required = true)]
    domain: Option<String>,

    #[arg(long, env = "PANEL_DOMAIN")]
    panel_domain: Option<String>,

    /// Milliseconds a connector has to open a requested tunnel. Over TCP that
    /// is a new TCP + TLS handshake through the venue uplink, which takes
    /// seconds when the uplink is busy.
    #[arg(short, long, default_value_t = 10_000, env = "TUNNEL_TIMEOUT")]
    tunnel_timeout: u64,

    #[arg(long)]
    generate_cert: bool,

    /// Cloudflare Access team domain, e.g. `myteam.cloudflareaccess.com`.
    #[arg(long, env = "CF_ACCESS_TEAM_DOMAIN")]
    cf_access_team_domain: Option<String>,

    /// Cloudflare Access application audience (AUD) tag.
    #[arg(long, env = "CF_ACCESS_AUD")]
    cf_access_aud: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.config_path)
        .with_context(|| format!("creating {}", cli.config_path.display()))?;
    let db = Db::open(&cli.config_path.join(db::DB_FILE))?;

    match cli.command {
        Some(Command::CreateApiKey(args)) => create_api_key(&db, args).await,
        None => serve(cli.serve, &cli.config_path, db).await,
    }
}

async fn create_api_key(db: &Db, args: CreateApiKeyArgs) -> Result<()> {
    let new = NewKey {
        name: args.name,
        scopes: if args.all_scopes {
            Scopes::all()
        } else {
            args.scopes.into_iter().collect()
        },
        expires_at: args.expires_at,
    };
    new.validate().map_err(anyhow::Error::msg)?;
    let (key, secret) = api_keys::create(db, new, "cli").await?;
    audit::record(db, "cli", audit::Action::ApiKeyCreate, &key.name, None).await;
    println!("{secret}");
    let scopes: Vec<_> = key.scopes.iter().map(Scope::as_str).collect();
    eprintln!(
        "Created API key {:?} ({}, id {}). It is shown only once.",
        key.name,
        scopes.join(" "),
        key.id
    );
    Ok(())
}

async fn serve(args: ServeArgs, config_path: &Path, db: Db) -> Result<()> {
    let domain = args.domain.context("--domain is required")?;
    let panel_domain = args.panel_domain.unwrap_or_else(|| domain.clone());

    let visitor_tls = visitor_tls(args.generate_cert, &domain, config_path)?;
    let connector_tls = connector_tls()?;
    let access = access_verifier(args.cf_access_team_domain, args.cf_access_aud)?;

    let config = Config {
        domain,
        panel_domain,
        tunnel_timeout: Duration::from_millis(args.tunnel_timeout),
        http_port: args.display_nonssl_port.unwrap_or(args.bind_nonssl.port()),
        https_port: args.display_ssl_port.unwrap_or(args.bind_ssl.port()),
        connector_port: args.bind_connector.port(),
        ssh_port: args.bind_ssh.map(|a| a.port()),
    };
    let state = AppState::new(config, db, access);

    tunnels::import_legacy_domains(&state.db, &state.rules, &config_path.join("domains.json"))
        .await
        .context("importing domains.json")?;
    let count = state.load_routes().await?;
    tracing::info!("Loaded {count} tunnels");

    tunnel::spawn(
        state.clone(),
        tunnel::Listeners {
            http: args.bind_nonssl,
            https: args.bind_ssl,
            connector: args.bind_connector,
        },
        visitor_tls,
        connector_tls,
    );
    tokio::spawn(stats::run_sampler(state.clone()));
    if let Some(bind) = args.bind_ssh {
        ssh::spawn(bind, ssh_key(config_path).await?, state.clone());
    }

    shutdown_signal().await?;
    state.flush_stats(stats::current_minute()).await;
    Ok(())
}

async fn shutdown_signal() -> Result<()> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = sigterm.recv() => tracing::info!("Received SIGTERM, stopping server!"),
        _ = tokio::signal::ctrl_c() => tracing::info!("Received SIGINT, stopping server!"),
    }
    Ok(())
}

fn access_verifier(
    team_domain: Option<String>,
    audience: Option<String>,
) -> Result<Option<AccessVerifier>> {
    match (team_domain, audience) {
        (Some(team), Some(aud)) => Ok(Some(AccessVerifier::new(&team, &aud)?)),
        (None, None) => {
            tracing::warn!(
                "CF_ACCESS_TEAM_DOMAIN/CF_ACCESS_AUD not set: Cloudflare Access login is disabled, only API keys work"
            );
            Ok(None)
        }
        _ => anyhow::bail!("CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD must be set together"),
    }
}

/// TLS for visitors and the panel: the domain's certificate, or a
/// self-signed one with `--generate-cert`.
fn visitor_tls(generate: bool, domain: &str, config_path: &Path) -> Result<TlsAcceptor> {
    let (certs, key) = if generate {
        let CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![domain.to_owned()])?;
        (
            cert_from_str(&cert.pem())?,
            key_from_str(&signing_key.serialize_pem())?,
        )
    } else {
        (
            load_certs(&config_path.join("certs.pem"))?,
            load_keys(&config_path.join("privkey.pem"))?,
        )
    };
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Self-signed TLS for connectors; clients pin it by fingerprint.
fn connector_tls() -> Result<TlsAcceptor> {
    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["proxy.lan".to_owned()])?;
    let certs = cert_from_str(&cert.pem())?;
    let key = key_from_str(&signing_key.serialize_pem())?;
    tracing::info!(
        "Connector cert fingerprint (SHA-256): {}",
        compute_fingerprint(&certs[0])
    );
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn ssh_key(config_path: &Path) -> Result<russh::keys::PrivateKey> {
    let path = config_path.join("ssh.key");
    if path.exists() {
        let data = tokio::fs::read(&path).await?;
        return Ok(russh::keys::PrivateKey::from_openssh(&data)?);
    }
    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)?;
    tokio::fs::write(&path, key.to_openssh(russh::keys::ssh_key::LineEnding::LF)?).await?;
    Ok(key)
}
