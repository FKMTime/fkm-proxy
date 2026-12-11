//! Latency and throughput of the tunnel under bad networks.
//!
//! `cargo test --release --test bench -- --ignored --nocapture`
//!
//! Prints a markdown table (also appended to `$GITHUB_STEP_SUMMARY` when
//! set). Faults sit on the connector link only (client <-> server), which is
//! the venue Wi-Fi in production; visitors talk to the server directly.
//!
//! With passwordless sudo, delay and loss come from `tc netem` on every
//! packet from or to the server's connector port on loopback (`lo` set to
//! MTU 1500 with segmentation offloads off for the run, then restored).
//! Without it the test relay adds the delay (TCP throughput is then not end
//! to end, since the relay terminates TCP) and TCP loss rows are skipped.
//! `FKM_BENCH_FILTER=quic,50 ms` runs only matching rows.

mod common;

use common::{netem, relay::Faults, *};
use std::{fmt::Write as _, time::Duration};
use tokio::time::{Instant, timeout};

const SAMPLES: usize = 100;
const WORKERS: usize = 4;
/// Download size; throughput is measured over at most `WINDOW`.
const DOWNLOAD: usize = 256 * 1024 * 1024;
const WINDOW: Duration = Duration::from_secs(10);

struct Case {
    name: &'static str,
    transport: Transport,
    rtt: Duration,
    jitter: Duration,
    /// Packet loss in percent.
    loss: f64,
    /// Shared uplink cap with a bulk transfer running during the samples.
    busy_uplink: Option<u64>,
}

struct Row {
    case: String,
    transport: Transport,
    p50: Duration,
    p95: Duration,
    p99: Duration,
    failed: usize,
    throughput: Option<f64>,
    note: String,
    via: &'static str,
}

fn ms(d: Duration) -> String {
    format!("{:.0}", d.as_secs_f64() * 1000.0)
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let i = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i]
}

/// Latency and loss go into netem when it is available, with the client
/// connected straight to the server: the relay terminates TCP, so its delay
/// would not slow the client's TCP windows down, and as a user-space UDP
/// forwarder it caps QUIC well below the kernel. The busy uplink needs the
/// relay's shared queue; without netem the relay is the fallback (QUIC only
/// for loss; TCP throughput is then not end to end).
async fn run(case: &Case, netem_ok: bool) -> Row {
    let use_netem = netem_ok && case.busy_uplink.is_none();
    let env = if use_netem {
        Env::start_direct(case.transport).await
    } else {
        Env::start(case.transport).await
    };
    let half = |d: Duration| d.as_secs_f64() * 500.0;
    let mut spec = String::new();
    if use_netem && !case.rtt.is_zero() {
        spec += &format!("delay {}ms", half(case.rtt));
        if !case.jitter.is_zero() {
            // With a rate set, netem queues packets behind each other, so
            // jitter does not reorder them (reordering looks like loss to QUIC).
            spec += &format!(" {}ms rate 10gbit", half(case.jitter));
        }
    }
    if use_netem && case.loss > 0.0 {
        spec += &format!(" loss {}%", case.loss);
    }
    let _netem = if spec.is_empty() {
        None
    } else {
        Some(netem::Netem::apply(env.server.connector.port(), &spec).await)
    };
    if !use_netem {
        let mut faults = Faults::rtt(case.rtt, case.jitter);
        faults.bandwidth = case.busy_uplink;
        faults.loss = case.loss / 100.0;
        env.relay.set(faults);
    }
    let via = if !spec.is_empty() {
        "netem"
    } else if case.busy_uplink.is_some() || !case.rtt.is_zero() || case.loss > 0.0 {
        "relay"
    } else {
        "–"
    };
    // Warm-up: connections, TLS session state, the server's routing.
    for _ in 0..3 {
        _ = timeout(Duration::from_secs(15), env.hello()).await;
    }

    let (http, https) = (env.server.http, env.server.https);
    let bulk = case.busy_uplink.map(|bw| {
        let size = bw * 600; // longer than the samples take
        tokio::spawn(async move {
            _ = visit_at(http, https, &format!("/bytes/{size}"), false).await;
        })
    });

    let mut workers = Vec::new();
    for w in 0..WORKERS {
        workers.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for _ in (w..SAMPLES).step_by(WORKERS) {
                let r = timeout(
                    Duration::from_secs(15),
                    visit_at(http, https, "/hello", false),
                )
                .await;
                out.push(match r {
                    Ok(Ok(r)) if r.status == 200 && r.body == b"hello" => Some(r.ttfb),
                    _ => None,
                });
            }
            out
        }));
    }
    let mut ttfb = Vec::new();
    let mut failed = 0;
    for w in workers {
        for s in w.await.unwrap() {
            match s {
                Some(t) => ttfb.push(t),
                None => failed += 1,
            }
        }
    }
    if let Some(bulk) = bulk {
        bulk.abort();
    }
    ttfb.sort();

    let (throughput, mut note) = if case.busy_uplink.is_some() {
        (None, String::new())
    } else {
        match throughput(http).await {
            Ok(t) => (Some(t), String::new()),
            Err(e) => (None, format!("download failed: {e}")),
        }
    };
    if let Some(n) = &_netem
        && !n.per_packet()
    {
        note.push_str(" (loss on 64 KiB GSO segments)");
    }

    Row {
        case: case.name.into(),
        transport: case.transport,
        p50: pct(&ttfb, 0.50),
        p95: pct(&ttfb, 0.95),
        p99: pct(&ttfb, 0.99),
        failed,
        throughput,
        note,
        via,
    }
}

/// Downloads for up to [`WINDOW`]; checks the bytes and returns MB/s.
async fn throughput(http: std::net::SocketAddr) -> anyhow::Result<f64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = connect(http, None).await?;
    let start = Instant::now();
    let req =
        format!("GET /bytes/{DOWNLOAD} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut data = Vec::with_capacity(DOWNLOAD + 4096);
    let mut buf = vec![0; 256 * 1024];
    while start.elapsed() < WINDOW {
        match timeout(WINDOW.saturating_sub(start.elapsed()), s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => data.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e.into()),
        }
    }
    let elapsed = start.elapsed();
    let head = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("no response head"))?;
    let body = &data[head + 4..];
    anyhow::ensure!(body == &payload(body.len())[..], "corrupted body");
    Ok(body.len() as f64 / elapsed.as_secs_f64() / 1e6)
}

fn cases() -> Vec<Case> {
    let mut v = Vec::new();
    let ms = Duration::from_millis;
    for transport in [Transport::Tcp, Transport::Quic] {
        let base = |name, rtt, jitter, loss| Case {
            name,
            transport,
            rtt,
            jitter,
            loss,
            busy_uplink: None,
        };
        v.push(base("clean", ms(0), ms(0), 0.0));
        v.push(base("50 ms RTT", ms(50), ms(0), 0.0));
        v.push(base("150 ms RTT ± 30 ms", ms(150), ms(30), 0.0));
        v.push(base("50 ms RTT, 1 % loss", ms(50), ms(0), 1.0));
        v.push(base("50 ms RTT, 5 % loss", ms(50), ms(0), 5.0));
        v.push(Case {
            busy_uplink: Some(1_000_000),
            ..base("50 ms RTT, busy 1 MB/s uplink", ms(50), ms(0), 0.0)
        });
    }
    v
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
async fn bench() {
    let netem = netem::available();
    let mut table = String::from(
        "| transport | link | via | TTFB p50 ms | p95 ms | p99 ms | failed | download MB/s |\n|---|---|---|---:|---:|---:|---:|---:|\n",
    );
    // FKM_BENCH_FILTER=quic,50 ms runs only rows whose label contains all parts.
    let filter = std::env::var("FKM_BENCH_FILTER")
        .unwrap_or_default()
        .to_lowercase();
    for case in cases() {
        let label = format!("{:?} {}", case.transport, case.name).to_lowercase();
        if !filter.split(',').all(|f| label.contains(f.trim())) {
            continue;
        }
        // The relay terminates TCP, so it cannot drop TCP packets.
        if case.transport == Transport::Tcp && case.loss > 0.0 && !netem {
            writeln!(
                table,
                "| {:?} | {} | | | | | | skipped (needs sudo tc netem) |",
                case.transport, case.name
            )
            .unwrap();
            continue;
        }
        let row = run(&case, netem).await;
        let line = format!(
            "| {:?} | {} | {} | {} | {} | {} | {}/{SAMPLES} | {} |",
            row.transport,
            row.case,
            row.via,
            ms(row.p50),
            ms(row.p95),
            ms(row.p99),
            row.failed,
            match (row.throughput, row.note.as_str()) {
                (Some(t), _) => format!("{t:.1}"),
                (None, "") => "–".into(),
                (None, note) => note.into(),
            }
        );
        eprintln!("{line}");
        table.push_str(&line);
        table.push('\n');
    }
    let report = format!(
        "### fkm-proxy tunnel benchmark\n\n{SAMPLES} requests ({WORKERS} at a time) per row; faults on the connector link only (netem: kernel delay/loss on the connector port; relay: the test relay, needed for the shared uplink queue); download MB/s = one stream over {WINDOW:?}.\n\n{table}"
    );
    println!("{report}");
    if let Ok(path) = std::env::var("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        writeln!(f, "{report}").unwrap();
    }
}
