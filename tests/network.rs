//! End-to-end tests of the tunnel protocol through a fault-injecting relay.
//! Run: `cargo test --test network`.

mod common;

use common::{
    relay::{Cut, Faults},
    *,
};
use std::time::Duration;
use tokio::time::{Instant, timeout};

/// Every test gets a hard limit, so a hang fails instead of stalling CI.
macro_rules! limit {
    ($secs:expr, $body:expr) => {
        timeout(Duration::from_secs($secs), $body)
            .await
            .expect("test exceeded its time limit")
    };
}

async fn basic_traffic(transport: Transport) {
    let env = Env::start(transport).await;
    env.hello().await.unwrap();

    let r = visit(&env.server, "/hello", true).await.unwrap();
    assert_eq!((r.status, r.text().as_str()), (200, "hello"));

    for tls in [false, true] {
        let mut ws = ws_open(&env.server, tls).await.unwrap();
        for i in 0..20 {
            ws_echo(&mut ws, format!("msg {i}").as_bytes())
                .await
                .unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_https_ws_tcp() {
    limit!(30, basic_traffic(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_https_ws_quic() {
    limit!(30, basic_traffic(Transport::Quic));
}

async fn large_download(transport: Transport) {
    let env = Env::start(transport).await;
    let n = 32 * 1024 * 1024;
    let expected = sha256(&payload(n));
    for tls in [false, true] {
        let r = visit(&env.server, &format!("/bytes/{n}"), tls)
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body.len(), n);
        assert_eq!(sha256(&r.body), expected, "corrupted download (tls={tls})");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_download_tcp() {
    limit!(60, large_download(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn large_download_quic() {
    limit!(60, large_download(Transport::Quic));
}

/// Same as above with latency and a bandwidth cap on the connector link.
#[tokio::test(flavor = "multi_thread")]
async fn download_under_latency_and_cap() {
    limit!(90, async {
        for transport in [Transport::Tcp, Transport::Quic] {
            let env = Env::start(transport).await;
            env.relay.set(Faults {
                bandwidth: Some(4 * 1024 * 1024),
                ..Faults::rtt(Duration::from_millis(80), Duration::from_millis(20))
            });
            let n = 4 * 1024 * 1024;
            let r = visit(&env.server, &format!("/bytes/{n}"), true)
                .await
                .unwrap();
            assert_eq!(sha256(&r.body), sha256(&payload(n)), "{transport:?}");
        }
    });
}

async fn blackhole_goes_offline(transport: Transport) {
    let env = Env::start(transport).await;
    env.hello().await.unwrap();

    env.relay.blackhole(true);
    let took = env.server.wait_offline(Duration::from_secs(25)).await;
    eprintln!("{transport:?}: offline after {took:?}");

    // Visitors now get the error page at once instead of waiting.
    let start = Instant::now();
    let r = visit(&env.server, "/hello", false).await.unwrap();
    assert!(r.text().contains(OFFLINE_MSG), "{}", r.text());
    assert!(start.elapsed() < Duration::from_secs(1));

    // Network back: the client reconnects and the tunnel works again.
    env.relay.blackhole(false);
    let took = env.server.wait_online(Duration::from_secs(10)).await;
    eprintln!("{transport:?}: online again after {took:?}");
    wait_for("tunnel works", Duration::from_secs(5), || async {
        env.hello().await.is_ok()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn blackhole_goes_offline_and_recovers_tcp() {
    limit!(60, blackhole_goes_offline(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn blackhole_goes_offline_and_recovers_quic() {
    limit!(60, blackhole_goes_offline(Transport::Quic));
}

/// The link drops for longer than the client's own ping deadline (30 s), so
/// the client gives up first and redials while the network is still down.
#[tokio::test(flavor = "multi_thread")]
async fn long_outage_recovers_tcp() {
    limit!(90, async {
        let env = Env::start(Transport::Tcp).await;
        env.relay.blackhole(true);
        tokio::time::sleep(Duration::from_secs(40)).await;
        env.relay.blackhole(false);
        let took = env.server.wait_online(Duration::from_secs(10)).await;
        eprintln!("online again {took:?} after the outage");
        wait_for("tunnel works", Duration::from_secs(5), || async {
            env.hello().await.is_ok()
        })
        .await;
    });
}

async fn cut_recovers(transport: Transport, mode: Cut) {
    let env = Env::start(transport).await;
    let before = env.server.tunnel().await["connector"]["remote_addr"].clone();
    env.hello().await.unwrap();

    env.relay.cut(mode);
    let took = wait_for("tunnel works after cut", Duration::from_secs(5), || async {
        env.hello().await.is_ok() && env.server.tunnel().await["connector"]["remote_addr"] != before
    })
    .await;
    eprintln!("{transport:?} {mode:?}: working again after {took:?}");
    assert!(env.server.online().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn rst_recovers_tcp() {
    limit!(30, cut_recovers(Transport::Tcp, Cut::Rst));
}

#[tokio::test(flavor = "multi_thread")]
async fn fin_recovers_tcp() {
    limit!(30, cut_recovers(Transport::Tcp, Cut::Fin));
}

/// QUIC "cut" = NAT rebinding: the client's packets arrive from a new port.
/// The link is idle when it rebinds, so the server only learns the new port
/// once the connector sends something on its own.
#[tokio::test(flavor = "multi_thread")]
async fn nat_rebinding_quic() {
    limit!(30, async {
        let env = Env::start(Transport::Quic).await;
        env.hello().await.unwrap();
        // Let the last ACKs land: a cut that beats them makes the client
        // retransmit from the new port, which hides a silent connector.
        tokio::time::sleep(Duration::from_millis(500)).await;
        env.relay.cut(Cut::Rst);
        wait_for(
            "tunnel works after rebinding",
            Duration::from_secs(5),
            || async { env.hello().await.is_ok() },
        )
        .await;
    });
}

/// 10x (3 s down / 5 s up): every request made while the link is up works.
async fn flaps(transport: Transport) {
    let env = Env::start(transport).await;
    let (down, up) = (Duration::from_secs(3), Duration::from_secs(5));
    let mut failures = Vec::new();
    let mut ok = 0;
    for round in 0..10 {
        env.relay.blackhole(true);
        tokio::time::sleep(down).await;
        env.relay.blackhole(false);
        let up_at = Instant::now();
        // Requests in flight when the link went down may fail; give the
        // backlog 500 ms, then everything must work until shortly before the
        // next outage.
        tokio::time::sleep(Duration::from_millis(500)).await;
        while up_at.elapsed() < up - Duration::from_secs(1) {
            let start = Instant::now();
            match timeout(Duration::from_secs(3), env.hello()).await {
                Ok(Ok(_)) => ok += 1,
                Ok(Err(e)) => failures.push(format!("round {round} +{:?}: {e:#}", start - up_at)),
                Err(_) => failures.push(format!("round {round} +{:?}: hung", start - up_at)),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(env.server.online().await);
    assert!(
        failures.is_empty(),
        "{ok} ok, failures:\n{}",
        failures.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn flaps_tcp() {
    limit!(150, flaps(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn flaps_quic() {
    limit!(150, flaps(Transport::Quic));
}

/// 50 parallel visitors over a 100 ms ± 30 ms link all get through.
async fn concurrent(transport: Transport, n: usize) {
    let env = Env::start(transport).await;
    env.relay.set(Faults::rtt(
        Duration::from_millis(100),
        Duration::from_millis(30),
    ));
    let (http, https) = (env.server.http, env.server.https);
    let results = futures_join_all((0..n).map(|i| async move {
        let r = visit_at(http, https, "/hello", i % 2 == 0).await;
        r.map(|r| (r.status, r.ttfb))
    }))
    .await;
    let mut failures = Vec::new();
    let mut worst = Duration::ZERO;
    for r in results {
        match r {
            Ok((200, ttfb)) => worst = worst.max(ttfb),
            other => failures.push(format!("{other:?}")),
        }
    }
    eprintln!("{transport:?}: {n} parallel, worst ttfb {worst:?}");
    assert!(
        failures.is_empty(),
        "{} failed: {failures:?}",
        failures.len()
    );
}

async fn futures_join_all<F: std::future::Future + Send + 'static>(
    futs: impl Iterator<Item = F>,
) -> Vec<F::Output>
where
    F::Output: Send,
{
    let mut set = Vec::new();
    for f in futs {
        set.push(tokio::spawn(f));
    }
    let mut out = Vec::new();
    for h in set {
        out.push(h.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_visitors_tcp() {
    limit!(30, concurrent(Transport::Tcp, 50));
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_visitors_quic() {
    limit!(30, concurrent(Transport::Quic, 50));
}

/// A websocket idle across several server ping rounds keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn long_lived_websocket() {
    limit!(60, async {
        for transport in [Transport::Tcp, Transport::Quic] {
            let env = Env::start(transport).await;
            let mut ws = ws_open(&env.server, true).await.unwrap();
            ws_echo(&mut ws, b"first").await.unwrap();
            tokio::time::sleep(Duration::from_secs(22)).await;
            ws_echo(&mut ws, b"after idle").await.unwrap();
        }
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_token_rejected() {
    limit!(30, async {
        let backend = Backend::start().await;
        let server = Server::start().await;
        for quic in [false, true] {
            let mut client = Client::start(server.connector, backend.addr, TOKEN + 1, quic);
            wait_for("client exits", Duration::from_secs(10), || {
                let exited = client.exited().is_some();
                async move { exited }
            })
            .await;
            assert!(client.log().contains("Wrong token"), "{}", client.log());
            assert!(!server.online().await);
        }
    });
}

/// A second client with the same token takes over, and the two don't keep
/// kicking each other off.
async fn replace_connector(transport: Transport) {
    let mut env = Env::start(transport).await;
    let first = env.server.tunnel().await["connector"]["remote_addr"].clone();
    let _second = env.new_client();
    wait_for("second connector", Duration::from_secs(10), || async {
        env.server.tunnel().await["connector"]["remote_addr"] != first
    })
    .await;
    let taken_over = env.server.tunnel().await["connector"]["remote_addr"].clone();
    // The replaced client stops instead of reconnecting.
    wait_for("first client exits", Duration::from_secs(5), || {
        let exited = env.client.exited().is_some();
        async move { exited }
    })
    .await;
    // Stable for a while: no flapping between the two.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        env.hello().await.unwrap();
        assert_eq!(
            env.server.tunnel().await["connector"]["remote_addr"],
            taken_over,
            "connectors keep replacing each other"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_connector_tcp() {
    limit!(40, replace_connector(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_connector_quic() {
    limit!(40, replace_connector(Transport::Quic));
}

/// A real outage (every packet dropped by the kernel, no RST, no FIN) of
/// `secs`; after it ends the tunnel must work again within a few seconds.
async fn real_outage(transport: Transport, secs: u64) {
    if !netem::available() {
        return eprintln!("skipped: needs passwordless sudo for tc netem");
    }
    let backend = Backend::start().await;
    let server = Server::start().await;
    let _client = Client::start(
        server.connector,
        backend.addr,
        TOKEN,
        transport == Transport::Quic,
    );
    server.wait_online(Duration::from_secs(15)).await;
    let mut outage = netem::Outage::new(server.connector.port());

    outage.set_down(true);
    tokio::time::sleep(Duration::from_secs(secs)).await;
    outage.set_down(false);
    let took = wait_for(
        "tunnel works after outage",
        Duration::from_secs(60),
        || async {
            timeout(Duration::from_secs(3), visit(&server, "/hello", false))
                .await
                .is_ok_and(|r| r.is_ok_and(|r| r.status == 200 && r.body == b"hello"))
        },
    )
    .await;
    eprintln!("{transport:?} {secs}s outage: working again {took:?} after it ended");
    assert!(
        took < Duration::from_secs(8),
        "{transport:?}: took {took:?} to recover from a {secs}s outage"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn real_outage_25s_tcp() {
    limit!(120, real_outage(Transport::Tcp, 25));
}

#[tokio::test(flavor = "multi_thread")]
async fn real_outage_25s_quic() {
    limit!(120, real_outage(Transport::Quic, 25));
}

#[tokio::test(flavor = "multi_thread")]
async fn real_outage_50s_tcp() {
    limit!(150, real_outage(Transport::Tcp, 50));
}

#[tokio::test(flavor = "multi_thread")]
async fn real_outage_50s_quic() {
    limit!(150, real_outage(Transport::Quic, 50));
}

/// Many open websockets (e.g. spectators on a live results page) must not
/// block new requests.
async fn many_websockets(transport: Transport) {
    let env = Env::start(transport).await;
    let mut sockets = Vec::new();
    for i in 0..120 {
        let ws = timeout(Duration::from_secs(5), ws_open(&env.server, false))
            .await
            .unwrap_or_else(|_| panic!("websocket {i} hung"))
            .unwrap_or_else(|e| panic!("websocket {i}: {e:#}"));
        sockets.push(ws);
    }
    timeout(Duration::from_secs(5), env.hello())
        .await
        .expect("request hung")
        .unwrap();
    for ws in sockets.iter_mut() {
        ws_echo(ws, b"still here").await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn many_websockets_tcp() {
    limit!(60, many_websockets(Transport::Tcp));
}

#[tokio::test(flavor = "multi_thread")]
async fn many_websockets_quic() {
    limit!(60, many_websockets(Transport::Quic));
}

/// Small requests while a bulk download saturates a shared uplink (venue
/// Wi-Fi with a deep queue) still get through.
async fn requests_during_bulk(transport: Transport, bandwidth: u64) {
    let env = Env::start(transport).await;
    env.relay.set(Faults {
        bandwidth: Some(bandwidth),
        ..Faults::rtt(Duration::from_millis(100), Duration::from_millis(10))
    });
    let (http, https) = (env.server.http, env.server.https);
    let size = bandwidth * 6;
    let bulk =
        tokio::spawn(async move { visit_at(http, https, &format!("/bytes/{size}"), false).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut ttfbs = Vec::new();
    for _ in 0..4 {
        match env.hello().await {
            Ok(r) => ttfbs.push(format!("{:?}", r.ttfb)),
            Err(e) => ttfbs.push(format!("FAILED: {e}")),
        }
    }
    let r = bulk.await.unwrap().unwrap();
    assert_eq!(r.body.len() as u64, size);
    eprintln!("{transport:?} @ {bandwidth} B/s: ttfb during bulk {ttfbs:?}");
    assert!(!ttfbs.iter().any(|t| t.starts_with("FAILED")), "{ttfbs:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_during_bulk_tcp() {
    limit!(60, requests_during_bulk(Transport::Tcp, 500_000));
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_during_bulk_quic() {
    limit!(60, requests_during_bulk(Transport::Quic, 500_000));
}

/// A connector connection that never sends its hello is closed by the server.
#[tokio::test(flavor = "multi_thread")]
async fn silent_connector_connection_is_closed() {
    limit!(30, async {
        let server = Server::start().await;
        let mut s = connect(server.connector, Some("proxy.lan")).await.unwrap();
        let start = Instant::now();
        let mut buf = [0u8; 64];
        let r = timeout(
            Duration::from_secs(15),
            tokio::io::AsyncReadExt::read(&mut s, &mut buf),
        )
        .await;
        assert!(
            matches!(r, Ok(Ok(0) | Err(_))),
            "server kept a silent connection open for {:?}",
            start.elapsed()
        );
    });
}

/// A request already sent to a connector that then dies is served by the
/// replacement connector instead of waiting out the tunnel timeout.
#[tokio::test(flavor = "multi_thread")]
async fn request_in_flight_when_connector_dies() {
    limit!(30, async {
        let env = Env::start(Transport::Tcp).await;
        env.relay.blackhole(true);
        let (http, https) = (env.server.http, env.server.https);
        let start = Instant::now();
        let req = tokio::spawn(async move { visit_at(http, https, "/hello", false).await });
        // The tunnel request is now stuck in the relay; kill the connection.
        tokio::time::sleep(Duration::from_millis(300)).await;
        env.relay.cut(Cut::Rst);
        env.relay.blackhole(false);
        let r = req.await.unwrap().unwrap();
        eprintln!("answered after {:?}: {}", start.elapsed(), r.status);
        assert_eq!(
            (r.status, r.body.as_slice()),
            (200, &b"hello"[..]),
            "{}",
            r.error_details()
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    });
}
