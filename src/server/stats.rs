//! Traffic accounting: live atomic counters per tunnel, a sampler that
//! flushes them to SQLite every minute, and the range queries for the API.

use crate::{db, state::AppState};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
const MINUTE_RETENTION: i64 = 48 * HOUR;
const HOUR_RETENTION: i64 = 400 * 24 * HOUR;
/// Live rates average over this window.
const RATE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub requests: u64,
}

impl Totals {
    fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

impl std::ops::Add for Totals {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            bytes_in: self.bytes_in + rhs.bytes_in,
            bytes_out: self.bytes_out + rhs.bytes_out,
            requests: self.requests + rhs.requests,
        }
    }
}

impl std::ops::Sub for Totals {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self {
            bytes_in: self.bytes_in.saturating_sub(rhs.bytes_in),
            bytes_out: self.bytes_out.saturating_sub(rhs.bytes_out),
            requests: self.requests.saturating_sub(rhs.requests),
        }
    }
}

/// Bytes per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Rate {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl std::ops::Add for Rate {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            bytes_in: self.bytes_in + rhs.bytes_in,
            bytes_out: self.bytes_out + rhs.bytes_out,
        }
    }
}

/// Average rate between two snapshots taken `seconds` apart.
fn rate_between(older: Totals, newer: Totals, seconds: f64) -> Rate {
    if seconds <= 0.0 {
        return Rate::default();
    }
    let per_second = |bytes: u64| (bytes as f64 / seconds).round() as u64;
    let delta = newer - older;
    Rate {
        bytes_in: per_second(delta.bytes_in),
        bytes_out: per_second(delta.bytes_out),
    }
}

#[derive(Debug, Default)]
struct RateWindow {
    samples: VecDeque<(Instant, Totals)>,
    current: Rate,
}

/// Lifetime traffic of a tunnel. The counters only grow; the minute flush
/// writes the difference to the `flushed` mark, so totals never jump.
#[derive(Debug, Default)]
pub struct Counters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    requests: AtomicU64,
    /// What the database holds; only the sampler changes it.
    flushed: Mutex<Totals>,
    rate: Mutex<RateWindow>,
}

impl Counters {
    /// Counters continuing from `totals` already stored in the database.
    pub fn new(totals: Totals) -> Self {
        Self {
            bytes_in: AtomicU64::new(totals.bytes_in),
            bytes_out: AtomicU64::new(totals.bytes_out),
            requests: AtomicU64::new(totals.requests),
            flushed: Mutex::new(totals),
            rate: Mutex::default(),
        }
    }

    pub fn add_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Totals {
        Totals {
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
        }
    }

    /// The current snapshot and what it adds over the flushed mark.
    fn unflushed(&self) -> (Totals, Totals) {
        let snapshot = self.snapshot();
        let flushed = *self.flushed.lock().unwrap_or_else(PoisonError::into_inner);
        (snapshot, snapshot - flushed)
    }

    fn mark_flushed(&self, snapshot: Totals) {
        *self.flushed.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    /// Adds a sample and recomputes the rate over the last [`RATE_WINDOW`].
    fn sample_rate(&self, now: Instant) {
        let snapshot = self.snapshot();
        let mut window = self.rate.lock().unwrap_or_else(PoisonError::into_inner);
        window.samples.push_back((now, snapshot));
        while window
            .samples
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > RATE_WINDOW)
        {
            window.samples.pop_front();
        }
        let (first_at, first) = window.samples[0];
        window.current = rate_between(first, snapshot, (now - first_at).as_secs_f64());
    }

    pub fn rate(&self) -> Rate {
        self.rate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current
    }
}

/// Which side of the tunnel the wrapped stream faces.
#[derive(Debug, Clone, Copy)]
pub enum Side {
    /// Reads are visitor -> connector (`bytes_in`).
    Visitor,
    /// Reads are connector -> visitor (`bytes_out`).
    Connector,
}

/// Counts bytes as they pass, so long-lived connections show up live.
pub struct CountingStream<S> {
    inner: S,
    counters: Arc<Counters>,
    side: Side,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, counters: Arc<Counters>, side: Side) -> Self {
        Self {
            inner,
            counters,
            side,
        }
    }

    fn count(&self, read: bool, n: usize) {
        let counter = match (self.side, read) {
            (Side::Visitor, true) | (Side::Connector, false) => &self.counters.bytes_in,
            (Side::Visitor, false) | (Side::Connector, true) => &self.counters.bytes_out,
        };
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res {
            self.count(true, buf.filled().len() - before);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.count(false, n);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One minute of deltas, ready to be written.
pub struct Sample {
    ts: i64,
    tunnels: Vec<(String, Totals, bool)>,
    connectors_online: usize,
}

/// Snapshots to mark as flushed once the sample is written.
type FlushMarks = Vec<(Arc<Counters>, Totals)>;

impl AppState {
    fn take_sample(&self, ts: i64) -> (Sample, FlushMarks) {
        let routes = self.routes();
        let mut tunnels = Vec::new();
        let mut marks = Vec::new();
        for (name, route) in routes.iter() {
            let (snapshot, delta) = route.counters.unflushed();
            tunnels.push((name.clone(), delta, route.connector.is_some()));
            marks.push((route.counters.clone(), snapshot));
        }
        let sample = Sample {
            ts,
            tunnels,
            connectors_online: routes.connectors_online(),
        };
        (sample, marks)
    }

    /// Writes the traffic counted since the last flush into minute `ts`.
    /// On failure the marks stay, so the next flush retries the traffic.
    pub async fn flush_stats(&self, ts: i64) {
        let (sample, marks) = self.take_sample(ts);
        match self.db.call(move |conn| write_sample(conn, &sample)).await {
            Ok(()) => marks
                .into_iter()
                .for_each(|(c, snapshot)| c.mark_flushed(snapshot)),
            Err(e) => tracing::error!("Failed to write traffic stats: {e}"),
        }
    }

    fn sample_rates(&self, now: Instant) {
        for (_, route) in self.routes().iter() {
            route.counters.sample_rate(now);
        }
    }
}

/// Every second updates the live rates; at each minute boundary flushes
/// the counters to the database.
pub async fn run_sampler(state: AppState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut next_minute = align(db::now(), MINUTE) + MINUTE;
    loop {
        ticker.tick().await;
        state.sample_rates(Instant::now());
        if db::now() >= next_minute {
            state.flush_stats(next_minute - MINUTE).await;
            next_minute = align(db::now(), MINUTE) + MINUTE;
        }
    }
}

/// The minute that is currently being counted, for a final flush on shutdown.
pub fn current_minute() -> i64 {
    align(db::now(), MINUTE)
}

fn write_sample(conn: &mut Connection, s: &Sample) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    for (name, t, online) in &s.tunnels {
        if t.is_zero() && !online {
            continue;
        }
        // Also skips tunnels deleted after the sample was taken.
        let exists = tx.execute(
            "UPDATE tunnels SET bytes_in = bytes_in + ?2, bytes_out = bytes_out + ?3,
                requests = requests + ?4 WHERE name = ?1",
            params![name, t.bytes_in, t.bytes_out, t.requests],
        )? > 0;
        if !exists {
            continue;
        }
        tx.execute(
            "INSERT INTO stats_minute (tunnel, ts, bytes_in, bytes_out, requests, online)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (tunnel, ts) DO UPDATE SET
                bytes_in = bytes_in + excluded.bytes_in,
                bytes_out = bytes_out + excluded.bytes_out,
                requests = requests + excluded.requests,
                online = max(online, excluded.online)",
            params![name, s.ts, t.bytes_in, t.bytes_out, t.requests, online],
        )?;
    }
    tx.execute(
        "INSERT INTO connectors_minute (ts, connectors_online) VALUES (?1, ?2)
         ON CONFLICT (ts) DO UPDATE SET
            connectors_online = max(connectors_online, excluded.connectors_online)",
        params![s.ts, s.connectors_online],
    )?;
    rollup_hour(&tx, align(s.ts, HOUR))?;
    prune(&tx, s.ts)?;
    tx.commit()
}

/// Recomputes the hour bucket from minute rows, so it is always current.
fn rollup_hour(conn: &Connection, hour: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO stats_hour (tunnel, ts, bytes_in, bytes_out, requests, online)
         SELECT tunnel, ?1, sum(bytes_in), sum(bytes_out), sum(requests), max(online)
         FROM stats_minute WHERE ts >= ?1 AND ts < ?2 GROUP BY tunnel",
        params![hour, hour + HOUR],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO connectors_hour (ts, connectors_online)
         SELECT ?1, max(connectors_online) FROM connectors_minute
         WHERE ts >= ?1 AND ts < ?2 HAVING count(*) > 0",
        params![hour, hour + HOUR],
    )?;
    Ok(())
}

fn prune(conn: &Connection, now: i64) -> rusqlite::Result<()> {
    let minute_cutoff = now - MINUTE_RETENTION;
    let hour_cutoff = now - HOUR_RETENTION;
    conn.execute("DELETE FROM stats_minute WHERE ts < ?1", [minute_cutoff])?;
    conn.execute(
        "DELETE FROM connectors_minute WHERE ts < ?1",
        [minute_cutoff],
    )?;
    conn.execute("DELETE FROM stats_hour WHERE ts < ?1", [hour_cutoff])?;
    conn.execute("DELETE FROM connectors_hour WHERE ts < ?1", [hour_cutoff])?;
    Ok(())
}

fn align(ts: i64, step: i64) -> i64 {
    ts.div_euclid(step) * step
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum Range {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
}

impl Range {
    pub fn bucket_seconds(self) -> i64 {
        match self {
            Range::Day => 5 * MINUTE,
            Range::Week => HOUR,
            Range::Month => 6 * HOUR,
        }
    }

    fn seconds(self) -> i64 {
        match self {
            Range::Day => 24 * HOUR,
            Range::Week => 7 * 24 * HOUR,
            Range::Month => 30 * 24 * HOUR,
        }
    }

    /// Minute rows cover 24h; longer ranges read the hourly rollup.
    fn tables(self) -> (&'static str, &'static str) {
        match self {
            Range::Day => ("stats_minute", "connectors_minute"),
            Range::Week | Range::Month => ("stats_hour", "connectors_hour"),
        }
    }

    /// Start of the first bucket; the last bucket is the one containing `now`.
    fn first_bucket(self, now: i64) -> i64 {
        let b = self.bucket_seconds();
        align(now, b) - (self.seconds() / b - 1) * b
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Point {
    pub t: DateTime<Utc>,
    #[serde(flatten)]
    pub totals: Totals,
    pub connectors_online: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Bucket {
    totals: Totals,
    connectors_online: u64,
}

/// Places sparse bucket rows into a continuous, zero-filled series.
fn zero_fill(range: Range, now: i64, rows: &HashMap<i64, Bucket>) -> Vec<Point> {
    let b = range.bucket_seconds();
    let first = range.first_bucket(now);
    (0..range.seconds() / b)
        .map(|i| {
            let ts = first + i * b;
            let bucket = rows.get(&ts).copied().unwrap_or_default();
            Point {
                t: db::to_datetime(ts),
                totals: bucket.totals,
                connectors_online: bucket.connectors_online,
            }
        })
        .collect()
}

#[derive(Debug, Serialize)]
pub struct Series {
    pub range: Range,
    pub bucket_seconds: i64,
    pub series: Vec<Point>,
    pub totals: Totals,
}

#[derive(Debug, Serialize)]
pub struct TopTunnel {
    pub name: String,
    #[serde(flatten)]
    pub totals: Totals,
}

/// Series for one tunnel (`Some`) or all tunnels (`None`).
pub fn query_series(
    conn: &Connection,
    tunnel: Option<&str>,
    range: Range,
    now: i64,
) -> rusqlite::Result<Series> {
    let b = range.bucket_seconds();
    let first = range.first_bucket(now);
    let (stats, gauge) = range.tables();

    let mut rows: HashMap<i64, Bucket> = HashMap::new();
    let mut stmt = conn.prepare(&format!(
        "SELECT (ts / ?1) * ?1 AS bucket, sum(bytes_in), sum(bytes_out), sum(requests), max(online)
         FROM {stats} WHERE ts >= ?2 AND (?3 IS NULL OR tunnel = ?3) GROUP BY bucket"
    ))?;
    let mut q = stmt.query(params![b, first, tunnel])?;
    while let Some(row) = q.next()? {
        let bucket = rows.entry(row.get(0)?).or_default();
        bucket.totals = totals_from(row, 1)?;
        bucket.connectors_online = row.get(4)?;
    }

    if tunnel.is_none() {
        for bucket in rows.values_mut() {
            bucket.connectors_online = 0;
        }
        let mut stmt = conn.prepare(&format!(
            "SELECT (ts / ?1) * ?1 AS bucket, max(connectors_online)
             FROM {gauge} WHERE ts >= ?2 GROUP BY bucket"
        ))?;
        let mut q = stmt.query(params![b, first])?;
        while let Some(row) = q.next()? {
            rows.entry(row.get(0)?).or_default().connectors_online = row.get(1)?;
        }
    }

    let series = zero_fill(range, now, &rows);
    let totals = series
        .iter()
        .fold(Totals::default(), |acc, p| acc + p.totals);
    Ok(Series {
        range,
        bucket_seconds: b,
        series,
        totals,
    })
}

pub fn query_top_tunnels(
    conn: &Connection,
    range: Range,
    now: i64,
) -> rusqlite::Result<Vec<TopTunnel>> {
    let (stats, _) = range.tables();
    let mut stmt = conn.prepare(&format!(
        "SELECT tunnel, sum(bytes_in), sum(bytes_out), sum(requests) FROM {stats}
         WHERE ts >= ?1 GROUP BY tunnel
         ORDER BY sum(bytes_in) + sum(bytes_out) DESC, tunnel LIMIT 10"
    ))?;
    stmt.query_map([range.first_bucket(now)], |row| {
        Ok(TopTunnel {
            name: row.get(0)?,
            totals: totals_from(row, 1)?,
        })
    })?
    .collect()
}

/// Reads three consecutive columns as bytes_in, bytes_out, requests.
pub fn totals_from(row: &rusqlite::Row, first: usize) -> rusqlite::Result<Totals> {
    Ok(Totals {
        bytes_in: row.get(first)?,
        bytes_out: row.get(first + 1)?,
        requests: row.get(first + 2)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sample(ts: i64, tunnels: &[(&str, u64, bool)], online: usize) -> Sample {
        Sample {
            ts,
            tunnels: tunnels
                .iter()
                .map(|(n, bytes, on)| {
                    let t = Totals {
                        bytes_in: *bytes,
                        bytes_out: bytes * 2,
                        requests: u64::from(*bytes > 0),
                    };
                    (n.to_string(), t, *on)
                })
                .collect(),
            connectors_online: online,
        }
    }

    #[test]
    fn zero_fill_is_continuous() {
        let now = 1_765_450_000; // arbitrary
        let range = Range::Day;
        let first = range.first_bucket(now);
        let mut rows = HashMap::new();
        rows.insert(
            first + 300,
            Bucket {
                totals: Totals {
                    bytes_in: 5,
                    bytes_out: 6,
                    requests: 1,
                },
                connectors_online: 1,
            },
        );

        let series = zero_fill(range, now, &rows);
        assert_eq!(series.len(), 288);
        assert_eq!(series[0].t.timestamp(), first);
        assert_eq!(series[0].totals, Totals::default());
        assert_eq!(series[1].totals.bytes_in, 5);
        assert_eq!(series[1].connectors_online, 1);
        assert_eq!(series[287].t.timestamp(), align(now, 300));
        for pair in series.windows(2) {
            assert_eq!((pair[1].t - pair[0].t).num_seconds(), 300);
        }
    }

    #[test]
    fn bucket_counts_per_range() {
        let now = 1_765_450_123;
        for (range, len, b) in [
            (Range::Day, 288, 300),
            (Range::Week, 168, 3600),
            (Range::Month, 120, 21600),
        ] {
            let series = zero_fill(range, now, &HashMap::new());
            assert_eq!(series.len(), len);
            assert_eq!(series[0].t.timestamp() % b, 0);
        }
    }

    #[test]
    fn flush_rollup_and_query() {
        let db = Db::open_in_memory().unwrap();
        let mut conn = db.lock();
        conn.execute(
            "INSERT INTO tunnels (name, token, created_at) VALUES ('a', '1', 0), ('b', '2', 0)",
            [],
        )
        .unwrap();

        let hour = 1_765_450_000 / HOUR * HOUR;
        write_sample(
            &mut conn,
            &sample(hour, &[("a", 10, true), ("b", 0, false)], 1),
        )
        .unwrap();
        write_sample(
            &mut conn,
            &sample(hour + 60, &[("a", 5, false), ("b", 100, true)], 2),
        )
        .unwrap();

        let now = hour + 120;
        let day = query_series(&conn, None, Range::Day, now).unwrap();
        assert_eq!(day.totals.bytes_in, 115);
        assert_eq!(day.totals.requests, 3);
        let bucket = day.series.iter().find(|p| p.t.timestamp() == hour).unwrap();
        assert_eq!(bucket.connectors_online, 2);

        let a = query_series(&conn, Some("a"), Range::Week, now).unwrap();
        assert_eq!(a.totals.bytes_in, 15);
        assert_eq!(a.totals.bytes_out, 30);
        let last = a.series.last().unwrap();
        assert_eq!((last.t.timestamp(), last.connectors_online), (hour, 1));

        let top = query_top_tunnels(&conn, Range::Month, now).unwrap();
        assert_eq!(top[0].name, "b");
        assert_eq!(top[1].totals.bytes_in, 15);

        let stored: u64 = conn
            .query_row("SELECT bytes_in FROM tunnels WHERE name = 'a'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(stored, 15);
    }

    #[test]
    fn prune_drops_old_minutes_only() {
        let db = Db::open_in_memory().unwrap();
        let mut conn = db.lock();
        conn.execute(
            "INSERT INTO tunnels (name, token, created_at) VALUES ('a', '1', 0)",
            [],
        )
        .unwrap();
        let old = 1_765_450_000 / HOUR * HOUR;
        write_sample(&mut conn, &sample(old, &[("a", 1, true)], 1)).unwrap();
        write_sample(&mut conn, &sample(old + MINUTE_RETENTION + HOUR, &[], 0)).unwrap();

        let minutes: i64 = conn
            .query_row("SELECT count(*) FROM stats_minute", [], |r| r.get(0))
            .unwrap();
        let hours: i64 = conn
            .query_row("SELECT count(*) FROM stats_hour", [], |r| r.get(0))
            .unwrap();
        assert_eq!((minutes, hours), (0, 1));
    }

    #[tokio::test]
    async fn counting_stream_counts_both_directions() {
        let counters = Arc::new(Counters::default());
        let (a, mut b) = tokio::io::duplex(64);
        let mut visitor = CountingStream::new(a, counters.clone(), Side::Visitor);

        b.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        visitor.read_exact(&mut buf).await.unwrap();
        visitor.write_all(b"abc").await.unwrap();

        let t = counters.snapshot();
        assert_eq!((t.bytes_in, t.bytes_out), (5, 3));
    }

    #[test]
    fn totals_stay_exact_across_flushes_with_concurrent_traffic() {
        let counters = Arc::new(Counters::new(Totals {
            bytes_in: 1000,
            ..Totals::default()
        }));
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let c = counters.clone();
                std::thread::spawn(move || {
                    for _ in 0..50_000 {
                        c.bytes_in.fetch_add(1, Ordering::Relaxed);
                        c.add_request();
                    }
                })
            })
            .collect();

        // The sampler: what the database holds plus the unflushed delta must
        // always equal the live snapshot, never more, never less.
        let mut stored = Totals {
            bytes_in: 1000,
            ..Totals::default()
        };
        let flush = |stored: &mut Totals| {
            let (snapshot, delta) = counters.unflushed();
            *stored = *stored + delta;
            counters.mark_flushed(snapshot);
            assert_eq!(*stored, snapshot);
        };
        while !writers.iter().all(|w| w.is_finished()) {
            flush(&mut stored);
        }
        writers.into_iter().for_each(|w| w.join().unwrap());
        flush(&mut stored);

        assert_eq!(stored.bytes_in, 1000 + 200_000);
        assert_eq!(stored.requests, 200_000);
        assert_eq!(counters.unflushed().1, Totals::default());
    }

    #[test]
    fn rate_averages_over_window_and_drops_to_zero_when_idle() {
        let counters = Counters::default();
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);

        counters.sample_rate(at(0));
        assert_eq!(counters.rate(), Rate::default());
        for s in 1..=5 {
            counters.bytes_in.fetch_add(1000, Ordering::Relaxed);
            counters.bytes_out.fetch_add(100, Ordering::Relaxed);
            counters.sample_rate(at(s));
        }
        assert_eq!(
            counters.rate(),
            Rate {
                bytes_in: 1000,
                bytes_out: 100
            }
        );

        // A burst is averaged over the window, then ages out.
        counters.bytes_in.fetch_add(10_000, Ordering::Relaxed);
        counters.sample_rate(at(6));
        assert_eq!(counters.rate().bytes_in, (4000 + 10_000) / 5);
        for s in 7..=11 {
            counters.sample_rate(at(s));
        }
        assert_eq!(counters.rate(), Rate::default());

        assert_eq!(
            rate_between(
                Totals::default(),
                Totals {
                    bytes_in: 3,
                    ..Totals::default()
                },
                2.0
            ),
            Rate {
                bytes_in: 2,
                bytes_out: 0
            }
        );
    }
}
