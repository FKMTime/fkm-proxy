//! Kernel-level faults with `tc netem` on loopback, limited to one port
//! (both directions, TCP and UDP). Needs passwordless sudo; tests skip
//! themselves when it is missing or `FKM_NETEM=0`.
//!
//! Unlike the relay, dropped packets here are really lost, so the kernel's
//! TCP retransmission and SYN backoff, and QUIC's loss recovery, take part.

use std::process::Command;
use tokio::sync::{Mutex, MutexGuard};

/// One netem setup at a time: the root qdisc on `lo` is global.
static LOCK: Mutex<()> = Mutex::const_new(());

pub fn available() -> bool {
    static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PROBE.get_or_init(|| {
        if std::env::var("FKM_NETEM").is_ok_and(|v| v == "0") {
            return false;
        }
        // sudo without a password, tc, and the sch_netem module.
        let ok = Command::new("sudo")
            .args([
                "-n", "tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", "0ms",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            tc("qdisc del dev lo root");
        }
        ok
    })
}

fn tc(args: &str) -> bool {
    let out = Command::new("sudo")
        .arg("-n")
        .arg("tc")
        .args(args.split_whitespace())
        .output()
        .expect("running tc");
    out.status.success()
}

pub struct Netem {
    _guard: MutexGuard<'static, ()>,
    /// Offloads switched off on `lo` (restored on drop).
    offloads: Vec<&'static str>,
    /// `lo`'s MTU before it was set to 1500 (restored on drop).
    mtu: Option<u32>,
}

/// Loopback's 64 KiB MTU makes a fresh connection's ~64 KiB receive window
/// hold a single segment, and receive autotuning then often never grows it
/// (throughput stuck at ~64 KiB per RTT). Use an Ethernet MTU instead.
fn ethernet_mtu() -> Option<u32> {
    let out = Command::new("ip")
        .args(["link", "show", "lo"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mtu: u32 = text
        .split("mtu ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let ok = Command::new("sudo")
        .args(["-n", "ip", "link", "set", "lo", "mtu", "1500"])
        .output()
        .is_ok_and(|o| o.status.success());
    ok.then_some(mtu)
}

/// Loopback hands 64 KiB GSO/TSO segments to the qdisc, so netem would drop
/// 64 KiB at a time; switch segmentation off so loss hits MTU-sized packets.
fn offloads_off() -> Vec<&'static str> {
    let Ok(out) = Command::new("ethtool").args(["-k", "lo"]).output() else {
        return Vec::new();
    };
    let state = String::from_utf8_lossy(&out.stdout).to_string();
    let mut off = Vec::new();
    for (feature, short) in [
        ("tcp-segmentation-offload", "tso"),
        ("generic-segmentation-offload", "gso"),
        ("generic-receive-offload", "gro"),
    ] {
        if state.contains(&format!("{feature}: on"))
            && Command::new("sudo")
                .args(["-n", "ethtool", "-K", "lo", short, "off"])
                .output()
                .is_ok_and(|o| o.status.success())
        {
            off.push(short);
        }
    }
    off
}

impl Netem {
    /// Applies `spec` (e.g. `loss 1%`, `delay 25ms 5ms`) to packets from or
    /// to `port` on loopback.
    pub async fn apply(port: u16, spec: &str) -> Netem {
        let guard = LOCK.lock().await;
        tc("qdisc del dev lo root");
        let all_band0 = ["0"; 16].join(" ");
        assert!(tc(&format!(
            "qdisc add dev lo root handle 1: prio bands 4 priomap {all_band0}"
        )));
        assert!(tc(&format!(
            "qdisc add dev lo parent 1:4 handle 40: netem {spec}"
        )));
        for dir in ["sport", "dport"] {
            assert!(tc(&format!(
                "filter add dev lo parent 1: protocol ip prio 1 u32 match ip {dir} {port} 0xffff flowid 1:4"
            )));
        }
        Netem {
            _guard: guard,
            offloads: offloads_off(),
            mtu: ethernet_mtu(),
        }
    }

    pub fn change(&self, spec: &str) {
        assert!(tc(&format!(
            "qdisc change dev lo parent 1:4 handle 40: netem {spec}"
        )));
    }
}

impl Netem {
    /// Whether loss applies per packet (segmentation offloads are off).
    pub fn per_packet(&self) -> bool {
        self.offloads.contains(&"tso") || self.offloads.contains(&"gso")
    }
}

impl Drop for Netem {
    fn drop(&mut self) {
        tc("qdisc del dev lo root");
        if let Some(mtu) = self.mtu {
            _ = Command::new("sudo")
                .args(["-n", "ip", "link", "set", "lo", "mtu", &mtu.to_string()])
                .output();
        }
        for short in &self.offloads {
            _ = Command::new("sudo")
                .args(["-n", "ethtool", "-K", "lo", short, "on"])
                .output();
        }
    }
}

/// Shared 100 % loss band; each [`Outage`] steers its own port into it.
static OUTAGES: std::sync::Mutex<(usize, u32)> = std::sync::Mutex::new((0, 100));

/// Drops every packet from or to one port while `down`. Several outages can
/// be active at once (unlike [`Netem::apply`]).
pub struct Outage {
    port: u16,
    prio: u32,
    down: bool,
}

impl Outage {
    pub fn new(port: u16) -> Outage {
        let mut o = OUTAGES.lock().unwrap();
        if o.0 == 0 {
            tc("qdisc del dev lo root");
            let all_band0 = ["0"; 16].join(" ");
            assert!(tc(&format!(
                "qdisc add dev lo root handle 1: prio bands 4 priomap {all_band0}"
            )));
            assert!(tc("qdisc add dev lo parent 1:4 handle 40: netem loss 100%"));
        }
        o.0 += 1;
        o.1 += 1;
        Outage {
            port,
            prio: o.1,
            down: false,
        }
    }

    pub fn set_down(&mut self, down: bool) {
        if down == self.down {
            return;
        }
        self.down = down;
        if down {
            for dir in ["sport", "dport"] {
                assert!(tc(&format!(
                    "filter add dev lo parent 1: protocol ip prio {} u32 match ip {dir} {} 0xffff flowid 1:4",
                    self.prio, self.port
                )));
            }
        } else {
            assert!(tc(&format!(
                "filter del dev lo parent 1: prio {}",
                self.prio
            )));
        }
    }
}

impl Drop for Outage {
    fn drop(&mut self) {
        if self.down {
            tc(&format!("filter del dev lo parent 1: prio {}", self.prio));
        }
        let mut o = OUTAGES.lock().unwrap();
        o.0 -= 1;
        if o.0 == 0 {
            tc("qdisc del dev lo root");
        }
    }
}
