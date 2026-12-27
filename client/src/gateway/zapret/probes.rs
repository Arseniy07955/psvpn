//! Only check reachability. No accounts, credentials or browser state.
use crate::gateway::{check_cancel, epic};
use native_tls::TlsConnector;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{atomic::AtomicBool, mpsc},
    time::{Duration, Instant},
};

const SITES: [(&str, &str); 4] = [
    ("PSN", "auth.api.sonyentertainmentnetwork.com"),
    ("Nintendo", "accounts.nintendo.com"),
    ("Epic", "account-public-service-prod.ol.epicgames.com"),
    ("YouTube", "www.youtube.com"),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Checks {
    tls: [bool; 4],
    pub(super) udp: bool,
}

impl Checks {
    pub fn supports_fortnite(self) -> bool {
        let [psn, nintendo, epic, _] = self.tls;
        epic && (psn || nintendo)
    }

    pub fn preserves_consoles(self, previous: Self) -> bool {
        (0..2).all(|i| !previous.tls[i] || self.tls[i])
    }

    pub fn rank(self) -> (u8, bool, bool, bool) {
        let [psn, nintendo, epic, youtube] = self.tls;
        (
            psn as u8 + nintendo as u8 + epic as u8 + self.udp as u8,
            self.udp,
            epic,
            youtube,
        )
    }

    pub fn complete(self) -> bool {
        self.udp && self.tls.into_iter().all(|ok| ok)
    }
    pub fn useful(self) -> bool {
        self.rank().0 != 0
    }

    pub fn summary(self, name: &str) -> String {
        self.summary_with_udp(name, true)
    }

    pub fn summary_with_udp(self, name: &str, udp_checked: bool) -> String {
        let mark = |ok| if ok { "+" } else { "−" };
        let services = SITES
            .into_iter()
            .zip(self.tls)
            .map(|((label, _), ok)| format!("{label} {}", mark(ok)))
            .collect::<Vec<_>>()
            .join(" · ");
        let ping = if udp_checked {
            mark(self.udp)
        } else {
            "н/д (DNS)"
        };
        format!("Zapret: {name}. Пинг Epic {ping}.\r\nTLS: {services}")
    }

    pub fn short_status(self, udp_checked: bool) -> String {
        let mark = |ok| if ok { "+" } else { "−" };
        let mut parts = Vec::with_capacity(5);
        for ((label, _), ok) in SITES.into_iter().zip(self.tls) {
            let short = if label == "YouTube" { "YT" } else { label };
            parts.push(format!("{short} {}", mark(ok)));
        }
        if udp_checked {
            parts.push(format!("UDP {}", mark(self.udp)));
        }
        parts.join(", ")
    }
}

pub(super) type ResolvedHosts = [Option<Ipv4Addr>; 4];

fn resolve_host(host: &'static str) -> Option<Ipv4Addr> {
    (host, 443).to_socket_addrs().ok()?.find_map(|v| match v {
        SocketAddr::V4(v) if epic::public(*v.ip()) => Some(*v.ip()),
        _ => None,
    })
}

/// Resolve probe hosts once per start/tuning run so every strategy is tested
/// against the same IPv4 targets and DNS latency never eats the TLS deadline.
pub(super) fn resolve_hosts(cancel: &AtomicBool) -> Result<ResolvedHosts, String> {
    check_cancel(cancel)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let (tx, rx) = mpsc::channel();
    for (index, (_, host)) in SITES.iter().copied().enumerate() {
        let tx = tx.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send((index, resolve_host(host)));
            })
            .map_err(|_| "Не удалось подготовить проверку сервисов.")?;
    }
    drop(tx);
    let mut hosts = [None; 4];
    while Instant::now() < deadline {
        check_cancel(cancel)?;
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((index, ip)) => hosts[index] = ip,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(_) => (),
        }
    }
    while let Ok((index, ip)) = rx.try_recv() {
        hosts[index] = ip;
    }
    check_cancel(cancel)?;
    Ok(hosts)
}

// Connect through the very same loopback listener as the console. Keep the
// hostname for SNI and Windows certificate validation. Don't follow redirects.
fn tls(port: u16, host: &'static str, ip: Option<Ipv4Addr>, deadline: Instant) -> Option<()> {
    let target = ip.or_else(|| resolve_host(host))?;
    let left = deadline.checked_duration_since(Instant::now())?;
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), left).ok()?;
    stream.set_read_timeout(Some(left)).ok()?;
    stream.set_write_timeout(Some(left)).ok()?;
    stream.write_all(&[5, 1, 0]).ok()?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).ok()?;
    if greeting != [5, 0] {
        return None;
    }
    let mut request = [5, 1, 0, 1, 0, 0, 0, 0, 1, 187];
    request[4..8].copy_from_slice(&target.octets());
    stream.write_all(&request).ok()?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).ok()?;
    if reply[..4] != [5, 0, 0, 1] {
        return None;
    }
    let left = deadline.checked_duration_since(Instant::now())?;
    stream.set_read_timeout(Some(left)).ok()?;
    stream.set_write_timeout(Some(left)).ok()?;
    let _tls = TlsConnector::new().ok()?.connect(host, stream).ok()?;
    Some(())
}

fn drain_tls(checks: &mut Checks, rx: &mpsc::Receiver<(usize, bool)>) {
    while let Ok((index, result)) = rx.try_recv() {
        checks.tls[index] = result;
    }
}

pub(super) fn run_resolved(
    port: u16,
    hosts: &ResolvedHosts,
    target: Option<Ipv4Addr>,
    cancel: &AtomicBool,
) -> Result<Checks, String> {
    let deadline = Instant::now() + Duration::from_secs(4);
    let (tx, rx) = mpsc::channel();
    for (index, ((_, host), &ip)) in SITES.iter().copied().zip(hosts.iter()).enumerate() {
        check_cancel(cancel)?;
        let tx = tx.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send((index, tls(port, host, ip, deadline).is_some()));
            })
            .map_err(|_| "Не удалось проверить доступность сервисов.")?;
    }
    drop(tx);
    let mut checks = Checks::default();
    if let Some(ip) = target {
        checks.udp = epic::available(port, ip, cancel)?;
    }
    while Instant::now() < deadline {
        check_cancel(cancel)?;
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((index, result)) => checks.tls[index] = result,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(_) => (),
        }
    }
    // Collect any probes that already completed while the Epic UDP check ran.
    drain_tls(&mut checks, &rx);
    check_cancel(cancel)?;
    Ok(checks)
}

#[cfg(test)]
pub(super) fn run(
    port: u16,
    target: Option<Ipv4Addr>,
    cancel: &AtomicBool,
) -> Result<Checks, String> {
    let hosts = resolve_hosts(cancel)?;
    run_resolved(port, &hosts, target, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tuning_tests_all_tls_strategies_and_keeps_console_access() {
        use super::super::{tune::best_tls, Strategy::*};
        let mut seen = Vec::new();
        let (winner, _) = best_tls(Alt2, |strategy| {
            seen.push(strategy);
            let tls = match strategy {
                Alt2 => [true, false, true, false],
                General => [false, true, true, true],
                Simple => [true, true, false, true],
            };
            Ok(Checks { tls, udp: false })
        })
        .unwrap();
        assert_eq!(seen, [Alt2, General, Simple]);
        assert_eq!(winner, Alt2);
        assert!(best_tls(General, |_| Ok(Checks {
            tls: [true, true, false, true],
            udp: true
        }))
        .is_err());
    }
    #[test]
    fn selection_retests_last_stops_on_success_and_preserves_best_partial() {
        use super::super::{choose, Strategy::*};
        let mut seen = Vec::new();
        let complete = Checks {
            tls: [true; 4],
            udp: true,
        };
        let (best, _) = choose(Some(Simple), |s| {
            seen.push(s);
            Ok(if s == General {
                complete
            } else {
                Checks::default()
            })
        })
        .unwrap();
        assert_eq!(seen, [Simple, General]);
        assert_eq!(best, General);
        let (best, _) = choose(None, |s| {
            Ok(Checks {
                tls: [true, false, false, false],
                udp: s == Alt2,
            })
        })
        .unwrap();
        assert_eq!(best, Alt2);
        assert!(choose(None, |_| Ok(Checks::default())).is_err());
        assert!(choose(None, |_| Err("cancel".into())).is_err());
    }
    #[test]
    fn gaming_beats_video_and_total_failure_is_not_a_match() {
        let games = Checks {
            tls: [true, true, true, false],
            udp: true,
        };
        let web = Checks {
            tls: [true, true, true, true],
            udp: false,
        };
        assert!(games.rank() > web.rank());
        assert!(!games.complete());
        assert!(Checks { udp: true, ..web }.complete());
        assert!(!Checks {
            tls: [false, false, false, true],
            udp: false
        }
        .useful());
        assert!(games.summary("General").contains("YouTube −"));
        assert!(games.summary("General").contains("Пинг Epic +"));
        assert!(games
            .summary_with_udp("General", false)
            .contains("Пинг Epic н/д (DNS)"));
        assert_eq!(
            games.short_status(true),
            "PSN +, Nintendo +, Epic +, YT −, UDP +"
        );
        assert_eq!(games.short_status(false), "PSN +, Nintendo +, Epic +, YT −");
        assert!(run(0, None, &AtomicBool::new(true)).is_err());
        let (tx, rx) = mpsc::channel();
        tx.send((0, true)).unwrap();
        tx.send((2, true)).unwrap();
        drop(tx);
        let mut drained = Checks::default();
        drain_tls(&mut drained, &rx);
        assert_eq!(drained.tls, [true, false, true, false]);
    }
}
