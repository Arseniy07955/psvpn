use super::{
    check_cancel,
    relay::{random_id, with_relay, ProbeResult, Relay},
    wait_until,
};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::{atomic::AtomicBool, mpsc};
use std::time::{Duration, Instant};

pub const REGIONS: &[(&str, &str)] = &[
    ("Европа · Германия", "ping-de.ds.on.epicgames.com"),
    ("Европа · Франция", "ping-fr.ds.on.epicgames.com"),
    ("Европа · Великобритания", "ping-gb.ds.on.epicgames.com"),
    ("Ближний Восток · Бахрейн", "ping-bah.ds.on.epicgames.com"),
    ("Ближний Восток · Мумбаи", "ping-mum.ds.on.epicgames.com"),
    ("Ближний Восток · Израиль", "ping-il.ds.on.epicgames.com"),
    ("Азия · Токио", "ping-tok.ds.on.epicgames.com"),
    ("Океания · Сидней", "ping-syd.ds.on.epicgames.com"),
    ("Бразилия · Сан-Паулу", "ping-sao.ds.on.epicgames.com"),
    ("США · Вирджиния", "ping-va.ds.on.epicgames.com"),
    ("США · Огайо", "ping-oh.ds.on.epicgames.com"),
    ("США · Айова", "ping-ia.ds.on.epicgames.com"),
    ("США · Техас", "ping-tx.ds.on.epicgames.com"),
    ("Мексика", "ping-mx.ds.on.epicgames.com"),
    ("США · Северная Калифорния", "ping-ncal.ds.on.epicgames.com"),
    ("США · Орегон", "ping-or.ds.on.epicgames.com"),
];

pub(super) const PORT: u16 = 22222;
const SAMPLES: usize = 7;
const INTERVAL: Duration = Duration::from_millis(375);
const TIMEOUT: Duration = Duration::from_millis(1100);
const DNS_ERROR: &str = "Не удалось получить IPv4 региона Epic. Проверьте DNS или смените регион.";
const NO_REPLY: &str = "Сервер Fortnite не ответил через выбранный профиль. Проверьте поддержку UDP или выберите другой сервер.";

pub(super) fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224.., ..] | [192, 0, 0, _] | [100, 64..=127, ..] | [198, 18 | 19, ..]
        )
}

/// Resolve once per comparison, with a bounded wait for the system resolver.
pub fn resolve(host: &str) -> Result<Ipv4Addr, String> {
    let &(_, host) = REGIONS
        .iter()
        .find(|r| r.1 == host)
        .ok_or("Регион отсутствует в списке Epic.")?;
    let (send, recv) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let ip = (host, PORT)
                .to_socket_addrs()
                .ok()
                .and_then(|mut addresses| {
                    addresses.find_map(|a| match a {
                        SocketAddr::V4(v4) if public(*v4.ip()) => Some(*v4.ip()),
                        _ => None,
                    })
                });
            let _ = send.send(ip);
        })
        .map_err(|_| DNS_ERROR)?;
    recv.recv_timeout(Duration::from_secs(5))
        .ok()
        .flatten()
        .ok_or_else(|| DNS_ERROR.into())
}

fn packet(target: SocketAddrV4, id: [u8; 2], sequence: u16, stamp: u64) -> [u8; 32] {
    let mut packet = [0u8; 32];
    packet[3] = 1;
    packet[4..8].copy_from_slice(&target.ip().octets());
    packet[8..10].copy_from_slice(&target.port().to_be_bytes());
    packet[10..12].copy_from_slice(&id);
    packet[12..14].copy_from_slice(&sequence.to_be_bytes());
    packet[16..24].copy_from_slice(&stamp.to_le_bytes());
    packet[24..28].fill(0xaa);
    packet[28..].fill(0xbb);
    // UE's timestamp is little-endian; checksum the payload in network order.
    let mut sum: u32 = packet[10..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u32::from(u16::from_be_bytes(pair)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[14..16].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Score {
    // Keep the unrounded ranking separate from the displayed milliseconds.
    // Non-negative, finite f64 values have the same order as their bit patterns.
    rank: (bool, u64, u64),
    pub median: u32,
    pub peak: u32,
    pub jitter: u32,
    pub loss: u32,
}

impl Score {
    pub(super) fn reliable(&self) -> bool {
        !self.rank.0
    }

    // Keep a working mode on close results. A small difference in a single
    // sample is not evidence of an improvement in the route.
    pub(super) fn improves(&self, current: &Self) -> bool {
        self.loss < current.loss
            || (self.loss == current.loss
                && f64::from_bits(self.rank.2) + 3.0 <= f64::from_bits(current.rank.2))
    }
}

pub(super) fn score(samples: &[Option<f64>]) -> Option<Score> {
    let mut values: Vec<_> = samples.iter().flatten().copied().collect();
    let n = values.len();
    if n == 0 {
        return None;
    }
    let loss = (samples.len() - n) as f64 / samples.len() as f64;
    let jitter =
        values.windows(2).map(|w| (w[0] - w[1]).abs()).sum::<f64>() / (n - 1).max(1) as f64;
    values.sort_unstable_by(f64::total_cmp);
    let median = (values[(n - 1) / 2] + values[n / 2]) / 2.0;
    let peak = values[n - 1];
    let weighted = median + (peak - median) * 0.35 + 0.5 * jitter + loss * 250.0;
    Some(Score {
        rank: (n < 3 || loss > 0.20, loss.to_bits(), weighted.to_bits()),
        median: median.round() as u32,
        peak: peak.round() as u32,
        jitter: jitter.round() as u32,
        loss: (loss * 100.0).round() as u32,
    })
}

pub(super) fn ping(port: u16, target: Ipv4Addr, cancel: &AtomicBool) -> Result<Score, String> {
    try_ping(port, target, cancel)?.ok_or_else(|| NO_REPLY.into())
}

/// No matching echo is a measurement outcome. A socket error is separate.
pub(super) fn try_ping(
    port: u16,
    target: Ipv4Addr,
    cancel: &AtomicBool,
) -> ProbeResult<Option<Score>> {
    check_cancel(cancel)?;
    if !public(target) {
        return Err(DNS_ERROR.to_owned().into());
    }
    series(port, SocketAddrV4::new(target, PORT), cancel)
}

pub(super) fn series(
    port: u16,
    target: SocketAddrV4,
    cancel: &AtomicBool,
) -> ProbeResult<Option<Score>> {
    with_relay(port, cancel, |relay| {
        // A replacement association gets a fresh warmup, ID and sample set.
        let id = random_id()?;
        let epoch = Instant::now();
        let mut next = epoch;
        measure(|sequence| {
            wait_until(next, cancel)?;
            let msg = packet(target, id, sequence, epoch.elapsed().as_nanos() as u64);
            next = Instant::now() + INTERVAL;
            echo(relay, &msg, cancel)
        })
    })
}

fn echo(relay: &Relay, msg: &[u8; 32], cancel: &AtomicBool) -> ProbeResult<Option<f64>> {
    let start = Instant::now();
    relay.send(msg)?;
    let rtt = relay.receive(start, TIMEOUT, cancel, |reply| reply == msg)?;
    check_cancel(cancel)?;
    Ok(rtt.map(|d| d.as_secs_f64() * 1000.0))
}

pub(super) fn available(port: u16, target: Ipv4Addr, cancel: &AtomicBool) -> Result<bool, String> {
    if !public(target) {
        return Err(DNS_ERROR.into());
    }
    let target = SocketAddrV4::new(target, PORT);
    with_relay(port, cancel, |relay| {
        let id = random_id()?;
        for sequence in 0..2 {
            if echo(relay, &packet(target, id, sequence, 0), cancel)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .map_err(String::from)
}

fn measure(mut probe: impl FnMut(u16) -> ProbeResult<Option<f64>>) -> ProbeResult<Option<Score>> {
    // Sequence zero warms the route but does not count toward the score.
    let mut received = probe(0)?.is_some();
    let mut samples = [None; SAMPLES];
    for (index, sample) in samples.iter_mut().enumerate() {
        let sequence = index as u16 + 1;
        *sample = probe(sequence)?;
        received |= sample.is_some();
        if !received && sequence == 2 {
            return Ok(None);
        }
    }
    Ok(score(&samples))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_hosts_and_public_ipv4_only() {
        let hosts: std::collections::HashSet<_> = REGIONS.iter().map(|r| r.1).collect();
        assert_eq!(hosts.len(), 16);
        assert_eq!(REGIONS[0].1, "ping-de.ds.on.epicgames.com");
        assert!(resolve("example.invalid").is_err());
        for ip in [
            "0.0.0.1",
            "10.0.1.1",
            "127.0.0.1",
            "192.168.1.1",
            "169.254.0.1",
            "192.0.0.1",
            "192.0.2.7",
            "172.31.0.1",
            "100.64.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        assert!(public(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn ue_echo_checksum_vector() {
        let msg = packet(
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), PORT),
            [0x12, 0x34],
            0x5678,
            0x0102030405060708,
        );
        assert_eq!(
            msg,
            [
                0, 0, 0, 1, 192, 0, 2, 7, 0x56, 0xce, 0x12, 0x34, 0x56, 0x78, 0xb6, 0x76, 8, 7, 6,
                5, 4, 3, 2, 1, 0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb
            ]
        );
    }

    #[test]
    fn warmup_is_excluded_and_silent_routes_stop_early() {
        let result = measure(|seq| {
            Ok(match seq {
                0 => Some(900.),
                1 => None,
                2..=7 => Some(30.),
                _ => panic!("unexpected probe"),
            })
        })
        .unwrap()
        .unwrap();
        assert_eq!((result.median, result.peak, result.loss), (30, 30, 14));
        let mut sent = Vec::new();
        let result = measure(|seq| {
            sent.push(seq);
            Ok(None)
        });
        assert!(result.unwrap().is_none());
        assert_eq!(sent, [0, 1, 2]);
    }

    #[test]
    fn rank_loss_before_spikes_and_compute_jitter_before_sorting() {
        let loss = score(&[
            Some(20.),
            Some(22.),
            None,
            Some(21.),
            Some(19.),
            Some(30.),
            Some(20.),
        ])
        .unwrap();
        assert_eq!(
            (loss.median, loss.peak, loss.jitter, loss.loss),
            (21, 30, 5, 14)
        );
        let spikes = score(&[30., 32., 28., 160., 32., 31., 29.].map(Some)).unwrap();
        let stable = score(&[38., 39., 40., 38., 39., 40., 39.].map(Some)).unwrap();
        assert!(stable < spikes && spikes < loss);
        assert!(loss < score(&[Some(3.), None, Some(5.), None]).unwrap());
        assert!(score(&[None; 7]).is_none());
    }
}
