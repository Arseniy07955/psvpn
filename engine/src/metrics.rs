//! Each PSVPN engine process serves a single console. Only the reporter thread does I/O.
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

#[path = "../../stats.rs"]
pub mod wire;

static ENABLED: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
pub(crate) struct Counters {
    pub arp: AtomicU64,
    pub seen: AtomicU64,
    pub ipv4: AtomicU64,
    pub sent: AtomicU64,
    pub received: AtomicU64,
    pub queries: AtomicU64,
    pub replies: AtomicU64,
    pub sent_bytes: AtomicU64,
    pub received_bytes: AtomicU64,
}

pub(crate) static COUNTERS: Counters = Counters {
    arp: AtomicU64::new(0),
    seen: AtomicU64::new(0),
    ipv4: AtomicU64::new(0),
    sent: AtomicU64::new(0),
    received: AtomicU64::new(0),
    queries: AtomicU64::new(0),
    replies: AtomicU64::new(0),
    sent_bytes: AtomicU64::new(0),
    received_bytes: AtomicU64::new(0),
};

impl Counters {
    pub fn datagram(&self, port: u16, bytes: usize, outgoing: bool) {
        if !matches!(port, 53 | 123) {
            let (counter, byte_counter) = if outgoing {
                (&self.sent, &self.sent_bytes)
            } else {
                (&self.received, &self.received_bytes)
            };
            counter.fetch_add(1, Relaxed);
            byte_counter.fetch_add(bytes as u64, Relaxed);
        }
    }

    pub fn stream(&self, bytes: usize, outgoing: bool) {
        let byte_counter = if outgoing {
            &self.sent_bytes
        } else {
            &self.received_bytes
        };
        byte_counter.fetch_add(bytes as u64, Relaxed);
    }

    fn snapshot(&self) -> wire::Snapshot {
        wire::Snapshot {
            arp: self.arp.load(Relaxed),
            seen: self.seen.load(Relaxed),
            ipv4: self.ipv4.load(Relaxed),
            sent: self.sent.load(Relaxed),
            received: self.received.load(Relaxed),
            queries: self.queries.load(Relaxed),
            replies: self.replies.load(Relaxed),
            sent_bytes: self.sent_bytes.load(Relaxed),
            received_bytes: self.received_bytes.load(Relaxed),
        }
    }
}

pub fn flush() -> bool {
    if !ENABLED.load(Relaxed) {
        return true;
    }
    let mut pipe = io::stdout().lock();
    pipe.write_all(&COUNTERS.snapshot().encode())
        .and_then(|_| pipe.flush())
        .is_ok()
}

pub fn report() {
    ENABLED.store(true, Relaxed);
    std::thread::spawn(|| {
        while flush() {
            std::thread::sleep(Duration::from_millis(250));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_datagrams_without_dns_or_ntp() {
        let c = Counters::default();
        for port in [53, 123, 9000] {
            c.datagram(port, 120, true);
            c.datagram(port, 480, false);
        }
        c.stream(1000, true);
        c.stream(2000, false);
        assert_eq!(
            c.snapshot(),
            wire::Snapshot {
                sent: 1,
                received: 1,
                sent_bytes: 1120,
                received_bytes: 2480,
                ..Default::default()
            }
        );
    }
}
