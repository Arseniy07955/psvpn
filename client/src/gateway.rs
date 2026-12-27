//! Client-side gateway lifecycle. Packet forwarding lives in the separate engine.
mod epic;
mod lan;
mod process;
mod relay;

pub use epic::{ping, resolve, Score, REGIONS};
pub use lan::{adapters, driver_installed, Adapter};
pub use process::package_code;

use crate::profiles::Profile;
use process::{ChildProcess, Xray};
use std::io::Read;
#[path = "../../stats.rs"]
mod wire;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use wire::Snapshot;

const ENGINE_ERROR: &str = "Проверьте адаптер и доступ к Npcap. Если драйвер требует прав администратора, откройте PSVPN с этими правами.";
const ARP_ERROR: &str = "Не удалось ответить консоли по ARP. Проверьте адаптер и права Npcap.";

fn check_cancel(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Операция отменена.".into());
    }
    Ok(())
}

fn wait_until(deadline: Instant, cancel: &AtomicBool) -> Result<(), String> {
    loop {
        check_cancel(cancel)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        thread::sleep(remaining.min(Duration::from_millis(40)));
    }
}

pub fn check_udp(profile: &Profile, cancel: &AtomicBool) -> Result<(), String> {
    let mut core = Xray::start(profile, cancel)?;
    relay::check_dns(core.port, cancel)?;
    core.check_running()
}

// Drop the engine before its relay. Each ChildProcess also owns a Windows job
// so the OS terminates the children if the client exits without running Drop.
pub struct Session {
    engine: ChildProcess,
    core: Xray,
    started: Instant,
    state: Arc<Mutex<State>>,
}

pub fn start(adapter: &Adapter, profile: &Profile, cancel: &AtomicBool) -> Result<Session, String> {
    check_cancel(cancel)?;
    let current = lan::validate(&adapter.id)?;
    let path = lan::driver_path().ok_or("Не найден Npcap x64. Нажмите «Установить Npcap».")?;
    let mut core = Xray::start(profile, cancel)?;
    relay::check_dns(core.port, cancel)?;
    core.check_running()?;
    let mut engine = process::engine(&current, core.port, path, cancel)?;
    let state = Arc::new(Mutex::new(State::default()));
    monitor(engine.child.stdout.take().unwrap(), state.clone())?;
    check_cancel(cancel)?;
    Ok(Session {
        engine,
        core,
        state,
        started: Instant::now(),
    })
}

impl Session {
    pub fn poll(&mut self) -> Result<Stats, String> {
        self.core.check_running()?;
        let exited = self.engine.exited();
        let state = self.state.lock().map_err(|_| ENGINE_ERROR)?;
        if exited {
            return Err(if state.counters.arp == 2 {
                ARP_ERROR
            } else {
                ENGINE_ERROR
            }
            .into());
        }
        state.snapshot(self.started, Instant::now())
    }
}

fn monitor(mut pipe: impl Read + Send + 'static, state: Arc<Mutex<State>>) -> Result<(), String> {
    thread::Builder::new()
        .spawn(move || {
            let mut buf = [0; wire::FRAME_SIZE];
            while pipe.read_exact(&mut buf).is_ok() {
                let Some(frame) = Snapshot::decode(&buf) else {
                    break;
                };
                state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(frame, Instant::now());
            }
            state.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
        })
        .map_err(|_| ENGINE_ERROR)?;
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub status: String,
    pub sent: u64,
    pub received: u64,
    pub queries: u64,
    pub replies: u64,
}

#[derive(Default)]
struct State {
    counters: Snapshot,
    heartbeat: Option<Instant>,
    failed: bool,
    last_seen: Option<Instant>,
    last_sent: Option<Instant>,
    last_received: Option<Instant>,
}

impl State {
    fn record(&mut self, frame: Snapshot, now: Instant) {
        self.heartbeat = Some(now);
        if frame.seen != self.counters.seen {
            self.last_seen = Some(now);
        }
        if frame.sent != self.counters.sent {
            self.last_sent = Some(now);
        }
        if frame.received != self.counters.received {
            self.last_received = Some(now);
        }
        self.counters = frame;
    }

    fn snapshot(&self, started: Instant, now: Instant) -> Result<Stats, String> {
        if self.failed
            || now.duration_since(self.heartbeat.unwrap_or(started)) > Duration::from_secs(10)
        {
            return Err(if self.counters.arp == 2 {
                ARP_ERROR
            } else {
                ENGINE_ERROR
            }
            .into());
        }
        let recent = |at: Option<Instant>| {
            at.is_some_and(|t| now.duration_since(t) <= Duration::from_secs(30))
        };
        let status = if self.heartbeat.is_none() {
            "Запуск шлюза"
        } else if self.counters.arp == 2 {
            "Не удалось ответить консоли"
        } else if self.last_seen.is_none() {
            "Шлюз запущен. Ждём консоль"
        } else if !recent(self.last_seen) {
            "Шлюз запущен. Нет новых пакетов"
        } else if self.counters.ipv4 == 0 && self.counters.arp == 1 {
            "Ответ шлюза отправлен. Ждём IPv4"
        } else if recent(self.last_sent) && recent(self.last_received) {
            "Есть обмен UDP в обе стороны"
        } else if recent(self.last_sent) {
            "Консоль отправляет UDP"
        } else {
            "Консоль обнаружена"
        };
        Ok(Stats {
            status: status.into(),
            sent: self.counters.sent,
            received: self.counters.received,
            queries: self.counters.queries,
            replies: self.counters.replies,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_can_move_to_worker() {
        fn send<T: Send>() {}
        send::<Session>();
    }

    #[test]
    fn startup_timeout_and_error_are_safe() {
        let now = Instant::now();
        let mut state = State::default();
        assert_eq!(state.snapshot(now, now).unwrap().status, "Запуск шлюза");
        assert!(state.snapshot(now, now + Duration::from_secs(11)).is_err());
        state.failed = true;
        assert_eq!(state.snapshot(now, now).unwrap_err(), ENGINE_ERROR);
        state.counters.arp = 2;
        assert_eq!(state.snapshot(now, now).unwrap_err(), ARP_ERROR);
    }

    #[test]
    fn arp_recovery_udp_counters_and_idle_timeout() {
        let now = Instant::now();
        let mut s = State::default();
        let status = |s: &State| s.snapshot(now, now).unwrap().status;
        s.record(Snapshot::default(), now);
        assert_eq!(status(&s), "Шлюз запущен. Ждём консоль");
        s.record(
            Snapshot {
                arp: 2,
                seen: 1,
                ..Default::default()
            },
            now,
        );
        assert_eq!(status(&s), "Не удалось ответить консоли");
        s.record(
            Snapshot {
                arp: 1,
                seen: 2,
                ..Default::default()
            },
            now,
        );
        assert_eq!(status(&s), "Ответ шлюза отправлен. Ждём IPv4");
        s.record(
            Snapshot {
                arp: 1,
                seen: 3,
                ipv4: 1,
                queries: 1,
                replies: 1,
                ..Default::default()
            },
            now,
        );
        assert_eq!(status(&s), "Консоль обнаружена");
        s.record(
            Snapshot {
                sent: 1,
                ..s.counters
            },
            now,
        );
        assert_eq!(status(&s), "Консоль отправляет UDP");
        s.record(
            Snapshot {
                received: 1,
                ..s.counters
            },
            now,
        );
        assert_eq!(status(&s), "Есть обмен UDP в обе стороны");
        let later = now + Duration::from_secs(31);
        s.record(Snapshot { ..s.counters }, later);
        let stats = s.snapshot(now, later).unwrap();
        assert_eq!(stats.status, "Шлюз запущен. Нет новых пакетов");
        assert_eq!(
            (stats.sent, stats.received, stats.queries, stats.replies),
            (1, 1, 1, 1)
        );
    }
}
