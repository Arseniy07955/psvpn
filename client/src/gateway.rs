//! Client-side gateway lifecycle. Packet forwarding lives in the separate engine.
mod epic;
mod lan;
mod pmtu;
mod process;
mod relay;
mod stun;
mod zapret;

pub use epic::{resolve, Score, REGIONS};
pub use lan::{
    adapters, driver_installed, is_elevated, npcap_admin_only, recommended_mtu, Adapter,
    MTU_CHOICES,
};
pub use process::package_code;
pub use stun::NatKind;
pub use zapret::{
    search as search_zapret, system_zapret, GameMode, Options as ZapretOptions,
    Permission as ZapretPermission, Preset as ZapretPreset, Search as ZapretSearch,
    Tuning as ZapretTuning,
};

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
const ADMIN_ERROR: &str = "Npcap установлен в режиме только для администраторов. Нажмите «Запустить от админа» или переустановите Npcap без галочки Admin-only.";
const ARP_ERROR: &str = "Не удалось ответить консоли по ARP. Проверьте адаптер и права Npcap.";

fn engine_failure() -> &'static str {
    if npcap_admin_only() && !is_elevated() {
        ADMIN_ERROR
    } else {
        ENGINE_ERROR
    }
}

/// Launches a new elevated copy of the current executable. Returns Ok(true) if
/// started, Ok(false) if the user cancelled UAC.
pub fn restart_as_admin() -> Result<bool, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::core::w;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_NORMAL;
    let exe = std::env::current_exe().map_err(|_| "Не удалось определить путь к PSVPN.exe.")?;
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let dir: Vec<u16> = exe
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        lpVerb: w!("runas"),
        lpFile: file.as_ptr(),
        lpParameters: w!("--elevated"),
        lpDirectory: dir.as_ptr(),
        nShow: SW_NORMAL,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return if unsafe { GetLastError() } == ERROR_CANCELLED {
            Ok(false)
        } else {
            Err("Не удалось запустить PSVPN от имени администратора.".into())
        };
    }
    Ok(true)
}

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

enum Core {
    Proxy(Xray),
    Zapret(zapret::Route),
}

impl Core {
    fn open(
        profile: &Profile,
        options: ZapretOptions,
        target: Option<std::net::Ipv4Addr>,
        cancel: &AtomicBool,
        progress: &impl Fn(String),
    ) -> Result<Self, String> {
        if profile.is_zapret() {
            zapret::Route::start(options, target, cancel, progress).map(Self::Zapret)
        } else {
            Xray::start(profile, cancel).map(Self::Proxy)
        }
    }

    fn port(&self) -> u16 {
        match self {
            Self::Proxy(x) => x.port,
            Self::Zapret(z) => z.port(),
        }
    }

    fn check_running(&mut self) -> Result<(), String> {
        match self {
            Self::Proxy(x) => x.check_running(),
            Self::Zapret(z) => z.check_running(),
        }
    }

    fn summary(&self) -> Option<&str> {
        match self {
            Self::Proxy(_) => None,
            Self::Zapret(z) => Some(&z.summary),
        }
    }
}

pub fn ping(
    profile: &Profile,
    target: std::net::Ipv4Addr,
    options: ZapretOptions,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<(Score, Option<String>), String> {
    if !epic::public(target) {
        return Err("Неверный адрес региона Epic.".into());
    }
    let mut core = Core::open(profile, options, Some(target), cancel, &progress)?;
    if let Some(note) = core.summary() {
        progress(format!("{note} Измеряем пинг…"));
    }
    let score = epic::ping(core.port(), target, cancel);
    core.check_running()?;
    let score = score.map_err(|e| match core.summary() {
        Some(note) => format!("{note}\r\n{e}"),
        None => e,
    })?;
    Ok((score, core.summary().map(str::to_owned)))
}

pub fn check_udp(
    profile: &Profile,
    adapter_mtu: u32,
    options: ZapretOptions,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<(NatKind, Option<u32>, Option<String>), String> {
    let mut core = Core::open(profile, options, None, cancel, &progress)?;
    relay::check_dns(core.port(), cancel)?;
    core.check_running()?;
    if let Some(note) = core.summary() {
        progress(format!("{note} Проверяем NAT и MTU…"));
    }
    let nat = stun::probe_nat(core.port(), cancel);
    core.check_running()?;
    let path_mtu = pmtu::probe(adapter_mtu, cancel);
    core.check_running()?;
    Ok((nat, path_mtu, core.summary().map(str::to_owned)))
}

// Drop the engine before its relay. Each ChildProcess also owns a Windows job
// so the OS terminates the children if the client exits without running Drop.
pub struct Session {
    engine: ChildProcess,
    core: Core,
    started: Instant,
    state: Arc<Mutex<State>>,
}

pub fn start(
    adapter: &Adapter,
    profile: &Profile,
    mtu_override: Option<u32>,
    options: ZapretOptions,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<Session, String> {
    check_cancel(cancel)?;
    let mut current = lan::validate(&adapter.id)?;
    let target_mtu = mtu_override
        .filter(|m| (1280..=1400).contains(m))
        .unwrap_or_else(|| recommended_mtu(current.mtu, &profile.protocol));
    current.mtu = current.mtu.min(target_mtu);
    let path = lan::driver_path().ok_or("Не найден Npcap x64. Нажмите «Установить Npcap».")?;
    let mut core = Core::open(profile, options, None, cancel, &progress)?;
    relay::check_dns(core.port(), cancel)?;
    core.check_running()?;
    let mut engine = process::engine(&current, core.port(), path, cancel)?;
    if let Core::Zapret(route) = &core {
        route.allow_engine(engine.child.id());
    }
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
    pub fn zapret_preset(&self) -> Option<ZapretPreset> {
        match &self.core {
            Core::Zapret(route) => route.preset(),
            Core::Proxy(_) => None,
        }
    }

    pub fn game_mode(&self) -> Option<GameMode> {
        self.zapret_preset().map(|p| p.game)
    }

    pub fn summary(&self) -> Option<String> {
        match &self.core {
            Core::Zapret(route) => Some(route.live_summary()),
            Core::Proxy(_) => None,
        }
    }

    pub fn zapret_diagnostics(&self) -> Option<String> {
        match &self.core {
            Core::Zapret(route) => Some(route.diagnostics()),
            Core::Proxy(_) => None,
        }
    }

    pub fn poll(&mut self) -> Result<Stats, String> {
        self.core.check_running()?;
        let exited = self.engine.exited();
        let state = self.state.lock().map_err(|_| ENGINE_ERROR)?;
        if exited {
            return Err(if state.counters.arp == 2 {
                ARP_ERROR
            } else {
                engine_failure()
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
    pub tx_pps: u64,
    pub rx_pps: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
}

pub fn format_rate(bytes_per_sec: u64) -> String {
    let bits = bytes_per_sec.saturating_mul(8);
    if bits >= 1_000_000 {
        format!("{:.1} Мбит/с", bits as f64 / 1_000_000.0)
    } else if bits >= 1_000 {
        format!("{} Кбит/с", (bits + 500) / 1_000)
    } else {
        format!("{bits} бит/с")
    }
}

#[derive(Default)]
struct State {
    counters: Snapshot,
    heartbeat: Option<Instant>,
    failed: bool,
    last_seen: Option<Instant>,
    last_sent: Option<Instant>,
    last_received: Option<Instant>,
    sample_at: Option<Instant>,
    sample_sent: u64,
    sample_received: u64,
    sample_sent_bytes: u64,
    sample_received_bytes: u64,
    tx_pps: u64,
    rx_pps: u64,
    tx_bps: u64,
    rx_bps: u64,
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
        match self.sample_at {
            None => {
                self.sample_at = Some(now);
                self.sample_sent = frame.sent;
                self.sample_received = frame.received;
                self.sample_sent_bytes = frame.sent_bytes;
                self.sample_received_bytes = frame.received_bytes;
            }
            Some(prev) => {
                let elapsed = now.duration_since(prev);
                if elapsed >= Duration::from_secs(1) {
                    let secs = elapsed.as_secs_f64();
                    self.tx_pps =
                        (frame.sent.saturating_sub(self.sample_sent) as f64 / secs).round() as u64;
                    self.rx_pps = (frame.received.saturating_sub(self.sample_received) as f64
                        / secs)
                        .round() as u64;
                    self.tx_bps = (frame.sent_bytes.saturating_sub(self.sample_sent_bytes) as f64
                        / secs)
                        .round() as u64;
                    self.rx_bps = (frame
                        .received_bytes
                        .saturating_sub(self.sample_received_bytes)
                        as f64
                        / secs)
                        .round() as u64;
                    self.sample_at = Some(now);
                    self.sample_sent = frame.sent;
                    self.sample_received = frame.received;
                    self.sample_sent_bytes = frame.sent_bytes;
                    self.sample_received_bytes = frame.received_bytes;
                }
            }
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
                engine_failure()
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
        let active_rate = self
            .sample_at
            .is_some_and(|t| now.duration_since(t) <= Duration::from_secs(3));
        Ok(Stats {
            status: status.into(),
            sent: self.counters.sent,
            received: self.counters.received,
            queries: self.counters.queries,
            replies: self.counters.replies,
            tx_pps: if active_rate { self.tx_pps } else { 0 },
            rx_pps: if active_rate { self.rx_pps } else { 0 },
            tx_bps: if active_rate { self.tx_bps } else { 0 },
            rx_bps: if active_rate { self.rx_bps } else { 0 },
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
        assert_eq!(state.snapshot(now, now).unwrap_err(), engine_failure());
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
        assert_eq!(stats.tx_pps, 0);
        assert_eq!(format_rate(0), "0 бит/с");
        assert_eq!(format_rate(1500), "12 Кбит/с");
        assert_eq!(format_rate(250_000), "2.0 Мбит/с");
    }

    #[test]
    fn computes_pps_and_bitrate_per_second() {
        let now = Instant::now();
        let mut s = State::default();
        s.record(
            Snapshot {
                sent: 10,
                received: 20,
                sent_bytes: 1000,
                received_bytes: 5000,
                ..Default::default()
            },
            now,
        );
        s.record(
            Snapshot {
                sent: 60,
                received: 120,
                sent_bytes: 6000,
                received_bytes: 30000,
                ..Default::default()
            },
            now + Duration::from_secs(1),
        );
        let stats = s.snapshot(now, now + Duration::from_secs(1)).unwrap();
        assert_eq!((stats.tx_pps, stats.rx_pps), (50, 100));
        assert_eq!((stats.tx_bps, stats.rx_bps), (5000, 25000));
        let stale = s.snapshot(now, now + Duration::from_secs(5)).unwrap();
        assert_eq!((stale.tx_pps, stale.rx_bps), (0, 0));
    }
}
