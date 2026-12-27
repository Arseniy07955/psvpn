//! Optional, console-only Flowseal route.
mod bridge;
mod bundle;
mod ports;
mod probes;
mod tune;

pub use tune::{search, Preset, Search, Tuning};

use super::{check_cancel, epic, is_elevated, process::ChildProcess, wait_until};
use bridge::Bridge;
use bundle::Bundle;
use ports::Ports;
use probes::Checks;
use std::{
    io::{BufRead, BufReader, Read},
    net::Ipv4Addr,
    os::windows::io::{FromRawHandle, OwnedHandle},
    sync::{atomic::AtomicBool, mpsc, Arc, Mutex},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::*,
};

const DETECTION: &str = "Не удалось проверить, работает ли Zapret. Второй фильтр не запущен.";
const CONFLICT: &str =
    "На ПК изменился запущенный Zapret. Повторите запуск для проверки текущих правил.";
const FAILED: &str = "Не удалось запустить Flowseal с WinDivert. Проверьте права администратора и журнал защиты Windows.";

fn winws(name: &str) -> bool {
    name.eq_ignore_ascii_case("winws.exe") || name.eq_ignore_ascii_case("winws2.exe")
}

// Read only executable names and PIDs. Never open, reconfigure or stop an
// external process. An incomplete snapshot cannot authorize a second filter.
fn running(exclude: Option<u32>) -> Result<Option<u32>, String> {
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(DETECTION.into());
        }
        let _handle = OwnedHandle::from_raw_handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(raw, &mut entry) == 0 {
            return Err(DETECTION.into());
        }
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&v| v == 0)
                .unwrap_or(entry.szExeFile.len());
            if Some(entry.th32ProcessID) != exclude
                && winws(&String::from_utf16_lossy(&entry.szExeFile[..len]))
            {
                return Ok(Some(entry.th32ProcessID));
            }
            if Process32NextW(raw, &mut entry) == 0 {
                return if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok(None)
                } else {
                    Err(DETECTION.into())
                };
            }
        }
    }
}

pub fn system_zapret() -> Result<bool, String> {
    running(None).map(|p| p.is_some())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Skip,
    ExternalOnly,
    Flowseal,
}

#[derive(Clone, Copy)]
pub struct Options {
    pub permission: Permission,
    pub region: usize,
    pub preferred: Option<Preset>,
}

impl Options {
    fn baseline(self) -> Preset {
        self.preferred.unwrap_or_else(|| Preset {
            strategy: LAST
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .unwrap_or(Strategy::General),
            game: GameMode::default(),
        })
    }
}

// Observed Fortnite destinations (Flowseal discussion #19837). The regional
// QoS service is a separate endpoint and never counts as console game traffic.
const GAME_PORTS: [(u16, u16); 5] = [
    (5222, 5222),
    (5795, 5795),
    (6250, 6250),
    (9000, 10000),
    (15000, 15999),
];

fn port_label((first, last): (u16, u16)) -> String {
    if first == last {
        first.to_string()
    } else {
        format!("{first}-{last}")
    }
}

// Both modes process game traffic. A direct QoS reply does not establish
// that an unfiltered match handshake would work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum GameMode {
    #[default]
    Standard,
    Light,
}

impl GameMode {
    pub fn next(self) -> Self {
        match self {
            Self::Standard => Self::Light,
            Self::Light => Self::Standard,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "обычный",
            Self::Light => "щадящий",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
enum Strategy {
    General,
    Alt2,
    Simple,
}
const STRATEGIES: [Strategy; 3] = [Strategy::General, Strategy::Alt2, Strategy::Simple];

impl Strategy {
    fn name(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Alt2 => "ALT2",
            Self::Simple => "Simple Fake",
        }
    }

    // Adapt the Domain TLS, Youtube, Domain Quic and GameFilter UDP sections of
    // Flowseal 2.0.0. The scope is mandatory and is independent of the strategy.
    fn args(self, ports: &Ports, game: GameMode) -> Vec<String> {
        let udp = format!("{},{}", GAME_PORTS.map(port_label).join(","), epic::PORT);
        let mut args = vec![ports.filter(), format!("--wf-udp-out=443,{udp}")];
        if game == GameMode::Light {
            args.push("--blob=game_quic:@quic_initial_rutube_ru.bin".into());
        }
        args.extend([
            "--wf-l3=ipv4", "--wf-tcp-out=80,443",
            "--blob=tls_google:@tls_clienthello_www_google_com.bin",
            "--blob=tls_4pda:@tls_clienthello_4pda_to.bin",
            "--blob=tls_sferum:@tls_clienthello_www_sferum_ru.bin",
            "--blob=quic_google:@quic_initial_www_google_com.bin",
            "--blob=ACTIVE_GAME:@ACTIVE_GAME_UDP.bin",
            "--lua-init=@zapret-lib.lua", "--lua-init=@zapret-antidpi.lua",
            "--filter-udp=443", "--payload=quic_initial", "--lua-desync=fake:blob=quic_google:repeats=6",
            "--new", "--filter-tcp=443", "--hostlist-domains=youtube.com,googlevideo.com,ytimg.com,youtubei.googleapis.com",
            "--payload=tls_client_hello",
            match self {
                Self::General => "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
                Self::Alt2 => "--lua-desync=multisplit:pos=2:seqovl=652:seqovl_pattern=tls_google:ip_id=zero",
                Self::Simple => "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero",
            },
            "--new", "--filter-tcp=80,443",
        ].map(String::from));
        let tls: &[&str] = match self {
            Self::General => &[
                "--payload=tls_client_hello,http_req",
                "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda",
            ],
            Self::Alt2 => &[
                "--payload=tls_client_hello,http_req",
                "--lua-desync=multisplit:pos=2:seqovl=652:seqovl_pattern=tls_google",
            ],
            Self::Simple => &[
                "--payload=tls_client_hello",
                "--lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=6",
                "--payload=http_req",
                "--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=6",
            ],
        };
        args.extend(tls.iter().map(|s| s.to_string()));
        args.push("--new".into());
        args.push(format!("--filter-udp={udp}"));
        args.extend(["--out-range=-n2", "--payload=all"].map(String::from));
        args.push(
            match game {
                GameMode::Light => {
                    "--lua-desync=fake:blob=game_quic:ip_ttl=5:repeats=1:payload=all"
                }
                GameMode::Standard => "--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all",
            }
            .into(),
        );
        args
    }
}

fn format_launch_error(exit: Option<i32>, stderr: &str) -> String {
    let clean: String = stderr
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let snippet: String = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect();
    match (exit, snippet.is_empty()) {
        (Some(code), false) => format!("{FAILED} (код {code}: {snippet})"),
        (Some(code), true) => format!("{FAILED} (код {code})"),
        (None, false) => format!("{FAILED} ({snippet})"),
        (None, true) => FAILED.into(),
    }
}

fn launch(
    bundle: &Bundle,
    strategy: Strategy,
    game: GameMode,
    ports: &Ports,
    cancel: &AtomicBool,
) -> Result<ChildProcess, String> {
    check_cancel(cancel)?;
    if system_zapret()? {
        return Err(CONFLICT.into());
    }
    let mut cmd = bundle.command();
    cmd.args(strategy.args(ports, game));
    let mut child = ChildProcess::spawn(cmd, FAILED)?;
    let mut stdout = BufReader::new(child.child.stdout.take().ok_or(FAILED)?);
    let stderr_handle = child.child.stderr.take().map(|err| {
        std::thread::Builder::new().spawn(move || {
            let mut buf = Vec::new();
            let _ = err.take(2048).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let mut line = String::new();
            while let Ok(1..) = (&mut stdout).take(4096).read_line(&mut line) {
                if line.contains("windivert initialized. capture is started.") {
                    let _ = tx.send(());
                    let _ = std::io::copy(&mut stdout, &mut std::io::sink());
                    break;
                }
                line.clear();
            }
        })
        .map_err(|_| FAILED)?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        check_cancel(cancel)?;
        let timed_out = Instant::now() >= deadline;
        if child.exited() || timed_out {
            if timed_out {
                let _ = child.child.kill();
                let _ = child.child.wait();
            }
            let code = child.child.try_wait().ok().flatten().and_then(|s| s.code());
            let stderr = stderr_handle
                .and_then(|r| r.ok())
                .and_then(|j| j.join().ok())
                .unwrap_or_default();
            return Err(format_launch_error(code, &stderr));
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(()) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.child.kill();
                let _ = child.child.wait();
                let code = child.child.try_wait().ok().flatten().and_then(|s| s.code());
                let stderr = stderr_handle
                    .and_then(|r| r.ok())
                    .and_then(|j| j.join().ok())
                    .unwrap_or_default();
                return Err(format_launch_error(code, &stderr));
            }
            Err(_) => (),
        }
    }
    // winws2 initializes Lua just after announcing driver readiness.
    wait_until(Instant::now() + Duration::from_millis(120), cancel)?;
    verify_trial(&mut child, cancel)?;
    Ok(child)
}

// Session hint for automatic selection. An explicitly applied preference
// takes priority. A search never mutates this hint.
static LAST: Mutex<Option<Strategy>> = Mutex::new(None);

fn order(last: Option<Strategy>) -> [Strategy; 3] {
    let mut list = STRATEGIES;
    list.sort_by_key(|s| Some(*s) != last);
    list
}

fn choose(
    last: Option<Strategy>,
    mut trial: impl FnMut(Strategy) -> Result<Checks, String>,
) -> Result<(Strategy, Checks), String> {
    let mut best: Option<(Strategy, Checks)> = None;
    for strategy in order(last) {
        let checks = trial(strategy)?;
        if checks.complete() {
            return Ok((strategy, checks));
        }
        if checks.useful() && best.is_none_or(|(_, prior)| checks.rank() > prior.rank()) {
            best = Some((strategy, checks));
        }
    }
    best.ok_or_else(|| {
        "Zapret: нет ответа от PSN, Nintendo, Epic и Fortnite. Подходящей стратегии не найдено."
            .into()
    })
}

enum Filter {
    External(u32),
    Owned {
        child: ChildProcess,
        _bundle: Bundle,
        preset: Preset,
    },
}

pub(super) struct Route {
    // Close the loopback listener and every flow before stopping winws2, and
    // keep the port ranges reserved until the driver handle has been closed.
    bridge: Bridge,
    filter: Filter,
    _ports: Arc<Ports>,
    pub summary: String,
    last_check: Instant,
}

impl Route {
    pub fn start(
        options: Options,
        target: Option<Ipv4Addr>,
        cancel: &AtomicBool,
        progress: &impl Fn(String),
    ) -> Result<Self, String> {
        check_cancel(cancel)?;
        if options.permission == Permission::Skip {
            return Err("Проверка Zapret пропущена.".into());
        }
        let external = running(None)?;
        if external.is_none() && options.permission != Permission::Flowseal {
            return Err(CONFLICT.into());
        }
        if external.is_none() && !is_elevated() {
            return Err("Для Flowseal запустите PSVPN от имени администратора.".into());
        }
        let ports = reserve_ports()?;
        let bridge = Bridge::start(ports.clone())?;
        let target = target.or_else(|| {
            epic::REGIONS
                .get(options.region)
                .and_then(|r| epic::resolve(r.1).ok())
        });
        check_cancel(cancel)?;
        let hosts = probes::resolve_hosts(cancel)?;
        let (filter, summary) = if let Some(pid) = external {
            progress("Zapret уже работает на ПК. Проверяем текущие правила…".into());
            let checks = probes::run_resolved(bridge.port, &hosts, target, cancel)?;
            if running(None)? != Some(pid) {
                return Err(CONFLICT.into());
            }
            if !checks.useful() {
                return Err(
                    "Системный Zapret: игровые сервисы недоступны. Настройки на ПК сохранены."
                        .into(),
                );
            }
            (
                Filter::External(pid),
                checks.summary_with_udp("системный", target.is_some()),
            )
        } else {
            bundle::check_bfe_running()?;
            bundle::cleanup_psvpn_windivert(None);
            let bundle = Bundle::load(cancel, progress)?;
            let Preset { strategy, game } = options.baseline();
            let mut active = None;
            let mut index = 0;
            let mut prior_note: Option<String> = None;
            let (best, mut checks) = choose(Some(strategy), |strategy| {
                drop(active.take());
                index += 1;
                let note = match &prior_note {
                    Some(prev) => format!(" ({prev})"),
                    None => String::new(),
                };
                progress(format!(
                    "Zapret: {} · {index} из {}. UDP: {}. Проверяем сервисы и пинг Epic…{note}",
                    strategy.name(),
                    STRATEGIES.len(),
                    game.name()
                ));
                let mut child = launch(&bundle, strategy, game, &ports, cancel)?;
                let result = probes::run_resolved(bridge.port, &hosts, target, cancel)?;
                verify_trial(&mut child, cancel)?;
                prior_note = Some(format!(
                    "ранее {}: {}",
                    strategy.name(),
                    result.short_status(target.is_some())
                ));
                active = Some((strategy, child));
                Ok(result)
            })?;
            let (current, mut child) = active.ok_or(FAILED)?;
            if current != best {
                drop(child);
                progress(format!(
                    "Zapret: повторная проверка {} ({})…",
                    best.name(),
                    checks.short_status(target.is_some())
                ));
                child = launch(&bundle, best, game, &ports, cancel)?;
                checks = probes::run_resolved(bridge.port, &hosts, target, cancel)?;
                if !checks.useful() {
                    return Err("Zapret: не удалось подтвердить результат подбора.".into());
                }
            }
            verify_trial(&mut child, cancel)?;
            *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(best);
            let preset = Preset {
                strategy: best,
                game,
            };
            (
                Filter::Owned {
                    child,
                    _bundle: bundle,
                    preset,
                },
                checks.summary_with_udp(&preset.label(), target.is_some()),
            )
        };
        check_cancel(cancel)?;
        let mut route = Self {
            bridge,
            filter,
            _ports: ports,
            summary,
            last_check: Instant::now(),
        };
        route.verify()?;
        Ok(route)
    }

    pub fn port(&self) -> u16 {
        self.bridge.port
    }
    pub fn allow_engine(&self, pid: u32) {
        self.bridge.allow_engine(pid);
    }

    pub fn preset(&self) -> Option<Preset> {
        match &self.filter {
            Filter::Owned { preset, .. } => Some(*preset),
            Filter::External(_) => None,
        }
    }

    pub fn live_summary(&self) -> String {
        format!("{}\r\n{}", self.summary, self.bridge.game_summary())
    }

    pub fn diagnostics(&self) -> String {
        format!("{}\r\n{}", self.live_summary(), self.bridge.game_details())
    }

    fn verify(&mut self) -> Result<(), String> {
        match &mut self.filter {
            Filter::External(pid) if running(None)? != Some(*pid) => return Err(CONFLICT.into()),
            Filter::Owned { child, .. } if running(Some(child.child.id()))?.is_some() => {
                return Err(CONFLICT.into())
            }
            _ => (),
        }
        self.last_check = Instant::now();
        Ok(())
    }

    pub fn check_running(&mut self) -> Result<(), String> {
        self.bridge.check()?;
        if let Filter::Owned { child, .. } = &mut self.filter {
            if child.exited() {
                return Err("Flowseal завершил работу. Повторите запуск шлюза.".into());
            }
        }
        if self.last_check.elapsed() >= Duration::from_secs(1) {
            self.verify()?;
        }
        Ok(())
    }
}

fn reserve_ports() -> Result<Arc<Ports>, String> {
    Ports::acquire()
        .map(Arc::new)
        .map_err(|_| "Windows не выделила отдельные порты шлюзу. Запуск Zapret отменён.".into())
}

fn verify_trial(child: &mut ChildProcess, cancel: &AtomicBool) -> Result<(), String> {
    check_cancel(cancel)?;
    if child.exited() {
        return Err(FAILED.into());
    }
    if running(Some(child.child.id()))?.is_some() {
        return Err(CONFLICT.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_both_system_clients_and_never_autostarts_without_permission() {
        assert!(winws("WINWS.EXE") && winws("winws2.exe"));
        assert!(!winws("not-winws2.exe"));
        let options = Options {
            permission: Permission::Skip,
            region: 0,
            preferred: None,
        };
        assert!(Route::start(options, None, &AtomicBool::new(false), &|_| panic!()).is_err());
    }
    #[test]
    fn all_strategies_cover_game_and_qos_ports_within_reservations() {
        let ports = Ports::acquire().unwrap();
        let expected = "5222,5795,6250,9000-10000,15000-15999,22222";
        for strategy in STRATEGIES {
            for mode in [GameMode::Standard, GameMode::Light] {
                let args = strategy.args(&ports, mode);
                assert_eq!(
                    args.iter()
                        .filter(|a| a.starts_with("--wf-raw"))
                        .collect::<Vec<_>>(),
                    [&ports.filter()]
                );
                let capture = args
                    .iter()
                    .filter_map(|s| s.strip_prefix("--wf-udp-out="))
                    .collect::<Vec<_>>();
                let filters = args
                    .iter()
                    .filter_map(|s| s.strip_prefix("--filter-udp="))
                    .collect::<Vec<_>>();
                assert_eq!(capture, [format!("443,{expected}")]);
                assert_eq!(filters, ["443", expected]);
                assert_eq!(
                    args.iter().any(|s| s.contains("fake:blob=ACTIVE_GAME:")),
                    mode == GameMode::Standard
                );
                assert_eq!(
                    args.iter().any(|s| s.contains("fake:blob=game_quic:")),
                    mode == GameMode::Light
                );
            }
        }
    }

    #[test]
    fn retry_changes_game_mode_even_when_general_passes_every_probe() {
        let mut game = GameMode::default();
        for expected in [GameMode::Light, GameMode::Standard] {
            game = game.next();
            assert_eq!(game, expected);
        }
    }
}
