mod layout;
mod library;
mod native;
mod worker;

use crate::{
    gateway::{self, Adapter, Score, Session},
    store::{self, Store},
    wide,
};
use library::*;
use native::*;
use std::{
    collections::HashMap,
    io::Read,
    ptr::{null, null_mut},
    sync::atomic::Ordering,
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::*,
        UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
};
use worker::{Output, Task};

const HELP: i32 = 10;
const CHOOSE: i32 = 11;
const ADD: i32 = 12;
const ACTION: i32 = 13;
const INSTALL: i32 = 14;
const RETRY: i32 = 15;
const BACK: i32 = 16;
const PROBE: i32 = 17;
const PING: i32 = 18;
const REFRESH: i32 = 19;
const REMOVE: i32 = 20;
const SELECT: i32 = 21;
const PASTE: i32 = 22;
const FILE: i32 = 23;
const SAVE: i32 = 24;
const SINGLE: i32 = 25;
const COMPARE: i32 = 26;
const STAR: i32 = 27;
const RENAME: i32 = 28;
const REMOVE_NODE: i32 = 29;
const COPY_DIAG: i32 = 30;
const REFRESH_ALL: i32 = 38;
const ELEVATE: i32 = 47;
const TUNE: i32 = 48;
const RESTORE: i32 = 49;
const SETTINGS: i32 = 50;
const UPDATE: i32 = 51;
const CHECK_UPDATE: i32 = 52;
const CONSOLE_HINT: i32 = 201;
const COPY_HINT: &str = "Введите IP и DNS вручную. Клик по строке копирует значение.";
const IP: i32 = 203;
const MASK: i32 = 204;
const GATEWAY: i32 = 205;
const DNS: i32 = 206;
const ALT_DNS: i32 = 207;
const MTU: i32 = 208;
fn is_setting(id: i32) -> bool {
    (IP..=MTU).contains(&id)
}
fn is_button(id: i32) -> bool {
    (HELP..=COPY_DIAG).contains(&id)
        || matches!(
            id,
            REFRESH_ALL | ELEVATE | TUNE | RESTORE | SETTINGS | UPDATE | CHECK_UPDATE
        )
        || is_setting(id)
}
fn normalize_crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            _ => out.push(c),
        }
    }
    out
}
const ADAPTER: i32 = 31;
const SEARCH: i32 = 32;
const LIST: i32 = 33;
const UA: i32 = 34;
const SOURCE: i32 = 35;
const ALIAS: i32 = 36;
const REGION: i32 = 37;
const MTU_MODE: i32 = 39;
const TITLE: i32 = 40;
const HINT: i32 = 41;
const STATUS: i32 = 42;
const COUNTS: i32 = 43;
const DETAIL: i32 = 44;
const DNS_COUNTS: i32 = 45;
const RATE: i32 = 46;
const ZERO: &str = "UDP  ↑ 0  ↓ 0";
const ZERO_DNS: &str = "DNS  0 / 0";
const NO_RATE: &str = "Скорость: —";
const PING_HINT: &str = "«Подобрать Zapret» проверит сервисы и дважды сравнит обычный и щадящий UDP. Для подбора нужны права администратора. Пинг в матче может отличаться.";
const RESTARTING: &str = "Перезапускаем PSVPN от имени администратора…";

#[link(name = "user32")]
extern "system" {
    fn IsClipboardFormatAvailable(format: u32) -> i32;
}
const CF_TEXT: u32 = 1;
const CF_UNICODETEXT: u32 = 13;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Library,
    Add,
    Ping,
    Guide,
}

struct App {
    win: Window,
    page: Page,
    back: Page,
    data: Store,
    read_only: bool,
    driver: bool,
    admin_required: bool,
    measured_pmtu: Option<u32>,
    lans: Vec<Adapter>,
    lan: usize,
    selected: Option<Row>,
    query: String,
    visible: Vec<Row>,
    region: usize,
    results: HashMap<Row, Option<Score>>,
    zapret_allowed: bool,
    session_preset: Option<gateway::ZapretPreset>,
    zapret_note: Option<String>,
    task: Option<Task>,
    session: Option<Session>,
    available_update: Option<crate::updater::UpdateInfo>,
    update_notified: bool,
    update_rx:
        Option<std::sync::mpsc::Receiver<Result<Option<crate::updater::UpdateInfo>, String>>>,
    counts: String,
    dns_counts: String,
    rate: String,
    status: String,
    message: String,
    alert: bool,
}

impl App {
    fn new(check: bool) -> Result<Self, String> {
        let (mut data, read_only) = if check {
            (initial()?, true)
        } else {
            match store::load() {
                Ok(s)
                    if s.groups.is_empty()
                        && !std::env::var_os("LOCALAPPDATA").is_some_and(|v| {
                            std::path::PathBuf::from(v)
                                .join("PSVPN/profiles.dat")
                                .exists()
                        }) =>
                {
                    (initial()?, false)
                }
                Ok(s) => (s, false),
                Err(_) => (initial()?, true),
            }
        };
        data.add_builtin();
        let lans = if check {
            vec![]
        } else {
            gateway::adapters().unwrap_or_default()
        };
        let lan = lans
            .iter()
            .position(|a| Some(&a.id) == data.adapter_id.as_ref())
            .unwrap_or(0);
        let selected = active(&data);
        let region = data.zapret.map_or(0, |z| z.region);
        let update_rx = if check {
            None
        } else {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                let _ = tx.send(crate::updater::check_latest());
            });
            Some(rx)
        };
        Ok(Self {
            win: Window::new(data.compact)?,
            page: Page::Home,
            back: Page::Home,
            data,
            read_only,
            driver: check || gateway::driver_installed(),
            admin_required: !check && gateway::npcap_admin_only() && !gateway::is_elevated(),
            measured_pmtu: None,
            lans,
            lan,
            selected,
            query: String::new(),
            visible: vec![],
            region,
            results: HashMap::new(),
            zapret_allowed: false,
            session_preset: None,
            zapret_note: None,
            task: None,
            session: None,
            available_update: None,
            update_notified: false,
            update_rx,
            counts: ZERO.into(),
            dns_counts: ZERO_DNS.into(),
            rate: NO_RATE.into(),
            status: String::new(),
            message: String::new(),
            alert: false,
        })
    }
    fn navigate(&mut self, to: Page) {
        let from = self.page;
        let transition = match (from, to) {
            (a, b) if a == b => Transition::None,
            (Page::Home, _) => Transition::Forward,
            (Page::Library, Page::Add | Page::Ping | Page::Guide) => Transition::Forward,
            (_, Page::Home) => Transition::Back,
            (Page::Add | Page::Ping | Page::Guide, Page::Library) => Transition::Back,
            _ => Transition::Fade,
        };
        if matches!(to, Page::Add | Page::Ping | Page::Guide) {
            self.back = self.page;
        }
        self.page = to;
        self.alert = false;
        self.message=match to {
            Page::Home=>{
                self.query.clear();
                self.selected=active(&self.data);
                if self.session.is_some() {
                    self.render_with(false, transition);
                    return;
                }
                self.status="Шлюз выключен".into();
                if self.read_only {self.alert=true;"Не удалось открыть профили. Исходный файл сохранён. Доступен локальный режим.".into()}
                else if !self.driver {"Для запуска шлюза нужен Npcap. После установки нажмите «Проверить снова». Профили и пинг доступны без драйвера.".into()}
                else if self.admin_required {"Npcap установлен в режиме только для администраторов. Нажмите «Запустить от админа» или переустановите Npcap без галочки Admin-only.".into()}
                else if self.lans.is_empty(){"Нет доступного адаптера. Подключите ПК к роутеру и нажмите «Обновить адаптеры».".into()}
                else if self.selected.is_none(){"Добавьте подключение или выберите сервер из списка.".into()}
                else if self.selected.is_some_and(|r| r.node(&self.data).is_zapret()) {
                    if let Some(preset) = self.preferred_zapret() {
                        format!("Запуск без VPN ({}). Если запущен системный Zapret, сохраним его правила.", preset.label())
                    } else if gateway::is_elevated() {
                        "Запуск без VPN. Если Zapret уже работает, сохраним его правила. Иначе подберём стратегию Flowseal.".into()
                    } else {
                        "Запуск без VPN. Если Zapret уже работает, сохраним его правила. Для автоподбора Flowseal нужны права администратора.".into()
                    }
                }
                else if self.selected.is_some_and(|r|r.node(&self.data).link=="socks5://127.0.0.1:2080"){"Включите SOCKS5 с UDP в Throne или нажмите «Добавить» для своей подписки. ПК и консоль должны быть в одной сети.".into()}
                else {"Подключите ПК и консоль к одному роутеру. При запуске шлюз проверит UDP через выбранный сервер.".into()}
            }
            Page::Library=>"Выберите сервер. Для подписок при обновлении отправляется HWID этого ПК. Адреса консоли сохраняются.".into(),
            Page::Ping=>PING_HINT.into(),
            Page::Guide=>self.available_update.as_ref().map(|u| format!("Доступно обновление PSVPN {}.", u.version)).unwrap_or_default(),
            _=>String::new(),
        };
        self.render_with(false, transition);
    }
    fn hint(&mut self, msg: impl Into<String>, alert: bool) {
        self.message = msg.into();
        self.alert = alert;
        if self.page == Page::Home && self.win.hint_needs_layout(&self.message) {
            self.render(true);
        }
        self.win.set(HINT, &self.message);
        self.win.status(&self.status);
        self.win.colors(self.session.is_some(), alert);
        if alert {
            self.win.reveal_control(HINT);
        }
    }
    pub(super) fn home_choose_text(&self) -> String {
        match active(&self.data) {
            Some(r) if r.node(&self.data).is_zapret() => match self.preferred_zapret() {
                Some(preset) => format!("Zapret · {}", preset.label()),
                None => r.compact(&self.data),
            },
            Some(r) => r.compact(&self.data),
            None => "Выбрать подключение".into(),
        }
    }
    fn current_mtu(&self) -> (u32, bool) {
        if let Some(m) = self.data.mtu_override {
            return (m, false);
        }
        let adapter_mtu = self.lans.get(self.lan).map(|a| a.mtu).unwrap_or(1500);
        let base_mtu = self
            .measured_pmtu
            .map(|p| p.min(adapter_mtu))
            .unwrap_or(adapter_mtu);
        let protocol = active(&self.data)
            .map(|r| r.node(&self.data).protocol.as_str())
            .unwrap_or("SOCKS5");
        (gateway::recommended_mtu(base_mtu, protocol), true)
    }
    fn mtu_text(&self) -> String {
        format!("MTU\t{}", self.current_mtu().0)
    }
    fn mtu_index(&self) -> usize {
        self.data
            .mtu_override
            .and_then(|m| gateway::MTU_CHOICES.iter().position(|&v| v == m))
            .map(|i| i + 1)
            .unwrap_or(0)
    }
    fn sub_count(&self) -> usize {
        self.data.groups.iter().filter(|g| g.url.is_some()).count()
    }
    fn controls(&self) {
        let w = &self.win;
        let busy = self.task.is_some();
        let running = self.session.is_some();
        let idle = !busy && !running;
        let selected = self.selected.is_some();
        let builtin = self
            .selected
            .is_some_and(|r| r.node(&self.data).is_zapret());
        let subscription = self
            .selected
            .is_some_and(|r| self.data.groups[r.0].url.is_some());
        w.enable(HELP, !busy);
        w.enable(COPY_DIAG, !busy);
        for id in [
            CHOOSE,
            ADAPTER,
            MTU_MODE,
            SEARCH,
            LIST,
            REGION,
            ALIAS,
            SOURCE,
            PASTE,
            FILE,
            RETRY,
            INSTALL,
            ELEVATE,
            UPDATE,
            CHECK_UPDATE,
        ] {
            w.enable(id, idle);
        }
        if let Some(info) = &self.available_update {
            w.set(CHECK_UPDATE, &format!("Обновить до {}", info.version));
        } else {
            w.set(CHECK_UPDATE, "Проверить обновления");
        }
        for id in [SINGLE, PROBE, SELECT, STAR] {
            w.enable(id, idle && selected);
        }
        if let Some(row) = self.selected {
            w.set(
                STAR,
                if is_favorite(&self.data, row) {
                    "★"
                } else {
                    "☆"
                },
            );
        } else {
            w.set(STAR, "☆");
        }
        let retry_game =
            self.page == Page::Home && self.session.as_ref().and_then(Session::game_mode).is_some();
        w.set(
            PING,
            if retry_game {
                "Ошибка №5?"
            } else {
                "Пинг Fortnite"
            },
        );
        w.enable(
            PING,
            !busy && (retry_game || (!running && (selected || self.page == Page::Home))),
        );
        w.set(
            PROBE,
            if builtin {
                "Проверить сервисы"
            } else {
                "Проверить UDP"
            },
        );
        w.set(
            SELECT,
            if builtin {
                "Выбрать Zapret"
            } else {
                "Выбрать сервер"
            },
        );
        w.enable(ADD, idle && !self.read_only);
        w.enable(
            SAVE,
            idle && !self.read_only && self.win.send(SOURCE, WM_GETTEXTLENGTH, 0, 0) > 0,
        );
        for id in [REMOVE, REMOVE_NODE, RENAME] {
            w.enable(id, idle && selected && !builtin && !self.read_only);
        }
        w.enable(REFRESH, idle && subscription && !self.read_only);
        w.enable(REFRESH_ALL, idle && self.sub_count() > 1 && !self.read_only);
        w.enable(UA, idle && (self.page == Page::Add || subscription));
        w.set(
            BACK,
            if busy {
                "Отменить"
            } else {
                "Назад"
            },
        );
        w.set(
            COMPARE,
            if busy {
                "Остановить"
            } else {
                "Сравнить"
            },
        );
        w.enable(COMPARE, selected || busy);
        if self.page == Page::Ping {
            let show_zapret = self.visible.iter().any(|r| r.node(&self.data).is_zapret());
            w.enable(TUNE, idle && show_zapret);
            w.enable(
                RESTORE,
                idle && show_zapret && self.data.zapret.and_then(|z| z.previous).is_some(),
            );
        }
        w.set(
            ACTION,
            if running {
                "Остановить шлюз"
            } else if busy {
                "Отменить запуск"
            } else {
                "Запустить шлюз"
            },
        );
        w.enable(ACTION, selected && !self.lans.is_empty() && self.driver);
        w.colors(running, self.alert);
    }
    fn client(&self) -> u8 {
        self.win.send(UA, CB_GETCURSEL, 0, 0).clamp(0, 2) as u8
    }
    fn selection(&mut self) {
        self.selected = self
            .visible
            .get(self.win.send(LIST, LB_GETCURSEL, 0, 0) as usize)
            .copied();
        let detail = if let Some(row) = self.selected {
            let group = &self.data.groups[row.0];
            self.win.send(UA, CB_SETCURSEL, group.client as _, 0);
            if let Some(preset) = self
                .preferred_zapret()
                .filter(|_| row.node(&self.data).is_zapret())
            {
                format!("Zapret · {}", preset.label())
            } else if self.page == Page::Ping || (group.nodes.len() == 1 && group.url.is_none()) {
                row.compact(&self.data)
            } else {
                let kind = if group.from_json {
                    "JSON"
                } else {
                    "Ссылки"
                };
                let hwid = if group.url.is_some() { " · HWID" } else { "" };
                let info = group
                    .usage
                    .as_ref()
                    .and_then(|u| u.summary())
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default();
                format!("{kind}{hwid} · {}: {}{info}", group.name, group.nodes.len())
            }
        } else {
            "Нет подключений. Измените поиск или добавьте сервер.".into()
        };
        self.win.set(DETAIL, &detail);
        if self.page == Page::Ping && self.task.is_none() {
            let is_zapret = self
                .selected
                .is_some_and(|r| r.node(&self.data).is_zapret());
            if let Some(note) = self.zapret_note.clone() {
                if is_zapret {
                    self.hint(note, false);
                } else if self.message == note {
                    self.hint(PING_HINT, false);
                }
            }
        }
        self.controls();
    }
    fn populate(&mut self, wanted: Option<Row>) {
        self.visible = filter(&self.data, &self.query);
        if self.page == Page::Ping {
            self.visible.sort_by_key(|r| match self.results.get(r) {
                Some(Some(s)) => (0, Some(s)),
                Some(None) => (1, None),
                None => (2, None),
            });
        }
        let w = &self.win;
        w.send(LIST, WM_SETREDRAW, 0, 0);
        w.send(LIST, LB_RESETCONTENT, 0, 0);
        for row in &self.visible {
            let star = if is_favorite(&self.data, *row) {
                "★ "
            } else {
                ""
            };
            let name = if self.page == Page::Ping {
                let stat = match self.results.get(row) {
                    Some(Some(s)) => {
                        format!("{} / {} / {} мс / {}%", s.median, s.peak, s.jitter, s.loss)
                    }
                    Some(None) if row.node(&self.data).is_zapret() => "Нет замера".into(),
                    Some(None) => "Нет ответа".into(),
                    None => "—".into(),
                };
                format!("  {stat}     {star}{}", row.label(&self.data))
            } else {
                format!("  {star}{}", row.title(&self.data))
            };
            w.send(LIST, LB_ADDSTRING, 0, wide(&name).as_ptr() as _);
        }
        let index = self
            .visible
            .iter()
            .position(|r| Some(*r) == wanted)
            .unwrap_or(0);
        w.send(LIST, LB_SETCURSEL, index, 0);
        w.send(LIST, WM_SETREDRAW, 1, 0);
        unsafe {
            windows_sys::Win32::Graphics::Gdi::InvalidateRect(w.get(LIST), null(), 1);
        }
        self.selection();
    }
    fn commit(&mut self, mut next: Store) -> Result<(), String> {
        if self.read_only {
            return Err("Хранилище доступно только для чтения.".into());
        }
        if let Some(lan) = self.lans.get(self.lan) {
            next.adapter_id = Some(lan.id.clone());
        }
        store::save(&next)?;
        self.data = next;
        Ok(())
    }
    fn choose(&mut self) -> Result<(), String> {
        if let Some(r) = self.selected {
            if !self.read_only {
                let mut next = self.data.clone();
                next.selected_link = Some(r.node(&next).link.clone());
                self.commit(next)?;
            } else {
                self.data.selected_link = Some(r.node(&self.data).link.clone());
            }
            self.navigate(Page::Home);
        }
        Ok(())
    }
    fn remove(&mut self) -> Result<(), String> {
        if let Some(r) = self.selected {
            let count = self.data.groups[r.0].nodes.len();
            if self.win.confirm(&format!("Удалить всю группу из PSVPN? Серверов: {count}.\nРегистрация устройства у провайдера останется.")){
                let mut next = self.data.clone();
                next.groups.remove(r.0);
                let groups = &next.groups;
                next.favorites
                    .retain(|f| groups.iter().flat_map(|g| &g.nodes).any(|n| n.link == *f));
                next.selected_link = active(&next).map(|r| r.node(&next).link.clone());
                self.commit(next)?;self.results.clear();self.query.clear();self.selected=active(&self.data);self.navigate(Page::Library);
            }
        }
        Ok(())
    }
    fn remove_one(&mut self) -> Result<(), String> {
        if let Some(r) = self.selected {
            let label = r.label(&self.data).to_owned();
            let last = self.data.groups[r.0].nodes.len() <= 1;
            let text = if last {
                format!("Удалить «{label}» и пустую группу из PSVPN?\nРегистрация устройства у провайдера останется.")
            } else {
                format!("Удалить сервер «{label}» из группы?")
            };
            if self.win.confirm(&text) {
                let mut next = self.data.clone();
                remove_node(&mut next, r);
                self.commit(next)?;
                self.results.clear();
                self.selected = active(&self.data);
                self.navigate(Page::Library);
            }
        }
        Ok(())
    }
    fn rename(&mut self) -> Result<(), String> {
        if let Some(r) = self.selected {
            let old = self.data.groups[r.0].name.clone();
            if let Some(name) = self
                .win
                .prompt("Переименовать группу", "Новое название:", &old)
            {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                if trimmed.contains("://") || trimmed.contains('@') {
                    return Err("Используйте короткое название без ссылок и ключей.".into());
                }
                let mut next = self.data.clone();
                next.groups[r.0].name = trimmed.into();
                self.commit(next)?;
                self.populate(self.selected);
                self.hint("Название группы обновлено.", false);
            }
        }
        Ok(())
    }
    fn copy_diagnostics(&mut self) {
        let (mtu, auto) = self.current_mtu();
        let proto = active(&self.data)
            .map(|r| r.node(&self.data).protocol.as_str())
            .unwrap_or("—");
        let mut report = format!(
            "PSVPN {}\r\nNpcap: {}\r\nАдаптеров: {}\r\nПротокол: {}\r\nMTU: {} ({})\r\nСтатус: {}\r\n{}\r\n{}\r\n{}",
            env!("CARGO_PKG_VERSION"),
            if self.driver {
                if self.admin_required {
                    "установлен (только админ)"
                } else {
                    "установлен"
                }
            } else {
                "не найден"
            },
            self.lans.len(),
            proto,
            mtu,
            if auto { "авто" } else { "ручной" },
            if self.status.is_empty() { "выключен" } else { &self.status },
            self.counts,
            self.dns_counts,
            self.rate,
        );
        if let Some(details) = self.session.as_ref().and_then(Session::zapret_diagnostics) {
            report.push_str("\r\n");
            report.push_str(&details);
        } else if let Some(preset) = self.preferred_zapret() {
            report.push_str(&format!("\r\nZapret: {}", preset.label()));
        }
        report.push_str(&format!(
            "\r\nПрава админа: {}",
            if gateway::is_elevated() {
                "да"
            } else {
                "нет"
            }
        ));
        if let Some(region) = gateway::REGIONS.get(self.region) {
            report.push_str(&format!("\r\nРегион теста: {}", region.0));
        }
        match gateway::system_zapret() {
            Ok(true) => report.push_str("\r\nСистемный Zapret: запущен"),
            Ok(false) => report.push_str("\r\nСистемный Zapret: нет"),
            Err(_) => report.push_str("\r\nСистемный Zapret: не удалось проверить"),
        }
        if self.session.is_none() {
            if let Some(note) = &self.zapret_note {
                report.push_str("\r\nПоследний отчёт Zapret:\r\n");
                report.push_str(note);
            }
        }
        if self.win.copy_text(&report) {
            self.hint("Диагностика скопирована (без ключей и адресов).", false);
        } else {
            self.hint("Не удалось скопировать в буфер обмена.", true);
        }
    }
    fn file(&mut self) -> Result<bool, String> {
        let Some(path) = self.win.pick() else {
            return Ok(false);
        };
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(2097153).read_to_string(&mut text))
            .map_err(|_| "Не удалось прочитать файл UTF-8.")?;
        let json = text.trim().trim_start_matches('\u{feff}').trim();
        if text.len() > 2097152 || !json.starts_with(['{', '[']) || json.contains('\0') {
            return Err("Выберите JSON до 2 МБ с объектом или массивом серверов.".into());
        }
        let crlf = normalize_crlf(json);
        let display = if crlf.len() <= 2 * 1024 * 1024 {
            crlf.as_str()
        } else {
            json
        };
        self.win.set(SOURCE, display);
        self.controls();
        Ok(true)
    }
    fn command(&mut self, id: i32, code: u32) -> Result<(), String> {
        if self.win.get(id).is_null() {
            return Ok(());
        }
        // Changing the view must not restart or cancel a running gateway.
        if self.page == Page::Home && id == SETTINGS && code == BN_CLICKED {
            self.data.compact = !self.data.compact;
            self.render_with(false, Transition::Fade);
            self.win.focus(SETTINGS);
            self.win.reveal();
            if !self.read_only {
                store::save(&self.data)?;
            }
            return Ok(());
        }
        if self.page == Page::Home && is_setting(id) && code == BN_CLICKED {
            if let Some((_, val)) = self.win.text(id).split_once('\t') {
                let feedback = if self.win.copy_text(val) {
                    format!("Скопировано: {val}")
                } else {
                    "Не удалось скопировать значение. Повторите попытку.".into()
                };
                self.win.copy_feedback(&feedback);
            }
            return Ok(());
        }
        if self.task.is_some() {
            if code == BN_CLICKED && matches!(id, ACTION | BACK | COMPARE) {
                self.cancel();
            }
            return Ok(());
        }
        if self.session.is_some() && self.page == Page::Home && id == PING && code == BN_CLICKED {
            return self.retry_game();
        }
        if self.session.is_some()
            && !matches!(id, ACTION | HELP | COPY_DIAG)
            && !(id == BACK && self.page == Page::Guide)
        {
            return Ok(());
        }
        if matches!(id, REMOVE | REMOVE_NODE | RENAME)
            && self
                .selected
                .is_some_and(|r| r.node(&self.data).is_zapret())
        {
            return Ok(());
        }
        match (id, code) {
            (SEARCH, EN_CHANGE) => {
                let q = self.win.text(SEARCH);
                if q != self.query {
                    self.query = q;
                    self.populate(self.selected);
                }
            }
            (SOURCE, EN_CHANGE) => self.controls(),
            (LIST, LBN_SELCHANGE) => self.selection(),
            (LIST, LBN_DBLCLK) | (SELECT, BN_CLICKED) => self.choose()?,
            (ADAPTER, CBN_SELCHANGE) => {
                let idx = self.win.send(ADAPTER, CB_GETCURSEL, 0, 0);
                if idx >= 0 {
                    self.lan = idx as usize;
                    self.measured_pmtu = None;
                    self.win.set(MTU, &self.mtu_text());
                }
            }
            (MTU_MODE, CBN_SELCHANGE) => {
                let idx = self.win.send(MTU_MODE, CB_GETCURSEL, 0, 0);
                if idx >= 0 {
                    let next_override = if idx == 0 {
                        None
                    } else {
                        gateway::MTU_CHOICES.get((idx - 1) as usize).copied()
                    };
                    if !self.read_only {
                        let mut next = self.data.clone();
                        next.mtu_override = next_override;
                        self.commit(next)?;
                    } else {
                        self.data.mtu_override = next_override;
                    }
                    self.win.set(MTU, &self.mtu_text());
                }
            }
            (REGION, CBN_SELCHANGE) => {
                let idx = self.win.send(REGION, CB_GETCURSEL, 0, 0);
                if idx >= 0 {
                    self.region = idx as usize;
                    self.zapret_note = None;
                    self.results.clear();
                    self.populate(self.selected);
                    self.hint("Выберите подключение или сравните все маршруты.", false);
                }
            }
            (CHOOSE, BN_CLICKED) => self.navigate(Page::Library),
            (HELP, BN_CLICKED) => self.navigate(Page::Guide),
            (ADD, BN_CLICKED) => self.navigate(Page::Add),
            (BACK, BN_CLICKED) => self.navigate(if self.page == Page::Library {
                Page::Home
            } else {
                self.back
            }),
            (PING, BN_CLICKED) => self.navigate(Page::Ping),
            (REMOVE, BN_CLICKED) => self.remove()?,
            (REMOVE_NODE, BN_CLICKED) => self.remove_one()?,
            (RENAME, BN_CLICKED) => self.rename()?,
            (STAR, BN_CLICKED) => {
                if let Some(r) = self.selected {
                    let mut next = self.data.clone();
                    let added = toggle_favorite(&mut next, r);
                    if !self.read_only {
                        self.commit(next)?;
                    } else {
                        self.data = next;
                    }
                    self.populate(Some(r));
                    self.hint(
                        if added {
                            "Сервер добавлен в избранное."
                        } else {
                            "Сервер убран из избранного."
                        },
                        false,
                    );
                }
            }
            (COPY_DIAG, BN_CLICKED) => self.copy_diagnostics(),
            (UPDATE, BN_CLICKED) => self.start_update()?,
            (CHECK_UPDATE, BN_CLICKED) => {
                if self.available_update.is_some() {
                    self.start_update()?;
                } else {
                    self.check_updates_manual();
                }
            }
            (PASTE, BN_CLICKED) => unsafe {
                if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0
                    && IsClipboardFormatAvailable(CF_TEXT) == 0
                {
                    self.hint("В буфере обмена нет текста.", true);
                    return Ok(());
                }
                self.win.focus(SOURCE);
                self.win
                    .send(SOURCE, windows_sys::Win32::UI::Controls::EM_SETSEL, 0, -1);
                self.win.send(SOURCE, WM_PASTE, 0, 0);
                self.controls();
            },
            (FILE, BN_CLICKED) => {
                if self.file()? {
                    self.hint(
                        "Файл JSON загружен. Проверьте название и нажмите «Добавить подключение».",
                        false,
                    );
                }
            }
            (SAVE | REFRESH, BN_CLICKED) => self.import(id == REFRESH)?,
            (REFRESH_ALL, BN_CLICKED) => self.refresh_all()?,
            (COMPARE | SINGLE, BN_CLICKED) => self.compare(id == SINGLE)?,
            (TUNE, BN_CLICKED) => self.tune_zapret()?,
            (RESTORE, BN_CLICKED) => self.restore_zapret()?,
            (PROBE, BN_CLICKED) => {
                if let Some(r) = self.selected {
                    let node = r.node(&self.data).clone();
                    let options = self.zapret_options(node.is_zapret(), false)?;
                    let adapter_mtu = self.lans.get(self.lan).map(|a| a.mtu).unwrap_or(1500);
                    self.spawn(
                        "Проверяем DNS, NAT и оптимальный MTU…",
                        move |stop, tx| {
                            gateway::check_udp(&node, adapter_mtu, options, stop, |note| {
                                let _ = tx.send(Ok(Output::Note(note)));
                            })
                            .map(|(nat, path_mtu, note)| Output::Probe(nat, path_mtu, note))
                        },
                    );
                }
            }
            (ACTION, BN_CLICKED) => self.toggle()?,
            (RETRY, BN_CLICKED) => self.driver_status(0),
            (ELEVATE, BN_CLICKED) => match gateway::restart_as_admin()? {
                true => unsafe {
                    PostMessageW(self.win.hwnd, WM_CLOSE, 0, 0);
                },
                false => self.hint("Запуск от имени администратора отменён.", false),
            },
            (INSTALL, BN_CLICKED) => self.spawn(
                "Ожидаем завершения установки Npcap…",
                move |_, _| {
                    let code = std::env::current_exe()
                        .and_then(|exe| {
                            std::process::Command::new(exe)
                                .arg("--setup-driver")
                                .status()
                        })
                        .ok()
                        .and_then(|s| s.code())
                        .unwrap_or(4);
                    Ok(Output::Driver(code))
                },
            ),
            _ => {}
        }
        Ok(())
    }
    fn key(&mut self, msg: &MSG) -> bool {
        unsafe {
            if msg.message != WM_KEYDOWN {
                return false;
            }
            let id = GetDlgCtrlID(GetFocus());
            let key = msg.wParam as u16;
            if matches!(id, REGION | UA | ADAPTER | MTU_MODE)
                && self.win.send(id, CB_GETDROPPEDSTATE, 0, 0) != 0
            {
                return false;
            }
            if matches!(id, SEARCH | ALIAS | SOURCE)
                && key == b'A' as u16
                && GetKeyState(VK_CONTROL as _) < 0
                && GetKeyState(VK_MENU as _) >= 0
                && GetKeyState(VK_SHIFT as _) >= 0
            {
                self.win
                    .send(id, windows_sys::Win32::UI::Controls::EM_SETSEL, 0, -1);
                return true;
            }
            let action = match key {
                VK_ESCAPE if self.page != Page::Home => BACK,
                VK_ESCAPE if self.task.is_some() => ACTION,
                VK_RETURN if is_button(id) => id,
                VK_RETURN if matches!(id, SEARCH | LIST) => SELECT,
                VK_RETURN if id == ALIAS => SAVE,
                _ => return false,
            };
            if IsWindowEnabled(self.win.get(action)) != 0 {
                self.win.send(action, BM_CLICK, 0, 0);
            }
            true
        }
    }
}

pub fn run(check: bool) -> Result<(), String> {
    let mut app = App::new(check)?;
    app.navigate(Page::Home);
    if check {
        for (page, control) in [
            (Page::Home, ACTION),
            (Page::Library, LIST),
            (Page::Add, SOURCE),
            (Page::Ping, REGION),
            (Page::Guide, BACK),
        ] {
            app.navigate(page);
            if !app.win.valid()
                || app.win.get(control).is_null()
                || (matches!(page, Page::Library | Page::Ping)
                    && app.win.send(LIST, LB_GETCOUNT, 0, 0) != 2)
            {
                return Err("Ошибка проверки интерфейса".into());
            }
        }
        return Ok(());
    }
    unsafe {
        ShowWindow(app.win.hwnd, SW_SHOW);
        app.win.redraw_all();
        windows_sys::Win32::Graphics::Gdi::UpdateWindow(app.win.hwnd);
    }
    loop {
        while let Some(event) = native::next() {
            match event {
                Event::Quit => {
                    if app.session.is_some()
                        && !app
                            .win
                            .confirm("Шлюз сейчас работает. Остановить его и закрыть PSVPN?")
                    {
                        continue;
                    }
                    if let Some(t) = &app.task {
                        t.stop.store(true, Ordering::Release);
                    }
                    return Ok(());
                }
                Event::Size => {
                    let before = (app.win.width, app.win.height);
                    app.win.size();
                    if before != (app.win.width, app.win.height) {
                        app.render(true);
                    }
                }
                Event::Scroll(d) => app.win.scroll(d),
                Event::Dpi(dpi, rect) => {
                    app.win.set_dpi(dpi, rect);
                    app.render(true);
                }
                Event::TransitionDone => {
                    app.win.size();
                    app.win.scroll(0);
                    app.win.hover();
                }
                Event::Command(id, code) => {
                    if let Err(msg) = app.command(id, code) {
                        let alert = msg != RESTARTING;
                        app.hint(msg, alert);
                    }
                }
                Event::Tick => {
                    app.win.hover();
                    app.tick();
                }
            }
        }
        if !app.win.valid() {
            return Err("Windows не создала элементы управления.".into());
        }
        unsafe {
            let mut msg = MSG::default();
            if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                return Ok(());
            }
            if app.key(&msg) {
                continue;
            }
            if IsDialogMessageW(app.win.hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if msg.message == WM_KEYDOWN && msg.wParam == VK_TAB as usize {
                app.win.reveal();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_navigation_and_layout() {
        let mut app = App::new(true).unwrap();
        app.read_only = false;
        app.lans.push(Adapter {
            id: String::new(),
            name: "Ethernet".into(),
            mtu: 1500,
        });
        app.navigate(Page::Home);
        let full_width = app.win.width;
        assert!(
            app.win.extent <= app.win.height,
            "full home overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        assert_eq!(app.win.text(SETTINGS), "Скрыть настройки");
        assert_eq!(app.win.text(ALT_DNS), "Второй DNS\t10.6.1.54");
        if let Some(dir) = std::env::var_os("PSVPN_RENDER_TEST") {
            app.win
                .preview(&std::path::PathBuf::from(dir).join("panel.ppm"));
        }
        // Zapret without admin shows the extra elevate button and must fit without clipping.
        app.admin_required = true;
        app.message = "Запуск без VPN (General · UDP обычный). Если запущен системный Zapret, сохраним его правила.".into();
        app.render(false);
        assert!(
            app.win.extent <= app.win.height,
            "full home with extra action overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        if let Some(dir) = std::env::var_os("PSVPN_RENDER_TEST") {
            app.win
                .preview(&std::path::PathBuf::from(dir).join("panel-extra.ppm"));
        }
        app.admin_required = false;
        // Exercise the same command path as a click without writing user profiles.
        app.read_only = true;
        app.win.send(MTU_MODE, CB_SETCURSEL, 2, 0);
        app.command(MTU_MODE, CBN_SELCHANGE).unwrap();
        assert_eq!(app.win.text(MTU), "MTU\t1360");
        app.status = "Есть обмен UDP в обе стороны".into();
        app.counts = "UDP  ↑ 12438  ↓ 15262".into();
        app.dns_counts = "DNS  46 / 46".into();
        app.rate = "↑ 64 Кбит/с   ↓ 1.3 Мбит/с   ·   UDP 18 / 36 п/с".into();
        app.message = "Оставьте компьютер включённым во время игры.".into();
        app.command(SETTINGS, BN_CLICKED).unwrap();
        let compact_width = app.win.width;
        assert!(app.data.compact && compact_width < full_width);
        assert!(
            app.win.extent <= app.win.height,
            "compact home overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        // Also verify compact mode fits with the extra action button visible.
        app.admin_required = true;
        app.message = "Запуск без VPN (General · UDP обычный). Если запущен системный Zapret, сохраним его правила.".into();
        app.render(false);
        assert!(
            app.win.extent <= app.win.height,
            "compact home with extra action overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        app.admin_required = false;
        app.message = "Оставьте компьютер включённым во время игры.".into();
        app.render(false);
        assert!(app.win.get(IP).is_null());
        assert_eq!(app.win.text(SETTINGS), "Показать настройки");
        assert_eq!(app.win.text(STATUS), "UDP в обе стороны");
        assert_eq!(app.win.text(COUNTS), app.counts);
        assert_eq!(app.win.text(DNS_COUNTS), app.dns_counts);
        assert_eq!(app.win.text(RATE), app.rate);
        assert_eq!(app.win.text(ADAPTER), "Ethernet");
        if let Some(dir) = std::env::var_os("PSVPN_RENDER_TEST") {
            app.win.colors(true, false);
            app.win.set(ACTION, "Остановить шлюз");
            for id in [ADAPTER, MTU_MODE, CHOOSE, ADD, PING] {
                app.win.enable(id, false);
            }
            app.win
                .preview(&std::path::PathBuf::from(dir).join("compact.ppm"));
        }
        app.command(HELP, BN_CLICKED).unwrap();
        assert!(app.page == Page::Guide && app.win.width > compact_width);
        app.command(BACK, BN_CLICKED).unwrap();
        assert_eq!(app.win.width, compact_width);
        app.command(SETTINGS, BN_CLICKED).unwrap();
        assert_eq!(app.win.width, full_width);
        assert_eq!(app.win.text(MTU), "MTU\t1360");
        assert!(!app.data.compact);
        app.counts = ZERO.into();
        app.dns_counts = ZERO_DNS.into();
        app.rate = NO_RATE.into();
        app.read_only = false;
        app.data.mtu_override = None;
        for (page, name) in [
            (Page::Library, "library"),
            (Page::Ping, "ping"),
            (Page::Add, "add"),
            (Page::Guide, "guide"),
        ] {
            app.navigate(page);
            assert_eq!(app.win.width, full_width);
            assert!(
                app.win.extent <= app.win.height,
                "wide {name} overflow: {} > {}",
                app.win.extent,
                app.win.height
            );
            if let Some(dir) = std::env::var_os("PSVPN_RENDER_TEST") {
                app.win
                    .preview(&std::path::PathBuf::from(dir).join(format!("{name}-804.ppm")));
            }
        }
        for width in [610, 474] {
            for (page, name) in [
                (Page::Home, "home"),
                (Page::Library, "library"),
                (Page::Ping, "ping"),
                (Page::Add, "add"),
                (Page::Guide, "guide"),
            ] {
                app.navigate(page);
                unsafe {
                    MoveWindow(app.win.hwnd, 0, 0, width + 16, 795, 0);
                }
                app.win.size();
                app.render(true);
                assert!(app.win.valid());
                if page == Page::Home {
                    assert_eq!(app.win.send(ADAPTER, CB_GETCURSEL, 0, 0), 0);
                    assert_eq!(app.win.text(ADAPTER), "Ethernet");
                }
                if page == Page::Add {
                    assert_eq!(app.client(), 1);
                }
                if page == Page::Ping {
                    assert_eq!(app.win.send(REGION, CB_GETCOUNT, 0, 0), 16);
                    assert_ne!(unsafe { IsWindowEnabled(app.win.get(TUNE)) }, 0);
                    assert_eq!(unsafe { IsWindowEnabled(app.win.get(RESTORE)) }, 0);
                }
                if let Some(dir) = std::env::var_os("PSVPN_RENDER_TEST") {
                    app.win.preview(
                        &std::path::PathBuf::from(dir).join(format!("{name}-{width}.ppm")),
                    );
                }
            }
        }
        app.navigate(Page::Home);
        app.command(CHOOSE, BN_CLICKED).unwrap();
        assert!(app.page == Page::Library);
        app.win.set(SEARCH, "no such profile");
        app.command(SEARCH, EN_CHANGE).unwrap();
        assert!(app.selected.is_none());
        app.win.set(SEARCH, "zapret");
        app.command(SEARCH, EN_CHANGE).unwrap();
        assert_eq!(app.selected, Some(Row(1, 0)));
        assert_eq!(app.win.text(PROBE), "Проверить сервисы");
        assert_eq!(unsafe { IsWindowEnabled(app.win.get(REMOVE)) }, 0);
        app.navigate(Page::Ping);
        assert_eq!(app.visible, vec![Row(1, 0)]);
        assert_eq!(app.win.text(SELECT), "Выбрать Zapret");
        app.navigate(Page::Library);
        app.win.set(SEARCH, "Throne");
        app.command(SEARCH, EN_CHANGE).unwrap();
        assert_eq!(app.selected, Some(Row(0, 0)));
        app.command(ADD, BN_CLICKED).unwrap();
        app.win.set(ALIAS, "test");
        app.win.set(SOURCE, "127.0.0.1:1234");
        app.render(true);
        assert_eq!(app.win.text(ALIAS), "test");
        assert_eq!(app.win.text(SOURCE), "127.0.0.1:1234");
        app.command(BACK, BN_CLICKED).unwrap();
        assert!(app.page == Page::Library);
        assert_eq!(normalize_crlf("a\nb\r\nc\rd"), "a\r\nb\r\nc\r\nd");
        app.navigate(Page::Home);
        assert!(!app.win.get(DNS_COUNTS).is_null());
        app.query = "Throne".into();
        app.navigate(Page::Ping);
        assert!(app.win.text(100).contains("Фильтр из списка"));
        assert!(app.win.text(100).contains("Throne"));
        assert_eq!(unsafe { IsWindowEnabled(app.win.get(TUNE)) }, 0);
        app.navigate(Page::Home);
        assert!(app.query.is_empty());
        // Apply/restore the synthetic recommendation without touching profiles.dat.
        app.read_only = true;
        app.navigate(Page::Ping);
        let tuning: gateway::ZapretTuning = serde_json::from_str(
            r#"{
            "current":{"strategy":"Alt2","game":"Light"},
            "previous":{"strategy":"General","game":"Standard"},
            "region":0
        }"#,
        )
        .unwrap();
        app.apply_zapret(tuning).unwrap();
        app.populate(active(&app.data));
        assert!(app.win.text(DETAIL).contains("щадящий"));
        assert!(app.home_choose_text().contains("ALT2 · UDP щадящий"));
        assert_ne!(unsafe { IsWindowEnabled(app.win.get(RESTORE)) }, 0);
        app.zapret_note = Some("Zapret: тест".into());
        app.win.send(LIST, LB_SETCURSEL, 0, 0);
        app.selection();
        let non_zapret_idx = app
            .visible
            .iter()
            .position(|r| !r.node(&app.data).is_zapret())
            .unwrap();
        app.win.send(LIST, LB_SETCURSEL, non_zapret_idx, 0);
        app.selection();
        assert_eq!(app.message, PING_HINT);
        app.apply_zapret(tuning.restore().unwrap()).unwrap();
        app.populate(active(&app.data));
        assert!(app.win.text(DETAIL).contains("обычный"));
        assert_eq!(unsafe { IsWindowEnabled(app.win.get(RESTORE)) }, 0);
        assert!(!app.zapret_allowed);
        app.read_only = false;
        app.lans.clear();
        app.navigate(Page::Home);
        assert!(!app.win.get(RETRY).is_null() && !app.win.get(ACTION).is_null());
        app.admin_required = true;
        app.navigate(Page::Home);
        assert!(!app.win.get(ELEVATE).is_null() && !app.win.get(ACTION).is_null());
        app.admin_required = false;
        app.lans.push(Adapter {
            id: String::new(),
            name: "Ethernet".into(),
            mtu: 1500,
        });
        app.available_update = Some(crate::updater::UpdateInfo {
            version: "2.1.0".into(),
            notes: "Тестовое обновление.".into(),
            asset_name: "PSVPN-win-x64.zip".into(),
            asset_url:
                "https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN-win-x64.zip"
                    .into(),
            asset_size: 1024,
            asset_api_digest: None,
            sha256_url:
                "https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN.sha256".into(),
            html_url: "https://github.com/Arseniy07955/psvpn/releases/tag/v2.1.0".into(),
            kind: crate::updater::InstallKind::Portable,
        });
        // When Zapret is selected without elevation, both ELEVATE and UPDATE are visible on Home.
        if !gateway::is_elevated() {
            app.navigate(Page::Home);
            assert!(!app.win.get(ELEVATE).is_null());
            assert!(!app.win.get(UPDATE).is_null());
            app.navigate(Page::Guide);
            assert_eq!(app.win.text(CHECK_UPDATE), "Обновить до 2.1.0");
        }
        // With a regular VPN/SOCKS5 profile selected, Home shows the Update button cleanly in both modes.
        app.data.selected_link = Some(Row(0, 0).node(&app.data).link.clone());
        app.data.compact = true;
        app.navigate(Page::Home);
        assert!(!app.win.get(UPDATE).is_null());
        assert!(
            app.win.extent <= app.win.height,
            "compact home with update button overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        app.data.compact = false;
        app.navigate(Page::Home);
        unsafe {
            MoveWindow(app.win.hwnd, 0, 0, full_width + 16, 660, 0);
        }
        app.win.size();
        app.render(false);
        assert!(!app.win.get(UPDATE).is_null());
        assert!(
            app.win.extent <= app.win.height,
            "home with update button overflow: {} > {}",
            app.win.extent,
            app.win.height
        );
        app.navigate(Page::Guide);
        assert_eq!(app.win.text(CHECK_UPDATE), "Обновить до 2.1.0");
        app.available_update = None;
        app.navigate(Page::Guide);
        assert_eq!(app.win.text(CHECK_UPDATE), "Проверить обновления");
        app.read_only = true;
        let mut s = app.data.clone();
        s.groups.push(store::Group {
            name: "extra".into(),
            nodes: vec![crate::profiles::parse("127.0.0.1:1234").unwrap()],
            url: None,
            client: 0,
            from_json: false,
            utc_ticks: 0,
            usage: None,
        });
        let extra_link = s.groups.last().unwrap().nodes[0].link.clone();
        s.favorites.push(extra_link.clone());
        s.groups.pop();
        let groups = &s.groups;
        s.favorites
            .retain(|f| groups.iter().flat_map(|g| &g.nodes).any(|n| n.link == *f));
        assert!(!s.favorites.contains(&extra_link));
    }
}
