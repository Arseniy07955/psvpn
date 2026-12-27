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
fn is_button(id: i32) -> bool {
    (HELP..=COMPARE).contains(&id)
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
const TITLE: i32 = 40;
const HINT: i32 = 41;
const STATUS: i32 = 42;
const COUNTS: i32 = 43;
const DETAIL: i32 = 44;
const DNS_COUNTS: i32 = 45;
const MTU: i32 = 212;
const ZERO: &str = "UDP   ↑  0     ↓  0";
const ZERO_DNS: &str = "Ответы DNS   0 / 0";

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
    lans: Vec<Adapter>,
    lan: usize,
    selected: Option<Row>,
    query: String,
    visible: Vec<Row>,
    region: usize,
    results: HashMap<Row, Option<Score>>,
    task: Option<Task>,
    session: Option<Session>,
    counts: String,
    dns_counts: String,
    status: String,
    message: String,
    alert: bool,
}

impl App {
    fn new(check: bool) -> Result<Self, String> {
        let (data, read_only) = if check {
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
        Ok(Self {
            win: Window::new()?,
            page: Page::Home,
            back: Page::Home,
            data,
            read_only,
            driver: check || gateway::driver_installed(),
            lans,
            lan,
            selected,
            query: String::new(),
            visible: vec![],
            region: 0,
            results: HashMap::new(),
            task: None,
            session: None,
            counts: ZERO.into(),
            dns_counts: ZERO_DNS.into(),
            status: String::new(),
            message: String::new(),
            alert: false,
        })
    }
    fn navigate(&mut self, to: Page) {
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
                    self.render(false);
                    return;
                }
                self.status="Шлюз выключен".into();
                if self.read_only {self.alert=true;"Не удалось открыть профили. Исходный файл сохранён. Доступен локальный режим."}
                else if !self.driver {"Для запуска шлюза нужен Npcap. После установки нажмите «Проверить снова». Профили и пинг доступны без драйвера."}
                else if self.lans.is_empty(){"Нет доступного адаптера. Подключите ПК к роутеру и нажмите «Обновить адаптеры»."}
                else if self.selected.is_none(){"Добавьте подключение или выберите сервер из списка."}
                else if self.selected.is_some_and(|r|r.node(&self.data).link=="socks5://127.0.0.1:2080"){"Включите SOCKS5 с UDP в Throne или нажмите «Добавить» для своей подписки. ПК и консоль должны быть в одной сети."}
                else {"Подключите ПК и консоль к одному роутеру. При запуске шлюз проверит UDP через выбранный сервер."}
            }
            Page::Library=>"Выберите сервер. Для подписок при обновлении отправляется HWID этого ПК. Адреса консоли сохраняются.",
            Page::Ping=>"До 50 подключений за серию. Семь запросов на сервер. Пинг до региона Epic может отличаться от пинга в матче.",
            _=>"",
        }.into();
        self.render(false);
    }
    fn hint(&mut self, msg: impl Into<String>, alert: bool) {
        self.message = msg.into();
        self.alert = alert;
        self.win.set(HINT, &self.message);
        self.win.set(STATUS, &self.status);
        self.win.colors(self.session.is_some(), alert);
        if alert {
            self.win.scroll(HEIGHT);
        }
    }
    fn controls(&self) {
        let w = &self.win;
        let busy = self.task.is_some();
        let running = self.session.is_some();
        let idle = !busy && !running;
        let selected = self.selected.is_some();
        let subscription = self
            .selected
            .is_some_and(|r| self.data.groups[r.0].url.is_some());
        w.enable(HELP, !busy);
        for id in [
            CHOOSE, ADAPTER, SEARCH, LIST, REGION, ALIAS, SOURCE, PASTE, FILE, RETRY, INSTALL,
        ] {
            w.enable(id, idle);
        }
        for id in [SINGLE, PROBE, SELECT] {
            w.enable(id, idle && selected);
        }
        w.enable(PING, idle && selected);
        w.enable(ADD, idle && !self.read_only);
        w.enable(
            SAVE,
            idle && !self.read_only && self.win.send(SOURCE, WM_GETTEXTLENGTH, 0, 0) > 0,
        );
        w.enable(REMOVE, idle && selected && !self.read_only);
        w.enable(REFRESH, idle && subscription && !self.read_only);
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
        w.enable(COMPARE, selected);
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
            if self.page == Page::Ping || (group.nodes.len() == 1 && group.url.is_none()) {
                row.compact(&self.data)
            } else {
                let kind = if group.from_json {
                    "JSON"
                } else {
                    "Ссылки"
                };
                let hwid = if group.url.is_some() { " · HWID" } else { "" };
                format!(
                    "{kind}{hwid}   ·   Серверов: {}   ·   {}",
                    group.nodes.len(),
                    group.name
                )
            }
        } else {
            "Нет подключений. Измените поиск или добавьте сервер.".into()
        };
        self.win.set(DETAIL, &detail);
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
            let name = if self.page == Page::Ping {
                let stat = match self.results.get(row) {
                    Some(Some(s)) => {
                        format!("{} / {} / {} мс / {}%", s.median, s.peak, s.jitter, s.loss)
                    }
                    Some(None) => "Нет ответа".into(),
                    None => "—".into(),
                };
                format!("  {stat}     {}", row.label(&self.data))
            } else {
                format!("  {}", row.title(&self.data))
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
            }
            self.navigate(Page::Home);
        }
        Ok(())
    }
    fn remove(&mut self) -> Result<(), String> {
        if let Some(r) = self.selected {
            let count = self.data.groups[r.0].nodes.len();
            if self.win.confirm(&format!("Удалить всю группу из PSVPN? Серверов: {count}.\nРегистрация устройства у провайдера останется.")){
                let mut next=self.data.clone();next.groups.remove(r.0);
                next.selected_link=active(&next).map(|r|r.node(&next).link.clone());
                self.commit(next)?;self.results.clear();self.query.clear();self.selected=active(&self.data);self.navigate(Page::Library);
            }
        }
        Ok(())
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
        if self.task.is_some() {
            if code == BN_CLICKED && matches!(id, ACTION | BACK | COMPARE) {
                self.cancel();
            }
            return Ok(());
        }
        if self.session.is_some()
            && !matches!(id, ACTION | HELP)
            && !(id == BACK && self.page == Page::Guide)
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
                    if let Some(a) = self.lans.get(self.lan) {
                        self.win
                            .set(MTU, &format!("MTU: {}    Прокси: выкл.", a.mtu.min(1400)));
                    }
                }
            }
            (REGION, CBN_SELCHANGE) => {
                let idx = self.win.send(REGION, CB_GETCURSEL, 0, 0);
                if idx >= 0 {
                    self.region = idx as usize;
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
            (COMPARE | SINGLE, BN_CLICKED) => self.compare(id == SINGLE)?,
            (PROBE, BN_CLICKED) => {
                if let Some(r) = self.selected {
                    let node = r.node(&self.data).clone();
                    self.spawn("Проверяем DNS по UDP…", move |stop, _| {
                        gateway::check_udp(&node, stop).map(|_| Output::Probe)
                    });
                }
            }
            (ACTION, BN_CLICKED) => self.toggle()?,
            (RETRY, BN_CLICKED) => self.driver_status(0),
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
            if matches!(id, REGION | UA | ADAPTER)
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
                || (page == Page::Library && app.win.send(LIST, LB_GETCOUNT, 0, 0) != 1)
            {
                return Err("Ошибка проверки интерфейса".into());
            }
        }
        return Ok(());
    }
    unsafe {
        ShowWindow(app.win.hwnd, SW_SHOW);
    }
    loop {
        while let Some(event) = native::next() {
            match event {
                Event::Quit => {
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
                Event::Command(id, code) => {
                    if let Err(msg) = app.command(id, code) {
                        app.hint(msg, true);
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
            mtu: 1400,
        });
        for width in [610, 474] {
            unsafe {
                MoveWindow(app.win.hwnd, 0, 0, width + 16, 795, 0);
            }
            app.win.size();
            for (page, name) in [
                (Page::Home, "home"),
                (Page::Library, "library"),
                (Page::Ping, "ping"),
                (Page::Add, "add"),
                (Page::Guide, "guide"),
            ] {
                app.navigate(page);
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
        app.navigate(Page::Home);
        assert!(app.query.is_empty());
        app.lans.clear();
        app.navigate(Page::Home);
        assert!(!app.win.get(RETRY).is_null() && !app.win.get(ACTION).is_null());
    }
}
