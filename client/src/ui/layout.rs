use super::*;
use native::Font::*;

impl App {
    fn home(&mut self) {
        let compact = self.data.compact;
        let elevate = self.admin_required
            || (!self.lans.is_empty()
                && self
                    .selected
                    .is_some_and(|r| r.node(&self.data).is_zapret())
                && !gateway::is_elevated());
        let secondary = !self.driver || elevate || self.lans.is_empty();
        let show_update = self.available_update.is_some();
        let extra_rows = i32::from(secondary) + i32::from(show_update);
        let update_label = self
            .available_update
            .as_ref()
            .map(|u| format!("Обновить до {}", u.version));
        let mtu_index = self.mtu_index();
        let mtu = self.mtu_text();
        let route = self.home_choose_text();
        let w = &mut self.win;
        let layout = w.home_layout(compact, extra_rows, &self.message);
        let left = layout.pad;
        let span = layout.pilot - 2 * left;
        let right = left + span;
        let y = layout.action;
        w.label(TITLE, "PSVPN", [left + 43, 17, span - 158, 32], Brand);
        w.btn(PING, "Пинг Fortnite", [right - 116, 17, 116, 34]);
        w.label(STATUS, "", [left + 18, 144, span - 18, 31], Heading);
        w.status(&self.status);
        w.label(HINT, &self.message, [left, 180, span, y - 192], Small);
        if !self.driver {
            w.btn(INSTALL, "Установить Npcap", [left, y, span, 44]);
            w.btn(RETRY, "Проверить снова", [left, y + 52, span, 38]);
        } else {
            w.btn(ACTION, "Запустить шлюз", [left, y, span, 44]);
            if elevate {
                w.btn(ELEVATE, "Запустить от админа", [left, y + 52, span, 38]);
            } else if self.lans.is_empty() {
                w.btn(RETRY, "Обновить адаптеры", [left, y + 52, span, 38]);
            }
        }
        if let Some(label) = &update_label {
            let update_y = y + if secondary { 98 } else { 52 };
            w.btn(UPDATE, label, [left, update_y, span, 38]);
        }
        let y = layout.controls;
        w.label(101, "Подключение", [left, y, span - 100, 30], Small);
        w.btn(ADD, "Добавить", [right - 100, y, 100, 30]);
        w.btn(CHOOSE, &route, [left, y + 34, span, 42]);
        let mtu_width = (span * 2 / 5).clamp(86, 120);
        let adapter_width = span - mtu_width - 10;
        w.label(102, "Адаптер ПК", [left, y + 87, adapter_width, 21], Small);
        w.label(
            103,
            "MTU",
            [right - mtu_width, y + 87, mtu_width, 21],
            Small,
        );
        w.combo(
            ADAPTER,
            [left, y + 113, adapter_width, 240],
            self.lans.iter().map(|a| a.name.clone()),
            self.lan,
        );
        let items = std::iter::once("Авто".to_owned())
            .chain(gateway::MTU_CHOICES.iter().map(u32::to_string));
        w.combo(
            MTU_MODE,
            [right - mtu_width, y + 113, mtu_width, 180],
            items,
            mtu_index,
        );
        let toggle = if compact {
            "Показать настройки"
        } else {
            "Скрыть настройки"
        };
        w.btn(
            SETTINGS,
            toggle,
            [left, y + 173, span - if compact { 96 } else { 0 }, 36],
        );
        if compact {
            w.btn(HELP, "Справка", [right - 92, y + 173, 92, 36]);
        } else {
            let (x, top, width) = layout.console();
            w.label(
                200,
                "Настройки консоли",
                [x, top + 17, width - 94, 32],
                Heading,
            );
            w.btn(HELP, "Справка", [x + width - 92, top + 17, 92, 34]);
            w.label(CONSOLE_HINT, COPY_HINT, [x, top + 56, width, 42], Small);
            let row = layout.row_height();
            for (i, (id, text)) in [
                (IP, "IP-адрес\t10.6.0.1"),
                (MASK, "Маска подсети\t255.255.255.0"),
                (GATEWAY, "Основной шлюз\t10.6.0.2"),
                (DNS, "Основной DNS\t10.6.1.53"),
                (ALT_DNS, "Второй DNS\t10.6.1.54"),
                (MTU, mtu.as_str()),
            ]
            .into_iter()
            .enumerate()
            {
                w.btn(id, text, [x, top + 102 + row * i as i32, width, row]);
            }
            let y = top + 102 + row * 6 + (row - 28) / 2;
            w.label(209, "Прокси-сервер", [x + 4, y, width - 151, 28], Small);
            w.label(210, "Не использовать", [x + width - 146, y, 142, 28], Bold);
        }
        let (x, _, width) = layout.console();
        let x = x + 10;
        let width = width - 20;
        let dns = (width * 2 / 5).min(158);
        w.label(
            COUNTS,
            &self.counts,
            [x, layout.meters + 7, width - dns, 24],
            Meter,
        );
        w.label(
            DNS_COUNTS,
            &self.dns_counts,
            [x + width - dns, layout.meters + 7, dns, 24],
            Meter,
        );
        w.label(RATE, &self.rate, [x, layout.meters + 32, width, 22], Small);
    }

    pub(super) fn render(&mut self, resize: bool) {
        self.render_with(resize, Transition::None);
    }

    pub(super) fn render_with(&mut self, resize: bool, transition: Transition) {
        let focus = if resize {
            unsafe { GetDlgCtrlID(GetFocus()) }
        } else {
            0
        };
        let old = if resize && self.page == Page::Add {
            Some((self.win.text(ALIAS), self.win.text(SOURCE), self.client()))
        } else {
            None
        };
        let mode = match self.page {
            Page::Home if self.data.compact => Mode::Compact,
            Page::Home => Mode::Full,
            _ => Mode::Tool,
        };
        let pending = self.win.begin_transition(transition);
        let animating = pending.is_some();
        let target_rect = self.win.clear(mode, animating);
        if self.page == Page::Home {
            self.home();
        } else {
            self.tool_page(old);
        }
        if matches!(self.page, Page::Ping | Page::Library) {
            self.populate(self.selected);
        }
        self.controls();
        let id = if focus != 0 && !self.win.get(focus).is_null() {
            focus
        } else {
            match self.page {
                Page::Home if self.session.is_some() || self.task.is_some() => ACTION,
                Page::Home => CHOOSE,
                Page::Library => SEARCH,
                Page::Add => SOURCE,
                Page::Guide => BACK,
                Page::Ping => REGION,
            }
        };
        if let Some(p) = pending {
            self.win.start_transition(p, target_rect, id);
        } else {
            self.win.focus(id);
            self.win.redraw_all();
            if resize {
                self.win.reveal();
            }
        }
    }

    fn tool_page(&mut self, old: Option<(String, String, u8)>) {
        let sub_count = self.sub_count();
        let sidebar = matches!(self.page, Page::Library | Page::Ping | Page::Add);
        let extent = match self.page {
            Page::Guide if self.win.width < 680 => 868,
            Page::Library if self.win.width < 680 => 740,
            Page::Ping if self.win.width < 680 => 730,
            Page::Add if self.win.width < 680 => 728,
            _ => 620,
        };
        let w = &mut self.win;
        w.set_sidebar(sidebar);
        let layout = w.tool_layout(extent);
        let pad = layout.pad;
        let header_title_w = (layout.width - 2 * pad - 44 - 124).max(120);
        let ping_sub;
        let guide_sub;
        let (title, subtitle) = match self.page {
            Page::Home => unreachable!(),
            Page::Library => ("Подключения", "Выберите сервер для консоли"),
            Page::Add => ("Добавить", "Подписка, ключ или JSON"),
            Page::Ping => {
                let q = self.query.trim();
                let sub = if q.is_empty() {
                    "Сравнение маршрутов по UDP"
                } else {
                    ping_sub = format!(
                        "Фильтр из списка: «{q}» · показано {}",
                        filter(&self.data, q).len()
                    );
                    ping_sub.as_str()
                };
                ("Пинг Fortnite", sub)
            }
            Page::Guide => {
                guide_sub = format!(
                    "PlayStation / Nintendo Switch  ·  v{}",
                    crate::updater::CURRENT_VERSION
                );
                ("Как подключить", guide_sub.as_str())
            }
        };
        w.label(TITLE, title, [pad + 44, 12, header_title_w, 26], Brand);
        w.label(100, subtitle, [pad + 44, 38, header_title_w, 20], Small);
        w.btn(
            BACK,
            if self.task.is_some() {
                "Отменить"
            } else {
                "Назад"
            },
            [layout.width - pad - 112, 17, 112, 34],
        );

        let main_span = layout.main_w - 2 * pad;
        let main_right = pad + main_span;
        let sx = layout.sidebar_x + pad;
        let sw = layout.sidebar_w - 2 * pad;
        let half = (main_span - 10) / 2;

        match self.page {
            Page::Home => unreachable!(),
            Page::Library if layout.wide => {
                let search_w = main_span - 160;
                w.label(
                    101,
                    "Поиск по названию, адресу или протоколу",
                    [pad, 80, search_w, 20],
                    Small,
                );
                w.card(CardSpec {
                    rect: [pad, 104, search_w, 38],
                    focus_id: SEARCH,
                    on_pilot: false,
                    radius: 8,
                    search_icon: true,
                    badge: None,
                });
                w.edit(SEARCH, [pad + 32, 113, search_w - 42, 21], 200);
                w.set(SEARCH, &self.query);
                w.btn(STAR, "☆", [main_right - 152, 104, 38, 38]);
                w.btn(ADD, "Добавить", [main_right - 106, 104, 106, 38]);
                let list_h = (w.height - 154 - 52).max(260);
                w.card(CardSpec {
                    rect: [pad, 154, main_span, list_h],
                    focus_id: LIST,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.list([pad + 8, 162, main_span - 16, list_h - 16]);
                let detail_y = 154 + list_h + 10;
                w.card(CardSpec {
                    rect: [pad, detail_y, main_span, 34],
                    focus_id: 0,
                    on_pilot: false,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.label(
                    DETAIL,
                    "",
                    [pad + 12, detail_y + 4, main_span - 24, 26],
                    Bold,
                );

                // Action sidebar on PILOT matching Home's panel.
                w.btn(SELECT, "Выбрать сервер", [sx, 86, sw, 42]);
                w.label(108, "Проверка", [sx, 144, sw, 20], Small);
                w.btn(PROBE, "Проверить UDP", [sx, 168, sw, 36]);
                w.btn(PING, "Пинг Fortnite", [sx, 212, sw, 36]);
                w.divider([sx, 262, sw, 1]);
                w.label(103, "Подписка · User-Agent", [sx, 276, sw, 20], Small);
                w.combo(UA, [sx, 300, sw, 150], clients(), 0);
                if sub_count > 1 {
                    let bw = (sw - 8) / 2;
                    w.btn(REFRESH, "Обновить", [sx, 346, bw, 36]);
                    w.btn(
                        REFRESH_ALL,
                        &format!("Все ({sub_count})"),
                        [sx + sw - bw, 346, bw, 36],
                    );
                } else {
                    w.btn(REFRESH, "Обновить подписку", [sx, 346, sw, 36]);
                }
                w.divider([sx, 396, sw, 1]);
                w.label(109, "Управление группой", [sx, 410, sw, 20], Small);
                w.btn(RENAME, "Имя группы", [sx, 434, sw, 34]);
                let dw = (sw - 8) / 2;
                w.btn(REMOVE_NODE, "Удалить", [sx, 476, dw, 34]);
                w.btn(REMOVE, "Вся группа", [sx + sw - dw, 476, dw, 34]);
                let hint_h = (w.height - 524 - 14).max(76);
                w.label(HINT, &self.message, [sx, 524, sw, hint_h], Small);
            }
            Page::Library => {
                let third = (main_span - 20) / 3;
                let search_w = main_span - 160;
                w.label(
                    101,
                    "Поиск по названию, адресу или протоколу",
                    [pad, 82, main_span, 20],
                    Small,
                );
                w.card(CardSpec {
                    rect: [pad, 106, search_w, 38],
                    focus_id: SEARCH,
                    on_pilot: false,
                    radius: 8,
                    search_icon: true,
                    badge: None,
                });
                w.edit(SEARCH, [pad + 32, 115, search_w - 42, 21], 200);
                w.set(SEARCH, &self.query);
                w.btn(STAR, "☆", [main_right - 152, 106, 38, 38]);
                w.btn(ADD, "Добавить", [main_right - 106, 106, 106, 38]);
                w.card(CardSpec {
                    rect: [pad, 158, main_span, 218],
                    focus_id: LIST,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.list([pad + 8, 166, main_span - 16, 202]);
                w.card(CardSpec {
                    rect: [pad, 388, main_span, 34],
                    focus_id: 0,
                    on_pilot: false,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.label(DETAIL, "", [pad + 12, 392, main_span - 24, 26], Bold);
                w.btn(PROBE, "Проверить UDP", [pad, 434, half, 36]);
                w.btn(PING, "Пинг Fortnite", [main_right - half, 434, half, 36]);
                w.label(103, "User-Agent", [pad, 486, 86, 28], Small);
                w.combo(UA, [pad + 86, 482, half - 86, 150], clients(), 0);
                if sub_count > 1 {
                    let bw = (half - 8) / 2;
                    w.btn(REFRESH, "Обновить", [main_right - half, 482, bw, 36]);
                    w.btn(
                        REFRESH_ALL,
                        &format!("Все ({sub_count})"),
                        [main_right - bw, 482, bw, 36],
                    );
                } else {
                    w.btn(
                        REFRESH,
                        "Обновить подписку",
                        [main_right - half, 482, half, 36],
                    );
                }
                w.btn(RENAME, "Имя группы", [pad, 528, third, 36]);
                w.btn(REMOVE_NODE, "Удалить", [pad + third + 10, 528, third, 36]);
                w.btn(REMOVE, "Вся группа", [main_right - third, 528, third, 36]);
                w.btn(SELECT, "Выбрать сервер", [pad, 576, main_span, 42]);
                w.label(HINT, &self.message, [pad, 630, main_span, 96], Small);
            }
            Page::Add if layout.wide => {
                w.label(
                    101,
                    "Подписка HTTPS, VLESS, Hysteria 2, SOCKS5 или JSON",
                    [pad, 80, main_span, 20],
                    Small,
                );
                let src_h = (w.height - 104 - 72).max(260);
                w.card(CardSpec {
                    rect: [pad, 104, main_span, src_h],
                    focus_id: SOURCE,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.edit(
                    SOURCE,
                    [pad + 10, 114, main_span - 20, src_h - 20],
                    2 * 1024 * 1024,
                );
                let btn_y = 104 + src_h + 14;
                w.btn(PASTE, "Вставить", [pad, btn_y, half, 40]);
                w.btn(FILE, "Открыть JSON", [main_right - half, btn_y, half, 40]);

                // Options & notice sidebar on PILOT.
                w.btn(SAVE, "Добавить подключение", [sx, 86, sw, 42]);
                w.divider([sx, 144, sw, 1]);
                w.label(102, "Название (необязательно)", [sx, 158, sw, 20], Small);
                w.card(CardSpec {
                    rect: [sx, 182, sw, 36],
                    focus_id: ALIAS,
                    on_pilot: true,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.edit(ALIAS, [sx + 10, 190, sw - 20, 21], 80);
                w.label(103, "User-Agent", [sx, 232, sw, 20], Small);
                w.combo(UA, [sx, 256, sw, 148], clients(), 1);
                if let Some((alias, source, client)) = old {
                    w.set(ALIAS, &alias);
                    w.set(SOURCE, &source);
                    w.send(UA, CB_SETCURSEL, client as _, 0);
                }
                w.divider([sx, 306, sw, 1]);
                w.label(
                    104,
                    "Для HTTPS-подписки провайдер получит HWID этого ПК для своего домена и сведения о Windows. Это может занять место в лимите устройств.",
                    [sx, 318, sw, 110],
                    Small,
                );
                w.label(
                    105,
                    "Из JSON импортируются только поддерживаемые серверы. Не публикуйте снимки этого окна.",
                    [sx, 434, sw, 78],
                    Small,
                );
                let hint_h = (w.height - 520 - 14).max(76);
                w.label(HINT, &self.message, [sx, 520, sw, hint_h], Small);
            }
            Page::Add => {
                w.label(
                    101,
                    "Подписка HTTPS, VLESS, Hysteria 2, SOCKS5 или JSON",
                    [pad, 82, main_span, 20],
                    Small,
                );
                w.card(CardSpec {
                    rect: [pad, 106, main_span, 166],
                    focus_id: SOURCE,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.edit(
                    SOURCE,
                    [pad + 10, 116, main_span - 20, 146],
                    2 * 1024 * 1024,
                );
                w.btn(PASTE, "Вставить", [pad, 286, half, 38]);
                w.btn(FILE, "Открыть JSON", [main_right - half, 286, half, 38]);
                w.label(
                    102,
                    "Название (необязательно)",
                    [pad, 338, main_span - 150, 20],
                    Small,
                );
                w.card(CardSpec {
                    rect: [pad, 362, main_span - 150, 36],
                    focus_id: ALIAS,
                    on_pilot: false,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.edit(ALIAS, [pad + 10, 370, main_span - 170, 21], 80);
                w.label(103, "User-Agent", [main_right - 138, 338, 138, 20], Small);
                w.combo(UA, [main_right - 138, 362, 138, 148], clients(), 1);
                if let Some((alias, source, client)) = old {
                    w.set(ALIAS, &alias);
                    w.set(SOURCE, &source);
                    w.send(UA, CB_SETCURSEL, client as _, 0);
                }
                w.card(CardSpec {
                    rect: [pad, 412, main_span, 140],
                    focus_id: 0,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.label(
                    104,
                    "Для HTTPS-подписки провайдер получит HWID этого ПК для своего домена и сведения о Windows. Это может занять место в лимите устройств. Добавляйте только доверенные источники.",
                    [pad + 14, 424, main_span - 28, 76],
                    Small,
                );
                w.label(
                    105,
                    "Из JSON импортируются только поддерживаемые серверы. Ключи видны при вводе. Не публикуйте снимки этого окна.",
                    [pad + 14, 502, main_span - 28, 42],
                    Small,
                );
                w.btn(SAVE, "Добавить подключение", [pad, 566, main_span, 42]);
                w.label(HINT, &self.message, [pad, 622, main_span, 92], Small);
            }
            Page::Ping if layout.wide => {
                w.label(101, "Регион Epic", [pad, 80, main_span, 20], Small);
                w.combo(
                    REGION,
                    [pad, 104, main_span, 340],
                    gateway::REGIONS.iter().map(|v| v.0.to_owned()),
                    self.region,
                );
                w.label(
                    102,
                    "Пинг  /  Пик  /  Колебания  /  Потери     ·     Сервер",
                    [pad, 152, main_span, 20],
                    Small,
                );
                let list_h = (w.height - 176 - 52).max(240);
                w.card(CardSpec {
                    rect: [pad, 176, main_span, list_h],
                    focus_id: LIST,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.list([pad + 8, 184, main_span - 16, list_h - 16]);
                let detail_y = 176 + list_h + 10;
                w.card(CardSpec {
                    rect: [pad, detail_y, main_span, 34],
                    focus_id: 0,
                    on_pilot: false,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.label(
                    DETAIL,
                    "",
                    [pad + 12, detail_y + 4, main_span - 24, 26],
                    Bold,
                );

                // Controls sidebar on PILOT.
                w.btn(SELECT, "Выбрать сервер", [sx, 86, sw, 42]);
                w.label(108, "Замер UDP", [sx, 144, sw, 20], Small);
                w.btn(SINGLE, "Проверить один", [sx, 168, sw, 36]);
                w.btn(COMPARE, "Сравнить", [sx, 212, sw, 36]);
                w.divider([sx, 262, sw, 1]);
                w.label(109, "Zapret · Flowseal", [sx, 276, sw, 20], Small);
                w.btn(TUNE, "Подобрать Zapret", [sx, 300, sw, 38]);
                w.btn(RESTORE, "Вернуть прежний", [sx, 346, sw, 36]);
                w.divider([sx, 396, sw, 1]);
                let hint_h = (w.height - 410 - 16).max(120);
                w.label(HINT, &self.message, [sx, 410, sw, hint_h], Small);
            }
            Page::Ping => {
                w.label(101, "Регион Epic", [pad, 82, main_span, 20], Small);
                w.combo(
                    REGION,
                    [pad, 106, main_span, 340],
                    gateway::REGIONS.iter().map(|v| v.0.to_owned()),
                    self.region,
                );
                w.label(
                    102,
                    "Пинг  /  Пик  /  Колебания  /  Потери     ·     Сервер",
                    [pad, 152, main_span, 20],
                    Small,
                );
                w.card(CardSpec {
                    rect: [pad, 176, main_span, 216],
                    focus_id: LIST,
                    on_pilot: false,
                    radius: 10,
                    search_icon: false,
                    badge: None,
                });
                w.list([pad + 8, 184, main_span - 16, 200]);
                w.card(CardSpec {
                    rect: [pad, 404, main_span, 34],
                    focus_id: 0,
                    on_pilot: false,
                    radius: 8,
                    search_icon: false,
                    badge: None,
                });
                w.label(DETAIL, "", [pad + 12, 408, main_span - 24, 26], Bold);
                w.btn(SINGLE, "Проверить один", [pad, 450, half, 38]);
                w.btn(COMPARE, "Сравнить", [main_right - half, 450, half, 38]);
                w.btn(TUNE, "Подобрать Zapret", [pad, 498, half, 38]);
                w.btn(
                    RESTORE,
                    "Вернуть прежний",
                    [main_right - half, 498, half, 38],
                );
                w.btn(SELECT, "Выбрать сервер", [pad, 548, main_span, 42]);
                w.label(HINT, &self.message, [pad, 602, main_span, 114], Small);
            }
            Page::Guide => {
                let steps = [
                    ("1", "Подключите ПК и консоль к роутеру", "Используйте одну домашнюю сеть без изоляции устройств. Выберите на ПК физический адаптер Ethernet или Wi-Fi. Для шлюза установите Npcap."),
                    ("2", "Выберите подключение", "Добавьте подписку или ключ, включите SOCKS5 с UDP в Throne либо выберите «Zapret · Авто» без VPN. Для подбора Flowseal нужны права администратора."),
                    ("3", "Запустите шлюз на ПК", "На PS5 откройте «Настройки → Сеть → Настройки → Установить соединение». На Switch откройте «Интернет → Настройки интернета». Выберите свою сеть."),
                    ("4", "Введите адреса с главного экрана", "Сохраните старые настройки. Вручную задайте IP, маску, шлюз, оба DNS и MTU. Выключите прокси. Проверьте соединение и рост счётчиков UDP во время игры."),
                    ("★", "После игры", "Пока работает шлюз, оставьте ПК включённым. Для игры без ПК верните на консоли прежние настройки IP, DNS и MTU. При смене сервера адреса сохраняются."),
                ];
                let update_text = self
                    .available_update
                    .as_ref()
                    .map(|u| format!("Обновить до {}", u.version))
                    .unwrap_or_else(|| "Проверить обновления".into());
                if layout.wide {
                    let gap = 14;
                    let col_w = (main_span - gap) / 2;
                    let row_h = 138;
                    for (idx, (badge, head, body)) in steps.into_iter().enumerate() {
                        let (cx, cy, cw, ch) = if idx < 4 {
                            let col = (idx % 2) as i32;
                            let row = (idx / 2) as i32;
                            (
                                pad + col * (col_w + gap),
                                86 + row * (row_h + 12),
                                col_w,
                                row_h,
                            )
                        } else {
                            (pad, 86 + 2 * (row_h + 12), main_span, 92)
                        };
                        w.card(CardSpec {
                            rect: [cx, cy, cw, ch],
                            focus_id: 0,
                            on_pilot: false,
                            radius: 10,
                            search_icon: false,
                            badge: Some(badge),
                        });
                        w.label(
                            120 + idx as i32,
                            head,
                            [cx + 48, cy + 13, cw - 62, 26],
                            Bold,
                        );
                        w.label(
                            130 + idx as i32,
                            body,
                            [cx + 16, cy + 46, cw - 32, ch - 54],
                            Small,
                        );
                    }
                    let footer_y = (w.height - 122).max(494);
                    w.divider([pad, footer_y, main_span, 1]);
                    w.label(
                        HINT,
                        &self.message,
                        [pad, footer_y + 12, main_span, 34],
                        Small,
                    );
                    w.btn(CHECK_UPDATE, &update_text, [pad, footer_y + 54, col_w, 42]);
                    w.btn(
                        COPY_DIAG,
                        "Скопировать диагностику",
                        [
                            pad + col_w + gap,
                            footer_y + 54,
                            main_span - col_w - gap,
                            42,
                        ],
                    );
                } else {
                    for (idx, (badge, head, body)) in steps.into_iter().enumerate() {
                        let cy = 84 + idx as i32 * 132;
                        w.card(CardSpec {
                            rect: [pad, cy, main_span, 122],
                            focus_id: 0,
                            on_pilot: false,
                            radius: 10,
                            search_icon: false,
                            badge: Some(badge),
                        });
                        w.label(
                            120 + idx as i32,
                            head,
                            [pad + 48, cy + 12, main_span - 62, 26],
                            Bold,
                        );
                        w.label(
                            130 + idx as i32,
                            body,
                            [pad + 16, cy + 43, main_span - 32, 70],
                            Small,
                        );
                    }
                    w.divider([pad, 754, main_span, 1]);
                    w.label(HINT, &self.message, [pad, 766, main_span, 34], Small);
                    w.btn(CHECK_UPDATE, &update_text, [pad, 808, half, 40]);
                    w.btn(
                        COPY_DIAG,
                        "Скопировать диагностику",
                        [main_right - half, 808, half, 40],
                    );
                }
            }
        }
    }
}

fn clients() -> impl Iterator<Item = String> {
    ["PSVPN", "Happ", "INCY"].into_iter().map(String::from)
}
