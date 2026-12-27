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
        let show_update =
            self.available_update.is_some() && self.driver && !elevate && !self.lans.is_empty();
        let extra = !self.driver || elevate || self.lans.is_empty() || show_update;
        let update_label = self
            .available_update
            .as_ref()
            .map(|u| format!("Обновить до {}", u.version));
        let mtu_index = self.mtu_index();
        let mtu = self.mtu_text();
        let route = self.home_choose_text();
        let w = &mut self.win;
        let layout = w.home_layout(compact, extra, &self.message);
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
            } else if let Some(label) = &update_label {
                w.btn(UPDATE, label, [left, y + 52, span, 38]);
            }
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
        self.win.clear(mode);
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
        self.win.focus(id);
        if resize {
            self.win.reveal();
        }
    }

    fn tool_page(&mut self, old: Option<(String, String, u8)>) {
        let sub_count = self.sub_count();
        let w = &mut self.win;
        let span = w.width - 2 * LEFT;
        let right = w.width - LEFT;
        let half = (span - 10) / 2;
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
        w.label(TITLE, title, [88, 21, span - 185, 31], Title);
        w.label(100, subtitle, [88, 52, span - 180, 23], Body);
        w.btn(
            BACK,
            if self.task.is_some() {
                "Отменить"
            } else {
                "Назад"
            },
            [right - 106, 28, 106, 38],
        );
        match self.page {
            Page::Home => unreachable!(),
            Page::Library => {
                let third = (span - 20) / 3;
                w.label(
                    101,
                    "Поиск по названию, адресу или протоколу",
                    [LEFT, 88, span, 24],
                    Body,
                );
                w.edit(SEARCH, [LEFT, 117, span - 168, 32], 200);
                w.set(SEARCH, &self.query);
                w.btn(STAR, "☆", [right - 158, 113, 40, 40]);
                w.btn(ADD, "Добавить", [right - 110, 113, 110, 40]);
                w.list([LEFT, 165, span, 200]);
                w.label(DETAIL, "", [LEFT, 372, span, 27], Bold);
                w.btn(PROBE, "Проверить UDP", [LEFT, 408, half, 38]);
                w.btn(PING, "Пинг Fortnite", [right - half, 408, half, 38]);
                w.label(103, "User-Agent", [LEFT, 460, 84, 30], Body);
                w.combo(UA, [LEFT + 84, 458, half - 84, 150], clients(), 0);
                if sub_count > 1 {
                    let bw = (half - 8) / 2;
                    w.btn(REFRESH, "Обновить", [right - half, 456, bw, 38]);
                    w.btn(
                        REFRESH_ALL,
                        &format!("Все ({sub_count})"),
                        [right - bw, 456, bw, 38],
                    );
                } else {
                    w.btn(REFRESH, "Обновить подписку", [right - half, 456, half, 38]);
                }
                w.btn(RENAME, "Имя группы", [LEFT, 506, third, 38]);
                w.btn(REMOVE_NODE, "Удалить", [LEFT + third + 10, 506, third, 38]);
                w.btn(REMOVE, "Вся группа", [right - third, 506, third, 38]);
                w.btn(SELECT, "Выбрать сервер", [LEFT, 556, span, 42]);
                w.label(HINT, &self.message, [LEFT, 610, span, 110], Body);
            }
            Page::Add => {
                w.label(
                    101,
                    "Подписка HTTPS, VLESS, Hysteria 2, SOCKS5 или JSON",
                    [LEFT, 90, span, 25],
                    Body,
                );
                w.edit(SOURCE, [LEFT, 121, span, 151], 2 * 1024 * 1024);
                w.btn(PASTE, "Вставить", [LEFT, 283, half, 39]);
                w.btn(FILE, "Открыть JSON", [right - half, 283, half, 39]);
                w.label(
                    102,
                    "Название (необязательно)",
                    [LEFT, 338, span - 150, 24],
                    Body,
                );
                w.edit(ALIAS, [LEFT, 367, span - 150, 32], 80);
                w.label(103, "User-Agent", [right - 136, 338, 136, 24], Body);
                w.combo(UA, [right - 136, 366, 136, 148], clients(), 1);
                if let Some((alias, source, client)) = old {
                    w.set(ALIAS, &alias);
                    w.set(SOURCE, &source);
                    w.send(UA, CB_SETCURSEL, client as _, 0);
                }
                w.label(104,"Для HTTPS-подписки провайдер получит HWID этого ПК для своего домена и сведения о Windows. Это может занять место в лимите устройств. Добавляйте только доверенные источники.",[LEFT,421,span,93],Body);
                w.label(105,"Из JSON импортируются только поддерживаемые серверы. Ключи видны при вводе. Не публикуйте снимки этого окна.",[LEFT,510,span,65],Body);
                w.btn(SAVE, "Добавить подключение", [LEFT, 581, span, 44]);
                w.label(HINT, &self.message, [LEFT, 640, span, 83], Body);
            }
            Page::Ping => {
                w.label(101, "Регион Epic", [LEFT, 88, span, 24], Body);
                w.combo(
                    REGION,
                    [LEFT, 116, span, 340],
                    gateway::REGIONS.iter().map(|v| v.0.to_owned()),
                    self.region,
                );
                w.label(
                    102,
                    "Пинг  /  Пик  /  Колебания  /  Потери     ·     Сервер",
                    [LEFT, 162, span, 25],
                    Body,
                );
                w.list([LEFT, 192, span, 198]);
                w.label(DETAIL, "", [LEFT, 398, span, 25], Bold);
                w.btn(SINGLE, "Проверить один", [LEFT, 434, half, 40]);
                w.btn(COMPARE, "Сравнить", [right - half, 434, half, 40]);
                w.btn(TUNE, "Подобрать Zapret", [LEFT, 486, half, 40]);
                w.btn(RESTORE, "Вернуть прежний", [right - half, 486, half, 40]);
                w.btn(SELECT, "Выбрать сервер", [LEFT, 538, span, 42]);
                w.label(HINT, &self.message, [LEFT, 593, span, 117], Body);
            }
            Page::Guide => {
                for (idx,(title,text)) in [
                    ("1. Подключите ПК и консоль к роутеру","Используйте одну домашнюю сеть без изоляции устройств. Выберите на ПК физический адаптер Ethernet или Wi-Fi. Для шлюза установите Npcap."),
                    ("2. Выберите подключение","Добавьте подписку или ключ, включите SOCKS5 с UDP в Throne либо выберите «Zapret · Авто» без VPN. Для подбора Flowseal нужны права администратора."),
                    ("3. Запустите шлюз на ПК","На PS5 откройте «Настройки → Сеть → Настройки → Установить соединение». На Switch откройте «Интернет → Настройки интернета». Выберите свою сеть."),
                    ("4. Введите адреса с главного экрана","Сохраните старые настройки. Вручную задайте IP, маску, шлюз, оба DNS и MTU. Выключите прокси. Проверьте соединение и рост счётчиков UDP во время игры."),
                    ("После игры","Пока работает шлюз, оставьте ПК включённым. Для игры без ПК верните на консоли прежние настройки IP, DNS и MTU. При смене сервера адреса сохраняются."),
                ].into_iter().enumerate(){
                    let y=88+idx as i32*106;
                    w.label(120+idx as i32,title,[LEFT,y,span,26],Heading);
                    w.label(130+idx as i32,text,[LEFT,y+29,span,76],Body);
                }
                w.label(HINT, &self.message, [LEFT, 622, span, 32], Small);
                let update_text = self
                    .available_update
                    .as_ref()
                    .map(|u| format!("Обновить до {}", u.version))
                    .unwrap_or_else(|| "Проверить обновления".into());
                w.btn(CHECK_UPDATE, &update_text, [LEFT, 662, half, 40]);
                w.btn(
                    COPY_DIAG,
                    "Скопировать диагностику",
                    [right - half, 662, half, 40],
                );
            }
        }
    }
}

fn clients() -> impl Iterator<Item = String> {
    ["PSVPN", "Happ", "INCY"].into_iter().map(String::from)
}
