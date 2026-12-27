use super::*;
use native::Font::*;

impl App {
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
        let mtu_index = self.mtu_index();
        let mtu_text = self.mtu_text();
        let choose_text = self.home_choose_text();
        let sub_count = self.sub_count();
        let w = &mut self.win;
        w.clear(
            self.page == Page::Home,
            if self.page == Page::Home && !self.driver {
                796
            } else {
                HEIGHT
            },
        );
        let span = w.width - 2 * LEFT;
        let right = w.width - LEFT;
        let half = (span - 10) / 2;
        let ping_sub;
        let (title, subtitle) = match self.page {
            Page::Home => ("Шлюз для консоли", "PlayStation  /  Nintendo Switch"),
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
            Page::Guide => ("Как подключить", "PlayStation  /  Nintendo Switch"),
        };
        w.label(TITLE, title, [88, 21, span - 185, 31], Title);
        w.label(100, subtitle, [88, 52, span - 180, 23], Body);
        if self.page == Page::Home {
            w.btn(HELP, "Справка", [right - 105, 28, 105, 38]);
        } else {
            w.btn(
                BACK,
                if self.task.is_some() {
                    "Отменить"
                } else {
                    "Назад"
                },
                [right - 106, 28, 106, 38],
            );
        }
        match self.page {
            Page::Home => {
                w.label(101, "Подключение для консоли", [LEFT, 86, span, 22], Body);
                w.btn(CHOOSE, &choose_text, [LEFT, 113, span - 122, 42]);
                w.btn(ADD, "Добавить", [right - 112, 113, 112, 42]);
                w.label(102, "Адаптер ПК", [LEFT, 166, span - 252, 22], Body);
                w.label(103, "MTU", [right - 242, 166, 92, 22], Body);
                w.combo(
                    ADAPTER,
                    [LEFT, 193, span - 252, 240],
                    self.lans.iter().map(|a| a.name.clone()),
                    self.lan,
                );
                let mtu_items = std::iter::once("Авто".to_owned())
                    .chain(gateway::MTU_CHOICES.iter().map(u32::to_string));
                w.combo(MTU_MODE, [right - 242, 193, 92, 180], mtu_items, mtu_index);
                w.btn(PING, "Пинг Fortnite", [right - 140, 191, 140, 38]);
                w.label(
                    200,
                    "Настройки на консоли",
                    [46, 260, span - 40, 26],
                    Heading,
                );
                w.label(
                    201,
                    "Укажите IP и DNS вручную. Клик копирует.",
                    [46, 288, span - 40, 24],
                    Body,
                );
                let col = (span - 40) / 2;
                for (i, (name, value)) in [
                    ("IP-адрес консоли", "10.6.0.1"),
                    ("Основной шлюз", "10.6.0.2"),
                    ("Маска подсети", "255.255.255.0"),
                    ("Основной DNS", "10.6.1.53"),
                ]
                .into_iter()
                .enumerate()
                {
                    let i = i as i32;
                    let x = 46 + col * (i % 2);
                    let y = 324 + (i / 2) * 62;
                    w.label(202 + 2 * i, name, [x, y, col - 4, 22], Body);
                    w.label(203 + 2 * i, value, [x, y + 21, col - 4, 30], Ip);
                }
                w.label(210, "Второй DNS: 10.6.1.54", [46, 466, col - 36, 25], Body);
                w.label(MTU, &mtu_text, [46 + col - 36, 466, col + 36, 25], Body);
                w.label(COUNTS, &self.counts, [LEFT, 514, span - 190, 26], Bold);
                w.label(
                    DNS_COUNTS,
                    &self.dns_counts,
                    [right - 185, 514, 185, 26],
                    Bold,
                );
                w.label(RATE, &self.rate, [LEFT, 540, span, 22], Body);
                if !self.driver {
                    w.btn(INSTALL, "Установить Npcap", [LEFT, 568, half, 44]);
                    w.btn(RETRY, "Проверить снова", [right - half, 568, half, 44]);
                } else if self.admin_required
                    || (!self.lans.is_empty()
                        && self
                            .selected
                            .is_some_and(|r| r.node(&self.data).is_zapret())
                        && !gateway::is_elevated())
                {
                    w.btn(ELEVATE, "Запустить от админа", [LEFT, 568, half, 44]);
                    w.btn(ACTION, "Запустить шлюз", [right - half, 568, half, 44]);
                } else if self.lans.is_empty() {
                    w.btn(RETRY, "Обновить адаптеры", [LEFT, 568, half, 44]);
                    w.btn(ACTION, "Запустить шлюз", [right - half, 568, half, 44]);
                } else {
                    w.btn(ACTION, "Запустить шлюз", [LEFT, 568, span, 44]);
                }
                w.label(STATUS, &self.status, [LEFT, 624, span, 28], Heading);
                w.label(
                    HINT,
                    &self.message,
                    [LEFT, 656, span, if self.driver { 82 } else { 110 }],
                    Body,
                );
            }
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
                    let y=88+idx as i32*114;
                    w.label(120+idx as i32,title,[LEFT,y,span,26],Heading);
                    w.label(130+idx as i32,text,[LEFT,y+29,span,82],Body);
                }
                w.btn(COPY_DIAG, "Скопировать диагностику", [LEFT, 662, span, 40]);
            }
        }
        if matches!(self.page, Page::Ping | Page::Library) {
            self.populate(self.selected);
        }
        self.controls();
        let id = if focus != 0 && !self.win.get(focus).is_null() {
            focus
        } else {
            match self.page {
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
}

fn clients() -> impl Iterator<Item = String> {
    ["PSVPN", "Happ", "INCY"].into_iter().map(String::from)
}
