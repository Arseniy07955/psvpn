use super::*;
use std::sync::{atomic::AtomicBool, mpsc, Arc};

pub(super) enum Output {
    Started(Session),
    Probe,
    Driver(i32),
    Imported(store::Group, String, Option<usize>),
    Measured(Row, Option<Score>, usize, usize),
    Complete(bool, Option<String>),
}
type Reply = Result<Output, String>;
pub(super) struct Task {
    pub stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<Reply>,
}

fn safe_error(error: String) -> String {
    if error.contains("://") || error.contains('@') || error.chars().count() > 240 {
        "Проверьте параметры подключения и повторите попытку.".into()
    } else {
        error
    }
}

impl App {
    pub(super) fn spawn(
        &mut self,
        message: &str,
        f: impl FnOnce(&AtomicBool, &mpsc::Sender<Reply>) -> Reply + Send + 'static,
    ) {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        self.task = Some(Task {
            stop: stop.clone(),
            rx,
        });
        self.controls();
        self.hint(message, false);
        std::thread::spawn(move || {
            let _ = tx.send(f(&stop, &tx));
        });
    }
    pub(super) fn cancel(&mut self) {
        if let Some(task) = &self.task {
            task.stop.store(true, Ordering::Release);
            self.hint("Отмена…", false);
        }
    }
    pub(super) fn import(&mut self, refresh: bool) -> Result<(), String> {
        let (source, alias, group) = if refresh {
            let row = self.selected.ok_or("Выберите сервер подписки.")?;
            let g = &self.data.groups[row.0];
            (
                g.url.clone().ok_or("Выберите подписку.")?,
                String::new(),
                Some(row.0),
            )
        } else {
            (
                self.win.text(SOURCE).trim().to_owned(),
                self.win.text(ALIAS).trim().to_owned(),
                None,
            )
        };
        if alias.contains("://") || alias.contains('@') {
            return Err("Используйте короткое название без ссылок и ключей.".into());
        }
        let client = self.client();
        self.spawn(
            "Загружаем список серверов…",
            move |_, _| {
                let imported = store::import(&source, client)?;
                if imported.nodes.is_empty() {
                    return Err("Нет подходящих серверов.".into());
                }
                Ok(Output::Imported(imported, alias, group))
            },
        );
        Ok(())
    }
    pub(super) fn compare(&mut self, single: bool) -> Result<(), String> {
        let rows = if single {
            vec![self.selected.ok_or("Выберите сервер.")?]
        } else {
            self.visible.clone()
        };
        if rows.len() > 50 {
            return Err(
                "В списке подключений сузьте поиск до 50 серверов или выберите «Проверить один»."
                    .into(),
            );
        }
        let host = gateway::REGIONS
            .get(self.region)
            .ok_or("Выберите регион.")?
            .1;
        let total = rows.len();
        let jobs: Vec<_> = rows
            .into_iter()
            .map(|row| (row, row.node(&self.data).clone()))
            .collect();
        if !single {
            self.results.clear();
            self.populate(self.selected);
        }
        self.spawn(
            "Получаем адрес региона Epic…",
            move |stop, tx| {
                let ip = gateway::resolve(host)?;
                let mut any_ok = false;
                let mut single_err = None;
                for (i, (row, node)) in jobs.into_iter().enumerate() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let score = match gateway::ping(&node, ip, stop) {
                        Ok(s) => {
                            any_ok = true;
                            Some(s)
                        }
                        Err(e) => {
                            if single {
                                single_err = Some(e);
                            }
                            None
                        }
                    };
                    if stop.load(Ordering::Acquire)
                        || tx
                            .send(Ok(Output::Measured(row, score, i + 1, total)))
                            .is_err()
                    {
                        break;
                    }
                }
                let problem = if single {
                    single_err
                } else if !any_ok && total > 0 {
                    Some("Ни один сервер не ответил на UDP-запросы Fortnite. Проверьте интернет и поддержку UDP.".into())
                } else {
                    None
                };
                Ok(Output::Complete(single, problem))
            },
        );
        Ok(())
    }
    pub(super) fn toggle(&mut self) -> Result<(), String> {
        if self.session.take().is_some() {
            self.status = "Шлюз выключен".into();
            self.controls();
            self.hint(
                "Для игры без ПК верните на консоли прежние параметры IP, DNS и MTU.",
                false,
            );
        } else {
            let lan = self
                .lans
                .get(self.lan)
                .ok_or("Выберите сетевой адаптер.")?
                .clone();
            let node = active(&self.data)
                .ok_or("Добавьте подключение.")?
                .node(&self.data)
                .clone();
            if !self.read_only && self.data.adapter_id.as_ref() != Some(&lan.id) {
                self.commit(self.data.clone())?;
            }
            self.counts = ZERO.into();
            self.dns_counts = ZERO_DNS.into();
            self.win.set(COUNTS, ZERO);
            self.win.set(DNS_COUNTS, ZERO_DNS);
            self.status = "Проверка подключения".into();
            self.spawn(
                "Проверяем адаптер и ответ DNS по UDP через выбранный сервер.",
                move |stop, _| gateway::start(&lan, &node, stop).map(Output::Started),
            );
        }
        Ok(())
    }
    pub(super) fn driver_status(&mut self, code: i32) {
        self.driver = gateway::driver_installed();
        self.lans = gateway::adapters().unwrap_or_default();
        self.lan = self
            .lans
            .iter()
            .position(|l| Some(&l.id) == self.data.adapter_id.as_ref())
            .unwrap_or(0);
        self.navigate(Page::Home);
        if code == 5 {
            self.hint(
                "Для завершения установки Npcap перезагрузите Windows.",
                true,
            );
        } else if !self.driver {
            self.hint(
                match code {
                    3 => "Файл Npcap не прошёл проверку. Установите драйвер с npcap.com.",
                    2 => "Установка отменена.",
                    4 => "Не удалось скачать или запустить установщик Npcap. Установите драйвер с npcap.com и повторите проверку.",
                    _ => "Не найден Npcap. Установите драйвер с npcap.com и повторите проверку.",
                },
                true,
            );
        }
    }
    fn finish(&mut self, result: Reply) -> Result<(), String> {
        match result? {
            Output::Driver(code) => self.driver_status(code),
            Output::Probe => self.hint("Получен ответ DNS по UDP. Можно запускать шлюз.", false),
            Output::Started(session) => {
                self.session = Some(session);
                self.status = "Запуск шлюза".into();
                self.hint("Открываем адаптер…", false);
            }
            Output::Imported(group, alias, refresh) => {
                let show = group.url.is_some() || group.nodes.len() > 1;
                let count = group.nodes.len();
                let mut next = self.data.clone();
                let row = merge(&mut next, group, &alias, refresh);
                self.commit(next)?;
                self.results.clear();
                self.selected = Some(row);
                self.query.clear();
                self.navigate(if show { Page::Library } else { Page::Home });
                if show {
                    self.hint(format!("Загружено серверов: {count}."), false);
                } else if self.driver && !self.lans.is_empty() && !self.read_only {
                    self.hint(
                        "Подключение добавлено. При запуске шлюз проверит UDP через выбранный сервер.",
                        false,
                    );
                }
            }
            Output::Complete(single, problem) => {
                self.populate(if single { self.selected } else { None });
                if let Some(error) = problem {
                    self.hint(safe_error(error), true);
                } else {
                    self.hint(
                        "Замер завершён. Первыми показаны маршруты с меньшими потерями и задержкой.",
                        false,
                    );
                }
            }
            Output::Measured(..) => unreachable!(),
        }
        Ok(())
    }
    pub(super) fn tick(&mut self) {
        while let Some(task) = &self.task {
            let result = match task.rx.try_recv() {
                Ok(value) => value,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(_) => Err("Не удалось завершить операцию. Повторите попытку.".into()),
            };
            let cancelled = task.stop.load(Ordering::Acquire);
            if let Ok(Output::Measured(row, score, done, total)) = result {
                self.results.insert(row, score);
                self.populate(self.selected);
                self.hint(format!("Проверено серверов: {done} / {total}"), false);
                continue;
            }
            self.task = None;
            if self.page == Page::Home {
                self.status = "Шлюз выключен".into();
            }
            if cancelled {
                self.hint("Операция отменена.", false);
            } else if let Err(error) = self.finish(result) {
                self.hint(safe_error(error), true);
            }
            self.controls();
        }
        if let Some(session) = &mut self.session {
            match session.poll() {
                Ok(s) => {
                    self.status = s.status;
                    self.counts = format!("UDP   ↑  {}     ↓  {}", s.sent, s.received);
                    self.dns_counts = format!("Ответы DNS   {} / {}", s.replies, s.queries);
                    self.win.set(COUNTS, &self.counts);
                    self.win.set(DNS_COUNTS, &self.dns_counts);
                    self.win.set(STATUS, &self.status);
                    let hint = if self.status == "Есть обмен UDP в обе стороны"
                    {
                        "Оставьте компьютер включённым во время игры."
                    } else {
                        "Проверьте IP и DNS на консоли. Запустите тест соединения или войдите в матч."
                    };
                    if self.message != hint {
                        self.hint(hint, false);
                    }
                }
                Err(error) => {
                    self.session = None;
                    self.status = "Шлюз остановлен".into();
                    if self.page != Page::Home {
                        self.navigate(Page::Home);
                        self.status = "Шлюз остановлен".into();
                    }
                    self.hint(error, true);
                    self.controls();
                }
            }
        }
    }
}
