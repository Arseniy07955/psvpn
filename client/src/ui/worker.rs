use super::*;
use std::sync::{atomic::AtomicBool, mpsc, Arc};

pub(super) enum Output {
    Started(Session),
    Tuned(gateway::ZapretSearch),
    Probe(gateway::NatKind, Option<u32>, Option<String>),
    Note(String),
    Driver(i32),
    Imported(
        store::Group,
        String,
        Option<usize>,
        crate::profiles::ImportReport,
    ),
    RefreshedAll(Vec<(usize, store::Group)>, usize, usize),
    Measured(Row, Option<Score>, Option<String>, usize, usize),
    Progress(usize, usize),
    Complete(bool, Option<String>),
    UpdateChecked(Option<crate::updater::UpdateInfo>),
    UpdateReady(crate::updater::PreparedUpdate),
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
    pub(super) fn preferred_zapret(&self) -> Option<gateway::ZapretPreset> {
        self.session_preset
            .or_else(|| self.data.zapret.map(|z| z.current))
    }

    pub(super) fn zapret_options(
        &mut self,
        needed: bool,
        batch: bool,
    ) -> Result<gateway::ZapretOptions, String> {
        use gateway::ZapretPermission::*;
        let permission = if !needed {
            Skip
        } else if gateway::system_zapret()? {
            ExternalOnly
        } else if !gateway::is_elevated() {
            if !batch {
                if self.win.confirm("Для запуска Flowseal с WinDivert нужны права администратора. Перезапустить PSVPN? После перезапуска повторите проверку или запуск шлюза.") && gateway::restart_as_admin()? {
                    unsafe { PostMessageW(self.win.hwnd, WM_CLOSE, 0, 0); }
                    return Err(RESTARTING.into());
                }
                return Err("Для запуска Flowseal с WinDivert запустите PSVPN от имени администратора.".into());
            }
            Skip
        } else if self.zapret_allowed || self.win.confirm("Запустить Zapret для шлюза и его проверок без VPN?\n\nPSVPN при необходимости скачает Flowseal 2.0.0 с GitHub (1,8 МБ), проверит SHA-256 и запустит winws2 с драйвером WinDivert. Будут проверены PSN, Nintendo, Epic, Fortnite и YouTube. Внешний IP останется прежним.\n\nРазрешить до закрытия PSVPN?") {
            self.zapret_allowed = true;
            Flowseal
        } else if batch {
            Skip
        } else {
            return Err("Запуск Zapret отменён.".into());
        };
        Ok(gateway::ZapretOptions {
            permission,
            region: self.region,
            preferred: self.preferred_zapret(),
        })
    }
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
    pub(super) fn check_updates_manual(&mut self) {
        self.spawn(
            "Проверяем обновления на GitHub…",
            move |_, _| crate::updater::check_latest().map(Output::UpdateChecked),
        );
    }

    fn update_prompt_text(info: &crate::updater::UpdateInfo) -> String {
        let notes = if info.notes.is_empty() {
            String::new()
        } else {
            format!("\n\n{}", info.notes)
        };
        let size_note = if info.asset_size > 0 {
            format!(" ({:.1} МБ)", info.asset_size as f64 / (1024.0 * 1024.0))
        } else {
            String::new()
        };
        format!(
            "Доступна версия PSVPN {} (у вас {}).{notes}\n\nСкачать обновление с GitHub{size_note}, проверить SHA-256 и установить сейчас?\nPSVPN закроется и запустится снова.",
            info.version,
            crate::updater::CURRENT_VERSION
        )
    }

    fn apply_update_state(&mut self, found: Option<crate::updater::UpdateInfo>) {
        match found {
            Some(info) => {
                self.win
                    .set_title(&format!("PSVPN — доступно обновление {}", info.version));
                self.available_update = Some(info);
            }
            None => {
                self.win.set_title("PSVPN");
                self.available_update = None;
                self.update_notified = false;
            }
        }
    }

    fn maybe_notify_update(&mut self) {
        if self.update_notified
            || self.session.is_some()
            || self.task.is_some()
            || self.page != Page::Home
        {
            return;
        }
        if self.win.send(ADAPTER, CB_GETDROPPEDSTATE, 0, 0) != 0
            || self.win.send(MTU_MODE, CB_GETDROPPEDSTATE, 0, 0) != 0
        {
            return;
        }
        let Some(info) = self.available_update.clone() else {
            return;
        };
        self.update_notified = true;
        if self.win.confirm(&Self::update_prompt_text(&info)) {
            self.begin_update_download(info);
        }
    }

    fn begin_update_download(&mut self, info: crate::updater::UpdateInfo) {
        let html_url = info.html_url.clone();
        self.spawn(
            "Подготовка обновления…",
            move |stop, tx| {
                crate::updater::download_and_prepare(&info, stop, |done, total| {
                    let text = if total > 0 {
                        format!(
                            "Загружаем обновление: {:.1} / {:.1} МБ…",
                            done as f64 / (1024.0 * 1024.0),
                            total as f64 / (1024.0 * 1024.0)
                        )
                    } else {
                        format!(
                            "Загружаем обновление: {:.1} МБ…",
                            done as f64 / (1024.0 * 1024.0)
                        )
                    };
                    let _ = tx.send(Ok(Output::Note(text)));
                })
                .map(Output::UpdateReady)
                .map_err(|err| format!("{err}\n{html_url}"))
            },
        );
    }

    pub(super) fn start_update(&mut self) -> Result<(), String> {
        let Some(info) = self.available_update.clone() else {
            return Ok(());
        };
        self.update_notified = true;
        if !self.win.confirm(&Self::update_prompt_text(&info)) {
            return Ok(());
        }
        self.begin_update_download(info);
        Ok(())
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
                let (imported, report) = store::import_with_report(&source, client)?;
                if imported.nodes.is_empty() {
                    return Err("Нет подходящих серверов.".into());
                }
                Ok(Output::Imported(imported, alias, group, report))
            },
        );
        Ok(())
    }
    pub(super) fn refresh_all(&mut self) -> Result<(), String> {
        let jobs: Vec<_> = self
            .data
            .groups
            .iter()
            .enumerate()
            .filter_map(|(idx, g)| g.url.clone().map(|url| (idx, url, g.client)))
            .collect();
        if jobs.is_empty() {
            return Err("Нет подписок для обновления.".into());
        }
        let total = jobs.len();
        self.spawn("Обновляем подписки…", move |stop, tx| {
            let mut updated = Vec::new();
            let mut failed = 0usize;
            for (i, (idx, url, client)) in jobs.into_iter().enumerate() {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                match store::import(&url, client) {
                    Ok(group) if !group.nodes.is_empty() => updated.push((idx, group)),
                    _ => failed += 1,
                }
                let _ = tx.send(Ok(Output::Progress(i + 1, total)));
            }
            Ok(Output::RefreshedAll(updated, total, failed))
        });
        Ok(())
    }
    pub(super) fn compare(&mut self, single: bool) -> Result<(), String> {
        let rows = if single {
            vec![self.selected.ok_or("Выберите сервер.")?]
        } else {
            self.visible.clone()
        };
        let has_zapret = rows.iter().any(|r| r.node(&self.data).is_zapret());
        if rows.len() > 50 + usize::from(has_zapret) {
            return Err(
                "В списке подключений сузьте поиск до 50 серверов или выберите «Проверить один»."
                    .into(),
            );
        }
        let host = gateway::REGIONS
            .get(self.region)
            .ok_or("Выберите регион.")?
            .1;
        let options = self.zapret_options(has_zapret, rows.len() > 1)?;
        if has_zapret {
            self.zapret_note = None;
        }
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
                    let (score,note) = match gateway::ping(&node, ip, options, stop, |text| { let _ = tx.send(Ok(Output::Note(text))); }) {
                        Ok((s,note)) => {
                            any_ok = true;
                            (Some(s),note)
                        }
                        Err(e) => {
                            let note = node.is_zapret().then(|| if options.permission == gateway::ZapretPermission::Skip {
                                "Zapret пропущен. Выберите его и нажмите «Проверить один» для запуска с правами администратора.".into()
                            } else {safe_error(e.clone())});
                            if single {
                                single_err = Some(e);
                            }
                            (None,note)
                        }
                    };
                    if stop.load(Ordering::Acquire)
                        || tx
                            .send(Ok(Output::Measured(row, score, note, i + 1, total)))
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
    fn zapret_row(&self) -> Result<Row, String> {
        self.visible
            .iter()
            .copied()
            .find(|r| r.node(&self.data).is_zapret())
            .ok_or_else(|| "Откройте «Пинг Fortnite» без фильтра поиска.".into())
    }

    pub(super) fn tune_zapret(&mut self) -> Result<(), String> {
        self.zapret_row()?;
        let options = self.zapret_options(true, false)?;
        self.spawn(
            "Получаем адрес региона Epic…",
            move |stop, tx| {
                gateway::search_zapret(options, stop, |text| {
                    let _ = tx.send(Ok(Output::Note(text)));
                })
                .map(Output::Tuned)
            },
        );
        Ok(())
    }

    // Save the mode and selected connection together, only after confirmation.
    pub(super) fn apply_zapret(&mut self, tuning: gateway::ZapretTuning) -> Result<(), String> {
        let row = self.zapret_row()?;
        let mut next = self.data.clone();
        next.selected_link = Some(row.node(&next).link.clone());
        next.zapret = Some(tuning);
        if self.read_only {
            self.data = next;
        } else {
            self.commit(next)?;
        }
        self.session_preset = Some(tuning.current);
        self.zapret_note = None;
        self.results.remove(&row);
        Ok(())
    }

    fn show_zapret_choice(&mut self, tuning: gateway::ZapretTuning) {
        self.navigate(Page::Home);
        if self.driver && !self.lans.is_empty() {
            let duration = if self.read_only {
                " до закрытия PSVPN"
            } else {
                ""
            };
            self.hint(
                format!(
                    "Выбран Zapret{duration}: {}. Запустите шлюз и проверьте вход в матч.",
                    tuning.current.label()
                ),
                false,
            );
        }
    }

    pub(super) fn restore_zapret(&mut self) -> Result<(), String> {
        let Some(tuning) = self.data.zapret.and_then(|z| z.restore()) else {
            return Ok(());
        };
        if self.win.confirm(&format!(
            "Вернуть {} и выбрать Zapret для шлюза?",
            tuning.current.label()
        )) {
            self.apply_zapret(tuning)?;
            self.show_zapret_choice(tuning);
        }
        Ok(())
    }

    pub(super) fn retry_game(&mut self) -> Result<(), String> {
        let Some(current) = self.session.as_ref().and_then(Session::zapret_preset) else {
            return Ok(());
        };
        let next = current.alternate();
        let message = format!(
            "Fortnite не подключается к матчу? Перезапустить шлюз и сменить режим игрового UDP с «{}» на «{}»?\n\nСвязь консоли прервётся. После запуска повторите поиск матча. Режим сохранится до закрытия PSVPN.",
            current.game.name(), next.game.name()
        );
        if !self.win.confirm(&message) {
            return Ok(());
        }
        // Drop our filter before checking for an external instance on restart.
        let previous = self.session_preset;
        self.stop_gateway();
        self.session_preset = Some(next);
        if let Err(err) = self.start_gateway() {
            self.session_preset = previous;
            return Err(err);
        }
        self.zapret_note = None;
        self.results
            .retain(|row, _| !row.node(&self.data).is_zapret());
        self.win.set(CHOOSE, &self.home_choose_text());
        Ok(())
    }

    fn stop_gateway(&mut self) {
        self.session = None;
        self.status = "Шлюз выключен".into();
        self.rate = NO_RATE.into();
        self.win.set(RATE, NO_RATE);
        self.controls();
    }

    pub(super) fn toggle(&mut self) -> Result<(), String> {
        if self.session.is_some() {
            self.stop_gateway();
            self.hint(
                "Для игры без ПК верните на консоли прежние параметры IP, DNS и MTU.",
                false,
            );
            return Ok(());
        }
        self.start_gateway()
    }

    fn start_gateway(&mut self) -> Result<(), String> {
        let lan = self
            .lans
            .get(self.lan)
            .ok_or("Выберите сетевой адаптер.")?
            .clone();
        let node = active(&self.data)
            .ok_or("Добавьте подключение.")?
            .node(&self.data)
            .clone();
        let options = self.zapret_options(node.is_zapret(), false)?;
        if !self.read_only && self.data.adapter_id.as_ref() != Some(&lan.id) {
            self.commit(self.data.clone())?;
        }
        let mtu_override = self.data.mtu_override.or_else(|| {
            self.measured_pmtu
                .map(|p| gateway::recommended_mtu(p.min(lan.mtu), &node.protocol))
        });
        self.counts = ZERO.into();
        self.dns_counts = ZERO_DNS.into();
        self.rate = NO_RATE.into();
        self.win.set(COUNTS, ZERO);
        self.win.set(DNS_COUNTS, ZERO_DNS);
        self.win.set(RATE, NO_RATE);
        self.status = "Проверка подключения".into();
        self.spawn(
            "Проверяем адаптер и ответ DNS по UDP через выбранный сервер.",
            move |stop, tx| {
                gateway::start(&lan, &node, mtu_override, options, stop, |text| {
                    let _ = tx.send(Ok(Output::Note(text)));
                })
                .map(Output::Started)
            },
        );
        Ok(())
    }
    pub(super) fn driver_status(&mut self, code: i32) {
        self.driver = gateway::driver_installed();
        self.admin_required = self.driver && gateway::npcap_admin_only() && !gateway::is_elevated();
        self.measured_pmtu = None;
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
            Output::Probe(nat, path_mtu, note) => {
                let mtu_note = if let Some(pmtu) = path_mtu {
                    self.measured_pmtu = Some(pmtu);
                    let proto = self
                        .selected
                        .map(|r| r.node(&self.data).protocol.as_str())
                        .unwrap_or("SOCKS5");
                    let adapter_mtu = self.lans.get(self.lan).map(|a| a.mtu).unwrap_or(1500);
                    let best = gateway::recommended_mtu(pmtu.min(adapter_mtu), proto);
                    format!(" Канал: {pmtu} → реком. MTU {best}.")
                } else {
                    String::new()
                };
                self.hint(
                    format!(
                        "{}\r\n{}{mtu_note}",
                        note.as_deref().unwrap_or("Ответ DNS по UDP получен."),
                        nat.summary()
                    ),
                    nat == gateway::NatKind::Symmetric,
                );
            }
            Output::Started(session) => {
                if let Some(preset) = session.zapret_preset() {
                    self.session_preset = Some(preset);
                    self.win.set(CHOOSE, &self.home_choose_text());
                }
                self.session = Some(session);
                self.status = "Запуск шлюза".into();
                self.hint("Открываем адаптер…", false);
            }
            Output::Tuned(search) => {
                let tuning = search.tuning.with_history(self.data.zapret);
                let saved = self.data.zapret.map(|z| z.current);
                let recommendation = if saved == Some(tuning.current) {
                    "Устойчивого улучшения нет. Рекомендуем оставить текущий режим.".into()
                } else if let Some(old) = saved {
                    format!(
                        "Было: {}\nСтало: {}\nРекомендуем обновить настройки по результатам проверок.",
                        old.label(),
                        tuning.current.label()
                    )
                } else {
                    "Рекомендуем сохранить этот вариант по результатам проверок.".into()
                };
                let action = if self.read_only {
                    "Применить до закрытия PSVPN"
                } else {
                    "Сохранить настройки"
                };
                let region_name = gateway::REGIONS.get(tuning.region).map_or("—", |r| r.0);
                let prompt = format!("{region_name}\n{}\n\n{recommendation}\nВход и задержку в матче проверьте на консоли.\n\n{action} и выбрать Zapret для шлюза?", search.report);
                if self.win.confirm(&prompt) {
                    let row = self.zapret_row()?;
                    self.apply_zapret(tuning)?;
                    self.results.insert(row, Some(search.score));
                    self.zapret_note = Some(search.report);
                    self.show_zapret_choice(tuning);
                } else {
                    self.hint(
                        format!("{}\r\nНастройки не изменены.", search.report),
                        false,
                    );
                }
            }
            Output::Imported(group, alias, refresh, report) => {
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
                    let msg = if report.skipped == 0 {
                        format!("Загружено серверов: {count}.")
                    } else if let Some(err) = report.first_error {
                        format!(
                            "Загружено серверов: {count}. Пропущено: {}. Причина: {}",
                            report.skipped,
                            safe_error(err)
                        )
                    } else {
                        format!(
                            "Загружено серверов: {count}. Пропущено: {}.",
                            report.skipped
                        )
                    };
                    self.hint(msg, false);
                } else if self.driver && !self.lans.is_empty() && !self.read_only {
                    self.hint(
                        "Подключение добавлено. При запуске шлюз проверит UDP через выбранный сервер.",
                        false,
                    );
                }
            }
            Output::RefreshedAll(groups, total, failed) => {
                let ok_count = groups.len();
                if ok_count > 0 {
                    let mut next = self.data.clone();
                    for (idx, group) in groups {
                        if idx < next.groups.len() {
                            merge(&mut next, group, "", Some(idx));
                        }
                    }
                    self.commit(next)?;
                    self.results.clear();
                }
                self.selected = active(&self.data);
                self.navigate(Page::Library);
                self.hint(
                    if failed == 0 {
                        format!("Обновлено подписок: {ok_count} / {total}.")
                    } else {
                        format!("Обновлено подписок: {ok_count} / {total}. С ошибкой: {failed}.")
                    },
                    ok_count == 0,
                );
            }
            Output::Progress(..) | Output::Note(..) => unreachable!(),
            Output::Complete(single, problem) => {
                self.populate(if single { self.selected } else { None });
                if let Some(error) = problem {
                    self.hint(safe_error(error), true);
                } else if let Some(note) = self.zapret_note.clone().filter(|_| {
                    self.visible.iter().any(|r| {
                        r.node(&self.data).is_zapret() && (!single || Some(*r) == self.selected)
                    })
                }) {
                    if single {
                        self.hint(note, false);
                    } else {
                        self.hint(
                            format!("Замер завершён. Первыми показаны лучшие маршруты.\r\n{note}"),
                            false,
                        );
                    }
                } else {
                    self.hint(
                        "Замер завершён. Первыми показаны маршруты с меньшими потерями и задержкой.",
                        false,
                    );
                }
            }
            Output::Measured(..) => unreachable!(),
            Output::UpdateChecked(found) => {
                if let Some(info) = found {
                    let version = info.version.clone();
                    self.apply_update_state(Some(info));
                    self.update_notified = true;
                    self.hint(format!("Доступна новая версия PSVPN {version}."), false);
                    self.controls();
                    if self.page == Page::Home {
                        self.render(false);
                    }
                } else {
                    self.apply_update_state(None);
                    self.hint(
                        format!(
                            "Установлена последняя версия (v{}).",
                            crate::updater::CURRENT_VERSION
                        ),
                        false,
                    );
                    self.controls();
                }
            }
            Output::UpdateReady(prepared) => {
                crate::updater::schedule_launch(prepared);
                unsafe {
                    PostMessageW(self.win.hwnd, WM_CLOSE, 0, 0);
                }
            }
        }
        Ok(())
    }
    pub(super) fn tick(&mut self) {
        if let Some(rx) = &self.update_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.update_rx = None;
                    if let Ok(Some(info)) = result {
                        let version = info.version.clone();
                        self.apply_update_state(Some(info));
                        if self.session.is_none() && self.task.is_none() {
                            if self.page == Page::Home
                                && self.win.send(ADAPTER, CB_GETDROPPEDSTATE, 0, 0) == 0
                                && self.win.send(MTU_MODE, CB_GETDROPPEDSTATE, 0, 0) == 0
                            {
                                self.render(false);
                            } else if self.page == Page::Guide {
                                self.hint(format!("Доступно обновление PSVPN {version}."), false);
                                self.controls();
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.update_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        self.maybe_notify_update();
        while let Some(task) = &self.task {
            let result = match task.rx.try_recv() {
                Ok(value) => value,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(_) => Err("Не удалось завершить операцию. Повторите попытку.".into()),
            };
            let cancelled = task.stop.load(Ordering::Acquire);
            if let Ok(Output::Note(text)) = result {
                if !cancelled {
                    self.hint(text, false);
                }
                continue;
            }
            if let Ok(Output::Measured(row, score, note, done, total)) = result {
                if row.node(&self.data).is_zapret() {
                    self.zapret_note = note;
                }
                self.results.insert(row, score);
                self.populate(self.selected);
                if !cancelled {
                    self.hint(format!("Проверено серверов: {done} / {total}"), false);
                }
                continue;
            }
            if let Ok(Output::Progress(done, total)) = result {
                self.hint(format!("Обновлено подписок: {done} / {total}"), false);
                continue;
            }
            self.task = None;
            if self.page == Page::Home {
                self.status = "Шлюз выключен".into();
            }
            if cancelled {
                self.hint("Операция отменена.", false);
            } else if let Err(error) = self.finish(result) {
                if let Some((msg, url)) = error.split_once("\nhttps://github.com/") {
                    let full_url = format!("https://github.com/{url}");
                    self.hint(safe_error(msg.to_owned()), true);
                    if self
                        .win
                        .confirm(&format!("{msg}\n\nОткрыть страницу релизов на GitHub?"))
                    {
                        crate::updater::open_releases_page(&full_url);
                    }
                } else {
                    self.hint(safe_error(error), true);
                }
            }
            self.controls();
        }
        if let Some(session) = &mut self.session {
            match session.poll() {
                Ok(s) => {
                    self.status = if s.status == "Консоль обнаружена"
                        && s.replies > 0
                        && s.sent == 0
                        && s.received == 0
                    {
                        "Есть ответы DNS".into()
                    } else {
                        s.status
                    };
                    self.counts = format!("UDP  ↑ {}  ↓ {}", s.sent, s.received);
                    self.dns_counts = format!("DNS  {} / {}", s.replies, s.queries);
                    self.rate = format!(
                        "↑ {}  ↓ {}  ·  UDP {}/{} п/с",
                        gateway::format_rate(s.tx_bps),
                        gateway::format_rate(s.rx_bps),
                        s.tx_pps,
                        s.rx_pps,
                    );
                    self.win.set(COUNTS, &self.counts);
                    self.win.set(DNS_COUNTS, &self.dns_counts);
                    self.win.set(RATE, &self.rate);
                    self.win.status(&self.status);
                    let hint = if let Some(summary) = session.summary() {
                        summary
                    } else if self.status == "Есть обмен UDP в обе стороны" {
                        "Оставьте компьютер включённым во время игры.".into()
                    } else if self.status == "Есть ответы DNS" {
                        "Игровых пакетов UDP пока нет. Войдите в матч на консоли.".into()
                    } else if self.status == "Консоль отправляет UDP" {
                        "Пакеты уходят. Если ответов нет, проверьте поддержку UDP на сервере."
                            .into()
                    } else {
                        "Проверьте IP и DNS на консоли. Запустите тест соединения или войдите в матч.".into()
                    };
                    if self.message != hint {
                        self.hint(hint, false);
                    }
                }
                Err(error) => {
                    self.session = None;
                    self.status = "Шлюз остановлен".into();
                    self.rate = NO_RATE.into();
                    if self.page != Page::Home {
                        self.navigate(Page::Home);
                        self.status = "Шлюз остановлен".into();
                    }
                    self.win.set(RATE, NO_RATE);
                    self.hint(error, true);
                    self.controls();
                }
            }
        }
    }
}
