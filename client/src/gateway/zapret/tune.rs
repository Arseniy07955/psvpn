//! Explicit Fortnite tuning, separate from the quick connectivity test on start.
//! TLS strategies share the same game UDP rules. Evaluate service access first,
//! then compare just the two distinct UDP paths using the same Epic IPv4.
use super::{
    check_cancel, epic, is_elevated, launch, order, probes, reserve_ports, system_zapret,
    verify_trial, Bridge, Bundle, Checks, GameMode, Options, Permission, Strategy, STRATEGIES,
};
use crate::gateway::relay;
use epic::Score;
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preset {
    pub(super) strategy: Strategy,
    pub game: GameMode,
}

impl Preset {
    pub fn label(self) -> String {
        format!("{} · UDP {}", self.strategy.name(), self.game.name())
    }

    pub fn alternate(self) -> Self {
        Self {
            game: self.game.next(),
            ..self
        }
    }
}

// Only explicit choices are persisted. Never save probe addresses or grants
// to run Flowseal. Keep one previous choice for an immediate rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tuning {
    pub current: Preset,
    pub previous: Option<Preset>,
    pub region: usize,
}

impl Tuning {
    pub fn with_history(mut self, saved: Option<Self>) -> Self {
        if let Some(last) = saved {
            // A temporary #5 retry can differ from the last saved mode.
            // Repeated searches must not overwrite the only way back.
            if self.previous.is_none() {
                self.previous = if last.current == self.current {
                    last.previous
                } else {
                    Some(last.current)
                };
            }
        }
        self
    }

    pub fn restore(self) -> Option<Self> {
        Some(Self {
            current: self.previous?,
            previous: None,
            region: self.region,
        })
    }
}

pub struct Search {
    pub tuning: Tuning,
    pub score: Score,
    pub report: String,
}

pub(super) fn best_tls(
    start: Strategy,
    mut probe: impl FnMut(Strategy) -> Result<Checks, String>,
) -> Result<(Strategy, Checks), String> {
    let mut best: Option<(Strategy, Checks)> = None;
    let mut baseline = Checks::default();
    for strategy in order(Some(start)) {
        let checks = probe(strategy)?;
        if strategy == start {
            baseline = checks;
        }
        if checks.supports_fortnite()
            && checks.preserves_consoles(baseline)
            && best.is_none_or(|(_, prior)| checks.rank() > prior.rank())
        {
            best = Some((strategy, checks));
        }
    }
    best.ok_or_else(|| {
        "Zapret: не удалось подтвердить доступ к Epic и сервисам консоли. Настройки не изменены."
            .into()
    })
}

struct Trial {
    mode: GameMode,
    scores: [Option<Score>; 2],
    relay_failure: Option<String>,
}

impl Trial {
    // One fast burst must not hide a bad second round.
    fn worst(&self) -> Option<&Score> {
        let [Some(a), Some(b)] = &self.scores else {
            return None;
        };
        (a.reliable() && b.reliable()).then(|| a.max(b))
    }

    fn consistently_better_than(&self, current: &Self) -> bool {
        self.scores.iter().zip(&current.scores).all(
            |(new, old)| matches!((new, old), (Some(next), Some(prior)) if next.improves(prior)),
        )
    }

    fn line(&self) -> String {
        if let Some(failure) = &self.relay_failure {
            return failure.clone();
        }
        let medians = self.scores.each_ref().map(|s| {
            s.as_ref()
                .map_or_else(|| "—".into(), |v| v.median.to_string())
        });
        let detail = match self.worst() {
            Some(s) => format!("пик {}, колеб. {} мс, потери {}%", s.peak, s.jitter, s.loss),
            None => match &self.scores {
                [None, None] => "нет ответа".into(),
                [Some(a), Some(b)] => {
                    let loss = a.loss.max(b.loss);
                    format!("нестабильно (потери {loss}%)")
                }
                [Some(s), None] | [None, Some(s)] => {
                    if s.reliable() {
                        "только 1 из 2 серий".into()
                    } else {
                        format!("1 серия, потери {}%", s.loss)
                    }
                }
            },
        };
        format!(
            "{}: {} мс · {detail}",
            self.mode.name(),
            medians.join(" / ")
        )
    }
}

fn compare(
    start: GameMode,
    mut measure: impl FnMut(GameMode, usize) -> relay::ProbeResult<Option<Score>>,
) -> Result<[Trial; 2], String> {
    let mut trials = [start, start.next()].map(|mode| Trial {
        mode,
        scores: [None, None],
        relay_failure: None,
    });
    // Reverse the order in round two to reduce the effect of time drift.
    for (round, order) in [[0, 1], [1, 0]].into_iter().enumerate() {
        for (position, index) in order.into_iter().enumerate() {
            let trial = &mut trials[index];
            let series = round * 2 + position + 1;
            match measure(trial.mode, series) {
                Ok(score) => trial.scores[round] = score,
                Err(error) => {
                    let lost = error.association_lost();
                    let reason = format!(
                        "Пинг Epic {series}/4 · UDP {}: {}",
                        trial.mode.name(),
                        String::from(error)
                    );
                    // A reset after a retry invalidates this mode. Only the
                    // other mode with two complete rounds can still qualify.
                    if !lost {
                        return Err(reason);
                    }
                    trial.relay_failure.get_or_insert(reason);
                }
            }
        }
    }
    Ok(trials)
}

fn recommend([current, other]: &[Trial; 2]) -> Result<(GameMode, Score), String> {
    match (current.worst(), other.worst()) {
        (Some(a), Some(b)) if b.improves(a) && other.consistently_better_than(current) => {
            Ok((other.mode, b.clone()))
        }
        (Some(a), _) => Ok((current.mode, a.clone())),
        (None, Some(b)) => Ok((other.mode, b.clone())),
        _ => Err(current.relay_failure.as_ref().or(other.relay_failure.as_ref())
            .map(|cause|format!("{cause} Подбор не завершён. Настройки не изменены."))
            .unwrap_or_else(|| "Оба режима Zapret нестабильны или нет ответа Epic. Попробуйте другой регион. Настройки не изменены.".into())),
    }
}

pub fn search(
    options: Options,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<Search, String> {
    check_cancel(cancel)?;
    if options.permission != Permission::Flowseal || system_zapret()? {
        return Err("Подбор доступен только для встроенного Zapret. Для системного используйте «Проверить один».".into());
    }
    if !is_elevated() {
        return Err("Для подбора Zapret запустите PSVPN от администратора.".into());
    }
    let host = epic::REGIONS
        .get(options.region)
        .ok_or("Выберите регион Epic.")?
        .1;
    let target = epic::resolve(host)?;
    let hosts = probes::resolve_hosts(cancel)?;
    let start = options.baseline();
    super::bundle::check_bfe_running()?;
    super::bundle::cleanup_psvpn_windivert(None);
    let bundle = Bundle::load(cancel, &progress)?;
    let ports = reserve_ports()?;
    let mut step = 0;
    let mut prior_tls: Option<String> = None;
    let (strategy, services) = best_tls(start.strategy, |strategy| {
        step += 1;
        let note = match &prior_tls {
            Some(prev) => format!(" ({prev})"),
            None => String::new(),
        };
        progress(format!(
            "Сервисы {step}/{} · {}. Проверяем Epic, PSN, Nintendo и YouTube…{note}",
            STRATEGIES.len(),
            strategy.name()
        ));
        let mut child = launch(&bundle, strategy, start.game, &ports, cancel)?;
        let bridge = Bridge::start(ports.clone())?;
        let checks = probes::run_resolved(bridge.port, &hosts, None, cancel)?;
        verify_trial(&mut child, cancel)?;
        prior_tls = Some(format!(
            "ранее {}: {}",
            strategy.name(),
            checks.short_status(false)
        ));
        Ok(checks)
    })?;
    let mut prior_series: Option<String> = None;
    let trials = compare(start.game, |game, series| {
        let note = match &prior_series {
            Some(prev) => format!(" ({prev})"),
            None => String::new(),
        };
        progress(format!(
            "Пинг Epic {series}/4 · {} · UDP {}. По 7 запросов в серии…{note}",
            strategy.name(),
            game.name()
        ));
        let mut child = launch(&bundle, strategy, game, &ports, cancel)?;
        let bridge = Bridge::start(ports.clone())?;
        let score = epic::try_ping(bridge.port, target, cancel);
        verify_trial(&mut child, cancel)?;
        bridge.check()?;
        prior_series = Some(match &score {
            Ok(Some(s)) => format!("серия {series}: {} мс, {}%", s.median, s.loss),
            Ok(None) => format!("серия {series}: нет ответа"),
            Err(_) => format!("серия {series}: сбой"),
        });
        score
    })?;
    let (game, score) = recommend(&trials)?;
    let current = Preset { strategy, game };
    progress(format!("Подтверждаем результат: {}…", current.label()));
    let mut child = launch(&bundle, strategy, game, &ports, cancel)?;
    let bridge = Bridge::start(ports.clone())?;
    relay::check_dns(bridge.port, cancel)
        .map_err(|e| format!("Подтверждение · {} · DNS: {e}", current.label()))?;
    let checks = probes::run_resolved(bridge.port, &hosts, Some(target), cancel)
        .map_err(|e| format!("Подтверждение · {} · Epic: {e}", current.label()))?;
    verify_trial(&mut child, cancel)?;
    if !checks.supports_fortnite() || !checks.preserves_consoles(services) || !checks.udp {
        return Err(format!(
            "Повторная проверка Zapret не прошла ({}). Прежние настройки сохранены.",
            checks.short_status(true)
        ));
    }
    let report = format!(
        "{}\r\n{}\r\n{}",
        checks.summary(&current.label()),
        trials[0].line(),
        trials[1].line()
    );
    Ok(Search {
        tuning: Tuning {
            current,
            previous: (current != start).then_some(start),
            region: options.region,
        },
        score,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use GameMode::{Light, Standard};

    fn stable(ms: f64) -> Score {
        epic::score(&[Some(ms); 7]).unwrap()
    }

    #[test]
    fn two_filtered_modes_are_interleaved_and_compared_twice() {
        let mut seen = vec![];
        let trials = compare(Standard, |mode, _| {
            seen.push(mode);
            Ok(Some(stable(if mode == Light { 32. } else { 48. })))
        })
        .unwrap();
        assert_eq!(seen, [Standard, Light, Light, Standard]);
        assert_eq!(recommend(&trials).unwrap().0, Light);
        assert!(trials[0].line().contains("48 / 48"));
        let mut attempts = 0;
        assert!(compare(Light, |_, _| {
            attempts += 1;
            Err(String::from("cancel").into())
        })
        .is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn preserve_current_on_noise_loss_disagreement_or_missing_repeat() {
        for other in [
            [Some(stable(39.)), Some(stable(38.))],
            [Some(stable(20.)), Some(stable(55.))],
            [Some(stable(20.)), None],
            [
                Some(stable(20.)),
                Some(epic::score(&[Some(10.), Some(15.), None]).unwrap()),
            ],
        ] {
            let trials = [
                Trial {
                    mode: Light,
                    scores: [Some(stable(40.)), Some(stable(50.))],
                    relay_failure: None,
                },
                Trial {
                    mode: Standard,
                    scores: other,
                    relay_failure: None,
                },
            ];
            assert_eq!(recommend(&trials).unwrap().0, Light);
        }
        assert!(recommend(&compare(Standard, |_, _| Ok(None)).unwrap()).is_err());
    }

    #[test]
    fn prefer_repeated_gain_or_the_only_reliable_option() {
        let mut trials = [
            Trial {
                mode: Standard,
                scores: [Some(stable(40.)), Some(stable(50.))],
                relay_failure: None,
            },
            Trial {
                mode: Light,
                scores: [Some(stable(20.)), Some(stable(45.))],
                relay_failure: None,
            },
        ];
        assert_eq!(recommend(&trials).unwrap(), (Light, stable(45.)));
        trials[0].scores = [None, Some(stable(12.))];
        assert_eq!(recommend(&trials).unwrap().0, Light);
        let lossy = epic::score(&[
            Some(15.),
            Some(15.),
            Some(15.),
            Some(15.),
            Some(15.),
            Some(15.),
            None,
        ])
        .unwrap();
        trials[0].scores = [Some(stable(40.)), Some(stable(40.))];
        trials[1].scores = [Some(lossy.clone()), Some(lossy)];
        assert_eq!(recommend(&trials).unwrap().0, Standard);
    }

    #[test]
    fn repeated_resets_disqualify_only_the_failed_mode() {
        let failure = |code| {
            relay::ProbeError::Socket("сбой приёма", std::io::Error::from_raw_os_error(code))
        };
        let trials = compare(Standard, |_, series| match series {
            2 => Err(failure(10054)),
            3 => Ok(Some(stable(5.))),
            _ => Ok(Some(stable(50.))),
        })
        .unwrap();
        assert_eq!(recommend(&trials).unwrap().0, Standard);
        assert!(trials[1].line().contains("2/4 · UDP щадящий"));
        assert!(trials[1].line().contains("10054"));
        let failed = compare(Light, |_, _| Err(failure(10052))).unwrap();
        let message = recommend(&failed).unwrap_err();
        assert!(message.contains("1/4") && message.contains("10052"));
        let mut attempts = 0;
        assert!(compare(Standard, |_, _| {
            attempts += 1;
            Err(failure(10013))
        })
        .is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn tuning_remembers_the_previous_preset_across_rechecks() {
        let initial = Preset {
            strategy: Strategy::Alt2,
            game: Standard,
        };
        let before = Tuning {
            current: initial,
            previous: None,
            region: 0,
        };
        let new = Tuning {
            current: initial.alternate(),
            ..before
        };
        let selected = new.with_history(Some(before));
        assert_eq!(new.with_history(Some(selected)), selected);
        assert_eq!(selected.restore(), Some(before));
        assert_eq!(before.restore(), None);
        let options = Options {
            permission: Permission::Flowseal,
            region: 0,
            preferred: Some(selected.current),
        };
        assert_eq!(options.baseline(), selected.current);
    }

    #[test]
    fn trial_line_explains_why_a_mode_was_not_stable() {
        let lossy = epic::score(&[Some(20.), Some(20.), None, None]).unwrap();
        let ok = stable(40.);
        let cases = [
            ([None, None], "нет ответа"),
            ([Some(ok.clone()), None], "только 1 из 2 серий"),
            ([Some(lossy.clone()), None], "1 серия, потери 50%"),
            ([Some(ok), Some(lossy)], "нестабильно (потери 50%)"),
        ];
        for (scores, expected) in cases {
            let trial = Trial {
                mode: Standard,
                scores,
                relay_failure: None,
            };
            assert!(trial.line().contains(expected), "{}", trial.line());
        }
    }

    #[test]
    fn external_and_cancelled_search_do_not_start_probes() {
        for (permission, stopped) in [
            (Permission::ExternalOnly, false),
            (Permission::Skip, false),
            (Permission::Flowseal, true),
        ] {
            let options = Options {
                permission,
                region: 0,
                preferred: None,
            };
            assert!(search(options, &AtomicBool::new(stopped), |_| panic!()).is_err());
        }
    }
}
