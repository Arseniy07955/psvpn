//! Import endpoints only. Rebuild each outbound from a validated link, including on reload.
use serde_json::{json, Value};
use std::collections::HashSet;

mod document;
mod import;
mod link;
mod outbound;
#[cfg(test)]
mod tests;

const MAX_LIST: usize = 2 * 1024 * 1024;
const MAX_LINK: usize = 8192;
const MAX_NODES: usize = 1000;
const MAX_ATTEMPTS: usize = 10_000;
const BAD_LIST: &str = "Нет подходящих серверов. Нужны VLESS, Hysteria 2 или SOCKS5 в виде ссылок, списка Base64 или JSON.";

// `link` contains credentials. Do not derive Debug or serialize the profile for display.
#[derive(Clone)]
pub struct Profile {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub link: String,
    pub port: u16,
}

// A runtime-only choice, deliberately outside the import/link grammar. A
// subscription cannot select a direct connection or start a packet filter.
impl Profile {
    pub fn zapret() -> Self {
        Self {
            name: "Zapret · Авто".into(),
            protocol: "Zapret".into(),
            host: String::new(),
            link: "builtin:zapret".into(),
            port: 0,
        }
    }

    pub fn is_zapret(&self) -> bool {
        self.link == "builtin:zapret" && self.protocol == "Zapret"
    }
}

pub fn parse(link: &str) -> Result<Profile, String> {
    link::read(link).map(|(node, _)| node)
}

pub fn xray_config(profile: &Profile, listen_port: u16) -> Result<String, String> {
    if listen_port == 0 {
        return Err("Неверный локальный порт SOCKS5.".into());
    }
    let (node, outbound) = link::read(&profile.link)?;
    if node.protocol != profile.protocol || node.host != profile.host || node.port != profile.port {
        return Err("Данные профиля не совпадают со ссылкой. Добавьте сервер заново.".into());
    }
    Ok(json!({
        "log": {"loglevel":"none", "access":"none", "error":"none"},
        "inbounds": [{"listen":"127.0.0.1", "port":listen_port, "protocol":"socks",
            "settings":{"auth":"noauth", "udp":true, "ip":"127.0.0.1"}}],
        "outbounds": [outbound]
    })
    .to_string())
}

fn clean(s: &str) -> &str {
    s.trim().trim_start_matches('\u{feff}').trim_start()
}

fn looks_like_json(s: &str) -> bool {
    // A bare IPv6 SOCKS address also starts with '['.
    s.starts_with('{')
        || s.strip_prefix('[')
            .is_some_and(|rest| rest.trim_start().starts_with(['{', '[', '"', ']']))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub skipped: usize,
    pub first_error: Option<String>,
}

#[cfg(test)]
pub fn parse_list(text: &str) -> Result<(Vec<Profile>, bool), String> {
    parse_list_with_report(text).map(|(nodes, json, _)| (nodes, json))
}

pub fn parse_list_with_report(text: &str) -> Result<(Vec<Profile>, bool, ImportReport), String> {
    if text.len() > MAX_LIST {
        return Err("Слишком большой список. Импортируйте подписку частями до 2 МБ.".into());
    }
    let mut text = clean(text);
    let decoded;
    if !looks_like_json(text) && !text.contains(':') {
        decoded = link::base64(text, BAD_LIST)?;
        text = clean(&decoded);
    }
    if looks_like_json(text) {
        return import::parse_with_report(text).map(|(nodes, report)| (nodes, true, report));
    }
    if text.contains(['<', '\0']) {
        return Err("Вместо списка серверов получена страница или двоичный файл. Проверьте ссылку на подписку.".into());
    }
    let mut list = List::default();
    for line in text.split(['\r', '\n']).map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let result = list.add(line);
        if line.contains(':') {
            list.record(result);
        }
        if list.attempts > MAX_ATTEMPTS {
            return Err("Слишком много строк в подписке. Импортируйте список частями.".into());
        }
        if list.nodes.len() > MAX_NODES {
            return Err(
                "В одной подписке допускается до 1000 серверов. Импортируйте список частями."
                    .into(),
            );
        }
    }
    list.finish_with_report(BAD_LIST)
        .map(|(nodes, report)| (nodes, false, report))
}

#[derive(Default)]
struct List {
    nodes: Vec<Profile>,
    seen: HashSet<Value>,
    attempts: usize,
    skipped: usize,
    first_error: Option<String>,
}

impl List {
    fn over_limit(&self) -> bool {
        self.attempts > MAX_ATTEMPTS || self.nodes.len() > MAX_NODES
    }

    fn add(&mut self, link: &str) -> Result<(), String> {
        self.attempts += 1;
        if !self.over_limit() {
            let (node, outbound) = link::read(link)?;
            // Effective connections include credentials and defaults, but not display names.
            if self.seen.insert(outbound) {
                self.nodes.push(node);
            }
        }
        Ok(())
    }

    fn record(&mut self, result: Result<(), String>) {
        if let Err(err) = result {
            self.skipped += 1;
            if self.first_error.is_none() {
                self.first_error = Some(err);
            }
        }
    }

    fn finish_with_report(self, fallback: &str) -> Result<(Vec<Profile>, ImportReport), String> {
        if self.nodes.is_empty() {
            Err(self.first_error.unwrap_or_else(|| fallback.into()))
        } else {
            Ok((
                self.nodes,
                ImportReport {
                    skipped: self.skipped,
                    first_error: self.first_error,
                },
            ))
        }
    }
}
