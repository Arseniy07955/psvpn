//! Convert the supported subset of Xray and sing-box to links. Imported objects
//! never become part of the runtime configuration.
use super::{document, outbound, List, Profile, MAX_LINK};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{Map, Value};
use std::sync::LazyLock;

#[path = "transport.rs"]
mod transport;

const FIELDS: &str =
    "Проверьте поля сервера в JSON: адрес, порт, учётные данные и параметры транспорта.";
const UNSUPPORTED: &str = "В JSON есть неподдерживаемые настройки сервера. Нужен отдельный сервер без цепочек прокси, файлов и дополнительных заголовков.";
const NO_NODES: &str = "В JSON нет подходящих серверов. Нужны исходящие подключения VLESS, Hysteria 2 или SOCKS5 в формате Xray или sing-box.";
const TOO_MANY: &str =
    "Слишком много записей в JSON. Импортируйте список частями до 1000 серверов.";

type Result<T> = std::result::Result<T, String>;
type Object = Map<String, Value>;
static EMPTY: LazyLock<Object> = LazyLock::new(Object::new);

#[derive(Clone, Copy)]
struct Obj<'a>(&'a Object);

fn text_value(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| s.encode_utf16().count() <= MAX_LINK)
        .ok_or_else(|| FIELDS.into())
}

fn unsupported(section: &str, key: &str) -> String {
    let valid_key = !key.is_empty()
        && key.len() <= 32
        && key.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
    if valid_key {
        format!("В JSON есть неподдерживаемые настройки сервера ({section}.{key}). Нужен отдельный сервер без цепочек прокси, файлов и дополнительных заголовков.")
    } else {
        UNSUPPORTED.into()
    }
}

impl<'a> Obj<'a> {
    fn new(v: &'a Value) -> Result<Self> {
        v.as_object().map(Self).ok_or_else(|| FIELDS.into())
    }

    fn only_in(self, section: &str, keys: &[&str]) -> Result<()> {
        if let Some(bad) = self.0.keys().find(|k| !keys.contains(&k.as_str())) {
            return Err(unsupported(section, bad));
        }
        Ok(())
    }

    fn only(self, keys: &[&str]) -> Result<()> {
        self.only_in("json", keys)
    }

    fn child(self, key: &str) -> Result<Self> {
        match self.0.get(key) {
            Some(value) => Self::new(value),
            None => Ok(Self(&EMPTY)),
        }
    }

    fn items(self, key: &str) -> Result<&'a [Value]> {
        self.0
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| FIELDS.into())
    }

    fn defaulted(self, key: &str, default: &'a str) -> Result<&'a str> {
        self.0.get(key).map_or(Ok(default), text_value)
    }

    fn text(self, key: &str) -> Result<&'a str> {
        self.defaulted(key, "")
    }

    fn single(self, key: &str) -> Result<&'a str> {
        if let Some(Value::Array(items)) = self.0.get(key) {
            if let [value] = items.as_slice() {
                return text_value(value);
            }
            return Err(FIELDS.into());
        }
        self.text(key)
    }

    fn enabled(self, key: &str) -> Result<bool> {
        match self.0.get(key) {
            None => Ok(false),
            Some(Value::Bool(v)) => Ok(*v),
            _ => Err(FIELDS.into()),
        }
    }

    fn number(self, key: &str, default: i32) -> Result<i32> {
        match self.0.get(key) {
            None => Ok(default),
            Some(Value::String(s)) if s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse().map_err(|_| FIELDS.into())
            }
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| FIELDS.into()),
        }
    }

    fn label(self, parent: &'a str) -> &'a str {
        for key in ["remarks", "tag"] {
            if key == "tag" && !parent.is_empty() {
                return parent;
            }
            if let Some(Value::String(name)) = self.0.get(key) {
                if name.encode_utf16().count() <= 96
                    && !name.trim().is_empty()
                    && !name.contains(char::is_control)
                {
                    return name.trim();
                }
            }
        }
        ""
    }

    fn endpoint(self, sing: bool) -> Result<String> {
        let host = self.text(if sing { "server" } else { "address" })?;
        let port = self.number(if sing { "server_port" } else { "port" }, 0)?;
        if !(1..=65535).contains(&port)
            || host.is_empty()
            || host.encode_utf16().count() > 253
            || host.contains(['@', '/', '\\', '?', '#', '%'])
        {
            return Err(FIELDS.into());
        }
        if host.contains(':') && !host.starts_with('[') {
            Ok(format!("[{host}]:{port}"))
        } else {
            Ok(format!("{host}:{port}"))
        }
    }
}

fn escape(s: &str) -> String {
    const URI: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(s, URI).to_string()
}

fn param(key: &str, value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        format!("&{key}={}", escape(value))
    }
}

fn alias<'a>(a: &'a str, b: &'a str) -> Result<&'a str> {
    if a.is_empty() {
        Ok(b)
    } else if b.is_empty() || a == b {
        Ok(a)
    } else {
        Err(FIELDS.into())
    }
}

fn socks(user: Obj, endpoint: &str, sing: bool) -> Result<String> {
    if user.number("version", 5)? != 5 {
        return Err("Для SOCKS поддерживается только версия 5.".into());
    }
    let login = user.text(if sing { "username" } else { "user" })?;
    let password = user.text(if sing { "password" } else { "pass" })?;
    if login.is_empty() && password.is_empty() {
        return Ok(format!("socks5://{endpoint}"));
    }
    Ok(format!(
        "socks5://{}:{}@{endpoint}",
        escape(login),
        escape(password)
    ))
}

fn vless(user: Obj, endpoint: &str, query: &str, sing: bool) -> Result<String> {
    let id = escape(user.text(if sing { "uuid" } else { "id" })?);
    Ok(format!("vless://{id}@{endpoint}{query}")
        + &param("encryption", user.text("encryption")?)
        + &param("flow", user.text("flow")?))
}

fn sing(obj: Obj) -> Result<Option<String>> {
    let kind = obj.text("type")?.to_ascii_lowercase();
    if obj.child("multiplex")?.enabled("enabled")? {
        return Err(UNSUPPORTED.into());
    }
    let link = match kind.as_str() {
        "vless" => {
            obj.only(&[
                "type",
                "tag",
                "remarks",
                "server",
                "server_port",
                "uuid",
                "flow",
                "tls",
                "transport",
                "packet_encoding",
                "multiplex",
            ])?;
            if !matches!(obj.text("packet_encoding")?, "" | "xudp") {
                return Err(UNSUPPORTED.into());
            }
            let query = transport::sing_security(obj, false)?
                + &transport::query(obj.child("transport")?, true)?;
            vless(obj, &obj.endpoint(true)?, &query, true)?
        }
        "hysteria2" | "hy2" => {
            obj.only(&[
                "type",
                "tag",
                "remarks",
                "server",
                "server_port",
                "password",
                "tls",
                "obfs",
                "up_mbps",
                "down_mbps",
                "bbr_profile",
                "quic_idle_timeout",
                "quic_keep_alive_period",
            ])?;
            transport::sing_hysteria(obj)?
        }
        "socks" | "socks5" => {
            obj.only(&[
                "type",
                "tag",
                "remarks",
                "server",
                "server_port",
                "username",
                "password",
                "version",
            ])?;
            socks(obj, &obj.endpoint(true)?, true)?
        }
        _ => return Ok(None),
    };
    Ok(Some(link))
}

fn user_link(user: Obj, endpoint: &str, query: Option<&str>, legacy: bool) -> Result<String> {
    if legacy && (user.0.contains_key("address") || user.0.contains_key("port")) {
        return Err(FIELDS.into());
    }
    if let Some(query) = query {
        user.only(&[
            "address",
            "port",
            "id",
            "encryption",
            "flow",
            "email",
            "level",
            "security",
            "alterId",
        ])?;
        if user.defaulted("security", "auto")? != "auto" || user.number("alterId", 0)? != 0 {
            return Err(UNSUPPORTED.into());
        }
        vless(user, endpoint, query, false)
    } else {
        user.only(&[
            "address", "port", "version", "user", "pass", "email", "level",
        ])?;
        if legacy && user.text("user")?.is_empty() {
            return Err(FIELDS.into());
        }
        socks(user, endpoint, false)
    }
}

impl List {
    fn labeled(&mut self, mut link: String, name: &str) -> Result<()> {
        if !name.is_empty() {
            link.push('#');
            link.push_str(&escape(name));
        }
        self.add(&link)
    }

    fn users(&mut self, server: Obj, query: Option<&str>, name: &str) -> Result<()> {
        let endpoint = server.endpoint(false)?;
        if !server.0.contains_key("users") {
            return self.labeled(user_link(server, &endpoint, query, false)?, name);
        }
        server.only(&["address", "port", "users"])?;
        let users = server.items("users")?;
        if query.is_none() && users.is_empty() {
            return self.labeled(socks(Obj(&EMPTY), &endpoint, false)?, name);
        }
        for user in users {
            if self.over_limit() {
                break;
            }
            let result = Obj::new(user)
                .and_then(|u| user_link(u, &endpoint, query, true))
                .and_then(|link| self.labeled(link, name));
            self.record(result);
        }
        Ok(())
    }

    fn outbound(&mut self, obj: Obj, parent: &str) -> Result<()> {
        let name = obj.label(parent);
        if !obj.0.contains_key("protocol") {
            if let Some(link) = sing(obj)? {
                self.labeled(link, name)?;
            }
            return Ok(());
        }
        let protocol = obj.text("protocol")?.to_ascii_lowercase();
        let vless = protocol == "vless";
        let socks = matches!(protocol.as_str(), "socks" | "socks5");
        if !vless && !socks && !matches!(protocol.as_str(), "hy2" | "hysteria" | "hysteria2") {
            return Ok(());
        }
        obj.only_in(
            "outbound",
            &[
                "protocol",
                "settings",
                "streamSettings",
                "tag",
                "remarks",
                "mux",
                "sendThrough",
                "targetStrategy",
            ],
        )?;
        if !obj.text("sendThrough")?.is_empty() {
            return Err(unsupported("outbound", "sendThrough"));
        }
        if obj.child("mux")?.enabled("enabled")? {
            return Err(unsupported("outbound", "mux"));
        }
        let settings = obj.child("settings")?;
        let stream = obj.child("streamSettings")?;
        let query = if vless {
            let query =
                transport::xray_security(stream, false)? + &transport::query(stream, false)?;
            if query.len() > MAX_LINK {
                return Err(FIELDS.into());
            }
            Some(query)
        } else {
            None
        };
        if socks {
            stream.only(&["network", "security", "tcpSettings", "sockopt"])?;
            stream.child("tcpSettings")?.only(&[])?;
            stream.child("sockopt")?.only(&[])?;
            if !matches!(stream.defaulted("network", "tcp")?, "tcp" | "raw")
                || stream.defaulted("security", "none")? != "none"
            {
                return Err(UNSUPPORTED.into());
            }
        }
        let key = if vless { "vnext" } else { "servers" };
        let add = |list: &mut Self, server: Obj| {
            if socks || vless {
                list.users(server, query.as_deref(), name)
            } else {
                list.labeled(
                    transport::xray_hysteria(server, stream, protocol != "hysteria")?,
                    name,
                )
            }
        };
        if !settings.0.contains_key(key) {
            return add(self, settings);
        }
        settings.only(&[key])?;
        for item in settings.items(key)? {
            if self.over_limit() {
                break;
            }
            let result = Obj::new(item).and_then(|server| add(self, server));
            self.record(result);
        }
        Ok(())
    }

    fn config(&mut self, obj: Obj) -> Result<()> {
        if !obj.0.contains_key("outbounds")
            || obj.0.contains_key("type")
            || obj.0.contains_key("protocol")
        {
            return self.outbound(obj, "");
        }
        // Ignore routing, DNS, API, listeners and all other top-level sections.
        if let Some(Value::Array(entries)) = obj.0.get("outbounds") {
            let label = obj.label("");
            for item in entries {
                if self.over_limit() {
                    break;
                }
                if let Value::Object(entry) = item {
                    let result = self.outbound(Obj(entry), label);
                    self.record(result);
                }
            }
        }
        Ok(())
    }
}

pub(super) fn parse(text: &str) -> Result<Vec<Profile>> {
    let root = document::read(text)?;
    let mut list = List::default();
    let items = root
        .as_array()
        .map_or(std::slice::from_ref(&root), Vec::as_slice);
    for item in items {
        if list.over_limit() {
            break;
        }
        let result = match item {
            Value::Object(obj) => list.config(Obj(obj)),
            Value::String(s) if root.is_array() => {
                let link = s.trim();
                let Some((scheme, _)) = link.split_once("://") else {
                    continue;
                };
                if !(1..=9).contains(&scheme.encode_utf16().count())
                    || !scheme.chars().all(char::is_alphanumeric)
                {
                    continue;
                }
                list.add(link)
            }
            _ => continue,
        };
        list.record(result);
    }
    if list.over_limit() {
        return Err(TOO_MANY.into());
    }
    list.finish(NO_NODES)
}
