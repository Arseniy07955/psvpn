use super::{clean, outbound, Profile, BAD_LIST, MAX_LINK};
use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, PAD},
    Engine,
};
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde_json::Value;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

const BAD_ADDRESS: &str =
    "Проверьте адрес сервера и порт от 1 до 65535. Для IPv6 используйте квадратные скобки.";
const BAD_ENCODING: &str =
    "Проверьте кодировку ссылки. Нужны текст UTF-8 и корректные последовательности %XX.";

pub(super) fn base64(text: &str, error: &str) -> Result<String, String> {
    let mut data = text
        .replace(char::is_whitespace, "")
        .replace('-', "+")
        .replace('_', "/");
    if !data.contains('=') {
        data.push_str(&"==="[..(4 - data.len() % 4) % 4]);
    }
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        PAD.with_decode_allow_trailing_bits(true),
    );
    let bytes = engine.decode(data).map_err(|_| error)?;
    String::from_utf8(bytes).map_err(|_| error.into())
}

// Split before decoding. '+' is literal here, including in credentials.
pub(super) fn decode(raw: &str) -> Result<String, String> {
    for (pos, _) in raw.match_indices('%') {
        if !raw
            .as_bytes()
            .get(pos + 1..pos + 3)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(BAD_ENCODING.into());
        }
    }
    let value = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| BAD_ENCODING)?;
    if value.contains(char::is_control) {
        return Err(BAD_ENCODING.into());
    }
    Ok(value.into_owned())
}

pub(super) fn host(value: &str) -> Result<String, String> {
    if value.is_empty() || value.encode_utf16().count() > 253 || value.contains('%') {
        return Err(BAD_ADDRESS.into());
    }
    if let Some(ip) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| BAD_ADDRESS.into());
    }
    if value.parse::<Ipv4Addr>().is_ok() {
        return Ok(value.to_owned());
    }
    let domain = if value.is_ascii() {
        // Reject legacy noncanonical IPv4 (including hexadecimal and abbreviated forms).
        if matches!(url::Host::parse(value), Ok(url::Host::Ipv4(_))) {
            return Err(BAD_ADDRESS.into());
        }
        value.to_ascii_lowercase()
    } else {
        match url::Host::parse(value) {
            Ok(url::Host::Domain(s)) => s,
            _ => return Err(BAD_ADDRESS.into()),
        }
    };
    if domain == "frommitm"
        || domain.len() > 253
        || domain.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(BAD_ADDRESS.into());
    }
    Ok(domain)
}

fn has_port(address: &str) -> bool {
    address.rfind(':') > address.rfind(']')
}

fn endpoint(address: &str, default_port: u16) -> Result<(String, u16), String> {
    let (address, port) = if has_port(address) {
        let (name, number) = address.rsplit_once(':').ok_or(BAD_ADDRESS)?;
        if number.len() > 5 || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD_ADDRESS.into());
        }
        (name, number.parse().map_err(|_| BAD_ADDRESS)?)
    } else {
        (address, default_port)
    };
    if port == 0 {
        return Err(BAD_ADDRESS.into());
    }
    Ok((host(address)?, port))
}

pub(super) fn header_host(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let (mut host, port) = endpoint(value, 443)?;
    if host.contains(':') {
        host = format!("[{host}]");
    }
    if has_port(value) {
        host.push_str(&format!(":{port}"));
    }
    Ok(host)
}

// Each protocol and transport consumes its own allowlisted keys exactly once.
pub(super) struct Options(HashMap<String, String>);

impl Options {
    fn parse(query: &str) -> Result<Self, String> {
        let mut values = HashMap::new();
        for field in query.split('&').filter(|f| !f.is_empty()) {
            let (name, value) = field
                .split_once('=')
                .filter(|(k, _)| !k.is_empty() && values.len() < 48)
                .ok_or("Проверьте параметры ссылки после знака вопроса.")?;
            let key = decode(name)?.to_ascii_lowercase();
            if values.contains_key(&key) {
                return Err(
                    "В ссылке повторяется параметр. Запросите новую ссылку у провайдера.".into(),
                );
            }
            values.insert(key, decode(value)?);
        }
        Ok(Self(values))
    }

    pub(super) fn remove(&mut self, key: &str) -> Option<String> {
        self.0.remove(&key.to_ascii_lowercase())
    }

    pub(super) fn take(&mut self, key: &str) -> String {
        self.remove(key).unwrap_or_default()
    }

    pub(super) fn defaulted(&mut self, key: &str, fallback: &str) -> String {
        self.remove(key).unwrap_or_else(|| fallback.to_owned())
    }

    pub(super) fn alias(&mut self, key: &str, other: &str) -> Result<Option<String>, String> {
        match (self.remove(key), self.remove(other)) {
            (Some(_), Some(_)) => Err(format!("Параметр Hysteria 2 указан дважды: {key}.")),
            (a, b) => Ok(a.or(b)),
        }
    }

    fn check_tls(&mut self) -> Result<(), String> {
        for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
            if self
                .remove(key)
                .is_some_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            {
                return Err("Ссылка отключает проверку сертификата. Запросите у провайдера профиль с проверкой TLS.".into());
            }
        }
        Ok(())
    }
}

fn name(fragment: &str, host: &str, secrets: &[String]) -> Result<String, String> {
    static UNSAFE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{Cf}\p{Zl}\p{Zp}]|[A-Za-z0-9_+/-]{28,}").unwrap());
    let decoded = decode(fragment)?;
    let name = decoded.trim();
    let length = name.encode_utf16().count();
    if length == 0
        || length > 96
        || name.contains(['@', '?', '=', '%', '<', '>', '\\'])
        || name.contains("://")
        || UNSAFE.is_match(name)
    {
        return Ok(host.into());
    }
    let lower = name.to_lowercase();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        let secret = secret.to_lowercase();
        if lower.contains(&secret) || (length >= 4 && secret.contains(&lower)) {
            return Ok(host.into());
        }
    }
    Ok(name.into())
}

pub(super) fn read(link: &str) -> Result<(Profile, Value), String> {
    if link.trim().is_empty() || link.encode_utf16().count() > MAX_LINK {
        return Err("Введите одну ссылку на сервер длиной до 8192 символов.".into());
    }
    let link = clean(link);
    if link.contains(char::is_control) {
        return Err(BAD_ENCODING.into());
    }
    let (body, fragment) = link.split_once('#').unwrap_or((link, ""));
    let (authority, query) = body.split_once('?').unwrap_or((body, ""));
    let mut opts = Options::parse(query)?;
    let explicit = authority.split_once("://");
    let (scheme, authority) = explicit.unwrap_or(("socks5", authority));
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains(['/', '\\']) || authority.contains(char::is_whitespace) {
        return Err(BAD_ADDRESS.into());
    }
    let (user, address) = match authority.split_once('@') {
        Some((user, address))
            if explicit.is_some() && !user.is_empty() && !address.contains('@') =>
        {
            (user, address)
        }
        Some(_) => return Err(BAD_ADDRESS.into()),
        None => ("", authority),
    };
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "vless" => "VLESS",
        "hy2" | "hysteria2" => "HY2",
        "socks" | "socks5" => "SOCKS5",
        _ => return Err(BAD_LIST.into()),
    };
    let (host, port) = endpoint(address, if protocol == "HY2" { 443 } else { 0 })?;
    let mut profile = Profile {
        protocol: protocol.into(),
        host,
        port,
        link: link.into(),
        name: String::new(),
    };
    let mut secrets = vec![user.to_owned()];
    let outbound = if protocol == "SOCKS5" {
        outbound::socks(&profile, user, &mut secrets)?
    } else {
        opts.check_tls()?;
        let auth = decode(user)?;
        secrets.extend(auth.split(':').map(str::to_owned));
        if protocol == "HY2" {
            outbound::hysteria(&profile, &auth, &mut opts, &mut secrets)?
        } else {
            outbound::vless(&profile, &auth, &mut opts, &mut secrets)?
        }
    };
    if !opts.0.is_empty() {
        return Err("В ссылке есть неподдерживаемые параметры. Запросите стандартную ссылку без дополнительных настроек.".into());
    }
    profile.name = name(fragment, &profile.host, &secrets)?;
    Ok((profile, outbound))
}
