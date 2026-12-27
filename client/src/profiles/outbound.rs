use super::{
    document,
    link::{base64, decode, header_host, host, Options},
    Profile,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

const BAD_XHTTP_EXTRA: &str =
    "В настройках XHTTP extra есть неподдерживаемые параметры (например, downloadSettings).";
const XHTTP_RANGE_KEYS: &[&str] = &[
    "xPaddingBytes",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scStreamUpServerSecs",
];
const XHTTP_UINT_KEYS: &[&str] = &["scMaxBufferedPosts", "uplinkChunkSize"];
const XHTTP_BOOL_KEYS: &[&str] = &["xPaddingObfsMode", "noGRPCHeader", "noSSEHeader"];
const XHTTP_KEY_FIELDS: &[&str] = &[
    "xPaddingKey",
    "xPaddingHeader",
    "sessionKey",
    "seqKey",
    "uplinkDataKey",
];
const XMUX_RANGE_KEYS: &[&str] = &[
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
];
pub(super) const XHTTP_TUNING_KEYS: &[&str] = &[
    "mode",
    "path",
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionPlacement",
    "sessionKey",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "xmux",
];

fn valid_uint_token(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&n| n <= 1_000_000_000)
}

fn int_or_range(v: &Value, allow_range: bool, max_val: u64) -> Result<Value, String> {
    match v {
        Value::Number(n) => {
            let x = n
                .as_u64()
                .filter(|&x| x <= max_val)
                .ok_or(BAD_XHTTP_EXTRA)?;
            Ok(json!(x))
        }
        Value::String(s) => {
            let s = s.trim();
            if let Some((a, b)) = s.split_once('-') {
                if !allow_range {
                    return Err(BAD_XHTTP_EXTRA.into());
                }
                let lo = valid_uint_token(a)
                    .filter(|&x| x <= max_val)
                    .ok_or(BAD_XHTTP_EXTRA)?;
                let hi = valid_uint_token(b)
                    .filter(|&x| x <= max_val)
                    .ok_or(BAD_XHTTP_EXTRA)?;
                if lo > hi {
                    return Err(BAD_XHTTP_EXTRA.into());
                }
                Ok(json!(format!("{lo}-{hi}")))
            } else {
                let x = valid_uint_token(s)
                    .filter(|&x| x <= max_val)
                    .ok_or(BAD_XHTTP_EXTRA)?;
                Ok(json!(x.to_string()))
            }
        }
        _ => Err(BAD_XHTTP_EXTRA.into()),
    }
}

fn valid_http_token(s: &str, max_len: usize, allow_empty: bool) -> bool {
    if s.is_empty() {
        return allow_empty;
    }
    s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(super) fn xhttp_header_entry(key: &str, val: &str) -> Result<(String, String), String> {
    if !valid_http_token(key, 64, false)
        || val.encode_utf16().count() > 512
        || val.contains(char::is_control)
    {
        return Err(BAD_XHTTP_EXTRA.into());
    }
    let val = if key.eq_ignore_ascii_case("Host") {
        header_host(val)?
    } else {
        val.to_owned()
    };
    Ok((key.to_owned(), val))
}

fn xhttp_headers_map(v: &Value) -> Result<Map<String, Value>, String> {
    let obj = v.as_object().ok_or(BAD_XHTTP_EXTRA)?;
    if obj.len() > 16 {
        return Err(BAD_XHTTP_EXTRA.into());
    }
    let mut out = Map::new();
    for (k, val) in obj {
        let s = val.as_str().ok_or(BAD_XHTTP_EXTRA)?;
        let (k, s) = xhttp_header_entry(k, s)?;
        out.insert(k, Value::String(s));
    }
    Ok(out)
}

fn xhttp_xmux(v: &Value) -> Result<Value, String> {
    let obj = v.as_object().ok_or(BAD_XHTTP_EXTRA)?;
    let mut out = Map::new();
    for (k, val) in obj {
        let clean = if XMUX_RANGE_KEYS.contains(&k.as_str()) {
            int_or_range(val, true, 1_000_000_000)?
        } else if k == "hKeepAlivePeriod" {
            int_or_range(val, false, 86_400)?
        } else {
            return Err(BAD_XHTTP_EXTRA.into());
        };
        out.insert(k.clone(), clean);
    }
    Ok(Value::Object(out))
}

pub(super) fn xhttp_extra_field(key: &str, val: &Value) -> Result<Value, String> {
    if key == "headers" {
        return Ok(Value::Object(xhttp_headers_map(val)?));
    }
    if key == "xmux" {
        return xhttp_xmux(val);
    }
    if XHTTP_RANGE_KEYS.contains(&key) {
        return int_or_range(val, true, 1_000_000_000);
    }
    if XHTTP_UINT_KEYS.contains(&key) {
        return int_or_range(val, false, 1_000_000_000);
    }
    if XHTTP_BOOL_KEYS.contains(&key) {
        return val
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| BAD_XHTTP_EXTRA.into());
    }
    if XHTTP_KEY_FIELDS.contains(&key) {
        let s = val.as_str().ok_or(BAD_XHTTP_EXTRA)?;
        if !valid_http_token(s, 64, true) {
            return Err(BAD_XHTTP_EXTRA.into());
        }
        return Ok(Value::String(s.to_owned()));
    }
    let s = val.as_str().ok_or(BAD_XHTTP_EXTRA)?;
    match key {
        "mode" => {
            if !matches!(s, "auto" | "packet-up" | "stream-up" | "stream-one") {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(s.to_owned()))
        }
        "path" => Ok(Value::String(http_path(s.to_owned())?)),
        "uplinkHTTPMethod" => {
            let m = s.to_ascii_uppercase();
            if !matches!(
                m.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(m))
        }
        "xPaddingPlacement" => {
            if !matches!(s, "queryInHeader" | "cookie" | "header" | "query") {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(s.to_owned()))
        }
        "xPaddingMethod" => {
            if !matches!(s, "repeat-x" | "tokenish") {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(s.to_owned()))
        }
        "sessionPlacement" | "seqPlacement" => {
            if !matches!(s, "path" | "query" | "header" | "cookie") {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(s.to_owned()))
        }
        "uplinkDataPlacement" => {
            if !matches!(s, "auto" | "body" | "header" | "cookie") {
                return Err(BAD_XHTTP_EXTRA.into());
            }
            Ok(Value::String(s.to_owned()))
        }
        _ => Err(BAD_XHTTP_EXTRA.into()),
    }
}

pub(super) fn xhttp_extra_from_obj(obj: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (k, v) in obj {
        if v.is_null() {
            if k == "downloadSettings"
                || k == "headers"
                || k == "xmux"
                || XHTTP_TUNING_KEYS.contains(&k.as_str())
            {
                continue;
            }
            return Err(BAD_XHTTP_EXTRA.into());
        }
        out.insert(k.clone(), xhttp_extra_field(k, v)?);
    }
    Ok(out)
}

pub(super) fn xhttp_extra_from_str(raw: &str) -> Result<Option<Value>, String> {
    let trimmed = raw.trim();
    if matches!(trimmed, "" | "{}" | "null") {
        return Ok(None);
    }
    let parsed = document::read(trimmed).map_err(|_| BAD_XHTTP_EXTRA.to_owned())?;
    let obj = parsed.as_object().ok_or(BAD_XHTTP_EXTRA)?;
    let out = xhttp_extra_from_obj(obj)?;
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Object(out)))
    }
}

pub(super) fn socks(p: &Profile, user: &str, secrets: &mut Vec<String>) -> Result<Value, String> {
    const ERROR: &str = "Для SOCKS5 укажите имя и пароль через двоеточие перед адресом сервера.";
    let mut settings = json!({"address":p.host,"port":p.port});
    if !user.is_empty() {
        let (login, password) = if let Some((login, pass)) = user.split_once(':') {
            (decode(login)?, decode(pass)?)
        } else {
            let pair = base64(&decode(user)?, ERROR)?;
            if pair.contains(char::is_control) {
                return Err(ERROR.into());
            }
            let (login, pass) = pair.split_once(':').ok_or(ERROR)?;
            (login.to_owned(), pass.to_owned())
        };
        if !(1..=255).contains(&login.len()) || !(1..=255).contains(&password.len()) {
            return Err(ERROR.into());
        }
        settings["user"] = json!(login);
        settings["pass"] = json!(password);
        secrets.extend([login, password]);
    }
    Ok(json!({"protocol":"socks", "settings":settings}))
}

fn fingerprint(q: &mut Options) -> Result<String, String> {
    let fp = q.defaulted("fp", "chrome").to_ascii_lowercase();
    match fp.as_str() {
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq" | "random"
        | "randomized" | "randomizednoalpn" => Ok(fp),
        _ => Err(
            "Неизвестный отпечаток TLS (fp). Запросите профиль со стандартным отпечатком браузера."
                .into(),
        ),
    }
}

fn tls(p: &Profile, q: &mut Options) -> Result<Value, String> {
    let hy2 = p.protocol == "HY2";
    let sni = q.take("sni");
    let name = if sni.is_empty() {
        p.host.clone()
    } else {
        host(&sni)?
    };
    let mut settings = json!({"serverName":name});
    if !hy2 {
        settings["fingerprint"] = json!(fingerprint(q)?);
    } else {
        // Some JSON templates include TLS fingerprint on Hysteria 2; ignore it cleanly.
        let _ = q.remove("fp");
    }
    let alpn = q.defaulted("alpn", if hy2 { "h3" } else { "" });
    let alpn = if hy2 {
        if !alpn.eq_ignore_ascii_case("h3") {
            return Err("Для Hysteria 2 требуется ALPN h3.".into());
        }
        "h3".into()
    } else {
        alpn
    };
    if !alpn.is_empty() {
        let protocols: Vec<_> = alpn.split(',').collect();
        if protocols.len() > 3
            || protocols
                .iter()
                .any(|&s| !matches!(s, "h3" | "h2" | "http/1.1"))
        {
            return Err("В ссылке указан неподдерживаемый ALPN.".into());
        }
        settings["alpn"] = json!(protocols);
    }
    if let Some(pin) = q.remove(if hy2 { "pinSHA256" } else { "pcs" }) {
        let pin = pin.replace(':', "");
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Проверьте отпечаток SHA-256 сертификата сервера.".into());
        }
        settings["pinnedPeerCertSha256"] = json!(pin);
    }
    Ok(settings)
}

fn decimal(value: &str) -> Option<u32> {
    if value.len() > 6 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn seconds(value: &str) -> Option<u32> {
    if let Some(ms) = value.strip_suffix("ms") {
        let ms = decimal(ms)?;
        return (ms % 1000 == 0).then_some(ms / 1000);
    }
    if let Some(minutes) = value.strip_suffix('m') {
        return Some(decimal(minutes)? * 60);
    }
    decimal(value.strip_suffix('s').unwrap_or(value))
}

fn quic(q: &mut Options) -> Result<Value, String> {
    let mut params = json!({});
    if let Some(profile) = q.alias("bbr_profile", "bbrProfile")? {
        let profile = profile.to_ascii_lowercase();
        if !matches!(profile.as_str(), "standard" | "conservative" | "aggressive") {
            return Err(
                "Hysteria 2: для bbr_profile допустимы standard, conservative и aggressive.".into(),
            );
        }
        params["bbrProfile"] = json!(profile);
    }
    if let Some(congestion) = q.remove("congestion") {
        let congestion = congestion.to_ascii_lowercase();
        if !matches!(congestion.as_str(), "bbr" | "brutal" | "force-brutal") {
            return Err("Hysteria 2: для congestion допустимы bbr, brutal и force-brutal.".into());
        }
        params["congestion"] = json!(congestion);
    }
    for (field, key, alt) in [
        ("brutalUp", "upmbps", "up_mbps"),
        ("brutalDown", "downmbps", "down_mbps"),
    ] {
        if let Some(rate) = q.alias(key, alt)? {
            let mbps = decimal(&rate)
                .filter(|&n| n <= 100_000)
                .ok_or("Скорость Hysteria 2 должна быть целым числом от 0 до 100000 Мбит/с.")?;
            if mbps > 0 {
                params[field] = json!(format!("{mbps} mbps"));
            }
        }
    }
    for (field, value, min, max) in [
        (
            "maxIdleTimeout",
            q.alias("quic_idle_timeout", "quic_max_idle_timeout")?,
            4,
            120,
        ),
        ("keepAlivePeriod", q.remove("quic_keep_alive_period"), 2, 60),
    ] {
        if let Some(value) = value {
            match seconds(&value) {
                Some(0) => (),
                Some(n) if (min..=max).contains(&n) => params[field] = json!(n),
                _ => return Err(format!("Hysteria 2: {field} — от {min} до {max} целых секунд или 0 для настроек по умолчанию.")),
            }
        }
    }
    Ok(params)
}

fn parse_mbps_value(v: &Value) -> Result<u32, String> {
    const ERR: &str = "Скорость Hysteria 2 должна быть целым числом от 0 до 100000 Мбит/с.";
    if let Some(n) = v.as_u64() {
        return u32::try_from(n)
            .ok()
            .filter(|&x| x <= 100_000)
            .ok_or_else(|| ERR.into());
    }
    let s = v.as_str().ok_or(ERR)?.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let digits = s
        .len()
        .checked_sub(4)
        .filter(|_| s.to_ascii_lowercase().ends_with("mbps"))
        .map_or(s, |idx| s[..idx].trim_end());
    decimal(digits)
        .filter(|&n| n <= 100_000)
        .ok_or_else(|| ERR.into())
}

fn parse_hy2_seconds(v: &Value, field: &str, min: u32, max: u32) -> Result<Option<u32>, String> {
    let parsed = match v {
        Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Value::String(s) => seconds(s.trim()),
        _ => None,
    };
    match parsed {
        Some(0) => Ok(None),
        Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
        _ => Err(format!(
            "Hysteria 2: {field} — от {min} до {max} целых секунд или 0 для настроек по умолчанию."
        )),
    }
}

fn apply_hy2_finalmask(
    raw: &str,
    params: &mut Value,
    udp_out: &mut Option<Value>,
    secrets: &mut Vec<String>,
) -> Result<(), String> {
    const BAD_FM: &str = "В параметре fm ссылки Hysteria 2 есть неподдерживаемые настройки.";
    let trimmed = raw.trim();
    if matches!(trimmed, "" | "{}" | "null") {
        return Ok(());
    }
    let parsed = document::read(trimmed).map_err(|_| BAD_FM.to_owned())?;
    let obj = parsed.as_object().ok_or(BAD_FM)?;
    for (section, val) in obj {
        match section.as_str() {
            "quicParams" => {
                let q = val.as_object().ok_or(BAD_FM)?;
                for (k, v) in q {
                    match k.as_str() {
                        "debug" => {
                            if v.as_bool() != Some(false) {
                                return Err(BAD_FM.into());
                            }
                        }
                        "bbrProfile" => {
                            let p = v.as_str().ok_or(BAD_FM)?.to_ascii_lowercase();
                            if !matches!(p.as_str(), "standard" | "conservative" | "aggressive") {
                                return Err(BAD_FM.into());
                            }
                            if let Some(prev) = params.get("bbrProfile") {
                                if prev.as_str() != Some(p.as_str()) {
                                    return Err(BAD_FM.into());
                                }
                            } else {
                                params["bbrProfile"] = json!(p);
                            }
                        }
                        "congestion" => {
                            let c = v.as_str().ok_or(BAD_FM)?.to_ascii_lowercase();
                            if !matches!(c.as_str(), "bbr" | "brutal" | "force-brutal") {
                                return Err(BAD_FM.into());
                            }
                            if let Some(prev) = params.get("congestion") {
                                if prev.as_str() != Some(c.as_str()) {
                                    return Err(BAD_FM.into());
                                }
                            } else {
                                params["congestion"] = json!(c);
                            }
                        }
                        "brutalUp" | "brutalDown" => {
                            let mbps = parse_mbps_value(v)?;
                            if mbps > 0 {
                                let formatted = format!("{mbps} mbps");
                                if let Some(prev) = params.get(k) {
                                    if prev.as_str() != Some(formatted.as_str()) {
                                        return Err(BAD_FM.into());
                                    }
                                } else {
                                    params[k] = json!(formatted);
                                }
                            }
                        }
                        "maxIdleTimeout" => {
                            if let Some(n) = parse_hy2_seconds(v, "maxIdleTimeout", 4, 120)? {
                                if let Some(prev) = params.get("maxIdleTimeout") {
                                    if prev.as_u64() != Some(u64::from(n)) {
                                        return Err(BAD_FM.into());
                                    }
                                } else {
                                    params["maxIdleTimeout"] = json!(n);
                                }
                            }
                        }
                        "keepAlivePeriod" => {
                            if let Some(n) = parse_hy2_seconds(v, "keepAlivePeriod", 2, 60)? {
                                if let Some(prev) = params.get("keepAlivePeriod") {
                                    if prev.as_u64() != Some(u64::from(n)) {
                                        return Err(BAD_FM.into());
                                    }
                                } else {
                                    params["keepAlivePeriod"] = json!(n);
                                }
                            }
                        }
                        _ => return Err(BAD_FM.into()),
                    }
                }
            }
            "udp" => {
                let items = val.as_array().ok_or(BAD_FM)?;
                if items.is_empty() {
                    continue;
                }
                let [entry] = items.as_slice() else {
                    return Err(BAD_FM.into());
                };
                let entry = entry.as_object().ok_or(BAD_FM)?;
                if entry
                    .keys()
                    .any(|k| !matches!(k.as_str(), "type" | "settings"))
                {
                    return Err(BAD_FM.into());
                }
                let kind = entry.get("type").and_then(Value::as_str).ok_or(BAD_FM)?;
                if kind.eq_ignore_ascii_case("none") {
                    continue;
                }
                if kind != "salamander" {
                    return Err(BAD_FM.into());
                }
                let settings = entry
                    .get("settings")
                    .and_then(Value::as_object)
                    .ok_or(BAD_FM)?;
                if settings.len() != 1 {
                    return Err(BAD_FM.into());
                }
                let pass = settings
                    .get("password")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(BAD_FM)?;
                let mask_val = json!([{"type":"salamander", "settings":{"password":pass}}]);
                if let Some(prev) = udp_out.as_ref() {
                    if prev != &mask_val {
                        return Err(BAD_FM.into());
                    }
                } else {
                    *udp_out = Some(mask_val);
                    secrets.push(pass.to_owned());
                }
            }
            _ => return Err(BAD_FM.into()),
        }
    }
    Ok(())
}

pub(super) fn hysteria(
    p: &Profile,
    auth: &str,
    q: &mut Options,
    secrets: &mut Vec<String>,
) -> Result<Value, String> {
    if auth.is_empty() || auth.trim() != auth {
        return Err("Проверьте пароль в ссылке Hysteria 2.".into());
    }
    if q.defaulted("security", "tls") != "tls" {
        return Err("Для Hysteria 2 требуется TLS.".into());
    }
    let mut stream = json!({"network":"hysteria", "security":"tls", "tlsSettings":tls(p,q)?,
        "hysteriaSettings":{"version":2, "auth":auth}});
    let mut params = quic(q)?;
    let mut udp_out = None;
    let obfs = q.take("obfs");
    if !obfs.is_empty() {
        let password = q.take("obfs-password");
        if obfs.eq_ignore_ascii_case("none") && password.is_empty() {
            // Explicit disabled obfuscation emitted by some panels.
        } else if obfs != "salamander" || password.trim().is_empty() {
            return Err("Для Hysteria 2 поддерживается только obfs=salamander с паролем.".into());
        } else {
            udp_out = Some(json!([{"type":"salamander", "settings":{"password":password}}]));
            secrets.push(password);
        }
    }
    let fm = q.take("fm");
    if !fm.is_empty() {
        apply_hy2_finalmask(&fm, &mut params, &mut udp_out, secrets)?;
    }
    if params != json!({}) {
        stream["finalmask"]["quicParams"] = params;
    }
    if let Some(udp) = udp_out {
        stream["finalmask"]["udp"] = udp;
    }
    Ok(
        json!({"protocol":"hysteria", "settings":{"version":2,"address":p.host,"port":p.port}, "streamSettings":stream}),
    )
}

fn http_path(path: String) -> Result<String, String> {
    if path.is_empty() {
        return Ok("/".into());
    }
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', '#'])
        || path.encode_utf16().count() > 2048
    {
        return Err("Проверьте путь транспорта. Он должен начинаться с одной косой черты.".into());
    }
    Ok(path)
}

fn url_key(key: &str, length: usize) -> bool {
    key.len() == length
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn reality(q: &mut Options, secrets: &mut Vec<String>) -> Result<Value, String> {
    let sni = q.take("sni");
    let key = q.take("pbk");
    let key = key.strip_suffix('=').unwrap_or(&key);
    let sid = q.take("sid");
    let spx = http_path(q.take("spx"))?;
    if sni.is_empty()
        || !url_key(key, 43)
        || sid.len() > 16
        || !sid.len().is_multiple_of(2)
        || !sid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Проверьте параметры REALITY: имя сервера (sni), ключ (pbk) и короткий идентификатор (sid).".into());
    }
    if spx.contains(['?', '%']) {
        return Err("Для REALITY нужен простой путь spx без дополнительных параметров.".into());
    }
    let mut settings = json!({"serverName":host(&sni)?, "fingerprint":fingerprint(q)?, "publicKey":key, "shortId":sid, "spiderX":spx});
    secrets.extend([key.to_owned(), sid]);
    let verify = q.take("pqv");
    if !verify.is_empty() {
        if !url_key(&verify, 2603) {
            return Err("Проверьте параметр pqv в ссылке REALITY.".into());
        }
        settings["mldsa65Verify"] = json!(verify);
    }
    Ok(settings)
}

pub(super) fn network(value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "raw" => "tcp".into(),
        "splithttp" => "xhttp".into(),
        other => other.to_owned(),
    }
}

pub(super) fn vless(
    p: &Profile,
    auth: &str,
    q: &mut Options,
    secrets: &mut Vec<String>,
) -> Result<Value, String> {
    let uuid = Uuid::parse_str(auth.trim())
        .ok()
        .filter(|_| matches!(auth.trim().len(), 32 | 36))
        .ok_or("Проверьте UUID в ссылке VLESS.")?;
    if q.defaulted("encryption", "none") != "none" {
        return Err("Поддерживается VLESS с encryption=none поверх TLS или REALITY.".into());
    }
    let security = q.take("security").to_ascii_lowercase();
    let flow = q.take("flow");
    let network = network(&q.defaulted("type", "tcp"));
    if !flow.is_empty()
        && (network != "tcp"
            || !matches!(
                flow.as_str(),
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ))
    {
        return Err(
            "Для VLESS поддерживается Vision только поверх TCP. Проверьте flow и type.".into(),
        );
    }
    let mut stream = json!({"network":network, "security":security});
    match security.as_str() {
        "tls" => stream["tlsSettings"] = tls(p, q)?,
        "reality" if network == "ws" => {
            return Err(
                "Xray не поддерживает REALITY через WebSocket. Выберите TCP, gRPC или XHTTP."
                    .into(),
            )
        }
        "reality" => stream["realitySettings"] = reality(q, secrets)?,
        _ => {
            return Err(
                "Для VLESS требуется защищённая ссылка с security=tls или security=reality.".into(),
            )
        }
    }
    match network.as_str() {
        "tcp" => {
            if q.defaulted("headerType", "none") != "none" {
                return Err("Для TCP не поддерживается подмена заголовка (headerType).".into());
            }
        }
        "ws" => {
            let mut ws =
                json!({"host":header_host(&q.take("host"))?, "path":http_path(q.take("path"))?});
            if let Some(hb) = q.remove("heartbeatPeriod") {
                match seconds(&hb) {
                    Some(0) => (),
                    Some(n) if (1..=3600).contains(&n) => ws["heartbeatPeriod"] = json!(n),
                    _ => {
                        return Err(
                            "WebSocket heartbeatPeriod должен быть от 0 до 3600 секунд.".into()
                        )
                    }
                }
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mode = q.defaulted("mode", "gun");
            if !matches!(mode.as_str(), "gun" | "multi") {
                return Err("Для gRPC выберите режим gun или multi.".into());
            }
            stream["grpcSettings"] = json!({"authority":header_host(&q.take("authority"))?, "serviceName":q.take("serviceName"), "multiMode":mode == "multi"});
        }
        "xhttp" => {
            let mode = q.defaulted("mode", "auto");
            if !matches!(
                mode.as_str(),
                "auto" | "packet-up" | "stream-up" | "stream-one"
            ) {
                return Err("В ссылке указан неизвестный режим XHTTP.".into());
            }
            let extra = xhttp_extra_from_str(&q.take("extra"))?;
            let mut settings = json!({"host":header_host(&q.take("host"))?, "path":http_path(q.take("path"))?, "mode":mode});
            if let Some(extra) = extra {
                settings["extra"] = extra;
            }
            stream["xhttpSettings"] = settings;
        }
        _ => return Err("Для VLESS выберите транспорт TCP, WebSocket, gRPC или XHTTP.".into()),
    }
    Ok(
        json!({"protocol":"vless", "settings":{"address":p.host, "port":p.port,"id":uuid.to_string(),"encryption":"none","flow":flow}, "streamSettings":stream}),
    )
}
