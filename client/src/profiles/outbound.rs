use super::{
    link::{base64, decode, header_host, host, Options},
    Profile,
};
use serde_json::{json, Value};
use uuid::Uuid;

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
    let params = quic(q)?;
    if params != json!({}) {
        stream["finalmask"]["quicParams"] = params;
    }
    let obfs = q.take("obfs");
    if !obfs.is_empty() {
        let password = q.take("obfs-password");
        if obfs.eq_ignore_ascii_case("none") && password.is_empty() {
            // Explicit disabled obfuscation emitted by some panels.
        } else if obfs != "salamander" || password.trim().is_empty() {
            return Err("Для Hysteria 2 поддерживается только obfs=salamander с паролем.".into());
        } else {
            stream["finalmask"]["udp"] =
                json!([{"type":"salamander", "settings":{"password":password}}]);
            secrets.push(password);
        }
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
            stream["wsSettings"] =
                json!({"host":header_host(&q.take("host"))?, "path":http_path(q.take("path"))?})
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
            if !matches!(q.take("extra").as_str(), "" | "{}") {
                return Err("Нужна ссылка XHTTP без расширенных настроек extra.".into());
            }
            stream["xhttpSettings"] = json!({"host":header_host(&q.take("host"))?, "path":http_path(q.take("path"))?, "mode":mode});
        }
        _ => return Err("Для VLESS выберите транспорт TCP, WebSocket, gRPC или XHTTP.".into()),
    }
    Ok(
        json!({"protocol":"vless", "settings":{"address":p.host, "port":p.port,"id":uuid.to_string(),"encryption":"none","flow":flow}, "streamSettings":stream}),
    )
}
