use super::{alias, escape, outbound, param, Obj, Result, EMPTY, FIELDS, UNSUPPORTED};

const NEED_TLS: &str =
    "Для VLESS нужен TLS или REALITY, для Hysteria 2 — TLS. Отключать проверку сертификата нельзя.";

fn alpn(tls: Obj) -> Result<String> {
    const BAD_ALPN: &str = "Проверьте список ALPN в JSON.";
    if !tls.0.contains_key("alpn") {
        return Ok(String::new());
    }
    let values = tls.items("alpn")?;
    if values.len() > 3 {
        return Err(BAD_ALPN.into());
    }
    let mut protocols = Vec::new();
    for value in values {
        protocols.push(
            value
                .as_str()
                .filter(|v| !v.is_empty() && v.encode_utf16().count() <= 8 && !v.contains(','))
                .ok_or(BAD_ALPN)?,
        );
    }
    Ok(param("alpn", &protocols.join(",")))
}

pub(super) fn xray_security(stream: Obj, hy2: bool) -> Result<String> {
    let security = stream.text("security")?.to_ascii_lowercase();
    if security == "reality" && !hy2 {
        stream.child("tlsSettings")?.only(&[])?;
        let r = stream.child("realitySettings")?;
        r.only(&[
            "serverName",
            "fingerprint",
            "publicKey",
            "password",
            "shortId",
            "spiderX",
            "mldsa65Verify",
            "show",
        ])?;
        if r.enabled("show")? {
            return Err(UNSUPPORTED.into());
        }
        return Ok(String::from("?security=reality")
            + &param("sni", r.text("serverName")?)
            + &param("fp", r.text("fingerprint")?)
            + &param("pbk", alias(r.text("publicKey")?, r.text("password")?)?)
            + &param("sid", r.text("shortId")?)
            + &param("spx", r.text("spiderX")?)
            + &param("pqv", r.text("mldsa65Verify")?));
    }
    if security != "tls" {
        return Err(NEED_TLS.into());
    }
    stream.child("realitySettings")?.only(&[])?;
    let tls = stream.child("tlsSettings")?;
    tls.only(&[
        "serverName",
        "fingerprint",
        "alpn",
        "allowInsecure",
        "insecure",
        "pinnedPeerCertSha256",
        "show",
    ])?;
    if tls.enabled("allowInsecure")? || tls.enabled("insecure")? {
        return Err(NEED_TLS.into());
    }
    if tls.enabled("show")? {
        return Err(UNSUPPORTED.into());
    }
    let pin = tls.single("pinnedPeerCertSha256")?;
    if tls.0.contains_key("pinnedPeerCertSha256") && pin.is_empty() {
        return Err(FIELDS.into());
    }
    Ok(String::from("?security=tls")
        + &param("sni", tls.text("serverName")?)
        + &param("fp", tls.text("fingerprint")?)
        + &alpn(tls)?
        + &param(if hy2 { "pinSHA256" } else { "pcs" }, pin))
}

pub(super) fn sing_security(obj: Obj, hy2: bool) -> Result<String> {
    let tls = obj.child("tls")?;
    tls.only(&[
        "enabled",
        "server_name",
        "insecure",
        "disable_sni",
        "alpn",
        "utls",
        "reality",
    ])?;
    if !tls.enabled("enabled")? || tls.enabled("insecure")? || tls.enabled("disable_sni")? {
        return Err(NEED_TLS.into());
    }
    let utls = tls.child("utls")?;
    utls.only(&["enabled", "fingerprint"])?;
    let mut common = param("sni", tls.text("server_name")?);
    if utls.enabled("enabled")? {
        if hy2 {
            return Err(UNSUPPORTED.into());
        }
        common += &param("fp", utls.text("fingerprint")?);
    }
    let reality = tls.child("reality")?;
    if !reality.enabled("enabled")? {
        reality.only(&["enabled"])?;
        return Ok(format!("?security=tls{common}") + &alpn(tls)?);
    }
    if hy2 || !alpn(tls)?.is_empty() {
        return Err(UNSUPPORTED.into());
    }
    reality.only(&["enabled", "public_key", "short_id"])?;
    Ok(format!("?security=reality{common}")
        + &param("pbk", reality.text("public_key")?)
        + &param("sid", reality.text("short_id")?))
}

fn xray_options<'a>(stream: Obj<'a>, network: &str) -> Result<Obj<'a>> {
    stream.only(&[
        "network",
        "security",
        "tlsSettings",
        "realitySettings",
        "tcpSettings",
        "rawSettings",
        "wsSettings",
        "grpcSettings",
        "xhttpSettings",
        "splithttpSettings",
        "sockopt",
    ])?;
    stream.child("sockopt")?.only(&[])?;
    let mut options = Obj(&EMPTY);
    for key in ["tcp", "raw", "ws", "grpc", "xhttp", "splithttp"] {
        let child = stream.child(&format!("{key}Settings"))?;
        if child.0.is_empty() {
            continue;
        }
        if outbound::network(key) != network || !options.0.is_empty() {
            return Err(UNSUPPORTED.into());
        }
        options = child;
    }
    Ok(options)
}

pub(super) fn query(stream: Obj, sing: bool) -> Result<String> {
    let network =
        outbound::network(stream.defaulted(if sing { "type" } else { "network" }, "tcp")?);
    let t = if sing {
        stream
    } else {
        xray_options(stream, &network)?
    };
    let mut query = param("type", &network);
    match network.as_str() {
        "tcp" => {
            t.only(&["type", "header", "acceptProxyProtocol"])?;
            if t.enabled("acceptProxyProtocol")? {
                return Err(UNSUPPORTED.into());
            }
            let header = t.child("header")?;
            header.only(&["type"])?;
            query += &param("headerType", header.text("type")?);
        }
        "ws" | "xhttp" => {
            if network == "ws" {
                t.only(&["type", "host", "headers", "path", "acceptProxyProtocol"])?;
                if t.enabled("acceptProxyProtocol")? {
                    return Err(UNSUPPORTED.into());
                }
            } else {
                t.only(&["type", "host", "headers", "path", "mode", "extra"])?;
                t.child("extra")?.only(&[])?;
                query += &param("mode", t.text("mode")?);
            }
            let headers = t.child("headers")?;
            let mut host = t.text("host")?;
            for key in headers.0.keys() {
                if !key.eq_ignore_ascii_case("Host") {
                    return Err(UNSUPPORTED.into());
                }
                host = alias(host, headers.single(key)?)?;
            }
            query += &param("host", host);
            query += &param("path", t.text("path")?);
        }
        "grpc" => {
            t.only(&[
                "type",
                "authority",
                "serviceName",
                "service_name",
                "multiMode",
                "idle_timeout",
                "health_check_timeout",
                "permit_without_stream",
                "initial_windows_size",
            ])?;
            query += &param("authority", t.text("authority")?);
            query += &param(
                "serviceName",
                alias(t.text("serviceName")?, t.text("service_name")?)?,
            );
            if t.enabled("multiMode")? {
                query += "&mode=multi";
            }
        }
        _ => return Err("В JSON нужен транспорт TCP, WebSocket, gRPC или базовый XHTTP.".into()),
    }
    Ok(query)
}

fn obfs(mask: Obj, sing: bool) -> Result<String> {
    if mask.0.is_empty() {
        return Ok(String::new());
    }
    let obfs = if sing {
        mask.only(&["type", "password"])?;
        mask
    } else {
        mask.only(&["udp", "quicParams"])?;
        if !mask.0.contains_key("udp") {
            return Ok(String::new());
        }
        let [value] = mask.items("udp")? else {
            return Err(UNSUPPORTED.into());
        };
        let item = Obj::new(value)?;
        item.only(&["type", "settings"])?;
        item
    };
    if obfs.text("type")? != "salamander" {
        return Err(UNSUPPORTED.into());
    }
    let settings = if sing { obfs } else { obfs.child("settings")? };
    if !sing {
        settings.only(&["password"])?;
    }
    Ok(String::from("&obfs=salamander") + &param("obfs-password", settings.text("password")?))
}

fn number(obj: Obj, key: &str, name: &str) -> Result<String> {
    if !obj.0.contains_key(key) {
        return Ok(String::new());
    }
    Ok(param(name, &obj.number(key, 0)?.to_string()))
}

fn rate(obj: Obj, key: &str, name: &str) -> Result<String> {
    let value = obj.text(key)?.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if !value.to_ascii_lowercase().ends_with("mbps") {
        return Err("Для скорости Hysteria 2 в JSON укажите Мбит/с, например 60 mbps.".into());
    }
    let value = value[..value.len() - 4].trim_end();
    if value.is_empty() {
        return Err(FIELDS.into());
    }
    Ok(param(name, value))
}

pub(super) fn sing_hysteria(obj: Obj) -> Result<String> {
    Ok(format!(
        "hy2://{}@{}",
        escape(obj.text("password")?),
        obj.endpoint(true)?
    ) + &sing_security(obj, true)?
        + &obfs(obj.child("obfs")?, true)?
        + &number(obj, "up_mbps", "upmbps")?
        + &number(obj, "down_mbps", "downmbps")?
        + &param("bbr_profile", obj.text("bbr_profile")?)
        + &param("quic_idle_timeout", obj.text("quic_idle_timeout")?)
        + &param(
            "quic_keep_alive_period",
            obj.text("quic_keep_alive_period")?,
        ))
}

pub(super) fn xray_hysteria(server: Obj, stream: Obj, v2: bool) -> Result<String> {
    server.only(&["address", "port", "version", "auth", "password"])?;
    stream.only(&[
        "network",
        "security",
        "tlsSettings",
        "hysteriaSettings",
        "finalmask",
    ])?;
    let hy = stream.child("hysteriaSettings")?;
    hy.only(&["version", "auth"])?;
    if stream.text("network")? != "hysteria"
        || server.number("version", 2)? != 2
        || hy.number("version", 2)? != 2
        || (!v2 && !server.0.contains_key("version") && !hy.0.contains_key("version"))
    {
        return Err("Поддерживается только Hysteria версии 2 с TLS.".into());
    }
    let password = alias(
        hy.text("auth")?,
        alias(server.text("auth")?, server.text("password")?)?,
    )?;
    let mask = stream.child("finalmask")?;
    let quic = mask.child("quicParams")?;
    quic.only(&[
        "bbrProfile",
        "brutalUp",
        "brutalDown",
        "maxIdleTimeout",
        "keepAlivePeriod",
    ])?;
    Ok(
        format!("hy2://{}@{}", escape(password), server.endpoint(false)?)
            + &xray_security(stream, true)?
            + &obfs(mask, false)?
            + &param("bbr_profile", quic.text("bbrProfile")?)
            + &rate(quic, "brutalUp", "upmbps")?
            + &rate(quic, "brutalDown", "downmbps")?
            + &number(quic, "maxIdleTimeout", "quic_idle_timeout")?
            + &number(quic, "keepAlivePeriod", "quic_keep_alive_period")?,
    )
}
