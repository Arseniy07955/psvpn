use super::{alias, escape, outbound, param, unsupported, Obj, Result, EMPTY, FIELDS, UNSUPPORTED};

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
    tls.only_in(
        "tlsSettings",
        &[
            "serverName",
            "fingerprint",
            "alpn",
            "allowInsecure",
            "insecure",
            "pinnedPeerCertSha256",
            "show",
            "disableSystemRoot",
            "enableSessionResumption",
            "rejectUnknownSni",
            "minVersion",
            "maxVersion",
            "certificates",
        ],
    )?;
    if let Some(certs) = tls.0.get("certificates") {
        if !certs.as_array().is_some_and(Vec::is_empty) {
            return Err(unsupported("tlsSettings", "certificates"));
        }
    }
    if tls.enabled("allowInsecure")? || tls.enabled("insecure")? {
        return Err(NEED_TLS.into());
    }
    if tls.enabled("show")? {
        return Err(unsupported("tlsSettings", "show"));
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

fn check_benign_sockopt(stream: Obj) -> Result<()> {
    let sock = stream.child("sockopt")?;
    sock.only_in(
        "sockopt",
        &[
            "tcpFastOpen",
            "tcpNoDelay",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
            "tcpUserTimeout",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "tcpMptcp",
            "tcpCongestion",
            "tcpcongestion",
            "domainStrategy",
            "mark",
            "tproxy",
            "dialerProxy",
            "acceptProxyProtocol",
            "V6Only",
            "happyEyeballs",
        ],
    )?;
    if let Some(he) = sock.0.get("happyEyeballs").filter(|v| !v.is_null()) {
        let he = Obj::new(he)?;
        he.only_in(
            "happyEyeballs",
            &[
                "tryDelayMs",
                "prioritizeIPv6",
                "interleave",
                "maxConcurrentTry",
            ],
        )?;
    }
    if !sock.text("dialerProxy")?.is_empty() {
        return Err(unsupported("sockopt", "dialerProxy"));
    }
    if sock.enabled("acceptProxyProtocol")? {
        return Err(unsupported("sockopt", "acceptProxyProtocol"));
    }
    if sock.enabled("V6Only")? {
        return Err(unsupported("sockopt", "V6Only"));
    }
    if sock.0.contains_key("mark") && sock.number("mark", 0)? != 0 {
        return Err(unsupported("sockopt", "mark"));
    }
    if !matches!(sock.text("tproxy")?, "" | "off") {
        return Err(unsupported("sockopt", "tproxy"));
    }
    Ok(())
}

fn xray_options<'a>(stream: Obj<'a>, network: &str) -> Result<Obj<'a>> {
    stream.only_in(
        "streamSettings",
        &[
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
        ],
    )?;
    check_benign_sockopt(stream)?;
    let mut options = Obj(&EMPTY);
    for key in ["tcp", "raw", "ws", "grpc", "xhttp", "splithttp"] {
        let child = stream.child(&format!("{key}Settings"))?;
        if child.0.is_empty() {
            continue;
        }
        if outbound::network(key) != network || !options.0.is_empty() {
            return Err(unsupported("streamSettings", &format!("{key}Settings")));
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
            let mut extra = serde_json::Map::new();
            if network == "ws" {
                t.only_in(
                    "wsSettings",
                    &[
                        "type",
                        "host",
                        "headers",
                        "path",
                        "acceptProxyProtocol",
                        "heartbeatPeriod",
                    ],
                )?;
                if t.enabled("acceptProxyProtocol")? {
                    return Err(unsupported("wsSettings", "acceptProxyProtocol"));
                }
                if t.0.contains_key("heartbeatPeriod") {
                    query += &param(
                        "heartbeatPeriod",
                        &t.number("heartbeatPeriod", 0)?.to_string(),
                    );
                }
            } else {
                let mut allowed = vec!["type", "host", "headers", "path", "mode", "extra"];
                allowed.extend_from_slice(outbound::XHTTP_TUNING_KEYS);
                t.only_in("xhttpSettings", &allowed)?;
                if let Some(raw_extra) = t.0.get("extra").filter(|v| !v.is_null()) {
                    let obj = raw_extra.as_object().ok_or(FIELDS)?;
                    extra = outbound::xhttp_extra_from_obj(obj)?;
                }
                for key in outbound::XHTTP_TUNING_KEYS {
                    if matches!(*key, "mode" | "path") {
                        continue;
                    }
                    if let Some(val) = t.0.get(*key).filter(|v| !v.is_null()) {
                        let clean = outbound::xhttp_extra_field(key, val)?;
                        if let Some(existing) = extra.get(*key) {
                            if existing != &clean {
                                return Err(UNSUPPORTED.into());
                            }
                        } else {
                            extra.insert((*key).to_owned(), clean);
                        }
                    }
                }
                query += &param("mode", t.text("mode")?);
            }
            let headers = t.child("headers")?;
            let mut host = t.text("host")?;
            let mut extra_headers = extra
                .remove("headers")
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            for key in headers.0.keys() {
                if key.eq_ignore_ascii_case("Host") {
                    host = alias(host, headers.single(key)?)?;
                } else if network == "xhttp" {
                    let (k, v) = outbound::xhttp_header_entry(key, headers.single(key)?)?;
                    if extra_headers.len() >= 16 && !extra_headers.contains_key(&k) {
                        return Err(UNSUPPORTED.into());
                    }
                    if let Some(existing) = extra_headers.get(&k) {
                        if existing.as_str() != Some(v.as_str()) {
                            return Err(UNSUPPORTED.into());
                        }
                    } else {
                        extra_headers.insert(k, serde_json::Value::String(v));
                    }
                } else {
                    return Err(UNSUPPORTED.into());
                }
            }
            if !extra_headers.is_empty() {
                extra.insert("headers".into(), serde_json::Value::Object(extra_headers));
            }
            query += &param("host", host);
            query += &param("path", t.text("path")?);
            if network == "xhttp" && !extra.is_empty() {
                let encoded = serde_json::to_string(&extra).map_err(|_| FIELDS.to_owned())?;
                query += &param("extra", &encoded);
            }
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
        mask.only_in("finalmask", &["udp", "quicParams"])?;
        if !mask.0.contains_key("udp") {
            return Ok(String::new());
        }
        let items = mask.items("udp")?;
        if items.is_empty() {
            return Ok(String::new());
        }
        let [value] = items else {
            return Err(unsupported("finalmask", "udp"));
        };
        let item = Obj::new(value)?;
        item.only_in("udp", &["type", "settings"])?;
        item
    };
    if obfs.text("type")?.eq_ignore_ascii_case("none") {
        return Ok(String::new());
    }
    if obfs.text("type")? != "salamander" {
        return Err(unsupported("obfs", "type"));
    }
    let settings = if sing { obfs } else { obfs.child("settings")? };
    if !sing {
        settings.only_in("hysteriaObfs", &["password"])?;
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
    let Some(raw) = obj.0.get(key) else {
        return Ok(String::new());
    };
    if let Some(n) = raw.as_i64() {
        return if (0..=100_000).contains(&n) {
            Ok(param(name, &n.to_string()))
        } else {
            Err(FIELDS.into())
        };
    }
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
    server.only_in(
        "hysteriaServer",
        &["address", "port", "version", "auth", "password"],
    )?;
    stream.only_in(
        "streamSettings",
        &[
            "network",
            "security",
            "tlsSettings",
            "hysteriaSettings",
            "finalmask",
            "sockopt",
        ],
    )?;
    check_benign_sockopt(stream)?;
    let hy = stream.child("hysteriaSettings")?;
    hy.only_in("hysteriaSettings", &["version", "auth"])?;
    if !matches!(
        stream.text("network")?.to_ascii_lowercase().as_str(),
        "hysteria" | "hysteria2"
    ) || server.number("version", 2)? != 2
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
    quic.only_in(
        "quicParams",
        &[
            "bbrProfile",
            "congestion",
            "brutalUp",
            "brutalDown",
            "maxIdleTimeout",
            "keepAlivePeriod",
            "debug",
        ],
    )?;
    if quic.enabled("debug")? {
        return Err(unsupported("quicParams", "debug"));
    }
    let timeout = match quic.0.get("maxIdleTimeout") {
        None => String::new(),
        Some(serde_json::Value::String(s)) => param("quic_idle_timeout", s),
        Some(_) => number(quic, "maxIdleTimeout", "quic_idle_timeout")?,
    };
    let keepalive = match quic.0.get("keepAlivePeriod") {
        None => String::new(),
        Some(serde_json::Value::String(s)) => param("quic_keep_alive_period", s),
        Some(_) => number(quic, "keepAlivePeriod", "quic_keep_alive_period")?,
    };
    Ok(
        format!("hy2://{}@{}", escape(password), server.endpoint(false)?)
            + &xray_security(stream, true)?
            + &obfs(mask, false)?
            + &param("bbr_profile", quic.text("bbrProfile")?)
            + &param("congestion", quic.text("congestion")?)
            + &rate(quic, "brutalUp", "upmbps")?
            + &rate(quic, "brutalDown", "downmbps")?
            + &timeout
            + &keepalive,
    )
}
