//! Synthetic fixtures from ProfileTests.cs and JsonProfileTests.cs. No network or Xray process.
use super::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};

const ID: &str = "12345678-1234-4123-8123-123456789abc";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const PASSWORD: &str = "dummy-secret@#%+&:?/";
const HY: &str = "hy2://dummy-pass@node.example:443";
const TUNED: &str = "hysteria2://test@node.example:443?bbr_profile=aggressive&upmbps=60&downmbps=60&security=tls&sni=tls.example&quic_idle_timeout=60s&quic_keep_alive_period=15s";

fn vless(opts: &str) -> String {
    format!("vless://{ID}@node.example:8443?encryption=none&{opts}")
}

fn reality() -> String {
    format!("security=reality&sni=tls.example&fp=firefox&pbk={KEY}&sid=0102ff&spx=%2Fnews")
}

#[test]
fn embedded_xray_accepts_generated_configs() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let Some(path) = std::env::var_os("PSVPN_TEST_XRAY") else {
        return;
    };
    let ws = vless("type=ws&security=tls&sni=node.example&path=%2Fsocket&heartbeatPeriod=15");
    let hy_fm = json!({"quicParams":{"debug":false,"brutalUp":"100 mbps","bbrProfile":"aggressive","brutalDown":"100 mbps","congestion":"brutal","maxIdleTimeout":60,"keepAlivePeriod":15}});
    let hy_fm_enc = percent_encoding::utf8_percent_encode(
        &hy_fm.to_string(),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let hy_fm_link = format!("{HY}?sni=node.example&fm={hy_fm_enc}");
    let xhttp_extra = json!({
        "mode": "packet-up",
        "path": "/game",
        "headers": {"User-Agent": "PSVPN-Test"},
        "uplinkHTTPMethod": "GET",
        "xPaddingBytes": "100-1000",
        "noGRPCHeader": true,
        "noSSEHeader": false,
        "scMaxEachPostBytes": 1000000,
        "scMinPostsIntervalMs": "10-30",
        "scMaxBufferedPosts": 30,
        "scStreamUpServerSecs": "20-80",
        "uplinkDataPlacement": "cookie",
        "uplinkDataKey": "session",
        "uplinkChunkSize": 2048,
        "xmux": {"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 30}
    });
    let xhttp_encoded = percent_encoding::utf8_percent_encode(
        &xhttp_extra.to_string(),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let xhttp_link = vless(&format!(
        "type=xhttp&mode=packet-up&security=tls&sni=node.example&host=cdn.example&path=%2Fgame&extra={xhttp_encoded}"
    ));
    let obfs = format!("{TUNED}&obfs=salamander&obfs-password=sample");
    for link in [
        &ws,
        &xhttp_link,
        &hy_fm_link,
        HY,
        TUNED,
        &obfs,
        "socks5://127.0.0.1:2080",
    ] {
        let profile = parse(link).unwrap();
        let json = xray_config(&profile, 31555).unwrap();
        let mut child = Command::new(&path)
            .args(["run", "-test", "-format", "json", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(json.as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "Xray rejected {}",
            profile.protocol
        );
    }
}

fn rejected<T>(result: Result<T, String>) {
    let error = result.err().expect("unexpectedly accepted invalid data");
    assert!(!error.is_empty());
    for secret in ["://", "dummy-pass", "dummy-secret", ID, KEY] {
        assert!(!error.contains(secret));
    }
}

fn outbound(p: &Profile, expected: &str) -> Value {
    let copy = parse(&p.link).unwrap();
    assert!(
        copy.name == p.name
            && copy.host == p.host
            && copy.port == p.port
            && copy.protocol == p.protocol
    );
    let text = xray_config(&copy, 31415).unwrap();
    assert!(
        !text.contains("allowInsecure") && !text.contains("untrusted") && !text.contains("routing")
    );
    let mut cfg: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(cfg.as_object().unwrap().len(), 3);
    assert_eq!(
        cfg["log"],
        json!({"loglevel":"none","access":"none","error":"none"})
    );
    assert_eq!(
        cfg["inbounds"],
        json!([{"listen":"127.0.0.1","port":31415,"protocol":"socks","settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"}}])
    );
    assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
    let out = cfg["outbounds"][0].take();
    assert_eq!(out["protocol"], expected);
    assert_eq!(out["settings"]["address"], p.host);
    assert_eq!(out["settings"]["port"], p.port);
    out
}

#[test]
fn vision_and_transports() {
    let link = vless(&format!(
        "{}&type=tcp&flow=xtls-rprx-vision&headerType=none#%D0%9C%D1%81%D0%BA%201",
        reality()
    ));
    let p = parse(&format!("\u{feff} {link}\r\n")).unwrap();
    assert!(
        p.protocol == "VLESS"
            && p.port == 8443
            && p.host == "node.example"
            && p.name == "Мск 1"
            && p.link == link
    );
    let out = outbound(&p, "vless");
    assert!(
        out["settings"]
            == json!({"address":"node.example", "port":8443, "encryption":"none", "flow":"xtls-rprx-vision", "id":ID})
    );
    assert!(
        out["streamSettings"]
            == json!({"network":"tcp", "security":"reality", "realitySettings":{
        "serverName":"tls.example", "fingerprint":"firefox", "publicKey":KEY, "shortId":"0102ff", "spiderX":"/news"}})
    );
    let ws = parse(&vless("type=ws&security=tls&sni=tls.example&alpn=http%2F1.1&host=cdn.example%3A8443&path=%2Fa%3Fed%3D1024&allowInsecure=0")).unwrap();
    let stream = &outbound(&ws, "vless")["streamSettings"];
    assert_eq!(
        stream["tlsSettings"],
        json!({"serverName":"tls.example", "fingerprint":"chrome", "alpn":["http/1.1"]})
    );
    assert_eq!(
        stream["wsSettings"],
        json!({"host":"cdn.example:8443", "path":"/a?ed=1024"})
    );
    let grpc = parse(&vless(
        &(reality() + "&type=grpc&mode=multi&authority=alt.example&serviceName=sample%2Fname"),
    ))
    .unwrap();
    assert_eq!(
        outbound(&grpc, "vless")["streamSettings"]["grpcSettings"],
        json!({"authority":"alt.example", "serviceName":"sample/name", "multiMode":true})
    );
    let http = parse(&vless(
        &(reality() + "&type=xhttp&mode=packet-up&host=cdn.example&path=%2Fgame&extra=%7B%7D"),
    ))
    .unwrap();
    assert_eq!(
        outbound(&http, "vless")["streamSettings"]["xhttpSettings"],
        json!({"host":"cdn.example", "path":"/game", "mode":"packet-up"})
    );
}

#[test]
fn hysteria_and_socks_authentication() {
    let pin = "a".repeat(64);
    let node = parse(&format!("hysteria2://demo:dummy%40pass+1@[2001:db8::1]/?sni=tls.example&insecure=0&pinSHA256={pin}&obfs=salamander&obfs-password=demo%26key#Paris")).unwrap();
    assert!(
        node.protocol == "HY2"
            && node.host == "2001:db8::1"
            && node.port == 443
            && node.name == "Paris"
    );
    let out = outbound(&node, "hysteria");
    assert_eq!(out["settings"]["version"], 2);
    assert!(
        out["streamSettings"]
            == json!({"network":"hysteria", "security":"tls",
        "tlsSettings":{"serverName":"tls.example", "alpn":["h3"], "pinnedPeerCertSha256":pin},
        "hysteriaSettings":{"version":2,"auth":"demo:dummy@pass+1"},
        "finalmask":{"udp":[{"type":"salamander","settings":{"password":"demo&key"}}]}})
    );
    let local = parse("127.0.0.1:2080").unwrap();
    assert_eq!(local.protocol, "SOCKS5");
    assert_eq!(
        outbound(&local, "socks")["settings"],
        json!({"address":"127.0.0.1", "port":2080})
    );
    let node =
        parse("socks5://user%40demo:%22dummy-pass%22%3Ax@NODE.example:1080#dummy-pass").unwrap();
    let auth = &outbound(&node, "socks")["settings"];
    assert!(
        node.name == "node.example"
            && auth["user"] == "user@demo"
            && auth["pass"] == "\"dummy-pass\":x"
    );
    let encoded = STANDARD.encode("demo:dummy-pass");
    let node = parse(&format!("socks://{encoded}@127.0.0.1:1080#demo")).unwrap();
    assert!(node.name == node.host && outbound(&node, "socks")["settings"]["pass"] == "dummy-pass");
}

#[test]
fn hysteria_quic_aliases_and_limits() {
    let params = json!({"bbrProfile":"aggressive", "brutalUp":"60 mbps", "brutalDown":"60 mbps", "maxIdleTimeout":60, "keepAlivePeriod":15});
    let out = outbound(&parse(TUNED).unwrap(), "hysteria");
    assert_eq!(out["streamSettings"]["finalmask"]["quicParams"], params);
    assert_eq!(
        out["streamSettings"]["tlsSettings"]["serverName"],
        "tls.example"
    );
    let alias = TUNED
        .replace("hysteria2:", "hy2:")
        .replace("upmbps", "up_mbps")
        .replace("downmbps", "downMbps")
        .replace("bbr_profile", "bbrProfile")
        .replace("60s", "1m")
        .replace("15s", "15000ms");
    let links = format!(
        "{TUNED}\n{alias}\n{}",
        TUNED.replace("upmbps=60", "upmbps=30")
    );
    for text in [STANDARD.encode(&links), links] {
        assert_eq!(parse_list(&text).unwrap().0.len(), 2);
    }
    let node = parse(&format!("{TUNED}&obfs=salamander&obfs-password=sample")).unwrap();
    let mask = &outbound(&node, "hysteria")["streamSettings"]["finalmask"];
    assert_eq!(mask["quicParams"], params);
    assert_eq!(mask["udp"][0]["type"], "salamander");
    let node = parse(&format!("{HY}?upmbps=0&downmbps=0")).unwrap();
    assert!(outbound(&node, "hysteria")["streamSettings"]
        .get("finalmask")
        .is_none());
    let plain = parse(&format!("{HY}?alpn=H3&obfs=none")).unwrap();
    let plain_stream = &outbound(&plain, "hysteria")["streamSettings"];
    assert_eq!(plain_stream["tlsSettings"]["alpn"], json!(["h3"]));
    assert!(plain_stream.get("finalmask").is_none());
    rejected(parse(&format!("{HY}?obfs=none&obfs-password=x")));
    for opt in [
        "bbr_profile=bogus",
        "upmbps=one",
        "upmbps=-1",
        "upmbps=100001",
        "downmbps=",
        "upmbps=1&up_mbps=2",
        "quic_idle_timeout=3s",
        "quic_idle_timeout=121s",
        "quic_keep_alive_period=1s",
        "quic_keep_alive_period=61s",
        "quic_keep_alive_period=2500ms",
        "quic_idle_timeout=0.5s",
        "quic_idle_timeout=5days",
        "quic_invalid=4",
    ] {
        rejected(parse(&format!("{HY}?{opt}")));
    }
    rejected(parse(&format!("{TUNED}&insecure=1")));
}

#[test]
fn subscriptions() {
    let a = vless("security=tls&type=ws");
    let b = vless("type=ws&security=tls");
    let mixed = format!("\u{feff}# example\r\ninvalid\nss://unsupported\n{HY}?insecure=1\n{HY}#Лондон 🎮\r\n{HY}#alias\nsocks5://127.0.0.1:2080\r127.0.0.1:2080\n{a}\n{b}");
    let mut safe = URL_SAFE_NO_PAD.encode(&mixed);
    safe.insert_str(30, "\r\n");
    for text in [STANDARD.encode(&mixed), safe, mixed] {
        let (nodes, json) = parse_list(&text).unwrap();
        assert!(!json && nodes.len() == 3 && nodes[0].name == "Лондон 🎮");
        assert_eq!(
            nodes
                .iter()
                .map(|n| n.protocol.as_str())
                .collect::<Vec<_>>(),
            ["HY2", "SOCKS5", "VLESS"]
        );
    }
    let html = format!("<!DOCTYPE html>\n{HY}\n</html>");
    for input in [
        "",
        "bad!",
        "/w==",
        &html,
        &STANDARD.encode(&html),
        &format!("{{\n{HY}\n}}"),
        &format!("{HY}?insecure=1"),
        &"a".repeat(MAX_LIST + 1),
        &"test:1\n".repeat(MAX_ATTEMPTS + 1),
    ] {
        rejected(parse_list(input));
    }
    let many: Vec<_> = (1..=1001)
        .map(|n| format!("socks5://proxy.example:{n}"))
        .collect();
    rejected(parse_list(&many.join("\n")));
    rejected(parse_list(&json!(many).to_string()));
    assert!(!parse_list("[::1]:1080").unwrap().1);
}

#[test]
fn invalid_links_are_redacted_and_saved_links_rechecked() {
    for link in [
        "",
        "http://dummy-pass@invalid.example:443",
        "127.1:1080",
        "0x7f000001:1080",
        "addr:0",
        "addr:65536",
        "[::1]",
        "host:80/path",
        "socks://dummy-pass:@host:1080",
        "socks5://x:y@dummy-pass@host:1080",
        "socks://host:80?tls=1",
        &format!("\n{HY}\n{HY}"),
    ] {
        rejected(parse(link));
    }
    for option in [
        "insecure=true",
        "insecure=0&Insecure=1",
        "pinSHA256=abc",
        "obfs=salamander",
        "obfs-password=x",
        "sni=%0D%0A",
        "sni=%ff",
        "sni=%",
        "masterKeyLog=out",
        "sni=fromMITM",
        "security=none",
    ] {
        rejected(parse(&format!("{HY}?{option}")));
    }
    for option in [
        "security=none",
        "security=tls&allowInsecure=1",
        &format!("security=tls&pbk={KEY}"),
        "security=tls&upmbps=60",
        "security=reality&sni=tls.example",
        "security=tls&type=ws&host=cdn.example%0D%0AInjected",
        "security=tls&type=ws&path=file%3A%2F%2Ffoo",
        "security=tls&fp=unsafe",
        "security=tls&type=unknown",
        "security=tls&security=none",
        &reality().replace("0102ff", "abc"),
    ] {
        rejected(parse(&vless(option)));
    }
    for option in [
        "&type=ws",
        "&type=grpc&flow=xtls-rprx-vision",
        "&type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D",
        "&pqv=invalid",
    ] {
        rejected(parse(&vless(&(reality() + option))));
    }
    for link in [
        format!("{HY}#dummy-pass"),
        vless(&format!("{}#{ID}", reality())),
        format!("{HY}#https%3A%2F%2Fexample.org"),
        format!("{HY}#text\u{202e}abc"),
    ] {
        assert!(parse(&link).unwrap().name == "node.example");
    }
    let mut node = parse(HY).unwrap();
    rejected(xray_config(&node, 0));
    node.host = "other.example".into();
    rejected(xray_config(&node, 2080));
    node.link = format!("{HY}?insecure=1");
    rejected(xray_config(&node, 2080));
}

fn imported(text: &str) -> Vec<Profile> {
    let (nodes, from_json) = parse_list(text).unwrap();
    assert!(from_json);
    nodes
}

#[test]
fn json_configs_legacy_users_labels_and_isolation() {
    let stream = json!({"network":"raw", "security":"reality", "realitySettings":{
        "password":KEY, "shortId":"ff00", "serverName":"sni.example", "fingerprint":"firefox", "spiderX":"/abc"}});
    let legacy = json!({"protocol":"vless", "tag":"proxy", "streamSettings":stream, "settings":{"vnext":[
        {"address":"NODE.example","port":"443","users":[{"id":ID,"flow":"xtls-rprx-vision","level":0,"email":"untrusted"}]},
        {"address":"second.example","port":9443,"users":[{"id":ID},{"id":"22445678-1234-4123-8123-123456789abc"}]}]}});
    let flat = json!({"protocol":"vless", "settings":{"address":"node.example", "port":443, "id":ID, "encryption":"none", "flow":"xtls-rprx-vision"}, "streamSettings":stream});
    let configs = json!([
        {"remarks":"Москва + 1", "inbounds":[{"tag":"untrusted"}], "routing":{"rules":"untrusted"}, "log":{"access":"untrusted"},
            "outbounds":[legacy, {"protocol":"freedom"}, {"protocol":"blackhole"}]},
        {"remarks":"Duplicate", "outbounds":[flat]},
        {"remarks":"Berlin", "outbounds":[{"protocol":"socks","settings":{"address":"::1","port":1080}}]}
    ]).to_string();
    for input in [format!("\u{feff} {configs}"), STANDARD.encode(&configs)] {
        let nodes = imported(&input);
        assert_eq!(nodes.len(), 4);
        assert!(
            nodes[0].name == "Москва + 1"
                && nodes[1].host == "second.example"
                && nodes[2].port == 9443
                && nodes[3].host == "::1"
                && nodes[3].name == "Berlin"
        );
        let out = outbound(&nodes[0], "vless");
        assert_eq!(out["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(out["streamSettings"]["network"], "tcp");
        assert!(out["streamSettings"]["realitySettings"]["publicKey"] == KEY);
        assert_eq!(out["streamSettings"]["realitySettings"]["shortId"], "ff00");
    }
    assert!(
        imported(&flat.to_string().replace("password", "publicKey"))[0]
            .link
            .starts_with("vless://")
    );
}

#[test]
fn json_transports_and_escaping() {
    let settings = json!({"address":"node.example","port":443,"id":ID});
    let tls = json!({"serverName":"cdn.example","allowInsecure":false,"alpn":["http/1.1"],"pinnedPeerCertSha256":"a".repeat(64)});
    let ws = json!({"headers":{"Host":"cdn.example:8443"},"path":"/a+?ed=1024&x=%23"});
    let grpc = json!({"multiMode":true,"authority":"alias.example","serviceName":"a/b&c"});
    let xhttp = json!({"host":"edge.example","path":"/game","mode":"packet-up","extra":{}});
    let nodes = imported(&json!([
        {"protocol":"vless","settings":settings,"streamSettings":{"network":"ws","security":"tls","tlsSettings":tls,"wsSettings":ws}},
        {"protocol":"vless","settings":settings,"streamSettings":{"network":"grpc","security":"tls","grpcSettings":grpc}},
        {"protocol":"vless","settings":settings,"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":xhttp}}
    ]).to_string());
    assert_eq!(nodes.len(), 3);
    let stream = &outbound(&nodes[0], "vless")["streamSettings"];
    assert_eq!(stream["wsSettings"]["host"], ws["headers"]["Host"]);
    assert_eq!(stream["wsSettings"]["path"], ws["path"]);
    assert_eq!(
        stream["tlsSettings"]["pinnedPeerCertSha256"],
        tls["pinnedPeerCertSha256"]
    );
    assert_eq!(
        outbound(&nodes[1], "vless")["streamSettings"]["grpcSettings"],
        grpc
    );
    assert_eq!(
        outbound(&nodes[2], "vless")["streamSettings"]["xhttpSettings"]["mode"],
        "packet-up"
    );
    let extra = json!({
        "headers": {"User-Agent": "PSVPN-Test"},
        "uplinkHTTPMethod": "GET",
        "xPaddingBytes": "100-1000",
        "noGRPCHeader": true,
        "scMaxEachPostBytes": 1000000,
        "scMinPostsIntervalMs": "10-30",
        "scMaxBufferedPosts": 30,
        "xmux": {"maxConcurrency": "16-32", "hKeepAlivePeriod": 30}
    });
    let from_extra = json!({"protocol":"vless","settings":settings,"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"host":"edge.example","path":"/game","mode":"packet-up","extra":extra}}});
    let from_flat = json!({"protocol":"vless","settings":settings,"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"host":"edge.example","path":"/game","mode":"packet-up","headers":{"User-Agent":"PSVPN-Test"},"uplinkHTTPMethod":"GET","xPaddingBytes":"100-1000","noGRPCHeader":true,"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":"10-30","scMaxBufferedPosts":30,"xmux":{"maxConcurrency":"16-32","hKeepAlivePeriod":30}}}});
    let extra_encoded = percent_encoding::utf8_percent_encode(
        &extra.to_string(),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let link_extra = vless(&format!(
        "type=xhttp&mode=packet-up&security=tls&host=edge.example&path=%2Fgame&extra={extra_encoded}"
    ));
    let mut extra_nodes = imported(&json!([from_extra, from_flat]).to_string());
    assert_eq!(extra_nodes.len(), 1);
    let extra_out = outbound(&extra_nodes.remove(0), "vless");
    assert_eq!(extra_out["streamSettings"]["xhttpSettings"]["extra"], extra);
    let link_out = outbound(&parse(&link_extra).unwrap(), "vless");
    assert_eq!(link_out["streamSettings"]["xhttpSettings"]["extra"], extra);
    // Unsafe extra fields stay rejected in both links and JSON.
    for bad in [
        json!({"downloadSettings":{}}),
        json!({"unknownKey":1}),
        json!({"uplinkHTTPMethod":"TRACE"}),
        json!({"xPaddingBytes":"1000-100"}),
        json!({"scMaxBufferedPosts":-1}),
        json!({"headers":{"User-Agent":"bad\r\nheader"}}),
        json!({"xmux":{"unknown":1}}),
    ] {
        let enc = percent_encoding::utf8_percent_encode(
            &bad.to_string(),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        rejected(parse(&vless(&format!(
            "type=xhttp&security=tls&extra={enc}"
        ))));
        rejected(parse_list(&json!({"protocol":"vless","settings":settings,"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"extra":bad}}}).to_string()));
    }
    // Conflicting duplicate key between top-level xhttpSettings and extra is rejected.
    rejected(parse_list(&json!({"protocol":"vless","settings":settings,"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"uplinkHTTPMethod":"GET","extra":{"uplinkHTTPMethod":"POST"}}}}).to_string()));
}

#[test]
fn json_sing_and_xray_equivalence() {
    let socks = json!({"protocol":"socks","settings":{"servers":[
        {"address":"local.example","port":1080,"users":[{"user":"demo:1","pass":PASSWORD}]}, {"address":"127.0.0.1","port":2080}]}});
    let hy = json!({"protocol":"hysteria","tag":"HY2","settings":{"address":"2001:db8::1","port":443,"version":2},
        "streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":PASSWORD},
        "finalmask":{"udp":[{"type":"salamander","settings":{"password":"demo&key"}}]}}});
    let tls = json!({"enabled":true,"insecure":false});
    let nodes = imported(&json!({"outbounds":[
        {"type":"selector","outbounds":["local"]},{"type":"direct"},{"type":"block"},socks,hy,
        {"type":"socks","version":"5","server":"127.0.0.1","server_port":2080},
        {"type":"hysteria2","server":"2001:db8::1","server_port":443,"password":PASSWORD,"tls":tls,"obfs":{"type":"salamander","password":"demo&key"}},
        {"type":"vless","tag":"Tokyo","server":"tokyo.example","server_port":443,"uuid":ID,"flow":"xtls-rprx-vision",
            "tls":{"enabled":true,"server_name":"sni.example","reality":{"enabled":true,"public_key":KEY,"short_id":"ff00"},"utls":{"enabled":true,"fingerprint":"firefox"}}},
        {"type":"vless","server":"cdn.example","server_port":443,"uuid":ID,"tls":tls,"transport":{"type":"ws","path":"/ws","headers":{"Host":["other.example"]}}}
    ]}).to_string());
    assert_eq!(nodes.len(), 5);
    assert!(nodes[2].name == "HY2" && nodes[3].name == "Tokyo" && nodes[4].host == "cdn.example");
    let account = &outbound(&nodes[0], "socks")["settings"];
    assert!(account["user"] == "demo:1" && account["pass"] == PASSWORD);
    let stream = &outbound(&nodes[2], "hysteria")["streamSettings"];
    assert!(stream["hysteriaSettings"]["auth"] == PASSWORD && stream.get("finalmask").is_some());
    let links = imported(
        r#"["socks5://a.example:1080#First", "socks://A.example:1080#Second", "invalid"]"#,
    );
    assert!(links.len() == 1 && links[0].name == "First");

    let sing = json!({"type":"hysteria2","server":"node.example","server_port":443,"password":"test",
        "tls":{"enabled":true,"server_name":"tls.example"},"up_mbps":60,"down_mbps":60,"bbr_profile":"aggressive","quic_idle_timeout":"1m","quic_keep_alive_period":"15s"});
    let xray = outbound(&parse(TUNED).unwrap(), "hysteria");
    let nodes = imported(&json!([sing, xray]).to_string());
    assert!(nodes.len() == 1 && outbound(&nodes[0], "hysteria") == xray);
    rejected(parse_list(&xray.to_string().replace("60 mbps", "60 gbps")));
    rejected(parse_list(
        &xray
            .to_string()
            .replace("\"bbrProfile\"", "\"debug\":true,\"bbrProfile\""),
    ));
    rejected(parse_list(&sing.to_string().replace("15s", "999s")));
}

#[test]
fn json_allowlist_and_document_limits() {
    let ok = json!({"protocol":"vless","settings":{"address":"demo.example","port":443,"id":ID},
        "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"allowInsecure":false},"wsSettings":{"path":"/ws"}}}).to_string();
    for text in [
        "{}",
        "[]",
        r#"{"dummy-secret":"#,
        r#"{"outbounds":[{"protocol":"freedom"}]}"#,
        r#"{"type":"socks","server":"bad.example","server_port":1080,"detour":"chain"}"#,
        r#"{"type":"socks","server":"bad.example","server_port":1080,"version":4}"#,
        r#"{"protocol":"socks","settings":{"servers":[{"address":"bad.example","port":1080,"users":[{}]}]}}"#,
        r#"["bad.example:1080#https://dummy-secret"]"#,
        r#"{"type":"hysteria2","server":"bad.example","server_port":443,"password":"dummy-secret","tls":{"enabled":true,"insecure":true}}"#,
    ] {
        rejected(parse_list(text));
    }
    for (from, to) in [
        ("false", "true"),
        ("false", r#""false""#),
        ("false", r#"false,"masterKeyLog":"dummy-secret""#),
        ("false", r#"false,"certificates":[{}]"#),
        ("false", r#"true,"allowInsecur\u0065":false"#),
        (r#""tls""#, r#""none""#),
        (r#""tls""#, r#""reality""#),
        (r#""path""#, r#""headers":{"X-Other":"x"},"path""#),
        ("demo.example", "dummy-secret@other.example"),
        ("demo.example", "demo.example?insecure=1"),
        ("443", "65536"),
        (
            r#""network""#,
            r#""sockopt":{"dialerProxy":"chain"},"network""#,
        ),
        (
            r#""protocol""#,
            r#""proxySettings":{"tag":"chain"},"protocol""#,
        ),
    ] {
        rejected(parse_list(&ok.replace(from, to)));
    }
    for text in [
        format!(r#"{{"inbounds":[{ok}]}}"#),
        format!(r#"{{"outbounds":[{ok}],"ignored":{{"__type":null}}}}"#),
        format!(r#"[{{"\u0024type":"dummy-secret"}},{ok}]"#),
        format!(r#"[{{"__\u0074ype":"dummy-secret"}},{ok}]"#),
        format!(r#"[{{"Name":1,"n\u0061me":2}},{ok}]"#),
        format!("[{ok},{}{}]", "[".repeat(32), "]".repeat(32)),
        format!("[{}{ok}]", "null,".repeat(150_000)),
        format!("{}{ok}", " ".repeat(MAX_LIST)),
        format!("{ok}{{}}"),
        json!(vec!["socks5://test.example:80"; MAX_ATTEMPTS + 1]).to_string(),
    ] {
        rejected(parse_list(&text));
    }
    assert_eq!(
        imported(&format!("[{},{}]", ok.replace("false", "true"), ok)).len(),
        1
    );
    let empty_socks = json!({"protocol":"socks","settings":{"address":"socks.example","port":1080},
        "streamSettings":{"network":"tcp","security":"none","tcpSettings":{},"sockopt":{}}})
    .to_string();
    assert_eq!(imported(&empty_socks).len(), 1);
    rejected(parse_list(
        &empty_socks.replace(r#""sockopt":{}"#, r#""sockopt":{"mark":1}"#),
    ));
    let benign = json!({"protocol":"vless","sendThrough":"","targetStrategy":"AsIs",
        "settings":{"address":"demo.example","port":443,"id":ID},
        "streamSettings":{"network":"xhttp","security":"tls",
            "tlsSettings":{"serverName":"demo.example","disableSystemRoot":false,"certificates":[]},
            "sockopt":{"tcpNoDelay":true,"tcpFastOpen":false,"mark":0,"tproxy":"off","domainStrategy":"UseIPv4"},
            "xhttpSettings":{"host":"edge.example","path":"/game","mode":"packet-up","extra":{"downloadSettings":null,"uplinkHTTPMethod":"GET"}}}})
    .to_string();
    assert_eq!(imported(&benign).len(), 1);
    let err = parse_list(&benign.replace(r#""targetStrategy":"AsIs""#, r#""unknownOption":1"#))
        .err()
        .unwrap();
    assert!(err.contains("outbound.unknownOption"), "got: {err}");
    let err = parse_list(&benign.replace(r#""tcpNoDelay":true"#, r#""dialerProxy":"chain""#))
        .err()
        .unwrap();
    assert!(err.contains("sockopt.dialerProxy"), "got: {err}");
    let balancer = json!({
        "remarks": "Авто выбор 1",
        "outbounds": [
            {"protocol":"vless","tag":"fi-node","settings":{"address":"fi02.node.example","port":8443,"id":ID},"streamSettings":{"network":"tcp","security":"tls"}},
            {"protocol":"vless","tag":"proxy-2","settings":{"address":"nl01.node.example","port":8443,"id":ID},"streamSettings":{"network":"tcp","security":"tls"}}
        ]
    }).to_string();
    let (nodes, _, report) = parse_list_with_report(&balancer).unwrap();
    assert_eq!(report.skipped, 0);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "Авто выбор 1 · fi-node");
    assert_eq!(nodes[1].name, "Авто выбор 1 · nl01");
    let partial = json!([
        {"protocol":"vless","settings":{"address":"ok.example","port":443,"id":ID},"streamSettings":{"network":"tcp","security":"tls"}},
        {"protocol":"hysteria2","settings":{"version":2,"address":"bad.example","port":443},"streamSettings":{"network":"hysteria2","security":"tls","hysteriaSettings":{"version":2,"auth":"dummy"},"finalmask":{"quicParams":{"unknownHy":1}}}}
    ]).to_string();
    let (nodes, _, report) = parse_list_with_report(&partial).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(report.skipped, 1);
    assert!(report
        .first_error
        .as_deref()
        .unwrap()
        .contains("quicParams.unknownHy"));
    let hy_json = json!({
        "protocol":"hysteria2",
        "settings":{"version":2,"address":"hy.node.example","port":443},
        "streamSettings":{
            "network":"hysteria","security":"tls",
            "tlsSettings":{"serverName":"hy.node.example","fingerprint":"chrome","alpn":["h3"],"enableSessionResumption":false},
            "hysteriaSettings":{"version":2,"auth":"dummy-hy"},
            "sockopt":{"tcpNoDelay":true,"dialerProxy":"","acceptProxyProtocol":false,"V6Only":false,"tcpcongestion":"bbr","tcpMaxSeg":1440,"tcpWindowClamp":600,"happyEyeballs":{"tryDelayMs":250,"prioritizeIPv6":false,"interleave":2,"maxConcurrentTry":4}},
            "finalmask":{"udp":[],"quicParams":{"bbrProfile":"aggressive","congestion":"brutal","maxIdleTimeout":"60s","keepAlivePeriod":"15s","debug":false}}
        }
    }).to_string();
    let hy_nodes = imported(&hy_json);
    assert_eq!(hy_nodes.len(), 1);
    let hy_out = outbound(&hy_nodes[0], "hysteria");
    assert_eq!(
        hy_out["streamSettings"]["finalmask"]["quicParams"]["maxIdleTimeout"],
        60
    );
    assert_eq!(
        hy_out["streamSettings"]["finalmask"]["quicParams"]["keepAlivePeriod"],
        15
    );
    assert_eq!(
        hy_out["streamSettings"]["finalmask"]["quicParams"]["congestion"],
        "brutal"
    );
    // Balancer configs are skipped when standalone configs exist in the same JSON array.
    let mixed_bal = json!([
        {"remarks":"Авто выбор","routing":{"balancers":[{"tag":"bal"}]},"observatory":{"subjectSelector":["p"]},
            "outbounds":[{"protocol":"vless","settings":{"address":"dup.example","port":443,"id":ID},"streamSettings":{"network":"tcp","security":"tls"}}]},
        {"remarks":"Single","outbounds":[{"protocol":"vless","settings":{"address":"solo.example","port":443,"id":ID},"streamSettings":{"network":"tcp","security":"tls"}}]}
    ]).to_string();
    let (only_solo, _, report) = parse_list_with_report(&mixed_bal).unwrap();
    assert_eq!(only_solo.len(), 1);
    assert_eq!(only_solo[0].name, "Single");
    assert_eq!(report.skipped, 0);
    let hy_fm = json!({"quicParams":{"debug":false,"brutalUp":"100 mbps","bbrProfile":"aggressive","brutalDown":"100 mbps","congestion":"brutal","maxIdleTimeout":60,"keepAlivePeriod":15}});
    let hy_fm_enc = percent_encoding::utf8_percent_encode(
        &hy_fm.to_string(),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let hy_fm_out = outbound(
        &parse(&format!("{HY}?sni=node.example&fm={hy_fm_enc}")).unwrap(),
        "hysteria",
    );
    assert_eq!(
        hy_fm_out["streamSettings"]["finalmask"]["quicParams"]["congestion"],
        "brutal"
    );
    assert_eq!(
        hy_fm_out["streamSettings"]["finalmask"]["quicParams"]["brutalUp"],
        "100 mbps"
    );
    rejected(parse(&format!(
        "{HY}?fm=%7B%22quicParams%22%3A%7B%22debug%22%3Atrue%7D%7D"
    )));
    let ws_hb = outbound(
        &parse(&vless(
            "type=ws&security=tls&sni=node.example&path=%2Fws&heartbeatPeriod=15",
        ))
        .unwrap(),
        "vless",
    );
    assert_eq!(ws_hb["streamSettings"]["wsSettings"]["heartbeatPeriod"], 15);
    assert!(hy_out["streamSettings"]["finalmask"].get("udp").is_none());
}
