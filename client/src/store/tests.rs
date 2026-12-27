//! Offline fixtures only. Never call the default load/save path or a live endpoint.
use super::{file::*, subscription::*, *};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs, io, os::windows::fs::OpenOptionsExt, path::PathBuf};
use uuid::Uuid;

const LINK: &str = "hy2://fixture-key@node.example.invalid:443#Demo";
const URL: &str = "https://feed.example.invalid/list?token=fixture-token";
const LEGACY: &str = r#"{"Groups":[{"Name":"Тест","Url":null,"Links":["socks5://127.0.0.1:2080"],"UtcTicks":638900000000000000,"Client":2,"FromJson":true}],"SelectedLink":"socks5://127.0.0.1:2080","AdapterId":"fixture-id"}"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("psvpn-test-{:032x}", random_id().unwrap())))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rejected<T>(result: Result<T, String>, expected: &str) {
    let error = result.err().expect("expected failure");
    for marker in ["fixture-", "://", "example.invalid", "01234567"] {
        assert!(!error.contains(marker));
    }
    assert!(error.contains(expected));
}

#[test]
fn builtin_selection_roundtrips_without_importable_link() -> io::Result<()> {
    let dir = Fixture::new();
    let path = dir.0.join("test.dat");
    let mut s = Store::default();
    s.add_builtin();
    let link = &s.groups[0].nodes[0].link;
    assert!(import(link, 0).is_err());
    s.selected_link = Some(link.clone());
    s.zapret = Some(serde_json::from_str(
        r#"{
        "current":{"strategy":"Alt2","game":"Light"},
        "previous":{"strategy":"General","game":"Standard"},
        "region":1
    }"#,
    )?);
    save_to(&path, &s)?;
    let stored = load_from(&path)?;
    assert!(stored.groups.is_empty());
    assert_eq!(stored.selected_link, s.selected_link);
    assert_eq!(stored.zapret, s.zapret);
    let restored = stored.zapret.unwrap().restore().unwrap();
    assert_eq!(restored.current.label(), "General · UDP обычный");
    assert!(restored.previous.is_none());
    assert!(!String::from_utf8_lossy(&dpapi(&fs::read(&path)?, false)?).contains("permission"));
    Ok(())
}

#[test]
fn dpapi_roundtrip_and_atomic_replacement() -> io::Result<()> {
    let dir = Fixture::new();
    let path = dir.0.join("test.dat");
    let mut store = load_from(&path)?;
    assert!(store.groups.is_empty());
    assert!(!dir.0.exists());
    store
        .groups
        .push(import("socks5://127.0.0.1:2080", 0).unwrap());
    let mut group = import_with(
        &format!("\u{feff}  {LINK}\r\nsocks5://127.0.0.1:2080"),
        1,
        |_, _| panic!("local import started HTTP"),
    )
    .unwrap();
    assert_eq!(group.name, "Demo");
    assert!(group.url.is_none() && group.client == 0 && !group.from_json);
    group.name = "Тест".into();
    group.url = Some(URL.into());
    group.client = 2;
    group.from_json = true;
    let ticks = group.utc_ticks;
    store.groups.push(group);
    store.selected_link = Some(LINK.into());
    store.adapter_id = Some("fixture-adapter".into());
    store.compact = true;
    save_to(&path, &store)?;
    let bytes = fs::read(&path)?;
    for marker in ["fixture-", "example.invalid", "Demo"] {
        assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    }
    let mut loaded = load_from(&path)?;
    assert!(loaded.compact);
    let group = &loaded.groups[1];
    assert!(group.nodes.len() == 2 && group.nodes[0].link == LINK && group.name == "Тест");
    assert!(group.url.as_deref() == Some(URL) && group.client == 2 && group.from_json);
    assert_eq!(group.utc_ticks, ticks);
    assert!(loaded.selected_link == store.selected_link && loaded.adapter_id == store.adapter_id);
    loaded.adapter_id = Some("changed".into());
    save_to(&path, &loaded)?;
    loaded.adapter_id = None;
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)?;
    assert!(save_to(&path, &loaded).is_err());
    drop(lock);
    loaded.groups[1].nodes[0].link = "fixture-invalid".into();
    assert!(save_to(&path, &loaded).is_err());
    assert_eq!(load_from(&path)?.adapter_id.as_deref(), Some("changed"));
    assert_eq!(fs::read_dir(&dir.0)?.count(), 1);
    save_to(&path, &Store::default())?;
    assert!(load_from(&path)?.groups.is_empty());
    Ok(())
}

#[test]
fn legacy_fields_and_corruption() -> io::Result<()> {
    let dir = Fixture::new();
    fs::create_dir(&dir.0)?;
    let path = dir.0.join("legacy.dat");
    let mut bytes = dpapi(LEGACY.as_bytes(), true)?;
    fs::write(&path, &*bytes)?;
    let store = load_from(&path)?;
    assert!(!store.compact);
    assert!(fs::read(&path)? == *bytes);
    let group = &store.groups[0];
    assert!(group.name == "Тест" && group.from_json && group.client == 2);
    assert_eq!(group.utc_ticks, 638900000000000000);
    assert_eq!(group.nodes[0].port, 2080);
    assert!(store.selected_link.as_ref() == Some(&group.nodes[0].link));
    save_to(&path, &store)?;
    assert!(*dpapi(&fs::read(&path)?, false)? == LEGACY.as_bytes());
    for old in [
        LEGACY.replace(",\"Client\":2,\"FromJson\":true", ""),
        LEGACY.replace("\"Client\":2", "\"Client\":999"),
    ] {
        fs::write(&path, &*dpapi(old.as_bytes(), true)?)?;
        assert_eq!(load_from(&path)?.groups[0].client, 0);
    }
    let index = bytes.len() / 2;
    bytes[index] ^= 1;
    fs::write(&path, &*bytes)?;
    assert!(load_from(&path).is_err());
    assert!(fs::read(&path)? == *bytes);
    fs::write(&path, [])?;
    assert!(load_from(&path).is_err());
    for bad in [
        LEGACY.replace("638900000000000000", "-1"),
        LEGACY.replace("null", "\"http://feed.example.invalid\""),
        LEGACY.replace("[\"socks5://127.0.0.1:2080\"]", "[]"),
    ] {
        fs::write(&path, &*dpapi(bad.as_bytes(), true)?)?;
        assert!(load_from(&path).is_err());
    }
    Ok(())
}

#[test]
fn unsafe_addresses_are_never_requested() {
    for text in [
        "http://feed.example.invalid/",
        "https://",
        "https:///feed.example.invalid/",
        "https://user@feed.example.invalid/",
        "https://@feed.example.invalid/",
        "https://bad host/",
        "https://invalid..host/",
        "https://invalid!host/",
        "https://feed.example.invalid:0",
        "https://feed.example.invalid/\nfixture-key",
        "https://feed.example.invalid/%ZZ",
        "https://feed.example.invalid/\\test",
    ] {
        rejected(
            import_with(text, 2, |_, _| panic!("invalid address sent")),
            "HTTPS",
        );
    }
}

#[test]
fn stable_host_scoped_hwid_and_presets() {
    let guid = Uuid::parse_str("01234567-89ab-cdef-0123-456789abcdef").unwrap();
    let origin = parse_url(URL).unwrap();
    let hwid = device_id(&origin, guid).unwrap();
    assert!(hwid == "ee4328193e1d762cb91eaec18a89fa5e8ab0fecdac79496529d1811b20b01fc0");
    assert!(
        hwid == device_id(
            &parse_url("https://FEED.example.invalid.:444/new-token").unwrap(),
            guid
        )
        .unwrap()
    );
    assert!(
        hwid != device_id(&parse_url("https://other.example.invalid/").unwrap(), guid).unwrap()
    );
    assert!(hwid != device_id(&origin, Uuid::from_u128(1)).unwrap());
    assert!(device_id(&origin, Uuid::nil()).is_err());
    let idn = parse_url("https://пример.рф/").unwrap();
    let ascii = parse_url("https://xn--e1afmkfd.xn--p1ai/").unwrap();
    assert!(device_id(&idn, guid).unwrap() == device_id(&ascii, guid).unwrap());
    for (client, agent) in [
        (0, "PSVPN/1.0 (Windows; v2rayN-compatible)"),
        (1, "Happ/3.13.0"),
        (2, "INCY/3.9.11/windows"),
    ] {
        let (ua, data) = headers(client, &hwid, "10.0.19045.0");
        assert_eq!(ua, agent);
        assert_eq!(data.contains("X-Client: INCY"), client == 2);
        assert_eq!(data.contains("X-App-Version: 3.9.11"), client == 2);
        assert!(data.contains(&format!("X-HWID: {hwid}\r\n")) && !data.contains("01234567"));
        assert!(
            data.contains("X-Ver-OS: 10.0.19045.0")
                && data.contains("X-Device-OS: Windows")
                && data.contains("X-Device-Model: PC")
        );
        assert!(!data.contains("Cookie"));
    }
}

#[test]
fn offline_subscription_redirect_and_base64_json() {
    let json = r#"[{"remarks":"Berlin","outbounds":[{"protocol":"socks","settings":{"address":"socks.example.invalid","port":1080}}]}]"#;
    for client in [1, 2] {
        let mut calls = 0;
        let encoded = STANDARD.encode(json);
        let group = import_with(URL, client, |origin, preset| {
            assert_eq!(preset, client);
            fetch(origin, |target| {
                calls += 1;
                if calls == 1 {
                    assert!(target.starts_with("/list?"));
                    Ok(Response {
                        status: 307,
                        headers: "location: /new#fragment\r\n".into(),
                        body: &[][..],
                    })
                } else {
                    assert!(target == "/new");
                    Ok(Response {
                        status: 200,
                        headers: "X-HWID-Limit: false\r\n".into(),
                        body: encoded.as_bytes(),
                    })
                }
            })
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert!(group.from_json && group.client == client && group.url.as_deref() == Some(URL));
        assert!(group.name == "feed.example.invalid" && group.nodes[0].name == "Berlin");
    }
}

#[test]
fn unsafe_redirects_and_loops_stop_before_next_get() {
    let origin = parse_url(URL).unwrap();
    for dest in [
        "https://other.example.invalid/",
        "http://feed.example.invalid/",
        "https://feed.example.invalid:444/",
        "//other.example.invalid/",
        "https://@feed.example.invalid/",
        "//user@feed.example.invalid/",
        "//u:p@feed.example.invalid/",
        "/loop",
    ] {
        let mut calls = 0;
        let result = fetch(&origin, |_| {
            calls += 1;
            Ok(Response {
                status: 302,
                headers: format!("Location: {dest}\r\n"),
                body: LINK.as_bytes(),
            })
        });
        rejected(result, "Перенаправление");
        assert_eq!(calls, if dest == "/loop" { 4 } else { 1 });
    }
}

#[test]
fn flags_and_response_limits() {
    let origin = parse_url(URL).unwrap();
    let get = |status, headers: &str, body: &[u8]| {
        fetch(&origin, |_| {
            Ok(Response {
                status,
                headers: headers.into(),
                body,
            })
        })
    };
    for status in [200, 404] {
        for flag in [
            "x-hwid-max-devices-reached",
            "X-HWID-Limit",
            "x-hwid-limit-exceeded",
        ] {
            rejected(
                get(
                    status,
                    &format!("{flag}: false\r\n{flag}: TRUE\r\n"),
                    LINK.as_bytes(),
                ),
                "лимит устройств",
            );
        }
        rejected(get(status, "x-hwid-not-supported: true", &[]), "не принял");
    }
    rejected(
        get(403, "HTTP/1.1 403 fixture-token", LINK.as_bytes()),
        "403",
    );
    rejected(get(200, "Content-Length: 2097153", &[]), "2 МБ");
    rejected(get(200, "Content-Length: 1", &vec![0; 2097153]), "2 МБ");
    rejected(get(200, "", &[255]), "UTF-8");
    let usage =
        Usage::parse("upload=100; download=400; total=1073742324; expire=1798761600").unwrap();
    assert_eq!(
        usage.summary().as_deref(),
        Some("Осталось 1.0 ГБ · до 01.01.2027")
    );
    assert!(Usage::parse("garbage=value").is_none());
}
