//! HTTPS subscription policy. Only the transport sees WinHTTP handles; tests
//! drive the same redirect, response and size checks with in-memory responses.
use super::{winhttp, Usage};
use sha2::{Digest, Sha256};
use std::{cell::Cell, io::Read, mem::size_of, ptr::null_mut};
use url::{Position, Url};
use uuid::Uuid;
use windows_sys::{
    core::w,
    Win32::System::{
        Registry::*,
        SystemInformation::{GetVersionExW, OSVERSIONINFOW},
    },
};
use zeroize::Zeroizing;

const MAX_LIST: usize = 2 * 1024 * 1024;
const INVALID: &str = "Нужна одна полная HTTPS-ссылка на подписку без логина и пароля в адресе.";
const REDIRECT: &str =
    "Перенаправление подписки отклонено. Введите конечную HTTPS-ссылку провайдера.";
const DEVICE: &str =
    "Не удалось получить идентификатор устройства для подписки. Проверьте доступ к данным Windows.";
const LARGE: &str = "Размер подписки превышает 2 МБ. Запросите у провайдера меньший список.";
pub(super) const NETWORK: &str =
    "Не удалось загрузить подписку. Проверьте адрес, подключение к интернету и сертификат сервера.";
pub(super) const TIMEOUT: &str = "Истекло время загрузки подписки. Повторите попытку позже.";

pub(super) fn parse_url(text: &str) -> Result<Url, &'static str> {
    if !text
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        return Err(INVALID);
    }
    parse_reference(text, None).ok_or(INVALID)
}

fn parse_reference(text: &str, base: Option<&Url>) -> Option<Url> {
    if text.is_empty()
        || text.encode_utf16().count() > 8192
        || text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    // The WHATWG parser normally recovers from malformed escapes, extra slashes
    // and an empty userinfo delimiter (https://@host). Reject those recoveries.
    let malformed = Cell::new(false);
    let url = Url::options()
        .base_url(base)
        .syntax_violation_callback(Some(&|_| malformed.set(true)))
        .parse(text)
        .ok()?;
    if malformed.get()
        || url.scheme() != "https"
        || !url.has_host()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    // WinHTTP receives an ASCII DNS name from the IDN parser. Reject empty
    // labels and non-DNS punctuation which WHATWG permits in a host.
    if let Some(domain) = url.domain() {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.len() > 253
            || domain.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
        {
            return None;
        }
    }
    Some(url)
}

fn machine_guid() -> Result<Uuid, &'static str> {
    let mut buf = Zeroizing::new([0u16; 64]);
    let mut size = size_of::<[u16; 64]>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Cryptography"),
            w!("MachineGuid"),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return Err(DEVICE);
    }
    let text = Zeroizing::new(String::from_utf16(&buf[..size as usize / 2]).map_err(|_| DEVICE)?);
    Uuid::parse_str(text.trim_end_matches('\0').trim()).map_err(|_| DEVICE)
}

pub(super) fn device_id(origin: &Url, guid: Uuid) -> Result<String, &'static str> {
    if guid.is_nil() {
        return Err(DEVICE);
    }
    // Match Uri.IdnHost and Guid.ToString("N"), including unbracketed IPv6.
    let host = origin
        .host_str()
        .ok_or(DEVICE)?
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let input = Zeroizing::new(format!(
        "PSVPN subscription HWID v1\n{host}\n{}",
        guid.simple()
    ));
    Ok(format!("{:x}", Sha256::digest(input.as_bytes())))
}

fn os_version() -> Result<String, &'static str> {
    let mut os = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    if unsafe { GetVersionExW(&mut os) } == 0 {
        return Err(DEVICE);
    }
    Ok(format!(
        "{}.{}.{}.0",
        os.dwMajorVersion, os.dwMinorVersion, os.dwBuildNumber
    ))
}

// Presets are fixed; no headers come from the subscription document.
pub(super) fn headers(client: u8, hwid: &str, version: &str) -> (&'static str, String) {
    let (agent, accept) = match client {
        1 => (
            "Happ/3.13.0",
            "application/json, text/plain;q=0.9, */*;q=0.5",
        ),
        2 => (
            "INCY/3.9.11/windows",
            "*/*\r\nX-Client: INCY\r\nX-App-Version: 3.9.11",
        ),
        _ => (
            "PSVPN/1.0 (Windows; v2rayN-compatible)",
            "text/plain, application/json",
        ),
    };
    (
        agent,
        format!(
            "Accept: {accept}\r\nCache-Control: no-store, no-cache\r\nX-HWID: {hwid}\r\n\
        X-Device-OS: Windows\r\nX-Ver-OS: {version}\r\nX-Device-Model: PC\r\n"
        ),
    )
}

pub(super) fn download(
    origin: &Url,
    client: u8,
) -> Result<(Zeroizing<String>, Option<Usage>), String> {
    let hwid = device_id(origin, machine_guid()?)?;
    let (agent, headers) = headers(client, &hwid, &os_version()?);
    let connection = winhttp::Connection::open(origin, agent)?;
    fetch(origin, |target| connection.get(target, &headers))
}

pub(super) struct Response<R> {
    pub status: u32,
    pub headers: String,
    pub body: R,
}

impl<R> Response<R> {
    fn values<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers.lines().filter_map(move |line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(key).then(|| value.trim())
        })
    }

    fn flag(&self, key: &str) -> bool {
        self.values(key).any(|v| v.eq_ignore_ascii_case("true"))
    }
}

pub(super) fn fetch<R: Read>(
    origin: &Url,
    mut get: impl FnMut(&str) -> Result<Response<R>, &'static str>,
) -> Result<(Zeroizing<String>, Option<Usage>), String> {
    let mut current = origin.clone();
    for redirects in 0..=3 {
        let response = get(&current[Position::BeforePath..Position::AfterQuery])?;
        if [
            "x-hwid-max-devices-reached",
            "x-hwid-limit",
            "x-hwid-limit-exceeded",
        ]
        .iter()
        .any(|key| response.flag(key))
        {
            return Err("Достигнут лимит устройств подписки. Удалите старое устройство у провайдера или обратитесь в его поддержку.".into());
        }
        if response.flag("x-hwid-not-supported") {
            return Err("Сервер подписки не принял идентификатор устройства (HWID). Обратитесь в поддержку провайдера.".into());
        }
        match response.status {
            301 | 302 | 303 | 307 | 308 => {
                let mut locations = response.values("Location");
                let next = parse_reference(locations.next().ok_or(REDIRECT)?, Some(&current))
                    .ok_or(REDIRECT)?;
                if redirects >= 3 || locations.next().is_some() || next.origin() != origin.origin()
                {
                    return Err(REDIRECT.into());
                }
                current = next;
            }
            200..=299 => {
                if response
                    .values("Content-Length")
                    .any(|s| s.parse::<u64>().is_ok_and(|n| n > MAX_LIST as u64))
                {
                    return Err(LARGE.into());
                }
                let usage = response
                    .values("subscription-userinfo")
                    .find_map(Usage::parse);
                return read_list(response.body).map(|body| (body, usage));
            }
            code => {
                return Err(format!(
                "Сервер подписки вернул HTTP {code}. Проверьте ссылку и срок действия подписки."
            ))
            }
        }
    }
    Err(REDIRECT.into())
}

fn read_list(body: impl Read) -> Result<Zeroizing<String>, String> {
    let mut data = Zeroizing::new(Vec::new());
    body.take(MAX_LIST as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::TimedOut {
                TIMEOUT
            } else {
                NETWORK
            }
        })?;
    if data.len() > MAX_LIST {
        return Err(LARGE.into());
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| "Для подписки нужен текст UTF-8, JSON в UTF-8 или Base64.")?;
    Ok(Zeroizing::new(text.to_owned()))
}
