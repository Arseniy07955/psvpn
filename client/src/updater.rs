//! GitHub release auto-updater. Downloads over HTTPS via WinHTTP only from
//! allowlisted GitHub hosts, verifies SHA-256 against `PSVPN.sha256` (and the
//! GitHub API digest when present), and never interrupts a running gateway.
use crate::wide;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use url::{Position, Url};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GetLastError, ERROR_SUCCESS},
        Networking::WinHttp::*,
        System::{
            Com::CoCreateGuid,
            Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ},
        },
        UI::Shell::ShellExecuteW,
        UI::WindowsAndMessaging::SW_SHOWNORMAL,
    },
};
use zip::ZipArchive;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASES_API: &str = "https://api.github.com/repos/Arseniy07955/psvpn/releases/latest";
const RELEASES_PAGE: &str = "https://github.com/Arseniy07955/psvpn/releases/latest";
const SHA_ASSET: &str = "PSVPN.sha256";
const SETUP_ASSET: &str = "PSVPN-Setup.exe";
const PORTABLE_ASSET: &str = "PSVPN-win-x64.zip";
const ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const MAX_JSON: usize = 1024 * 1024;
const MAX_SHA: usize = 16 * 1024;
const MAX_ASSET: u64 = 200 * 1024 * 1024;
const MAX_EXTRACTED: u64 = 512 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const UPDATE_DIR_PREFIX: &str = ".psvpn-update-";
const TEMP_DIR_PREFIX: &str = "PSVPN-update-";
const OLD_SUFFIX: &str = ".psvpn-old";
const REQUIRED_FILES: &[&str] = &[
    "PSVPN.exe",
    "vendor/xray/xray.exe",
    "vendor/psvpn-engine/psvpn-engine.exe",
    "vendor/psvpn-engine/LICENSE",
];

static PENDING: Mutex<Option<PendingLaunch>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallKind {
    Installed,
    Portable,
}

#[derive(Clone, Debug)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: String,
    pub asset_name: String,
    pub asset_url: String,
    pub asset_size: u64,
    pub asset_api_digest: Option<String>,
    pub sha256_url: String,
    pub html_url: String,
    pub kind: InstallKind,
}

pub enum PreparedUpdate {
    Installer { path: PathBuf },
    RestartPortable { exe: PathBuf },
}

enum PendingLaunch {
    Installer { path: PathBuf },
    RestartPortable { exe: PathBuf },
}

#[derive(Deserialize)]
struct ReleaseJson {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<AssetJson>,
}

#[derive(Deserialize)]
struct AssetJson {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

struct Http(*mut c_void);

impl Http {
    fn new(raw: *mut c_void) -> Result<Self, String> {
        if raw.is_null() {
            Err("Не удалось подключиться к GitHub.".into())
        } else {
            Ok(Self(raw))
        }
    }

    fn set_u32(&self, option: u32, value: u32) -> Result<(), String> {
        let ok = unsafe { WinHttpSetOption(self.0, option, (&value as *const u32).cast(), 4) };
        if ok == 0 {
            Err("Не удалось настроить запрос к GitHub.".into())
        } else {
            Ok(())
        }
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

struct Response {
    headers: String,
    _session: Http,
    _server: Http,
    request: Http,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    fn content_length(&self) -> Option<u64> {
        self.header("Content-Length")
            .and_then(|s| s.parse::<u64>().ok())
    }

    fn read_to_writer(
        &self,
        out: &mut impl Write,
        max_bytes: u64,
        timeout: Duration,
        stop: Option<&AtomicBool>,
        mut on_progress: impl FnMut(u64),
    ) -> Result<(u64, String), String> {
        let start = Instant::now();
        let mut buf = [0u8; 32768];
        let mut total = 0u64;
        let mut hasher = Sha256::new();
        loop {
            if stop.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Err("Загрузка обновления отменена.".into());
            }
            if start.elapsed() >= timeout {
                return Err("Истекло время загрузки с GitHub. Повторите попытку позже.".into());
            }
            let mut count = 0u32;
            let ok = unsafe {
                WinHttpReadData(
                    self.request.0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut count,
                )
            };
            if ok == 0 {
                return Err(if unsafe { GetLastError() } == ERROR_WINHTTP_TIMEOUT {
                    "Истекло время загрузки с GitHub. Повторите попытку позже.".into()
                } else {
                    "Соединение с GitHub прервалось во время загрузки.".into()
                });
            }
            if count == 0 {
                break;
            }
            let next = total.saturating_add(count as u64);
            if next > max_bytes {
                return Err("Размер файла с GitHub превышает допустимый лимит.".into());
            }
            let chunk = &buf[..count as usize];
            out.write_all(chunk)
                .map_err(|_| "Не удалось записать файл обновления на диск.".to_owned())?;
            hasher.update(chunk);
            total = next;
            on_progress(total);
        }
        out.flush()
            .map_err(|_| "Не удалось завершить запись файла обновления.".to_owned())?;
        Ok((total, format!("{:x}", hasher.finalize())))
    }
}

pub fn install_kind() -> InstallKind {
    let Ok(exe) = std::env::current_exe() else {
        return InstallKind::Portable;
    };
    let Some(dir) = exe.parent() else {
        return InstallKind::Portable;
    };
    detect_install_kind(dir, registry_install_location().as_deref())
}

fn registry_install_location() -> Option<PathBuf> {
    let mut buf = [0u16; 512];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\PSVPN"),
            w!("InstallLocation"),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let text = String::from_utf16_lossy(&buf[..size as usize / 2]);
    let trimmed = text.trim_end_matches('\0').trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn normalize_dir(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    s.trim_end_matches('\\').to_ascii_lowercase()
}

fn detect_install_kind(exe_dir: &Path, reg_location: Option<&Path>) -> InstallKind {
    if !exe_dir.join("Uninstall.exe").is_file() {
        return InstallKind::Portable;
    }
    if let Some(loc) = reg_location {
        if normalize_dir(loc) == normalize_dir(exe_dir) {
            return InstallKind::Installed;
        }
    }
    InstallKind::Portable
}

fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_newer(remote: &str, current: &str) -> bool {
    match (parse_version(remote), parse_version(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

fn allowed_github_url(raw: &str) -> Option<Url> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    ALLOWED_HOSTS.contains(&host.as_str()).then_some(url)
}

fn parse_hex_sha256(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim());
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

fn parse_sha256_list(text: &str, asset_name: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((hash, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let file = rest.trim().trim_start_matches('*');
        if file == asset_name {
            return parse_hex_sha256(hash);
        }
    }
    None
}

fn short_notes(body: Option<&str>) -> String {
    let Some(body) = body else {
        return String::new();
    };
    let mut lines = Vec::new();
    for line in body.lines() {
        let t = line.trim().trim_start_matches('#').trim();
        if t.is_empty() || t.starts_with("```") {
            continue;
        }
        if t.eq_ignore_ascii_case("sha-256") {
            break;
        }
        lines.push(t.replace("**", "").replace('`', ""));
        if lines.len() >= 5 {
            break;
        }
    }
    let joined = lines.join("\n");
    if joined.chars().count() > 360 {
        format!("{}…", joined.chars().take(360).collect::<String>())
    } else {
        joined
    }
}

fn parse_release_json(
    json: &str,
    current_version: &str,
    kind: InstallKind,
) -> Result<Option<UpdateInfo>, String> {
    let release: ReleaseJson = serde_json::from_str(json)
        .map_err(|_| "Не удалось разобрать ответ GitHub о релизах.".to_owned())?;
    if release.draft || release.prerelease {
        return Ok(None);
    }
    let Some(remote_ver) = parse_version(&release.tag_name) else {
        return Ok(None);
    };
    if !is_newer(&release.tag_name, current_version) {
        return Ok(None);
    }
    let asset_name = match kind {
        InstallKind::Installed => SETUP_ASSET,
        InstallKind::Portable => PORTABLE_ASSET,
    };
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| format!("В релизе {} не найден файл {asset_name}.", release.tag_name))?;
    let sha_asset = release
        .assets
        .iter()
        .find(|a| a.name == SHA_ASSET)
        .ok_or_else(|| format!("В релизе {} не найден файл {SHA_ASSET}.", release.tag_name))?;
    let asset_url = allowed_github_url(&asset.browser_download_url)
        .ok_or("Недопустимый адрес загрузки обновления.")?;
    let sha256_url = allowed_github_url(&sha_asset.browser_download_url)
        .ok_or("Недопустимый адрес контрольных сумм.")?;
    if asset.size > MAX_ASSET || sha_asset.size > MAX_SHA as u64 {
        return Err("Размер файла обновления превышает допустимый лимит.".into());
    }
    let asset_api_digest = asset.digest.as_deref().and_then(parse_hex_sha256);
    let html_url = release
        .html_url
        .as_deref()
        .and_then(allowed_github_url)
        .map_or_else(|| RELEASES_PAGE.to_owned(), |u| u.to_string());
    Ok(Some(UpdateInfo {
        version: format!("{}.{}.{}", remote_ver.0, remote_ver.1, remote_ver.2),
        notes: short_notes(release.body.as_deref()),
        asset_name: asset_name.to_owned(),
        asset_url: asset_url.to_string(),
        asset_size: asset.size,
        asset_api_digest,
        sha256_url: sha256_url.to_string(),
        html_url,
        kind,
    }))
}

fn open_get(start_url: &str, accept: &str, timeout_ms: i32) -> Result<Response, String> {
    let mut url = allowed_github_url(start_url).ok_or("Недопустимый адрес GitHub.")?;
    let agent = wide(&format!("PSVPN/{CURRENT_VERSION}"));
    let headers = wide(&format!("Accept: {accept}\r\nCache-Control: no-cache\r\n"));
    for _ in 0..=MAX_REDIRECTS {
        let host = wide(url.host_str().ok_or("Недопустимый адрес GitHub.")?);
        let port = url.port_or_known_default().unwrap_or(443);
        let target = wide(&url[Position::BeforePath..Position::AfterQuery]);
        let (session, server, request, status, raw_headers) = unsafe {
            let session = Http::new(WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            ))?;
            if WinHttpSetTimeouts(session.0, 10000, 10000, 10000, timeout_ms) == 0 {
                return Err("Не удалось настроить таймаут запроса к GitHub.".into());
            }
            let server = Http::new(WinHttpConnect(session.0, host.as_ptr(), port, 0))?;
            let request = Http::new(WinHttpOpenRequest(
                server.0,
                w!("GET"),
                target.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE | WINHTTP_FLAG_ESCAPE_DISABLE,
            ))?;
            request.set_u32(
                WINHTTP_OPTION_DISABLE_FEATURE,
                WINHTTP_DISABLE_REDIRECTS
                    | WINHTTP_DISABLE_COOKIES
                    | WINHTTP_DISABLE_AUTHENTICATION,
            )?;
            if WinHttpSendRequest(
                request.0,
                headers.as_ptr(),
                (headers.len() - 1) as u32,
                null(),
                0,
                0,
                0,
            ) == 0
                || WinHttpReceiveResponse(request.0, null_mut()) == 0
            {
                return Err(if GetLastError() == ERROR_WINHTTP_TIMEOUT {
                    "Истекло время ожидания ответа от GitHub.".into()
                } else {
                    "Не удалось связаться с GitHub. Проверьте интернет.".into()
                });
            }
            let mut status = 0u32;
            if WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut 4,
                null_mut(),
            ) == 0
            {
                return Err("Не удалось прочитать статус ответа GitHub.".into());
            }
            let mut raw = vec![0u16; 16384];
            let mut size = (raw.len() * 2) as u32;
            let raw_headers = if WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_RAW_HEADERS_CRLF,
                null(),
                raw.as_mut_ptr().cast(),
                &mut size,
                null_mut(),
            ) != 0
            {
                String::from_utf16_lossy(&raw[..size as usize / 2])
                    .trim_end_matches('\0')
                    .to_owned()
            } else {
                String::new()
            };
            (session, server, request, status, raw_headers)
        };
        let resp = Response {
            headers: raw_headers,
            _session: session,
            _server: server,
            request,
        };
        match status {
            301 | 302 | 303 | 307 | 308 => {
                let loc = resp
                    .header("Location")
                    .ok_or("Некорректное перенаправление GitHub.")?;
                let next = url
                    .join(loc)
                    .ok()
                    .and_then(|u| allowed_github_url(u.as_str()))
                    .ok_or("Перенаправление обновления на недоверенный адрес отклонено.")?;
                url = next;
            }
            200 => return Ok(resp),
            403 | 429 => {
                return Err("GitHub временно ограничил запросы. Повторите попытку позже.".into())
            }
            404 => return Err("Релизы PSVPN на GitHub пока не найдены.".into()),
            code => return Err(format!("GitHub вернул ошибку HTTP {code}.")),
        }
    }
    Err("Слишком много перенаправлений при обращении к GitHub.".into())
}

pub fn check_latest() -> Result<Option<UpdateInfo>, String> {
    let resp = open_get(RELEASES_API, "application/vnd.github+json", 15000)?;
    if resp.content_length().is_some_and(|n| n > MAX_JSON as u64) {
        return Err("Ответ GitHub превышает допустимый размер.".into());
    }
    let mut data = Vec::new();
    resp.read_to_writer(
        &mut data,
        MAX_JSON as u64,
        Duration::from_secs(20),
        None,
        |_| {},
    )?;
    let text = std::str::from_utf8(&data)
        .map_err(|_| "Некорректная кодировка ответа GitHub.".to_owned())?;
    parse_release_json(text, CURRENT_VERSION, install_kind())
}

fn new_guid() -> Result<String, String> {
    let mut id = unsafe { std::mem::zeroed() };
    if unsafe { CoCreateGuid(&mut id) } != 0 {
        return Err("Не удалось создать временную папку для обновления.".into());
    }
    Ok(format!(
        "{:08x}{:016x}",
        id.data1,
        u64::from_le_bytes(id.data4)
    ))
}

fn sha256_file_locked(path: &Path) -> Result<(u64, String), String> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .map_err(|_| "Не удалось перепроверить загруженный файл обновления.".to_owned())?;
    let size = file
        .metadata()
        .map_err(|_| "Не удалось получить размер файла обновления.".to_owned())?
        .len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| "Ошибка чтения файла обновления.".to_owned())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((size, format!("{:x}", hasher.finalize())))
}

fn download_verified_file(
    info: &UpdateInfo,
    dest: &Path,
    expected_sha: &str,
    stop: &AtomicBool,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<(), String> {
    let resp = open_get(&info.asset_url, "application/octet-stream", 30000)?;
    let expected_size = resp
        .content_length()
        .unwrap_or(info.asset_size)
        .max(info.asset_size);
    if expected_size > MAX_ASSET {
        return Err("Размер файла обновления превышает допустимый лимит.".into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(dest)
        .map_err(|_| "Не удалось создать файл обновления. Проверьте права на папку.".to_owned())?;
    let mut last_reported = Instant::now();
    let (written, digest) = resp.read_to_writer(
        &mut file,
        MAX_ASSET,
        Duration::from_secs(300),
        Some(stop),
        |done| {
            if last_reported.elapsed() >= Duration::from_millis(120) || done >= expected_size {
                last_reported = Instant::now();
                on_progress(done, expected_size);
            }
        },
    )?;
    file.sync_all()
        .map_err(|_| "Не удалось сохранить файл обновления на диск.".to_owned())?;
    drop(file);
    if digest != expected_sha {
        let _ = fs::remove_file(dest);
        return Err("Контрольная сумма SHA-256 обновления не совпала. Загрузка отменена.".into());
    }
    let (disk_size, disk_digest) = sha256_file_locked(dest)?;
    if disk_size != written || disk_digest != expected_sha {
        let _ = fs::remove_file(dest);
        return Err("Файл обновления изменился на диске. Установка отменена.".into());
    }
    Ok(())
}

fn fetch_expected_sha(info: &UpdateInfo, stop: &AtomicBool) -> Result<String, String> {
    let resp = open_get(&info.sha256_url, "text/plain", 15000)?;
    if resp.content_length().is_some_and(|n| n > MAX_SHA as u64) {
        return Err("Файл контрольных сумм превышает допустимый размер.".into());
    }
    let mut raw = Vec::new();
    resp.read_to_writer(
        &mut raw,
        MAX_SHA as u64,
        Duration::from_secs(20),
        Some(stop),
        |_| {},
    )?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "Некорректная кодировка файла контрольных сумм.".to_owned())?;
    let sha = parse_sha256_list(text, &info.asset_name)
        .ok_or_else(|| format!("В {SHA_ASSET} не найдена сумма для {}.", info.asset_name))?;
    if let Some(api_sha) = &info.asset_api_digest {
        if api_sha != &sha {
            return Err("Контрольная сумма GitHub не совпадает с PSVPN.sha256.".into());
        }
    }
    Ok(sha)
}

fn safe_rel_path(name: &str) -> Option<PathBuf> {
    if name.contains('\\') || name.contains('\0') {
        return None;
    }
    let stripped = name.strip_prefix("PSVPN/")?;
    if stripped.is_empty() {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn extract_portable_zip(zip_path: &Path, stage_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let file =
        File::open(zip_path).map_err(|_| "Не удалось открыть архив обновления.".to_owned())?;
    let mut archive = ZipArchive::new(file)
        .map_err(|_| "Архив обновления повреждён или не является ZIP.".to_owned())?;
    let mut extracted = Vec::new();
    let mut total_size = 0u64;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| "Ошибка чтения записи архива обновления.".to_owned())?;
        if entry.is_dir() {
            continue;
        }
        // Reject symlinks or special Unix mode entries.
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err("Архив обновления содержит недопустимую ссылку.".into());
            }
        }
        let name = entry
            .name()
            .map_err(|_| "Архив обновления содержит некорректное имя файла.")?;
        let rel =
            safe_rel_path(&name).ok_or("Архив обновления содержит неожиданный путь файла.")?;
        let target = stage_dir.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| "Не удалось создать подпапку для обновления.".to_owned())?;
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| "Не удалось распаковать файл обновления.".to_owned())?;
        let mut limited = (&mut entry).take(MAX_EXTRACTED.saturating_sub(total_size) + 1);
        let written = io::copy(&mut limited, &mut out)
            .map_err(|_| "Ошибка распаковки файла обновления.".to_owned())?;
        total_size = total_size.saturating_add(written);
        if total_size > MAX_EXTRACTED {
            return Err("Распакованный архив обновления превышает допустимый размер.".into());
        }
        extracted.push(rel);
    }
    for req in REQUIRED_FILES {
        if !stage_dir.join(req).is_file() {
            return Err(format!("В архиве обновления отсутствует файл {req}."));
        }
    }
    Ok(extracted)
}

fn verify_staged_package(stage_dir: &Path) -> Result<(), String> {
    let status = Command::new(stage_dir.join("PSVPN.exe"))
        .arg("--check-package")
        .current_dir(stage_dir)
        .status()
        .map_err(|_| "Не удалось проверить новую версию PSVPN.".to_owned())?;
    if !status.success() {
        return Err(format!(
            "Проверка файлов новой версии не прошла (код {}).",
            status.code().unwrap_or(-1)
        ));
    }
    Ok(())
}

fn swap_portable_files(exe_dir: &Path, stage_dir: &Path, files: &[PathBuf]) -> Result<(), String> {
    let tag = new_guid()?;
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut installed: Vec<PathBuf> = Vec::new();
    let apply = (|| {
        for rel in files {
            let src = stage_dir.join(rel);
            let dst = exe_dir.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|_| "Не удалось создать папку при обновлении.".to_owned())?;
            }
            if dst.exists() {
                let bak = dst.with_file_name(format!(
                    "{}.{tag}{OLD_SUFFIX}",
                    dst.file_name().unwrap_or_default().to_string_lossy()
                ));
                fs::rename(&dst, &bak).map_err(|_| {
                    "Не удалось заменить файл в папке PSVPN. Закройте программы, использующие его."
                        .to_owned()
                })?;
                backups.push((dst.clone(), bak));
            }
            if fs::rename(&src, &dst).is_err() {
                return Err("Не удалось скопировать новый файл в папку PSVPN.".into());
            }
            installed.push(dst);
        }
        Ok(())
    })();
    if apply.is_err() {
        for dst in installed.into_iter().rev() {
            let _ = fs::remove_file(&dst);
        }
        for (dst, bak) in backups.into_iter().rev() {
            let _ = fs::rename(&bak, &dst);
        }
    }
    apply
}

pub fn download_and_prepare(
    info: &UpdateInfo,
    stop: &AtomicBool,
    on_progress: impl FnMut(u64, u64),
) -> Result<PreparedUpdate, String> {
    let expected_sha = fetch_expected_sha(info, stop)?;
    let guid = new_guid()?;
    match info.kind {
        InstallKind::Installed => {
            let folder = std::env::temp_dir().join(format!("{TEMP_DIR_PREFIX}{guid}"));
            fs::create_dir(&folder)
                .map_err(|_| "Не удалось создать временную папку для обновления.".to_owned())?;
            let path = folder.join(SETUP_ASSET);
            if let Err(err) = download_verified_file(info, &path, &expected_sha, stop, on_progress)
            {
                let _ = fs::remove_dir_all(&folder);
                return Err(err);
            }
            Ok(PreparedUpdate::Installer { path })
        }
        InstallKind::Portable => {
            let exe = std::env::current_exe()
                .map_err(|_| "Не удалось определить папку PSVPN.".to_owned())?;
            let exe_dir = exe.parent().ok_or("Не удалось определить папку PSVPN.")?;
            let work = exe_dir.join(format!("{UPDATE_DIR_PREFIX}{guid}"));
            if fs::create_dir(&work).is_err() {
                return Err("Папка PSVPN недоступна для записи. Перенесите её в пользовательскую папку или обновитесь вручную с GitHub.".into());
            }
            let result = (|| {
                let zip_path = work.join(PORTABLE_ASSET);
                download_verified_file(info, &zip_path, &expected_sha, stop, on_progress)?;
                let stage = work.join("stage");
                fs::create_dir(&stage)
                    .map_err(|_| "Не удалось создать папку распаковки обновления.".to_owned())?;
                let files = extract_portable_zip(&zip_path, &stage)?;
                verify_staged_package(&stage)?;
                swap_portable_files(exe_dir, &stage, &files)?;
                Ok(PreparedUpdate::RestartPortable { exe: exe.clone() })
            })();
            let _ = fs::remove_dir_all(&work);
            result
        }
    }
}

pub fn schedule_launch(prepared: PreparedUpdate) {
    let pending = match prepared {
        PreparedUpdate::Installer { path } => PendingLaunch::Installer { path },
        PreparedUpdate::RestartPortable { exe } => PendingLaunch::RestartPortable { exe },
    };
    if let Ok(mut guard) = PENDING.lock() {
        *guard = Some(pending);
    }
}

pub fn run_pending_launch() {
    let pending = PENDING.lock().ok().and_then(|mut g| g.take());
    let Some(pending) = pending else {
        return;
    };
    let _ = match pending {
        PendingLaunch::Installer { path } => Command::new(path).args(["/S", "/UPDATE"]).spawn(),
        PendingLaunch::RestartPortable { exe } => Command::new(exe).arg("--updated").spawn(),
    };
}

pub fn open_releases_page(url: &str) {
    let target = allowed_github_url(url)
        .map(|u| u.to_string())
        .unwrap_or_else(|| RELEASES_PAGE.to_owned());
    let wide_url = wide(&target);
    unsafe {
        ShellExecuteW(
            null_mut(),
            w!("open"),
            wide_url.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn cleanup_old_files() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            cleanup_dir(dir, 0);
        }
    }
    if let Ok(entries) = fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(TEMP_DIR_PREFIX) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn cleanup_dir(dir: &Path, depth: u8) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if path.is_dir() {
            if depth == 0 && name.starts_with(UPDATE_DIR_PREFIX) {
                let _ = fs::remove_dir_all(&path);
            } else if name == "vendor"
                || name == "xray"
                || name == "psvpn-engine"
                || name == "licenses"
            {
                cleanup_dir(&path, depth + 1);
            }
        } else if name.ends_with(OLD_SUFFIX) {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing_and_comparison() {
        assert_eq!(parse_version("2.0.0"), Some((2, 0, 0)));
        assert_eq!(parse_version("v2.1.3"), Some((2, 1, 3)));
        assert_eq!(parse_version("V10.0.12"), Some((10, 0, 12)));
        assert_eq!(parse_version("2.0.0-beta.1"), None);
        assert_eq!(parse_version("2.0"), None);
        assert_eq!(parse_version("2.0.0.1"), None);
        assert!(is_newer("v2.0.1", "2.0.0"));
        assert!(is_newer("v2.1.0", "2.0.9"));
        assert!(is_newer("v3.0.0", "2.9.9"));
        assert!(!is_newer("v2.0.0", "2.0.0"));
        assert!(!is_newer("v1.9.9", "2.0.0"));
    }

    #[test]
    fn github_url_allowlist() {
        assert!(allowed_github_url(
            "https://api.github.com/repos/Arseniy07955/psvpn/releases/latest"
        )
        .is_some());
        assert!(allowed_github_url(
            "https://github.com/Arseniy07955/psvpn/releases/download/v2.0.1/PSVPN-Setup.exe"
        )
        .is_some());
        assert!(allowed_github_url("https://objects.githubusercontent.com/abc").is_some());
        assert!(allowed_github_url("https://release-assets.githubusercontent.com/abc").is_some());
        assert!(allowed_github_url("http://github.com/Arseniy07955/psvpn").is_none());
        assert!(allowed_github_url("https://evil.example.com/PSVPN-Setup.exe").is_none());
        assert!(allowed_github_url("https://user:pass@github.com/a").is_none());
        assert!(allowed_github_url("https://github.com.evil.com/a").is_none());
    }

    #[test]
    fn sha256_list_parsing() {
        let h1 = "e1a6cf349a71d704fdf82ff6b9172877302d1bfdabba35291f5e900d1633de9e";
        let h2 = "d7a80e18888f7545984c9026020b9238fa5960c652ffab3929d1c45310cf3fae";
        let text = format!("{h1}  PSVPN-Setup.exe\n{h2} *PSVPN-win-x64.zip\n");
        assert_eq!(parse_sha256_list(&text, SETUP_ASSET).as_deref(), Some(h1));
        assert_eq!(
            parse_sha256_list(&text, PORTABLE_ASSET).as_deref(),
            Some(h2)
        );
        assert_eq!(parse_sha256_list(&text, "PSVPN-Setup.exe.bak"), None);
    }

    #[test]
    fn release_json_selection_and_guards() {
        let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sample = format!(
            r###"{{
                "tag_name": "v2.1.0",
                "draft": false,
                "prerelease": false,
                "body": "## PSVPN 2.1.0\n- Исправлена ошибка\n### SHA-256\n{digest}",
                "html_url": "https://github.com/Arseniy07955/psvpn/releases/tag/v2.1.0",
                "assets": [
                    {{"name":"PSVPN-Setup.exe","browser_download_url":"https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN-Setup.exe","size":1000,"digest":"sha256:{digest}"}},
                    {{"name":"PSVPN-win-x64.zip","browser_download_url":"https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN-win-x64.zip","size":2000}},
                    {{"name":"PSVPN.sha256","browser_download_url":"https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN.sha256","size":200}}
                ]
            }}"###
        );
        let inst = parse_release_json(&sample, "2.0.0", InstallKind::Installed)
            .unwrap()
            .unwrap();
        assert_eq!(inst.version, "2.1.0");
        assert_eq!(inst.asset_name, SETUP_ASSET);
        assert_eq!(inst.asset_api_digest.as_deref(), Some(digest));
        assert!(inst.notes.contains("Исправлена ошибка"));
        assert!(!inst.notes.contains(digest));

        let port = parse_release_json(&sample, "2.0.0", InstallKind::Portable)
            .unwrap()
            .unwrap();
        assert_eq!(port.asset_name, PORTABLE_ASSET);
        assert!(parse_release_json(&sample, "2.1.0", InstallKind::Installed)
            .unwrap()
            .is_none());
        assert!(parse_release_json(&sample, "3.0.0", InstallKind::Installed)
            .unwrap()
            .is_none());

        let draft = sample.replace("\"draft\": false", "\"draft\": true");
        assert!(parse_release_json(&draft, "2.0.0", InstallKind::Installed)
            .unwrap()
            .is_none());

        let bad_host = sample.replace(
            "https://github.com/Arseniy07955/psvpn/releases/download/v2.1.0/PSVPN-Setup.exe",
            "https://evil.example/setup.exe",
        );
        assert!(parse_release_json(&bad_host, "2.0.0", InstallKind::Installed).is_err());
    }

    #[test]
    fn install_kind_detection() {
        let dir = std::env::temp_dir().join(format!("psvpn-kind-test-{}", new_guid().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(detect_install_kind(&dir, Some(&dir)), InstallKind::Portable);
        fs::write(dir.join("Uninstall.exe"), b"stub").unwrap();
        assert_eq!(
            detect_install_kind(&dir, Some(&dir)),
            InstallKind::Installed
        );
        assert_eq!(
            detect_install_kind(&dir, Some(Path::new(r"C:\Other"))),
            InstallKind::Portable
        );
        assert_eq!(detect_install_kind(&dir, None), InstallKind::Portable);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_rel_path_rejects_traversal() {
        assert_eq!(
            safe_rel_path("PSVPN/PSVPN.exe"),
            Some(PathBuf::from("PSVPN.exe"))
        );
        assert_eq!(
            safe_rel_path("PSVPN/vendor/xray/xray.exe"),
            Some(PathBuf::from("vendor/xray/xray.exe"))
        );
        assert_eq!(safe_rel_path("PSVPN/../evil.exe"), None);
        assert_eq!(safe_rel_path("OTHER/PSVPN.exe"), None);
        assert_eq!(safe_rel_path("PSVPN/"), None);
        assert_eq!(safe_rel_path("PSVPN/a\\b.exe"), None);
    }

    #[test]
    fn extract_portable_zip_roundtrip() {
        use zip::write::SimpleFileOptions;
        let dir = std::env::temp_dir().join(format!("psvpn-zip-test-{}", new_guid().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("test.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(file);
            for req in REQUIRED_FILES {
                w.start_file(format!("PSVPN/{req}"), SimpleFileOptions::default())
                    .unwrap();
                w.write_all(b"ok").unwrap();
            }
            w.finish().unwrap();
        }
        let stage = dir.join("stage");
        fs::create_dir(&stage).unwrap();
        let files = extract_portable_zip(&zip_path, &stage).unwrap();
        assert_eq!(files.len(), REQUIRED_FILES.len());
        assert!(stage.join("PSVPN.exe").is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
