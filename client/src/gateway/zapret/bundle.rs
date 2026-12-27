//! Download on explicit opt-in. Cache only the original ZIP. Never execute a
//! .bat or trust the contents of an existing Zapret installation or cache.
use crate::gateway::check_cancel;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Cursor, Read, Write},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::null_mut,
    sync::atomic::AtomicBool,
};
use windows_sys::Win32::{
    Storage::FileSystem::FILE_SHARE_READ,
    System::{
        Com::{CoCreateGuid, CoTaskMemFree},
        Threading::CREATE_NO_WINDOW,
    },
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

const ZIP: &str = "zapret-discord-youtube-2.0.0.zip";
const HASH: &str = "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70";
const FILES: &[&str] = &[
    "bin/winws2.exe",
    "bin/WinDivert.dll",
    "bin/WinDivert64.sys",
    "bin/cygwin1.dll",
    "lua/zapret-lib.lua",
    "lua/zapret-antidpi.lua",
    "bin/ACTIVE_GAME_UDP.bin",
    "bin/tls_clienthello_www_google_com.bin",
    "bin/tls_clienthello_4pda_to.bin",
    "bin/tls_clienthello_www_sferum_ru.bin",
    "bin/quic_initial_www_google_com.bin",
    "bin/quic_initial_rutube_ru.bin",
];
const INVALID: &str = "Архив Flowseal 2.0.0 не прошёл проверку SHA-256. Запуск отменён.";
const ERROR: &str =
    "Не удалось подготовить Zapret в Program Files. Проверьте права и журнал защиты Windows.";

fn verified(bytes: &[u8]) -> bool {
    bytes.len() == 1_795_254 && format!("{:x}", Sha256::digest(bytes)) == HASH
}

fn cache() -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    root.is_absolute().then(|| root.join("PSVPN").join(ZIP))
}

fn cached() -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(cache()?)
        .ok()?
        .take(2_000_000)
        .read_to_end(&mut bytes)
        .ok()?;
    verified(&bytes).then_some(bytes)
}

// Always extract to a fresh, administrator-owned directory. Only the verified
// archive is read from a user-writable location. The names are fixed by us.
fn program_files() -> Result<PathBuf, String> {
    let mut path = null_mut();
    unsafe {
        if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path) != 0
            || path.is_null()
        {
            return Err(ERROR.into());
        }
        let mut len = 0;
        while *path.add(len) != 0 {
            len += 1;
        }
        let dir = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(path, len)));
        CoTaskMemFree(path.cast());
        if !dir.is_absolute() {
            return Err(ERROR.into());
        }
        Ok(dir)
    }
}

pub(super) struct Bundle {
    dir: PathBuf,
    locked: Vec<File>,
}

impl Bundle {
    pub fn load(cancel: &AtomicBool, progress: &impl Fn(String)) -> Result<Self, String> {
        check_cancel(cancel)?;
        let bytes = if let Some(bytes) = cached() {
            bytes
        } else {
            progress("Загружаем Flowseal 2.0.0 с GitHub…".into());
            let bytes = crate::driver::download_flowseal(cancel).map_err(|_| {
                "Не удалось скачать Flowseal 2.0.0. Проверьте доступ к GitHub и повторите попытку."
            })?;
            check_cancel(cancel)?;
            if !verified(&bytes) {
                return Err(INVALID.into());
            }
            if let Some(path) = cache() {
                // Never truncate/replace an existing user-supplied path while elevated.
                let _ = fs::create_dir_all(path.parent().unwrap());
                if let Ok(mut file) = File::options().write(true).create_new(true).open(path) {
                    let _ = file.write_all(&bytes);
                }
            }
            bytes
        };
        check_cancel(cancel)?;
        Self::extract(&program_files()?, &bytes)
    }

    fn extract(parent: &Path, bytes: &[u8]) -> Result<Self, String> {
        if !verified(bytes) {
            return Err(INVALID.into());
        }
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| INVALID)?;
        let mut guid = Default::default();
        if unsafe { CoCreateGuid(&mut guid) } != 0 {
            return Err(ERROR.into());
        }
        let dir = parent.join(format!(
            "PSVPN-Flowseal-{:08x}{:016x}",
            guid.data1,
            u64::from_le_bytes(guid.data4)
        ));
        fs::create_dir(&dir).map_err(|_| ERROR)?;
        let mut bundle = Self {
            dir,
            locked: vec![],
        };
        for name in FILES {
            let mut source = archive
                .by_name(&format!("zapret-discord-youtube-2.0.0/{name}"))
                .map_err(|_| INVALID)?;
            let path = bundle.dir.join(Path::new(name).file_name().unwrap());
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(&path)
                .map_err(|_| ERROR)?;
            let mut expected = Vec::new();
            source.read_to_end(&mut expected).map_err(|_| INVALID)?;
            file.write_all(&expected).map_err(|_| ERROR)?;
            drop(file);
            let mut guard = File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .map_err(|_| ERROR)?;
            let mut actual = Vec::new();
            io::copy(&mut guard, &mut actual).map_err(|_| ERROR)?;
            if actual != expected {
                return Err(INVALID.into());
            }
            bundle.locked.push(guard);
        }
        Ok(bundle)
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(self.dir.join("winws2.exe"));
        cmd.current_dir(&self.dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("LUA_INIT")
            .env_remove("LUA_PATH")
            .env_remove("LUA_CPATH")
            .env_remove("CYGWIN")
            .env_remove("EXEDIR");
        cmd
    }
}

fn sc_output(args: &[&str]) -> Option<(bool, String)> {
    let output = Command::new("sc.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    Some((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    ))
}

fn service_state_code(query_output: &str) -> Option<u32> {
    query_output.lines().find_map(|line| {
        let trimmed = line.trim();
        let (key, rest) = trimmed.split_once(':')?;
        let key = key.trim();
        if !key.eq_ignore_ascii_case("STATE") && !key.eq_ignore_ascii_case("СОСТОЯНИЕ") {
            return None;
        }
        let token = rest.split_whitespace().next()?;
        if token.bytes().all(|b| b.is_ascii_digit()) {
            token.parse().ok()
        } else {
            None
        }
    })
}

pub(super) fn check_bfe_running() -> Result<(), String> {
    let Some((ok, out)) = sc_output(&["query", "BFE"]) else {
        return Ok(());
    };
    if !ok || matches!(service_state_code(&out), Some(state) if state != 4) {
        return Err(
            "Служба BFE (Base Filtering Engine) отключена или остановлена. Для работы WinDivert выполните от администратора: Set-Service BFE -StartupType Automatic; Start-Service BFE.".into(),
        );
    }
    Ok(())
}

fn strip_nt_prefix(path: &str) -> &str {
    path.strip_prefix(r"\??\")
        .or_else(|| path.strip_prefix(r"\\?\"))
        .unwrap_or(path)
}

fn is_psvpn_windivert_path(qc_output: &str, only_if_missing_or_dir: Option<&Path>) -> bool {
    let Some(path_str) = qc_output.lines().find_map(|line| {
        let (key, rest) = line.trim().split_once(':')?;
        if !key.trim().eq_ignore_ascii_case("BINARY_PATH_NAME") {
            return None;
        }
        let val = strip_nt_prefix(rest.trim().trim_matches('"'));
        let lower = val.to_ascii_lowercase();
        if lower.contains("psvpn-flowseal-") && lower.ends_with("windivert64.sys") {
            Some(val)
        } else {
            None
        }
    }) else {
        return false;
    };
    let sys_path = Path::new(path_str);
    match only_if_missing_or_dir {
        Some(dir) => sys_path.parent() == Some(dir) || !sys_path.exists(),
        None => !sys_path.exists(),
    }
}

pub(super) fn cleanup_psvpn_windivert(dir: Option<&Path>) {
    let Some((true, query)) = sc_output(&["query", "WinDivert"]) else {
        return;
    };
    if service_state_code(&query) != Some(1) {
        return;
    }
    let Some((true, qc)) = sc_output(&["qc", "WinDivert"]) else {
        return;
    };
    if is_psvpn_windivert_path(&qc, dir) {
        let _ = sc_output(&["delete", "WinDivert"]);
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        cleanup_psvpn_windivert(Some(&self.dir));
        self.locked.clear();
        for attempt in 0..4 {
            if fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                break;
            }
            if attempt < 3 {
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_archive_is_rejected_before_extraction() {
        assert!(Bundle::extract(&std::env::temp_dir(), b"invalid").is_err());
    }

    #[test]
    fn detects_only_psvpn_windivert_service_paths() {
        let running_bfe = "\
SERVICE_NAME: BFE\r\n\
        TYPE               : 20  WIN32_SHARE_PROCESS\r\n\
        STATE              : 4  RUNNING\r\n\
        WIN32_EXIT_CODE    : 0  (0x0)\r\n";
        assert_eq!(service_state_code(running_bfe), Some(4));

        let stopped_windivert = "\
SERVICE_NAME: WinDivert\r\n\
        TYPE               : 1  KERNEL_DRIVER\r\n\
        STATE              : 1  STOPPED\r\n";
        assert_eq!(service_state_code(stopped_windivert), Some(1));

        let running_windivert = "\
SERVICE_NAME: WinDivert\r\n\
        TYPE               : 1  KERNEL_DRIVER\r\n\
        STATE              : 4  RUNNING\r\n";
        assert_eq!(service_state_code(running_windivert), Some(4));

        let psvpn_qc = "        BINARY_PATH_NAME   : \\??\\C:\\Program Files\\PSVPN-Flowseal-000000000000000000000000\\WinDivert64.sys\r\n";
        assert!(is_psvpn_windivert_path(psvpn_qc, None));
        let other_qc = "        BINARY_PATH_NAME   : C:\\Tools\\zapret\\bin\\WinDivert64.sys\r\n";
        assert!(!is_psvpn_windivert_path(other_qc, None));
    }

    #[test]
    #[ignore = "requires PSVPN_TEST_FLOWSEAL pointing to the pinned archive"]
    fn pinned_archive_extracts_only_expected_files() {
        let path = std::env::var_os("PSVPN_TEST_FLOWSEAL").unwrap();
        let bytes = fs::read(path).unwrap();
        let bundle = Bundle::extract(&std::env::temp_dir(), &bytes).unwrap();
        assert_eq!(fs::read_dir(&bundle.dir).unwrap().count(), FILES.len());
        assert!(bundle.dir.join("winws2.exe").is_file());
        assert!(!bundle.dir.join("service.bat").exists());
        let dir = bundle.dir.clone();
        drop(bundle);
        assert!(!dir.exists());
    }

    #[test]
    #[ignore = "winws2 --dry-run requires administrator and PSVPN_TEST_FLOWSEAL"]
    fn pinned_archive_offline_dry_run() {
        let path = std::env::var_os("PSVPN_TEST_FLOWSEAL").unwrap();
        let bytes = fs::read(path).unwrap();
        let bundle = Bundle::extract(&program_files().unwrap(), &bytes).unwrap();
        let ports = super::super::ports::Ports::acquire().unwrap();
        use super::super::GameMode;
        for (strategy, game) in super::super::STRATEGIES
            .into_iter()
            .flat_map(|s| [GameMode::Standard, GameMode::Light].map(|g| (s, g)))
        {
            let output = bundle
                .command()
                .arg("--dry-run")
                .args(strategy.args(&ports, game))
                .stderr(Stdio::piped())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "winws2 dry-run: {} {:?}",
                String::from_utf8_lossy(&output.stderr),
                output.status
            );
            assert!(String::from_utf8_lossy(&output.stdout)
                .contains("command line parameters verified"));
        }
        let dir = bundle.dir.clone();
        drop(bundle);
        assert!(!dir.exists());
    }
}
