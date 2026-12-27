//! The installer is user-initiated. Never execute an unverified download.
use crate::gateway::driver_installed;
use sha2::{Digest, Sha256};
use std::{
    ffi::c_void,
    fs,
    io::Write,
    mem::size_of,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    ptr::{null, null_mut},
    time::Instant,
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::*,
        Networking::WinHttp::*,
        Security::WinTrust::*,
        System::{Com::CoCreateGuid, Threading::*},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
};

const EXPECTED: &str = "682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6";
const MAX: usize = 8 * 1024 * 1024;

struct Http(*mut c_void);
impl Http {
    fn new(p: *mut c_void) -> Result<Self, u8> {
        if p.is_null() {
            Err(4)
        } else {
            Ok(Self(p))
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

pub(crate) fn download_flowseal(cancel: &std::sync::atomic::AtomicBool) -> Result<Vec<u8>, u8> {
    unsafe {
        download(w!("github.com"), w!("/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.zip"), Some(cancel))
    }
}

unsafe fn download(
    host: *const u16,
    path: *const u16,
    github: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<u8>, u8> {
    let start = Instant::now();
    let session = Http::new(WinHttpOpen(
        w!("PSVPN"),
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        null(),
        null(),
        0,
    ))?;
    if WinHttpSetTimeouts(session.0, 10000, 10000, 10000, 15000) == 0 {
        return Err(4);
    }
    let server = Http::new(WinHttpConnect(session.0, host, 443, 0))?;
    let req = Http::new(WinHttpOpenRequest(
        server.0,
        w!("GET"),
        path,
        null(),
        null(),
        null(),
        WINHTTP_FLAG_SECURE,
    ))?;
    // GitHub redirects to its HTTPS release CDN. Keep redirects off for Npcap.
    let disabled = WINHTTP_DISABLE_COOKIES
        | if github.is_some() {
            WINHTTP_DISABLE_AUTHENTICATION
        } else {
            WINHTTP_DISABLE_REDIRECTS
        };
    let mut status = 0u32;
    if WinHttpSetOption(
        req.0,
        WINHTTP_OPTION_DISABLE_FEATURE,
        (&disabled as *const u32).cast(),
        4,
    ) == 0
        || WinHttpSendRequest(req.0, null(), 0, null(), 0, 0, 0) == 0
        || WinHttpReceiveResponse(req.0, null_mut()) == 0
        || WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut 4,
            null_mut(),
        ) == 0
        || status != 200
    {
        return Err(4);
    }
    let mut buf = [0u8; 32768];
    let mut data = Vec::new();
    loop {
        let mut count = 0;
        if github.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
            || start.elapsed().as_secs() >= 60
            || WinHttpReadData(req.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut count) == 0
            || data.len() + count as usize > MAX
        {
            return Err(4);
        }
        if count == 0 {
            break;
        }
        data.extend_from_slice(&buf[..count as usize]);
    }
    Ok(data)
}

unsafe fn install(check: bool) -> Result<u8, u8> {
    if !check {
        if driver_installed() {
            return Ok(0);
        }
        if MessageBoxW(null_mut(),w!("Скачать Npcap 1.90 с npcap.com и открыть официальный мастер?\n\nВ открывшемся окне нажмите «I Agree → Install» — настройки по умолчанию подходят. Чтобы не запускать PSVPN от администратора каждый раз, оставьте снятой галочку «Restrict Npcap driver's access to Administrators only».\n\nWindows запросит права администратора. Установка может ненадолго прервать связь. Профили и пинг доступны и без драйвера."),w!("PSVPN · Установка Npcap"), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2)!=IDYES {return Ok(2);}
    }
    let bytes = download(w!("npcap.com"), w!("/dist/npcap-1.90.exe"), None)?;
    if format!("{:X}", Sha256::digest(&bytes)) != EXPECTED {
        return Err(3);
    }
    let mut id = std::mem::zeroed();
    if CoCreateGuid(&mut id) != 0 {
        return Err(4);
    }
    let folder = std::env::temp_dir().join(format!(
        "PSVPN-{:08x}{:016x}",
        id.data1,
        u64::from_le_bytes(id.data4)
    ));
    fs::create_dir(&folder).map_err(|_| 4u8)?;
    let path = folder.join("npcap-1.90.exe");
    let result = (|| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|_| 4u8)?;
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .map_err(|_| 4u8)?;
        let mut hash = Sha256::new();
        if locked.metadata().map_err(|_| 4u8)?.len() != bytes.len() as u64
            || std::io::copy(&mut &locked, &mut hash).is_err()
            || format!("{:X}", hash.finalize()) != EXPECTED
        {
            return Err(3);
        }
        let file: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let dir: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: file.as_ptr(),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            ..Default::default()
        };
        let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        if WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut policy,
            (&mut data as *mut WINTRUST_DATA).cast(),
        ) != 0
        {
            return Err(3);
        }
        if check {
            return Ok(0);
        }
        let mut exec = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpFile: file.as_ptr(),
            lpDirectory: dir.as_ptr(),
            nShow: SW_NORMAL,
            ..Default::default()
        };
        if ShellExecuteExW(&mut exec) == 0 || exec.hProcess.is_null() {
            return Err(if GetLastError() == ERROR_CANCELLED {
                2
            } else {
                4
            });
        }
        WaitForSingleObject(exec.hProcess, INFINITE);
        let mut exit = 0;
        GetExitCodeProcess(exec.hProcess, &mut exit);
        CloseHandle(exec.hProcess);
        Ok(match exit {
            3010 | 350 => 5,
            1 => 2,
            _ if driver_installed() => 0,
            _ => 4,
        })
    })();
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(folder);
    result
}

pub fn run(check: bool) -> u8 {
    unsafe { install(check).unwrap_or_else(|code| code) }
}
