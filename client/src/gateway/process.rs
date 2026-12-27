use super::{check_cancel, wait_until, Adapter, Profile, ENGINE_ERROR};
use crate::profiles::xray_config;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::{WaitForSingleObject, CREATE_NO_WINDOW};
use zeroize::Zeroizing;

struct Component {
    path: &'static str,
    digest: &'static str,
    missing: u8,
}

const XRAY: Component = Component {
    path: r"xray\xray.exe",
    digest: "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB",
    missing: 23,
};
const ENGINE: Component = Component {
    path: r"psvpn-engine\psvpn-engine.exe",
    digest: env!("ENGINE_SHA256"),
    missing: 26,
};

fn matches(mut reader: impl Read, digest: &str) -> io::Result<bool> {
    let mut hash = Sha256::new();
    io::copy(&mut reader, &mut hash)?;
    Ok(format!("{:X}", hash.finalize()).eq_ignore_ascii_case(digest))
}

impl Component {
    fn verified(&self) -> Result<(PathBuf, File), u8> {
        let root = std::env::current_exe().map_err(|_| self.missing + 2)?;
        let path = root.with_file_name("vendor").join(self.path);
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    self.missing
                } else {
                    self.missing + 2
                }
            })?;
        if !matches(&file, self.digest).map_err(|_| self.missing + 2)? {
            return Err(self.missing + 1);
        }
        Ok((path, file))
    }

    fn launch(
        &self,
        configure: impl FnOnce(&mut Command),
        cancel: &AtomicBool,
        error: &str,
    ) -> Result<ChildProcess, String> {
        check_cancel(cancel)?;
        // Deny write/delete sharing from the first hash byte through CreateProcess.
        let (path, _guard) = self.verified().map_err(|code| match code {
            24 | 27 => format!("Не совпадает контрольная сумма {}. Повторите установку PSVPN или распакуйте архив заново.", self.path),
            _ => "Не удалось открыть файлы компонента. Повторите установку PSVPN или распакуйте архив целиком.".to_owned(),
        })?;
        check_cancel(cancel)?;
        let mut cmd = Command::new(&path);
        cmd.current_dir(path.parent().unwrap())
            .creation_flags(CREATE_NO_WINDOW);
        configure(&mut cmd);
        ChildProcess::spawn(cmd, error)
    }
}

/// NSIS: missing / digest mismatch / read error are 23..25 and 26..28.
pub fn package_code() -> u8 {
    for component in [XRAY, ENGINE] {
        if let Err(code) = component.verified() {
            return code;
        }
    }
    0
}

pub(super) struct ChildProcess {
    pub child: Child,
    job: OwnedHandle,
}

const JOB_ERROR: &str =
    "Windows не разрешила управление дочерним процессом. Запустите PSVPN в обычной сессии Windows.";

impl ChildProcess {
    fn spawn(mut command: Command, error: &str) -> Result<Self, String> {
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(JOB_ERROR.into());
        }
        // SAFETY: CreateJobObjectW returned a new, non-inheritable handle.
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(JOB_ERROR.into());
        }
        let child = command.spawn().map_err(|_| error)?;
        let process = Self { child, job };
        if unsafe {
            AssignProcessToJobObject(process.job.as_raw_handle(), process.child.as_raw_handle())
        } == 0
        {
            return Err(JOB_ERROR.into()); // Drop also handles an unattached child.
        }
        Ok(process)
    }

    pub fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        unsafe { WaitForSingleObject(self.child.as_raw_handle(), 1200) };
    }
}

fn engine_args(adapter: &Adapter, port: u16) -> Vec<String> {
    vec![
        "-i".into(),
        format!(r"\Device\NPF_{}", adapter.id.to_ascii_uppercase()),
        "-s".into(),
        "10.6.0.1".into(),
        "-p".into(),
        "10.6.0.2".into(),
        "-d".into(),
        format!("127.0.0.1:{port}"),
        "--mtu".into(),
        adapter.mtu.to_string(),
        "--force-associate-destination".into(),
        "--console-dns".into(),
        "--stats-pipe".into(),
    ]
}

pub(super) fn engine(
    adapter: &Adapter,
    port: u16,
    path: OsString,
    cancel: &AtomicBool,
) -> Result<ChildProcess, String> {
    ENGINE.launch(
        |cmd| {
            cmd.args(engine_args(adapter, port))
                .env("PATH", path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
        },
        cancel,
        ENGINE_ERROR,
    )
}

pub(super) struct Xray {
    process: Option<ChildProcess>,
    pub port: u16,
}

fn local(profile: &Profile) -> bool {
    profile.protocol == "SOCKS5"
        && (profile.host == "127.0.0.1" || profile.host.eq_ignore_ascii_case("localhost"))
        && !profile
            .link
            .split('#')
            .next()
            .unwrap_or_default()
            .contains('@')
}

const XRAY_ERROR: &str =
    "Не удалось открыть Xray. Проверьте файлы приложения и параметры подключения.";

impl Xray {
    pub fn start(profile: &Profile, cancel: &AtomicBool) -> Result<Self, String> {
        check_cancel(cancel)?;
        if local(profile) {
            return Ok(Self {
                process: None,
                port: profile.port,
            });
        }
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|s| s.local_addr())
            .map_err(|_| XRAY_ERROR)?
            .port();
        let json = Zeroizing::new(xray_config(profile, port)?);
        let mut process = XRAY.launch(
            |cmd| {
                cmd.args(["run", "-format", "json", "-c", "stdin:"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
            },
            cancel,
            XRAY_ERROR,
        )?;
        // Secrets go only through stdin; EOF tells the core the JSON is complete.
        process
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(json.as_bytes())
            .map_err(|_| XRAY_ERROR)?;
        drop(json);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            check_cancel(cancel)?;
            if process.exited() {
                break;
            }
            if listening(process.child.id(), port) && !process.exited() {
                return Ok(Self {
                    process: Some(process),
                    port,
                });
            }
            wait_until(Instant::now() + Duration::from_millis(80), cancel)?;
        }
        Err("Xray не смог открыть профиль. Проверьте транспорт и настройки TLS или выберите другой сервер.".into())
    }

    pub fn check_running(&mut self) -> Result<(), String> {
        if self.process.as_mut().is_some_and(ChildProcess::exited) {
            return Err("Xray завершил работу. Проверьте профиль и повторите запуск.".into());
        }
        Ok(())
    }
}

// Require ownership, too: another process might bind the chosen port first.
fn listening(pid: u32, port: u16) -> bool {
    let mut size = 4096u32;
    for _ in 0..3 {
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match rc {
            ERROR_INSUFFICIENT_BUFFER => continue,
            0 => (),
            _ => return false,
        }
        // MIB_TCPTABLE_OWNER_PID is a DWORD count followed by DWORD-aligned rows.
        let count = buf[0] as usize;
        if count > (buf.len() - 1) * 4 / size_of::<MIB_TCPROW_OWNER_PID>() {
            return false;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(), count)
        };
        return rows.iter().any(|row| {
            row.dwOwningPid == pid
                && row.dwLocalAddr.to_ne_bytes() == Ipv4Addr::LOCALHOST.octets()
                && u16::from_be(row.dwLocalPort as u16) == port
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsHandle;

    #[test]
    fn drop_stops_fixture_process() {
        const FIXTURE: &str = "PSVPN_GATEWAY_DROP_FIXTURE";
        if std::env::var_os(FIXTURE).is_some() {
            let mut byte = [0];
            let _ = io::stdin().read_exact(&mut byte);
            return;
        }
        // Run just this test in a child waiting for input, without starting a core.
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("drop_stops_fixture_process")
            .env(FIXTURE, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let process = ChildProcess::spawn(cmd, "fixture").unwrap();
        let handle = process.child.as_handle().try_clone_to_owned().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(handle.as_raw_handle(), 100) },
            windows_sys::Win32::Foundation::WAIT_TIMEOUT
        );
        drop(process);
        assert_eq!(
            unsafe { WaitForSingleObject(handle.as_raw_handle(), 2000) },
            windows_sys::Win32::Foundation::WAIT_OBJECT_0
        );
    }

    #[test]
    fn only_unauthenticated_loopback_socks_skips_xray() {
        let mut profile = Profile {
            name: String::new(),
            protocol: "SOCKS5".into(),
            host: "LOCALHOST".into(),
            link: "socks5://localhost:1080#label@home".into(),
            port: 1080,
        };
        assert!(local(&profile));
        profile.host = "192.0.2.1".into();
        assert!(!local(&profile));
        profile.host = "127.0.0.1".into();
        profile.link = "socks5://fixture@127.0.0.1:1080".into();
        assert!(!local(&profile));
        profile.protocol = "VLESS".into();
        profile.link.clear();
        assert!(!local(&profile));
    }

    #[test]
    fn hash_rejects_changed_contents() {
        let digest = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert!(matches(&b"abc"[..], digest).unwrap());
        assert!(!matches(&b"abd"[..], digest).unwrap());
    }

    #[test]
    fn console_settings_are_fixed() {
        let adapter = Adapter {
            id: "{abc}".into(),
            name: "ignored".into(),
            mtu: 1380,
        };
        assert_eq!(
            engine_args(&adapter, 2080).join(" "),
            r"-i \Device\NPF_{ABC} -s 10.6.0.1 -p 10.6.0.2 -d 127.0.0.1:2080 --mtu 1380 --force-associate-destination --console-dns --stats-pipe"
        );
    }
}
