//! Blocking GET on the import worker. WinHTTP owns TLS, hostname and certificate
//! validation. Keep a single connection origin even across manual redirects.
use super::subscription::{Response, NETWORK, TIMEOUT};
use crate::wide;
use std::{
    ffi::c_void,
    io::{self, Read},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use url::Url;
use windows_sys::{
    core::w,
    Win32::{Foundation::GetLastError, Networking::WinHttp::*},
};
use zeroize::Zeroizing;

struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

fn check(ok: i32) -> Result<(), &'static str> {
    if ok != 0 {
        return Ok(());
    }
    Err(if unsafe { GetLastError() } == ERROR_WINHTTP_TIMEOUT {
        TIMEOUT
    } else {
        NETWORK
    })
}

impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, &'static str> {
        if raw.is_null() {
            Err(NETWORK)
        } else {
            Ok(Self(raw))
        }
    }

    fn set(&self, option: u32, value: u32) -> Result<(), &'static str> {
        check(unsafe { WinHttpSetOption(self.0, option, (&value as *const u32).cast(), 4) })
    }

    fn timeouts(&self, deadline: Instant) -> Result<(), &'static str> {
        let ms = remaining(deadline)? as i32;
        check(unsafe { WinHttpSetTimeouts(self.0, ms, ms, ms, ms) })
    }
}

fn remaining(deadline: Instant) -> Result<u32, &'static str> {
    let left = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u32;
    if left == 0 {
        Err(TIMEOUT)
    } else {
        Ok(left)
    }
}

pub(super) struct Connection {
    server: Handle,
    _session: Handle,
    deadline: Instant,
}

pub(super) struct Body {
    request: Handle,
    deadline: Instant,
}

impl Connection {
    pub(super) fn open(origin: &Url, agent: &str) -> Result<Self, &'static str> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let host = wide(origin.host_str().ok_or(NETWORK)?);
        let port = origin.port_or_known_default().ok_or(NETWORK)?;
        unsafe {
            let session = Handle::new(WinHttpOpen(
                wide(agent).as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            ))?;
            session.timeouts(deadline)?;
            session.set(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
            let server = Handle::new(WinHttpConnect(session.0, host.as_ptr(), port, 0))?;
            Ok(Self {
                server,
                _session: session,
                deadline,
            })
        }
    }

    pub(super) fn get(&self, target: &str, headers: &str) -> Result<Response<Body>, &'static str> {
        let target = Zeroizing::new(wide(target));
        let headers = Zeroizing::new(wide(headers));
        unsafe {
            let request = Handle::new(WinHttpOpenRequest(
                self.server.0,
                w!("GET"),
                target.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE | WINHTTP_FLAG_ESCAPE_DISABLE,
            ))?;
            request.set(
                WINHTTP_OPTION_DISABLE_FEATURE,
                WINHTTP_DISABLE_REDIRECTS
                    | WINHTTP_DISABLE_COOKIES
                    | WINHTTP_DISABLE_AUTHENTICATION,
            )?;
            request.set(
                WINHTTP_OPTION_DECOMPRESSION,
                WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE,
            )?;
            request.timeouts(self.deadline)?;
            check(WinHttpSendRequest(
                request.0,
                headers.as_ptr(),
                (headers.len() - 1) as u32,
                null(),
                0,
                0,
                0,
            ))?;
            request.set(WINHTTP_OPTION_RECEIVE_TIMEOUT, remaining(self.deadline)?)?;
            check(WinHttpReceiveResponse(request.0, null_mut()))?;
            remaining(self.deadline)?;
            let mut status = 0u32;
            check(WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut 4,
                null_mut(),
            ))?;
            // Bound even a response containing repeated custom headers or long Location values.
            let mut raw = vec![0u16; 65536];
            let mut size = (raw.len() * 2) as u32;
            check(WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_RAW_HEADERS_CRLF,
                null(),
                raw.as_mut_ptr().cast(),
                &mut size,
                null_mut(),
            ))?;
            Ok(Response {
                status,
                headers: String::from_utf16_lossy(&raw[..size as usize / 2])
                    .trim_end_matches('\0')
                    .to_owned(),
                body: Body {
                    request,
                    deadline: self.deadline,
                },
            })
        }
    }
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let error = |msg| {
            if msg == TIMEOUT {
                io::ErrorKind::TimedOut
            } else {
                io::ErrorKind::Other
            }
        };
        let ms = remaining(self.deadline).map_err(error)?;
        self.request
            .set(WINHTTP_OPTION_RECEIVE_TIMEOUT, ms)
            .map_err(error)?;
        let mut count = 0;
        check(unsafe {
            WinHttpReadData(
                self.request.0,
                buf.as_mut_ptr().cast(),
                buf.len().min(16384) as u32,
                &mut count,
            )
        })
        .map_err(error)?;
        remaining(self.deadline).map_err(error)?;
        Ok(count as usize)
    }
}
