//! Unprivileged IPv4 Path MTU discovery via Windows IcmpSendEcho with DF flag.
//! Probes only fixed public resolvers; never sends user data or logs addresses.
use super::check_cancel;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;

const IP_HEADER_AND_ICMP: u32 = 28;
const MIN_MTU: u32 = 1280;
const MAX_MTU: u32 = 1500;
const IP_FLAG_DF: u8 = 0x02;
const TIMEOUT_MS: u32 = 700;
const TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

#[repr(C)]
#[derive(Default)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        icmp_handle: *mut c_void,
        destination_address: u32,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

struct IcmpHandle(*mut c_void);

impl IcmpHandle {
    fn open() -> Option<Self> {
        let raw = unsafe { IcmpCreateFile() };
        if raw.is_null() || raw == (-1isize) as *mut c_void {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn echo_df(&self, target: Ipv4Addr, payload_len: u16) -> bool {
        let req = vec![0x50u8; payload_len as usize];
        let opts = IpOptionInformation {
            ttl: 64,
            flags: IP_FLAG_DF,
            ..Default::default()
        };
        // ICMP_ECHO_REPLY is <= 40 bytes on x64 plus payload bytes and overhead.
        let reply_size = (payload_len as usize + 128).max(256);
        let mut reply = vec![0u8; reply_size];
        let dest = u32::from_ne_bytes(target.octets());
        let count = unsafe {
            IcmpSendEcho(
                self.0,
                dest,
                req.as_ptr().cast(),
                payload_len,
                &opts,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                TIMEOUT_MS,
            )
        };
        if count == 0 {
            return false;
        }
        // ICMP_ECHO_REPLY.Status is at byte offset 4 (u32, IP_SUCCESS == 0).
        let status = u32::from_ne_bytes(reply[4..8].try_into().unwrap());
        status == 0
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        unsafe {
            IcmpCloseHandle(self.0);
        }
    }
}

/// Binary-searches the largest working IPv4 MTU in `[MIN_MTU, max_mtu]`.
fn search(max_mtu: u32, mut fits: impl FnMut(u32) -> bool) -> Option<u32> {
    let hi_init = max_mtu.clamp(MIN_MTU, MAX_MTU);
    if fits(hi_init) {
        return Some(hi_init);
    }
    if !fits(MIN_MTU) {
        return None;
    }
    let mut lo = MIN_MTU;
    let mut hi = hi_init;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(lo)
}

/// Measures the outbound IPv4 Path MTU using ICMP Echo with the DF flag.
/// Returns `None` if ICMP is blocked or cancelled.
pub fn probe(max_mtu: u32, cancel: &AtomicBool) -> Option<u32> {
    if check_cancel(cancel).is_err() {
        return None;
    }
    let handle = IcmpHandle::open()?;
    let hi = max_mtu.clamp(MIN_MTU, MAX_MTU);
    for target in TARGETS {
        if check_cancel(cancel).is_err() {
            return None;
        }
        if handle.echo_df(target, (hi - IP_HEADER_AND_ICMP) as u16) {
            return Some(hi);
        }
        if !handle.echo_df(target, (MIN_MTU - IP_HEADER_AND_ICMP) as u16) {
            continue;
        }
        let mut cancelled = false;
        let found = search(hi - 1, |mtu| {
            if check_cancel(cancel).is_err() {
                cancelled = true;
                return false;
            }
            if mtu == MIN_MTU {
                return true;
            }
            handle.echo_df(target, (mtu - IP_HEADER_AND_ICMP) as u16)
        });
        if cancelled {
            return None;
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_search_finds_exact_path_mtu() {
        assert_eq!(search(1500, |m| m <= 1500), Some(1500));
        assert_eq!(search(1500, |m| m <= 1492), Some(1492));
        assert_eq!(search(1500, |m| m <= 1420), Some(1420));
        assert_eq!(search(1500, |m| m <= 1280), Some(1280));
        assert_eq!(search(1500, |_| false), None);
        assert_eq!(search(1400, |m| m <= 1500), Some(1400));
    }
}
