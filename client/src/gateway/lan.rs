use std::env;
use std::ffi::{CStr, OsString};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::core::w;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA};
use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

pub const MTU_CHOICES: &[u32] = &[1400, 1360, 1320, 1280];

/// Conservative recommended console MTU for the selected adapter and protocol.
pub fn recommended_mtu(adapter_mtu: u32, protocol: &str) -> u32 {
    let overhead = if protocol.eq_ignore_ascii_case("HY2") {
        140
    } else {
        100
    };
    let cap = if protocol.eq_ignore_ascii_case("HY2") {
        1360
    } else {
        1400
    };
    let target = adapter_mtu.saturating_sub(overhead).min(cap);
    MTU_CHOICES
        .iter()
        .copied()
        .find(|&step| step <= target)
        .unwrap_or(1280)
}

#[derive(Clone, Debug)]
pub struct Adapter {
    pub id: String,
    pub name: String,
    pub mtu: u32,
}

struct Interface {
    adapter: Adapter,
    index: u32,
    selectable: bool,
    gateway: bool,
    overlap: bool,
}

fn overlaps(ip: Ipv4Addr, prefix: u8) -> bool {
    // Compare only the bits common to this subnet and the console's /24.
    if !(1..=32).contains(&prefix) {
        return false;
    }
    let mask = u32::MAX << (32 - prefix.min(24));
    (u32::from(ip) ^ u32::from(Ipv4Addr::new(10, 6, 0, 0))) & mask == 0
}

const ENUM_ERROR: &str = "Не удалось получить параметры сетевых адаптеров Windows.";

fn interfaces() -> Result<Vec<Interface>, String> {
    let mut bytes = 15 * 1024u32;
    for _ in 0..3 {
        // GetAdaptersAddresses writes a linked list, including all pointed-to
        // strings and socket addresses, into this 8-byte-aligned buffer.
        let mut buf = vec![0u64; (bytes as usize).div_ceil(8)];
        let mut ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let result = unsafe {
            GetAdaptersAddresses(
                AF_INET.into(),
                GAA_FLAG_INCLUDE_GATEWAYS,
                null(),
                ptr,
                &mut bytes,
            )
        };
        match result {
            ERROR_BUFFER_OVERFLOW => continue,
            ERROR_NO_DATA => return Ok(Vec::new()),
            0 => (),
            _ => return Err(ENUM_ERROR.into()),
        }
        let mut list = Vec::new();
        // SAFETY: only follow the system-provided list while buf is alive;
        // all data we return is copied. AF_INET restricts the list to IPv4.
        unsafe {
            while let Some(n) = ptr.as_ref() {
                ptr = n.Next;
                if n.OperStatus != IfOperStatusUp || n.FirstUnicastAddress.is_null() {
                    continue;
                }
                let mut overlap = false;
                let mut addr = n.FirstUnicastAddress;
                while let Some(a) = addr.as_ref() {
                    addr = a.Next;
                    if !a.Address.lpSockaddr.is_null()
                        && (*a.Address.lpSockaddr).sa_family == AF_INET
                    {
                        let socket = a.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                        let ip = Ipv4Addr::from((*socket).sin_addr.S_un.S_addr.to_ne_bytes());
                        overlap |= overlaps(ip, a.OnLinkPrefixLength);
                    }
                }
                if n.AdapterName.is_null() || n.FriendlyName.is_null() {
                    continue;
                }
                let id = CStr::from_ptr(n.AdapterName.cast())
                    .to_string_lossy()
                    .into_owned();
                let mut len = 0;
                while *n.FriendlyName.add(len) != 0 {
                    len += 1;
                }
                let name =
                    String::from_utf16_lossy(std::slice::from_raw_parts(n.FriendlyName, len));
                list.push(Interface {
                    adapter: Adapter {
                        id,
                        name,
                        mtu: n.Mtu.min(1500),
                    },
                    index: n.Anonymous1.Anonymous.IfIndex,
                    selectable: matches!(n.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                        && n.Anonymous2.Flags & IP_ADAPTER_IPV4_ENABLED != 0,
                    gateway: !n.FirstGatewayAddress.is_null(),
                    overlap,
                });
            }
        }
        return Ok(list);
    }
    Err(ENUM_ERROR.into())
}

fn choices(mut list: Vec<Interface>) -> Vec<Adapter> {
    list.retain(|n| n.selectable);
    let priority = |n: &Interface| {
        (
            !matches!(n.adapter.name.as_str(), "Ethernet" | "Wi-Fi"),
            !n.gateway,
        )
    };
    list.sort_by(|a, b| {
        priority(a)
            .cmp(&priority(b))
            .then_with(|| a.adapter.name.cmp(&b.adapter.name))
    });
    list.into_iter().map(|n| n.adapter).collect()
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    interfaces().map(choices)
}

fn selected<'a>(list: &'a [Interface], id: &str) -> Result<&'a Interface, String> {
    let current = list
        .iter()
        .find(|n| n.selectable && n.adapter.id.eq_ignore_ascii_case(id))
        .ok_or("Адаптер отключён. Подключите ПК к сети консоли и снова откройте программу.")?;
    // Non-selectable adapters (e.g. tunnels) can still conflict with the console.
    if let Some(other) = list.iter().find(|n| n.overlap) {
        return Err(format!(
            "Сеть 10.6.0.0/24 пересекается с сетью адаптера «{}». Запуск отменён.",
            other.adapter.name
        ));
    }
    Ok(current)
}

pub(super) fn validate(id: &str) -> Result<Adapter, String> {
    let list = interfaces()?;
    let current = selected(&list, id)?;
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: current.index,
        ..Default::default()
    };
    if unsafe { GetIpInterfaceEntry(&mut row) } != 0 {
        return Err(ENUM_ERROR.into());
    }
    if row.ForwardingEnabled {
        return Err(
            "На этом адаптере уже работает IP-переадресация Windows. Выберите другой адаптер."
                .into(),
        );
    }
    let mut adapter = current.adapter.clone();
    adapter.mtu = adapter.mtu.min(row.NlMtu);
    if adapter.mtu < 1280 {
        return Err("MTU адаптера ниже 1280. Выберите подключение к домашнему роутеру.".into());
    }
    Ok(adapter)
}

pub fn npcap_admin_only() -> bool {
    let mut value = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\npcap\Parameters"),
            w!("AdminOnly"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut value as *mut u32).cast(),
            &mut bytes,
        )
    };
    result == 0 && value != 0
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn driver_installed() -> bool {
    driver_path().is_some()
}

pub(super) fn driver_path() -> Option<OsString> {
    let mut start = 4u32;
    let mut bytes = size_of::<u32>() as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\npcap"),
            w!("Start"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut start as *mut u32).cast(),
            &mut bytes,
        )
    };
    if result != 0 || start == 4 {
        return None;
    }
    let mut dir = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    if len == 0 || len >= dir.len() {
        return None;
    }
    let system = PathBuf::from(OsString::from_wide(&dir[..len]));
    let npcap = system.join("Npcap");
    if [&npcap, &system]
        .iter()
        .any(|p| p.join("Packet.dll").is_file() && p.join("wpcap.dll").is_file())
    {
        return env::join_paths([npcap, system]).ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_intersections() {
        assert!(overlaps(Ipv4Addr::new(10, 6, 0, 5), 30));
        assert!(overlaps(Ipv4Addr::new(10, 8, 1, 1), 8));
        assert!(!overlaps(Ipv4Addr::new(10, 7, 0, 1), 16));
        assert!(!overlaps(Ipv4Addr::UNSPECIFIED, 0));
        assert!(!overlaps(Ipv4Addr::LOCALHOST, 255));
    }

    #[test]
    fn recommended_mtu_accounts_for_protocol_and_adapter() {
        assert_eq!(recommended_mtu(1500, "SOCKS5"), 1400);
        assert_eq!(recommended_mtu(1500, "VLESS"), 1400);
        assert_eq!(recommended_mtu(1500, "HY2"), 1360);
        assert_eq!(recommended_mtu(1492, "VLESS"), 1360);
        assert_eq!(recommended_mtu(1492, "HY2"), 1320);
        assert_eq!(recommended_mtu(1420, "HY2"), 1280);
        assert_eq!(recommended_mtu(1280, "HY2"), 1280);
    }

    #[test]
    fn preferred_names_then_default_routes_and_any_active_conflict() {
        let nic = |name: &str, gateway: bool, selectable: bool| Interface {
            adapter: Adapter {
                id: name.into(),
                name: name.into(),
                mtu: 1400,
            },
            index: 1,
            gateway,
            selectable,
            overlap: !selectable,
        };
        let list = vec![
            nic("LAN", true, true),
            nic("Ethernet", false, true),
            nic("Wi-Fi", true, true),
            nic("Tunnel", true, false),
        ];
        assert!(selected(&list, "ethernet")
            .err()
            .unwrap()
            .contains("Tunnel"));
        let names: Vec<_> = choices(list).into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["Wi-Fi", "Ethernet", "LAN"]);
    }
}
