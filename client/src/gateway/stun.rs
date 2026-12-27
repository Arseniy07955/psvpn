//! RFC 5389 STUN Binding probe over the active SOCKS5 UDP relay.
//! Never returns or logs the external IP address or port.
use super::check_cancel;
use super::relay::{random_id, Relay};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{atomic::AtomicBool, mpsc};
use std::time::{Duration, Instant};

const MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const TIMEOUT: Duration = Duration::from_millis(1600);
const SERVERS: &[(&str, u16)] = &[("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatKind {
    Consistent,
    Symmetric,
    Unknown,
}

impl NatKind {
    pub fn summary(self) -> &'static str {
        match self {
            Self::Consistent => "NAT: согласованный (подходит для игр).",
            Self::Symmetric => "NAT: строгий (Symmetric) — возможны ограничения в P2P и чате.",
            Self::Unknown => "Проверка STUN недоступна.",
        }
    }
}

fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224.., ..] | [192, 0, 0, _] | [100, 64..=127, ..] | [198, 18 | 19, ..]
        )
}

fn resolve_one(host: &'static str, port: u16) -> Option<(Ipv4Addr, u16)> {
    let (send, recv) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let ip = (host, port).to_socket_addrs().ok().and_then(|mut addrs| {
                addrs.find_map(|a| match a {
                    SocketAddr::V4(v4) if public(*v4.ip()) => Some(*v4.ip()),
                    _ => None,
                })
            });
            let _ = send.send(ip);
        })
        .ok()?;
    recv.recv_timeout(Duration::from_secs(3))
        .ok()
        .flatten()
        .map(|ip| (ip, port))
}

fn binding_request(target: Ipv4Addr, port: u16, txid: [u8; 12]) -> [u8; 30] {
    let mut msg = [0u8; 30];
    msg[3] = 1;
    msg[4..8].copy_from_slice(&target.octets());
    msg[8..10].copy_from_slice(&port.to_be_bytes());
    msg[10..12].copy_from_slice(&[0x00, 0x01]); // Binding Request
    msg[14..18].copy_from_slice(&MAGIC);
    msg[18..30].copy_from_slice(&txid);
    msg
}

fn parse_mapped(reply: &[u8], expected_hdr: &[u8; 10], txid: &[u8; 12]) -> Option<(Ipv4Addr, u16)> {
    if reply.len() < 30
        || &reply[..10] != expected_hdr
        || reply[10..12] != [0x01, 0x01]
        || reply[14..18] != MAGIC
        || &reply[18..30] != txid
    {
        return None;
    }
    let body_len = u16::from_be_bytes([reply[12], reply[13]]) as usize;
    let body = reply.get(30..30usize.checked_add(body_len)?)?;
    let mut offset = 0usize;
    let mut fallback = None;
    while offset + 4 <= body.len() {
        let attr_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let attr_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        let value = body.get(offset..offset.checked_add(attr_len)?)?;
        offset += (attr_len + 3) & !3;
        if attr_len == 8 && value[1] == 0x01 {
            let port = u16::from_be_bytes([value[2], value[3]]);
            let ip = [value[4], value[5], value[6], value[7]];
            if attr_type == 0x0020 {
                let xport = port ^ 0x2112;
                let xip = [
                    ip[0] ^ MAGIC[0],
                    ip[1] ^ MAGIC[1],
                    ip[2] ^ MAGIC[2],
                    ip[3] ^ MAGIC[3],
                ];
                return Some((Ipv4Addr::from(xip), xport));
            }
            if attr_type == 0x0001 {
                fallback = Some((Ipv4Addr::from(ip), port));
            }
        }
    }
    fallback
}

fn random_txid() -> Result<[u8; 12], String> {
    let mut id = [0u8; 12];
    for chunk in id.as_chunks_mut::<2>().0 {
        *chunk = random_id()?;
    }
    Ok(id)
}

fn probe_once(
    relay: &Relay,
    target: Ipv4Addr,
    port: u16,
    cancel: &AtomicBool,
) -> Result<Option<(Ipv4Addr, u16)>, String> {
    let txid = random_txid()?;
    let msg = binding_request(target, port, txid);
    let hdr: [u8; 10] = msg[..10].try_into().unwrap();
    if relay.send(&msg).is_err() {
        return Ok(None);
    }
    let mut found = None;
    let _ = relay.receive(Instant::now(), TIMEOUT, cancel, |reply| {
        if let Some(addr) = parse_mapped(reply, &hdr, &txid) {
            found = Some(addr);
            true
        } else {
            false
        }
    })?;
    Ok(found)
}

pub(super) fn classify(a: Option<(Ipv4Addr, u16)>, b: Option<(Ipv4Addr, u16)>) -> NatKind {
    match (a, b) {
        (Some(x), Some(y)) if x == y => NatKind::Consistent,
        (Some(_), Some(_)) => NatKind::Symmetric,
        _ => NatKind::Unknown,
    }
}

/// Uses a single SOCKS5 UDP relay so both probes share the same local source port.
pub(super) fn probe_nat(port: u16, cancel: &AtomicBool) -> NatKind {
    if check_cancel(cancel).is_err() {
        return NatKind::Unknown;
    }
    let Ok(relay) = Relay::open(port, cancel) else {
        return NatKind::Unknown;
    };
    let mut mapped = [None, None];
    for (slot, &(host, stun_port)) in mapped.iter_mut().zip(SERVERS) {
        if check_cancel(cancel).is_err() {
            return NatKind::Unknown;
        }
        if let Some((ip, p)) = resolve_one(host, stun_port) {
            *slot = probe_once(&relay, ip, p, cancel).ok().flatten();
        }
    }
    classify(mapped[0], mapped[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xor_mapped_address_and_classifies_nat() {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = binding_request(Ipv4Addr::new(198, 51, 100, 1), 3478, txid);
        let hdr: [u8; 10] = req[..10].try_into().unwrap();
        let mut resp = vec![0u8; 42];
        resp[..10].copy_from_slice(&hdr);
        resp[10..12].copy_from_slice(&[0x01, 0x01]);
        resp[12..14].copy_from_slice(&12u16.to_be_bytes());
        resp[14..18].copy_from_slice(&MAGIC);
        resp[18..30].copy_from_slice(&txid);
        resp[30..32].copy_from_slice(&0x0020u16.to_be_bytes());
        resp[32..34].copy_from_slice(&8u16.to_be_bytes());
        resp[35] = 0x01;
        let port = 54321u16 ^ 0x2112;
        resp[36..38].copy_from_slice(&port.to_be_bytes());
        let ip = [203, 0, 113, 42];
        for i in 0..4 {
            resp[38 + i] = ip[i] ^ MAGIC[i];
        }
        let parsed = parse_mapped(&resp, &hdr, &txid);
        assert_eq!(parsed, Some((Ipv4Addr::new(203, 0, 113, 42), 54321)));
        assert_eq!(classify(parsed, parsed), NatKind::Consistent);
        let other = Some((Ipv4Addr::new(203, 0, 113, 42), 54322));
        assert_eq!(classify(parsed, other), NatKind::Symmetric);
        assert_eq!(classify(parsed, None), NatKind::Unknown);
        let mut bad = resp.clone();
        bad[29] ^= 1;
        assert_eq!(parse_mapped(&bad, &hdr, &txid), None);
    }
}
