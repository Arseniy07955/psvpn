//! Single-console Ethernet I/O. Let wpcap.dll handle Npcap packet buffers and
//! timestamp layout. Separate handles keep a blocking read out of the send path.
use super::{DataLinkReceiver, DataLinkSender, Interface, Receiver, Sender};
use npcap::{Active, Capture, Error, Linktype};
use pnet::datalink::NetworkInterface;
use std::{io, net::Ipv4Addr};

fn failure(err: Error) -> io::Error {
    let kind = match err {
        Error::TimeoutExpired => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err.to_string())
}

fn input_filter(client: Ipv4Addr, gateway: Ipv4Addr, mac: super::HardwareAddr) -> String {
    // Only the configured console's requests and unicast packets for this NIC.
    format!("(arp and arp[6:2] = 1 and arp src host {} and arp dst host {}) or (ip and src host {} and ether dst {})",
            client, gateway, client, mac)
}

struct Rx(Capture<Active>);
struct Tx(Capture<Active>, Vec<u8>);

pub(super) fn open(
    nic: &Interface,
    client: Ipv4Addr,
    gateway: Ipv4Addr,
) -> io::Result<(Sender, Receiver)> {
    let mut rx = Capture::from_device(nic.name().as_str())
        .map_err(failure)?
        .promisc(false)
        .immediate_mode(true)
        .timeout(500)
        .snaplen(65535)
        .buffer_size(2 * 1024 * 1024)
        .open()
        .map_err(failure)?;
    if rx.get_datalink() != Linktype::ETHERNET {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Npcap: Ethernet required",
        ));
    }
    rx.filter(&input_filter(client, gateway, nic.hardware_addr()), true)
        .map_err(failure)?;
    let mut tx = Capture::from_device(nic.name().as_str())
        .map_err(failure)?
        .promisc(false)
        .snaplen(64)
        .timeout(500)
        .open()
        .map_err(failure)?;
    // This handle only transmits. Do not fill its unused receive queue.
    tx.filter("less 1", true).map_err(failure)?;
    Ok((Box::new(Tx(tx, Vec::with_capacity(1536))), Box::new(Rx(rx))))
}

impl DataLinkReceiver for Rx {
    fn next(&mut self) -> io::Result<&[u8]> {
        self.0.next_packet().map(|p| p.data).map_err(failure)
    }
}

impl DataLinkSender for Tx {
    fn build_and_send(
        &mut self,
        count: usize,
        size: usize,
        build: &mut dyn FnMut(&mut [u8]),
    ) -> Option<io::Result<()>> {
        if size > 65535 {
            return None;
        }
        self.1.resize(size, 0);
        for _ in 0..count {
            self.1.fill(0);
            build(&mut self.1);
            if let Err(err) = self.0.sendpacket(self.1.as_slice()) {
                return Some(Err(failure(err)));
            }
        }
        Some(Ok(()))
    }

    fn send_to(&mut self, data: &[u8], _: Option<NetworkInterface>) -> Option<io::Result<()>> {
        Some(self.0.sendpacket(data).map_err(failure))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Forwarder, Indicator, ProxyConfig, Redirector};
    use pnet::datalink::{dummy, Channel, MacAddr};
    use std::sync::{Arc, Mutex};

    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 6, 0, 1);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 6, 0, 2);
    const PC: MacAddr = MacAddr(2, 0, 0, 0, 0, 2);

    fn request() -> [u8; 60] {
        let mut frame = [0u8; 60];
        frame[..6].fill(255);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        frame.copy_within(6..12, 22);
        frame[28..32].copy_from_slice(&CLIENT.octets());
        frame[38..42].copy_from_slice(&GATEWAY.octets());
        frame
    }

    #[test]
    fn filter_limits_input_to_the_selected_console() {
        let capture = Capture::dead(Linktype::ETHERNET).unwrap();
        capture.compile("less 1", true).unwrap();
        let filter = capture
            .compile(&input_filter(CLIENT, GATEWAY, PC), true)
            .unwrap();
        let mut frame = request();
        assert!(filter.filter(&frame));
        frame[41] = 3;
        assert!(!filter.filter(&frame));
        frame[41] = 2;
        frame[31] = 5;
        assert!(!filter.filter(&frame));
        frame[12..14].copy_from_slice(&[8, 0]);
        frame[14] = 0x45;
        frame[26..30].copy_from_slice(&CLIENT.octets());
        assert!(!filter.filter(&frame)); // broadcast is not a routed connection
        frame[..6].copy_from_slice(&PC.octets());
        assert!(filter.filter(&frame));
        frame[29] = 12;
        assert!(!filter.filter(&frame));
    }

    #[tokio::test]
    async fn ethernet_requests_get_unicast_replies_in_the_receive_loop() {
        let mut cfg = dummy::Config::default();
        let input = cfg.inject_handle().unwrap();
        let output = cfg.read_handle().unwrap();
        let (tx, mut rx) = match dummy::channel(&dummy::dummy_interface(0), cfg).unwrap() {
            Channel::Ethernet(tx, rx) => (tx, rx),
            _ => unreachable!(),
        };
        let tx = Forwarder::new(tx, 1400, PC, Ipv4Addr::new(192, 168, 1, 2));
        let mut router = Redirector::new(
            Arc::new(Mutex::new(tx)),
            "10.6.0.1".parse().unwrap(),
            GATEWAY,
            Some(GATEWAY),
            ProxyConfig::new_socks("127.0.0.1:2080".parse().unwrap(), true, false, None),
        );
        router.enable_console_dns();
        for _ in 0..14 {
            input.send(Ok(Box::new(request()))).unwrap();
        }
        input
            .send(Err(io::ErrorKind::UnexpectedEof.into()))
            .unwrap();
        assert_eq!(
            router.open(&mut rx).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let replies: Vec<_> = output
            .try_iter()
            .filter(|f| Indicator::from(f).unwrap().arp().unwrap().is_reply())
            .collect();
        assert_eq!(replies.len(), 14);
        for frame in replies {
            assert_eq!(&frame[..6], &request()[6..12]);
            assert_eq!(&frame[6..12], &PC.octets());
            let indicator = Indicator::from(&frame).unwrap();
            let arp = indicator.arp().unwrap();
            assert_eq!((arp.src(), arp.dst()), (GATEWAY, CLIENT));
            assert_eq!(arp.src_hardware_addr(), PC);
            assert_eq!(arp.dst_hardware_addr().octets(), request()[6..12]);
        }
    }
}
