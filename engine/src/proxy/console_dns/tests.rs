use super::*;
use crate::{Forwarder, Icmpv4, Indicator, Ipv4, LayerKinds, Redirector, Tcp, Udp};
use pnet::datalink::{dummy, Channel, MacAddr};
use std::sync::mpsc::Receiver;

const CLIENT: SocketAddrV4 = SocketAddrV4::new(CONSOLE, 42123);
const PRIMARY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 6, 1, 53), 53);
const SECONDARY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 6, 1, 54), 53);
const CLOUD_FLARE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
const GOOGLE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
const QUERY: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";

fn fixture() -> (Redirector, Receiver<Box<[u8]>>) {
    let mut config = dummy::Config::default();
    let frames = config.read_handle().unwrap();
    let tx = match dummy::channel(&dummy::dummy_interface(0), config).unwrap() {
        Channel::Ethernet(tx, _) => tx,
        _ => unreachable!(),
    };
    let gateway = Ipv4Addr::new(10, 6, 0, 2);
    let mut forwarder = Forwarder::new(tx, 1500, MacAddr::new(2, 0, 0, 0, 0, 2), gateway);
    forwarder.set_src_hardware_addr(CONSOLE, MacAddr::new(2, 0, 0, 0, 0, 1));
    let mut redirector = Redirector::new(
        Arc::new(Mutex::new(forwarder)),
        "10.6.0.1/32".parse().unwrap(),
        gateway,
        Some(gateway),
        ProxyConfig::new_socks("127.0.0.1:2080".parse().unwrap(), false, false, None),
    );
    redirector.enable_console_dns();
    (redirector, frames)
}

fn udp(server: SocketAddrV4) -> Udp {
    let mut udp = Udp::new(CLIENT.port(), server.port());
    udp.set_ipv4_layer(&Ipv4::new(0, LayerKinds::Udp, CONSOLE, *server.ip()).unwrap());
    udp
}

#[test]
fn maps_only_enabled_console_and_port_53() {
    let mut dns = ConsoleDns::default();
    assert!(dns.route(CLIENT, PRIMARY).is_none());
    dns.enable();
    assert_eq!(dns.route(CLIENT, PRIMARY).unwrap().resolver, CLOUD_FLARE);
    assert_eq!(dns.route(CLIENT, SECONDARY).unwrap().resolver, GOOGLE);
    assert!(dns
        .route("10.6.0.3:42123".parse().unwrap(), PRIMARY)
        .is_none());
    for peer in [
        CLOUD_FLARE,
        GOOGLE,
        "10.6.1.55:53".parse().unwrap(),
        "10.6.1.53:443".parse().unwrap(),
    ] {
        assert!(dns.route(CLIENT, peer).is_none());
    }
}

#[test]
fn checks_peer_id_flags_and_question_without_rejecting_tcp_retry() {
    let (engine, _) = fixture();
    let route = engine.console_dns.route(CLIENT, PRIMARY).unwrap();
    let end = question_end(QUERY).unwrap();
    let mut answer = QUERY.to_vec();
    answer[2] = 0x83; // QR + TC + RD
    answer[13] = b'E';
    assert!(route.matches_reply(CLOUD_FLARE, QUERY, end, &answer));
    assert!(!route.matches_reply(GOOGLE, QUERY, end, &answer));
    assert!(!route.matches_reply(CLOUD_FLARE, QUERY, end, QUERY));
    for i in [0, 5, 13, end - 3, end - 1] {
        let mut invalid = answer.clone();
        invalid[i] ^= 1;
        assert!(!route.matches_reply(CLOUD_FLARE, QUERY, end, &invalid));
    }
    for len in 0..end {
        assert!(question_end(&QUERY[..len]).is_none());
        assert!(!route.matches_reply(CLOUD_FLARE, QUERY, end, &answer[..len]));
    }
    assert!(question_end(&answer).is_none());
    let mut invalid = QUERY.to_vec();
    invalid[DNS_HEADER] = 0xc0;
    assert!(question_end(&invalid).is_none());
}

#[tokio::test]
async fn overload_and_malformed_queries_do_not_touch_normal_udp_cache() {
    let (mut engine, frames) = fixture();
    let slots = engine.console_dns.slots.clone().unwrap();
    let _busy = slots.try_acquire_many(MAX_PENDING as u32).unwrap();
    let invalid = engine.handle_udp(&udp(PRIMARY), &[]).await.unwrap_err();
    assert_eq!(invalid.kind(), io::ErrorKind::InvalidData);
    let busy = engine.handle_udp(&udp(SECONDARY), QUERY).await.unwrap_err();
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    assert!(engine.datagrams.is_empty());
    assert!(frames.try_recv().is_err());
}

#[tokio::test]
async fn same_port_and_id_preserve_virtual_public_and_game_sources() {
    use tokio::net::TcpListener;
    let (mut engine, frames) = fixture();
    let primary = engine.console_dns.route(CLIENT, PRIMARY).unwrap();
    let secondary = engine.console_dns.route(CLIENT, SECONDARY).unwrap();
    let game = "192.0.2.1:3074".parse().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    engine.proxy = ProxyConfig::new_socks(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        true,
        false,
        None,
    );
    let server = tokio::spawn(async move {
        let (control, _) = listener.accept().await.unwrap();
        crate::udp_tests::negotiate(control).await
    });
    engine.handle_udp(&udp(game), b"game").await.unwrap();
    let _session = server.await.unwrap();
    let mut answer = QUERY.to_vec();
    answer[2] |= 0x80;
    secondary.deliver(engine.tx.as_ref(), &answer).unwrap();
    {
        let mut tx = engine.tx.lock().unwrap();
        tx.send_udp(game, CLIENT, b"game").unwrap();
        tx.send_udp(CLOUD_FLARE, CLIENT, &answer).unwrap();
    }
    primary.deliver(engine.tx.as_ref(), &answer).unwrap();
    for server in [SECONDARY, game, CLOUD_FLARE, PRIMARY] {
        let frame = frames.try_recv().unwrap();
        let indicator = Indicator::from(&frame).unwrap();
        let udp = indicator.udp().unwrap();
        assert_eq!(SocketAddrV4::new(udp.src_ip_addr(), udp.src()), server);
        assert_eq!(SocketAddrV4::new(udp.dst_ip_addr(), udp.dst()), CLIENT);
        let expected: &[u8] = if server == game { b"game" } else { &answer };
        assert_eq!(&frame[indicator.len()..indicator.content_len()], expected);
        if server == PRIMARY {
            let late = Icmpv4::new_destination_port_unreachable(&frame[14..]);
            engine.handle_icmpv4(&late).unwrap();
            assert!(!engine.datagrams.peek(&CLIENT).unwrap().is_closed());
        }
    }
}

// Explicit opt-in: only a local SOCKS5 client and a synthetic in-memory Ethernet interface.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Throne SOCKS5 at 127.0.0.1:2080; resolves example.com"]
async fn throne_udp() {
    let (mut engine, frames) = fixture();
    let mut expected = vec![PRIMARY, SECONDARY, CLOUD_FLARE];
    for server in &expected {
        timeout(TIMEOUT, engine.handle_udp(&udp(*server), QUERY))
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(engine.datagrams.len(), 1);
    while !expected.is_empty() {
        let frame = frames
            .recv_timeout(TIMEOUT + Duration::from_secs(1))
            .unwrap();
        let indicator = Indicator::from(&frame).unwrap();
        let udp = indicator.udp().unwrap();
        let server = SocketAddrV4::new(udp.src_ip_addr(), udp.src());
        assert_eq!(SocketAddrV4::new(udp.dst_ip_addr(), udp.dst()), CLIENT);
        assert!(expected.contains(&server));
        expected.retain(|&addr| addr != server);
        let reply = &frame[indicator.len()..indicator.content_len()];
        assert_eq!(&reply[..2], &QUERY[..2]);
        assert_eq!(reply[3] & 15, 0);
        assert_ne!(&reply[6..8], &[0, 0]);
        eprintln!("Verified UDP answer from {} to {}", server, CLIENT);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Throne SOCKS5 at 127.0.0.1:2080; resolves example.com"]
async fn throne_tcp() {
    use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
    let (mut engine, frames) = fixture();
    for server in [PRIMARY, SECONDARY] {
        let ip = Ipv4::new(0, LayerKinds::Tcp, CONSOLE, *server.ip()).unwrap();
        let mut header = [0; 20];
        let mut syn = MutableTcpPacket::new(&mut header).unwrap();
        syn.set_source(CLIENT.port());
        syn.set_destination(53);
        syn.set_window(16384);
        syn.set_data_offset(5);
        syn.set_flags(TcpFlags::SYN);
        let syn = Tcp::parse(&syn.to_immutable(), &ip);
        engine.handle_tcp(&syn, &[]).await.unwrap();
        assert!(engine.states.contains_key(&(CLIENT, server)));
        let frame = frames.try_recv().unwrap();
        let handshake = Indicator::from(&frame).unwrap();
        let syn_ack = handshake.tcp().unwrap();
        assert!(syn_ack.is_syn() && syn_ack.is_ack());
        assert_eq!(syn_ack.src_ip_addr(), *server.ip());
        let seq = syn_ack.sequence().wrapping_add(1);
        let mut ack = Tcp::new_ack(CLIENT.port(), 53, 1, seq, 16384, None, None);
        ack.set_ipv4_layer(&ip);
        let mut request = (QUERY.len() as u16).to_be_bytes().to_vec();
        request.extend_from_slice(QUERY);
        engine.handle_tcp(&ack, &request).await.unwrap();
        let mut data = Vec::new();
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            let frame = frames
                .recv_timeout(deadline - std::time::Instant::now())
                .unwrap();
            let indicator = Indicator::from(&frame).unwrap();
            let tcp = indicator.tcp().unwrap();
            assert_eq!(SocketAddrV4::new(tcp.src_ip_addr(), tcp.src()), server);
            assert_eq!(SocketAddrV4::new(tcp.dst_ip_addr(), tcp.dst()), CLIENT);
            data.extend_from_slice(&frame[indicator.len()..indicator.content_len()]);
            if data.len() >= 2 && data.len() >= 2 + u16::from_be_bytes([data[0], data[1]]) as usize
            {
                break;
            }
        }
        assert_eq!(&data[2..4], &QUERY[..2]);
        assert_eq!(data[5] & 15, 0);
        assert_ne!(&data[8..10], &[0, 0]);
        engine.clean_up(CLIENT, server);
        eprintln!("Verified TCP answer from {} to {}", server, CLIENT);
    }
}
