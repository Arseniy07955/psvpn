//! UDP regression tests: only the loopback SOCKS server and in-memory Ethernet are used.
use super::*;
use pnet::datalink::{dummy, Channel, MacAddr};
use std::sync::mpsc::Receiver as Frames;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::time::timeout;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 6, 0, 1);
const GAME: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const LIMIT: Duration = Duration::from_secs(2);

pub(crate) struct Relay {
    control: TcpStream,
    socket: UdpSocket,
}

pub(crate) async fn negotiate(mut control: TcpStream) -> Relay {
    let mut hello = [0; 3];
    control.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello, [5, 1, 0]);
    control.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..4], &[5, 3, 0, 1]);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port().to_be_bytes();
    control
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .await
        .unwrap();
    Relay { control, socket }
}

struct Fixture {
    engine: Redirector,
    frames: Frames<Box<[u8]>>,
    sessions: UnboundedReceiver<Relay>,
    server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        let (accepted, sessions) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            while let Ok((control, _)) = listener.accept().await {
                if accepted.send(negotiate(control).await).is_err() {
                    break;
                }
            }
        });
        let mut cfg = dummy::Config::default();
        let frames = cfg.read_handle().unwrap();
        let tx = match dummy::channel(&dummy::dummy_interface(0), cfg).unwrap() {
            Channel::Ethernet(tx, _) => tx,
            _ => unreachable!(),
        };
        let gateway = Ipv4Addr::new(10, 6, 0, 2);
        let mut forwarder = Forwarder::new(tx, 1400, MacAddr(2, 0, 0, 0, 0, 2), gateway);
        forwarder.set_src_hardware_addr(CLIENT, MacAddr(2, 0, 0, 0, 0, 1));
        let mut engine = Redirector::new(
            Arc::new(Mutex::new(forwarder)),
            "10.6.0.1/32".parse().unwrap(),
            gateway,
            Some(gateway),
            ProxyConfig::new_socks(proxy, true, false, None),
        );
        engine.enable_console_dns();
        Self {
            engine,
            frames,
            sessions,
            server,
        }
    }

    async fn send(&mut self, port: u16) -> io::Result<()> {
        let mut udp = Udp::new(port, 3074);
        udp.set_ipv4_layer(&Ipv4::new(0, LayerKinds::Udp, CLIENT, GAME).unwrap());
        timeout(LIMIT, self.engine.handle_udp(&udp, &port.to_be_bytes()))
            .await
            .unwrap()
    }

    async fn accept(&mut self) -> Relay {
        timeout(LIMIT, self.sessions.recv())
            .await
            .expect("expected a fresh UDP ASSOCIATE")
            .unwrap()
    }

    async fn echo(&self, relay: &Relay, port: u16) {
        let mut buf = [0; 32];
        let (size, addr) = timeout(LIMIT, relay.socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..10], &[0, 0, 0, 1, 192, 0, 2, 42, 12, 2]);
        assert_eq!(&buf[10..size], &port.to_be_bytes());
        relay.socket.send_to(&buf[..size], addr).await.unwrap();
        let frame = self.frames.recv_timeout(LIMIT).expect("reply to console");
        let indicator = Indicator::from(&frame).unwrap();
        let udp = indicator.udp().unwrap();
        assert_eq!((udp.src_ip_addr(), udp.src()), (GAME, 3074));
        assert_eq!((udp.dst_ip_addr(), udp.dst()), (CLIENT, port));
        assert_eq!(
            &frame[indicator.len()..indicator.content_len()],
            &port.to_be_bytes()
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_control_reopens_same_console_port() {
    let mut f = Fixture::new().await;
    f.send(42000).await.unwrap();
    let mut first = f.accept().await;
    f.echo(&first, 42000).await;
    // Xray ends an idle association by closing its control TCP connection. Keep the old
    // UDP listener alive here so UDP itself cannot report any error to the engine.
    first.control.shutdown().await.unwrap();
    let mut byte = [0];
    let eof = timeout(LIMIT, first.control.read(&mut byte)).await;
    f.send(42000).await.unwrap();
    let replacement = f.accept().await;
    assert_eq!(eof.unwrap().unwrap(), 0);
    f.echo(&replacement, 42000).await;
    assert_eq!(
        first.socket.try_recv(&mut byte).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_pressure_never_retargets_an_existing_relay() {
    let mut f = Fixture::new().await;
    let mut live = Vec::new();
    for i in 0..MAX_UDP_PORT as u16 {
        let port = 40000 + i;
        f.send(port).await.unwrap();
        let relay = f.accept().await;
        f.echo(&relay, port).await;
        live.push(relay);
    }
    // Make the first port hot and the second one the eviction candidate.
    f.send(40000).await.unwrap();
    f.echo(&live[0], 40000).await;
    f.send(45000).await.unwrap();
    let next = f.accept().await;
    f.echo(&next, 45000).await;
    let mut byte = [0];
    assert_eq!(
        timeout(LIMIT, live[1].control.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    f.send(40000).await.unwrap();
    f.echo(&live[0], 40000).await;
    assert!(f.sessions.try_recv().is_err());
    assert_eq!(f.engine.datagrams.len(), MAX_UDP_PORT);
    for port in 45001..45768 {
        f.send(port).await.unwrap();
        let relay = f.accept().await;
        f.echo(&relay, port).await;
        // Keep the most recent 256 sessions open, as a busy game would.
        live[port as usize % MAX_UDP_PORT] = relay;
        assert!(f.engine.datagrams.len() <= MAX_UDP_PORT);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_worker_releases_its_sockets_and_reopens_on_demand() {
    let mut f = Fixture::new().await;
    let client = SocketAddrV4::new(CLIENT, 42001);
    let (worker, _) = DatagramWorker::bind_with_idle(
        f.engine.get_tx(),
        client,
        &f.engine.proxy,
        Duration::from_millis(250),
    )
    .await
    .unwrap();
    f.engine.datagrams.put(client, worker);
    let mut old = f.accept().await;
    f.send(client.port()).await.unwrap();
    f.echo(&old, client.port()).await;
    let mut byte = [0];
    assert_eq!(
        timeout(LIMIT, old.control.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(f.engine.datagrams.peek(&client).unwrap().is_closed());
    f.send(client.port()).await.unwrap();
    let fresh = f.accept().await;
    f.echo(&fresh, client.port()).await;
    assert_eq!(f.engine.datagrams.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_new_association_does_not_steal_an_active_port() {
    let mut f = Fixture::new().await;
    f.send(42002).await.unwrap();
    let active = f.accept().await;
    f.echo(&active, 42002).await;
    let refusal = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, refusal.local_addr().unwrap().port());
    let refuse = tokio::spawn(async move {
        let (mut tcp, _) = refusal.accept().await.unwrap();
        let mut hello = [0; 3];
        tcp.read_exact(&mut hello).await.unwrap();
        tcp.write_all(&[5, 255]).await.unwrap();
    });
    f.engine.proxy = ProxyConfig::new_socks(addr, true, false, None);
    assert!(f.send(42003).await.is_err());
    refuse.await.unwrap();
    assert_eq!(f.engine.datagrams.len(), 1);
    f.send(42002).await.unwrap();
    f.echo(&active, 42002).await;
}

// Opt in with a dedicated loopback Xray instance configured for a one-second idle
// timeout and a direct route to localhost. No real NIC or console is involved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a test-only Xray port in PSVPN_TEST_XRAY_PORT"]
async fn xray_local_idle_roundtrip() {
    let port: u16 = std::env::var("PSVPN_TEST_XRAY_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let mut f = Fixture::new().await;
    f.engine.proxy = ProxyConfig::new_socks(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        true,
        false,
        None,
    );
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = SocketAddrV4::new(CLIENT, 42004);
    let mut udp = Udp::new(client.port(), echo.local_addr().unwrap().port());
    udp.set_ipv4_layer(&Ipv4::new(0, LayerKinds::Udp, CLIENT, Ipv4Addr::LOCALHOST).unwrap());
    for i in 1..=3u8 {
        f.engine.handle_udp(&udp, &[i; 16]).await.unwrap();
        let mut buf = [0; 32];
        let (size, addr) = timeout(LIMIT, echo.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(&buf[..size], &[i; 16]);
        echo.send_to(&buf[..size], addr).await.unwrap();
        let frame = f.frames.recv_timeout(LIMIT).unwrap();
        let parsed = Indicator::from(&frame).unwrap();
        assert_eq!(parsed.udp().unwrap().dst(), client.port());
        assert_eq!(&frame[parsed.len()..parsed.content_len()], &[i; 16]);
        if i < 3 {
            let session = f.engine.datagrams.peek(&client).unwrap();
            timeout(Duration::from_secs(6), session.closed())
                .await
                .unwrap();
        }
    }
}
