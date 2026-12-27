//! Private SOCKS endpoint used by the engine and the client's own probes. The
//! outbound sockets are created here, in the process that owns the reservations.
use super::{port_label, ports::Ports, GAME_PORTS};
use crate::gateway::{epic, process};
use std::{
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{oneshot, Semaphore},
    time::timeout,
};
use windows_sys::Win32::Networking::WinSock::{WSAECONNRESET, WSAENETRESET};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;
const ERROR: &str = "Не удалось открыть локальный канал Zapret.";

#[derive(Default)]
struct Traffic {
    engine: AtomicU32,
    // Counters only: no addresses, packet contents or per-player identifiers.
    game: [[AtomicU64; 2]; GAME_PORTS.len()],
}

impl Traffic {
    fn record(&self, owner: u32, port: u16, incoming: bool) {
        if owner == 0 || owner != self.engine.load(Ordering::Acquire) {
            return;
        }
        if let Some(i) = GAME_PORTS
            .iter()
            .position(|&(lo, hi)| (lo..=hi).contains(&port))
        {
            self.game[i][usize::from(incoming)].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> [[u64; 2]; GAME_PORTS.len()] {
        self.game
            .each_ref()
            .map(|pair| pair.each_ref().map(|n| n.load(Ordering::Relaxed)))
    }
}

pub(super) struct Bridge {
    pub port: u16,
    traffic: Arc<Traffic>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Bridge {
    pub fn start(ports: Arc<Ports>) -> Result<Self, String> {
        Self::listen(ports, destination)
    }

    fn listen(ports: Arc<Ports>, target: Target) -> Result<Self, String> {
        let listener = std::net::TcpListener::bind((LOCAL, 0)).map_err(|_| ERROR)?;
        listener.set_nonblocking(true).map_err(|_| ERROR)?;
        let port = listener.local_addr().map_err(|_| ERROR)?.port();
        let traffic = Arc::new(Traffic::default());
        let shared = traffic.clone();
        let (stop, mut shutdown) = oneshot::channel();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ERROR)?;
        let listener = {
            let _enter = rt.enter();
            TcpListener::from_std(listener).map_err(|_| ERROR)?
        };
        let worker = thread::Builder::new()
            .spawn(move || {
                rt.block_on(async move {
                    let slots = Arc::new(Semaphore::new(768));
                    loop {
                        let next = tokio::select! {
                            _ = &mut shutdown => break,
                            client = listener.accept() => client,
                        };
                        let Ok((stream, peer)) = next else { break };
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            continue;
                        };
                        let (ports, traffic) = (ports.clone(), shared.clone());
                        tokio::spawn(async move {
                            let _slot = slot;
                            let _ = serve(stream, peer.port(), port, traffic, ports, target).await;
                        });
                    }
                });
            })
            .map_err(|_| ERROR)?;
        Ok(Self {
            port,
            traffic,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    pub fn allow_engine(&self, pid: u32) {
        self.traffic.engine.store(pid, Ordering::Release);
    }

    pub fn game_summary(&self) -> String {
        let counts = self.traffic.snapshot();
        let sent: u64 = counts.iter().map(|p| p[0]).sum();
        let replies: u64 = counts.iter().map(|p| p[1]).sum();
        format!("Игровые порты UDP   ↑ {sent}   ↓ {replies}")
    }

    pub fn game_details(&self) -> String {
        GAME_PORTS
            .into_iter()
            .zip(self.traffic.snapshot())
            .map(|(range, [tx, rx])| format!("UDP {}: ↑ {tx} ↓ {rx}", port_label(range)))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    pub fn check(&self) -> Result<(), String> {
        if self.worker.as_ref().is_some_and(|w| !w.is_finished()) {
            Ok(())
        } else {
            Err(ERROR.into())
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

type Target = fn(&[u8]) -> io::Result<SocketAddrV4>;

fn destination(frame: &[u8]) -> io::Result<SocketAddrV4> {
    if frame.len() < 10 || frame[3] != 1 {
        return Err(INVALID.into());
    }
    let ip = Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]);
    let port = u16::from_be_bytes([frame[8], frame[9]]);
    if !epic::public(ip) || port == 0 {
        return Err(INVALID.into());
    }
    Ok(SocketAddrV4::new(ip, port))
}

async fn serve(
    mut stream: TcpStream,
    peer: u16,
    port: u16,
    traffic: Arc<Traffic>,
    ports: Arc<Ports>,
    target: Target,
) -> io::Result<()> {
    let (owner, request) = timeout(Duration::from_secs(3), async {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        if greeting != [5, 1, 0] {
            return Err(INVALID.into());
        }
        let owner = process::loopback_client(peer, port, |id| {
            id == std::process::id() || (id != 0 && id == traffic.engine.load(Ordering::Acquire))
        })
        .ok_or(io::ErrorKind::PermissionDenied)?;
        stream.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        stream.read_exact(&mut request).await?;
        Ok::<_, io::Error>((owner, request))
    })
    .await??;
    let mut reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
    match request {
        [5, 1, 0, 1, ..] => {
            let target = target(&request)?;
            let socket = ports.tcp()?;
            socket.set_nonblocking(true)?;
            let socket = TcpSocket::from_std_stream(socket.into());
            let mut remote =
                timeout(Duration::from_secs(8), socket.connect(target.into())).await??;
            remote.set_nodelay(true)?;
            stream.set_nodelay(true)?;
            stream.write_all(&reply).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        }
        [5, 3, 0, 1, 0, 0, 0, 0, 0, 0] => {
            let local = UdpSocket::bind((LOCAL, 0)).await?;
            let socket = ports.udp()?;
            socket.set_nonblocking(true)?;
            let remote = UdpSocket::from_std(socket.into())?;
            reply[8..].copy_from_slice(&local.local_addr()?.port().to_be_bytes());
            stream.write_all(&reply).await?;
            relay(stream, local, remote, owner, target, &traffic).await?;
        }
        _ => return Err(INVALID.into()),
    }
    Ok(())
}

// Winsock reports ICMP time exceeded (10052) and port unreachable (10054)
// for a previous datagram. In particular, an extra low-TTL packet can
// expire while the actual Epic reply is still in flight. This applies only
// to the Internet-facing socket. Keep the local association and peer list.
fn datagram_notice(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(WSAENETRESET | WSAECONNRESET))
        || error.kind() == io::ErrorKind::ConnectionReset
}

async fn relay(
    mut control: TcpStream,
    local: UdpSocket,
    remote: UdpSocket,
    pid: u32,
    destination: Target,
    traffic: &Traffic,
) -> io::Result<()> {
    let mut client = None;
    let mut peers = VecDeque::new();
    let mut outgoing = vec![0; 65535];
    let mut incoming = vec![0; 65535];
    incoming[3] = 1;
    let mut close = [0];
    loop {
        tokio::select! {
            _ = control.read(&mut close) => return Ok(()),
            packet = local.recv_from(&mut outgoing) => {
                let (len, sender) = packet?;
                if len < 10 || outgoing[..3] != [0;3] { continue; }
                let Ok(target) = destination(&outgoing[..len]) else { continue };
                if let Some(peer) = client {
                    if sender != peer { continue; }
                } else {
                    if sender.ip() != LOCAL || !process::owns_udp(sender.port(),pid) { continue; }
                    client = Some(sender);
                }
                match remote.send_to(&outgoing[10..len],target).await {
                    Err(e) if datagram_notice(&e) => continue,
                    Err(e) => return Err(e),
                    Ok(_) => (),
                }
                traffic.record(pid, target.port(), false);
                if let Some(index) = peers.iter().position(|&p| p == target) { peers.remove(index); }
                peers.push_front(target);
                peers.truncate(256);
            }
            packet = remote.recv_from(&mut incoming[10..]), if client.is_some() => {
                let (len, addr) = match packet {
                    Err(e) if datagram_notice(&e) => continue,
                    other => other?,
                };
                let SocketAddr::V4(peer) = addr else { continue };
                if !peers.contains(&peer) { continue; }
                incoming[4..8].copy_from_slice(&peer.ip().octets());
                incoming[8..10].copy_from_slice(&peer.port().to_be_bytes());
                local.send_to(&incoming[..10+len],client.unwrap()).await?;
                traffic.record(pid, peer.port(), true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicBool;

    fn loopback(frame: &[u8]) -> io::Result<SocketAddrV4> {
        Ok(SocketAddrV4::new(
            LOCAL,
            u16::from_be_bytes([frame[8], frame[9]]),
        ))
    }

    #[test]
    fn expired_datagram_does_not_close_the_remote_socket() {
        for code in [10052, 10054] {
            assert!(datagram_notice(&io::Error::from_raw_os_error(code)));
        }
        for code in [10013, 10038, 10050, 10055] {
            assert!(!datagram_notice(&io::Error::from_raw_os_error(code)));
        }
    }

    #[test]
    fn probe_retries_once_and_respects_cancellation_and_permission_errors() {
        use crate::gateway::relay::{with_relay, ProbeError};
        let bridge = Bridge::listen(Arc::new(Ports::acquire().unwrap()), loopback).unwrap();
        for (code, cancel, expected) in [(10052, false, 2), (10054, true, 1), (10013, false, 1)] {
            let stop = AtomicBool::new(false);
            let mut attempts = 0;
            let result = with_relay(bridge.port, &stop, |_| {
                attempts += 1;
                stop.store(cancel, Ordering::Relaxed);
                Err::<(), _>(ProbeError::Socket(
                    "сбой приёма",
                    io::Error::from_raw_os_error(code),
                ))
            });
            assert_eq!(attempts, expected);
            let message = String::from(result.unwrap_err());
            if cancel {
                assert_eq!(message, "Операция отменена.");
            } else {
                assert!(message.contains(&code.to_string()));
            }
        }
    }

    #[test]
    fn game_counts_only_engine_datagrams_in_the_selected_ranges() {
        let traffic = Traffic::default();
        traffic.engine.store(77, Ordering::Release);
        for port in [
            53,
            123,
            443,
            3478,
            8999,
            10001,
            14999,
            16000,
            19302,
            epic::PORT,
        ] {
            traffic.record(77, port, false);
            traffic.record(77, port, true);
        }
        traffic.record(88, 15000, true);
        assert_eq!(traffic.snapshot(), [[0, 0]; GAME_PORTS.len()]);
        for port in [5222, 5795, 6250, 9000, 9101, 10000, 15000, 15999] {
            traffic.record(77, port, false);
        }
        traffic.record(77, 15999, true);
        assert_eq!(traffic.snapshot(), [[1, 0], [1, 0], [1, 0], [3, 0], [2, 1]]);
    }

    #[test]
    fn private_socks_tcp_and_udp_roundtrip_then_close() {
        use crate::gateway::relay::Relay;
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let bridge = Bridge::listen(Arc::new(Ports::acquire().unwrap()), loopback).unwrap();
        let addr = (LOCAL, bridge.port);
        let limit = Duration::from_secs(2);
        let stop = AtomicBool::new(false);
        let server = TcpListener::bind((LOCAL, 0)).unwrap();
        let mut socket = TcpStream::connect(addr).unwrap();
        socket.set_read_timeout(Some(limit)).unwrap();
        socket.write_all(&[5, 1, 0]).unwrap();
        let mut hello = [0; 2];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        let mut request = [5, 1, 0, 1, 127, 0, 0, 1, 0, 0];
        request[8..].copy_from_slice(&server.local_addr().unwrap().port().to_be_bytes());
        socket.write_all(&request).unwrap();
        socket.read_exact(&mut request).unwrap();
        assert_eq!(&request[..4], &[5, 0, 0, 1]);
        let (mut other, _) = server.accept().unwrap();
        other.set_read_timeout(Some(limit)).unwrap();
        socket.write_all(b"ab").unwrap();
        other.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"ab");
        other.write_all(b"cd").unwrap();
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"cd");

        let relay = Relay::open(bridge.port, &stop).unwrap();
        let echo = UdpSocket::bind((LOCAL, 0)).unwrap();
        echo.set_read_timeout(Some(limit)).unwrap();
        let mut packet = [0, 0, 0, 1, 127, 0, 0, 1, 0, 0, 5, 6, 7];
        packet[8..10].copy_from_slice(&echo.local_addr().unwrap().port().to_be_bytes());
        relay.send(&packet).unwrap();
        let mut buf = [0; 16];
        let (n, source) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &packet[10..]);
        echo.send_to(&buf[..n], source).unwrap();
        assert!(relay
            .receive(std::time::Instant::now(), limit, &stop, |data| data
                == packet)
            .unwrap()
            .is_some());
        drop(bridge);
        assert!(TcpStream::connect_timeout(&addr.into(), Duration::from_millis(80)).is_err());
    }

    #[test]
    fn fortnite_series_through_private_relay() {
        let bridge = Bridge::listen(Arc::new(Ports::acquire().unwrap()), loopback).unwrap();
        let server = std::net::UdpSocket::bind((LOCAL, 0)).unwrap();
        let target = SocketAddrV4::new(LOCAL, server.local_addr().unwrap().port());
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let responder = thread::spawn(move || {
            let mut payload = [0; 22];
            for sequence in 0..=7 {
                let (len, source) = server.recv_from(&mut payload).unwrap();
                assert_eq!(len, payload.len());
                assert_eq!(u16::from_be_bytes([payload[2], payload[3]]), sequence);
                server.send_to(&payload, source).unwrap();
            }
        });
        let score = epic::series(bridge.port, target, &AtomicBool::new(false))
            .unwrap()
            .unwrap();
        responder.join().unwrap();
        assert_eq!(score.loss, 0);
    }

    #[test]
    fn other_process_cannot_open_association() {
        const FIXTURE: &str = "PSVPN_TEST_BRIDGE_PORT";
        if let Some(port) = std::env::var_os(FIXTURE) {
            let port = port.to_string_lossy().parse::<u16>().unwrap();
            assert!(crate::gateway::relay::Relay::open(port, &AtomicBool::new(false)).is_err());
            return;
        }
        let bridge = Bridge::start(Arc::new(Ports::acquire().unwrap())).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("other_process_cannot_open_association")
            .env(FIXTURE, bridge.port.to_string())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
    #[test]
    fn only_public_ipv4_targets() {
        let mut frame = [5, 1, 0, 1, 1, 1, 1, 1, 0, 53];
        assert_eq!(destination(&frame).unwrap().port(), 53);
        for ip in [
            [127, 0, 0, 1],
            [10, 6, 0, 2],
            [169, 254, 169, 254],
            [224, 0, 0, 1],
        ] {
            frame[4..8].copy_from_slice(&ip);
            assert!(destination(&frame).is_err());
        }
    }
}
