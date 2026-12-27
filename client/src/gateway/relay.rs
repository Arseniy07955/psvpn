use super::{check_cancel, wait_until};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    WSAEADDRINUSE, WSAECONNREFUSED, WSAECONNRESET, WSAENETRESET, WSAENOBUFS,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TIMEOUT: Duration = Duration::from_millis(2500);
const POLL: Duration = Duration::from_millis(50);
const SOCKS_ERROR: &str = "Локальный клиент закрыл соединение или не ответил вовремя.";

#[derive(Debug)]
pub(super) enum ProbeError {
    Socket(&'static str, io::Error),
    Other(String),
}

pub(super) type ProbeResult<T> = Result<T, ProbeError>;

impl ProbeError {
    pub(super) fn association_lost(&self) -> bool {
        matches!(self, Self::Socket(_, e) if matches!(e.raw_os_error(),
            Some(WSAECONNRESET | WSAENETRESET | WSAECONNREFUSED)))
    }

    fn transient(&self) -> bool {
        self.association_lost()
            || matches!(self, Self::Socket(_, e) if retry(e)
            || matches!(e.raw_os_error(), Some(WSAEADDRINUSE | WSAENOBUFS)))
    }
}

impl From<String> for ProbeError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<ProbeError> for String {
    fn from(error: ProbeError) -> Self {
        match error {
            ProbeError::Other(message) => message,
            ProbeError::Socket(stage, e) => match e.raw_os_error() {
                Some(code) => format!("UDP-реле: {stage} (код Windows {code})."),
                None => format!("UDP-реле: {stage} ({:?}).", e.kind()),
            },
        }
    }
}

// Retry a complete diagnostic, never an individual RTT or a game packet.
// The failed association must be dropped before the next one is opened.
pub(super) fn with_relay<T>(
    port: u16,
    cancel: &AtomicBool,
    mut probe: impl FnMut(&Relay) -> ProbeResult<T>,
) -> ProbeResult<T> {
    let mut attempt = || Relay::open(port, cancel).and_then(|relay| probe(&relay));
    match attempt() {
        Err(e) if e.transient() => {
            wait_until(Instant::now() + Duration::from_millis(80), cancel)?;
            attempt()
        }
        result => result,
    }
}

pub(super) fn random_id() -> Result<[u8; 2], String> {
    let mut id = [0; 2];
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            id.as_mut_ptr(),
            2,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } < 0
    {
        return Err("Не удалось получить случайный идентификатор запроса.".into());
    }
    Ok(id)
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn read<const N: usize>(
    tcp: &mut impl Read,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<[u8; N], String> {
    let deadline = deadline.min(Instant::now() + TIMEOUT);
    let mut bytes = [0; N];
    let mut filled = 0;
    while filled < N {
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            return Err(SOCKS_ERROR.into());
        }
        match tcp.read(&mut bytes[filled..]) {
            Err(e) if retry(&e) => continue,
            Ok(0) | Err(_) => return Err(SOCKS_ERROR.into()),
            Ok(n) => filled += n,
        }
    }
    Ok(bytes)
}

fn associate(
    tcp: &mut (impl Read + Write),
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<u16, String> {
    check_cancel(cancel)?;
    tcp.write_all(&[5, 1, 0]).map_err(|_| SOCKS_ERROR)?;
    if read::<2>(tcp, deadline, cancel)? != [5, 0] {
        return Err("Нужен локальный порт SOCKS5 или Mixed без пароля.".into());
    }
    tcp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|_| SOCKS_ERROR)?;
    if read::<4>(tcp, deadline, cancel)? != [5, 0, 0, 1] {
        return Err("Клиент отклонил UDP ASSOCIATE через IPv4. Проверьте поддержку UDP.".into());
    }
    let ip = Ipv4Addr::from(read::<4>(tcp, deadline, cancel)?);
    let port = u16::from_be_bytes(read(tcp, deadline, cancel)?);
    if port == 0 || !(ip.is_loopback() || ip.is_unspecified()) {
        return Err("Клиент вернул неподходящий адрес локального UDP-реле.".into());
    }
    check_cancel(cancel)?;
    Ok(port)
}

pub(super) struct Relay {
    udp: UdpSocket,
    // Closing this control connection ends the SOCKS UDP association.
    _control: TcpStream,
}

impl Relay {
    pub fn open(port: u16, cancel: &AtomicBool) -> ProbeResult<Self> {
        check_cancel(cancel)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut tcp =
            TcpStream::connect_timeout(&(LOOPBACK, port).into(), Duration::from_millis(500))
                .map_err(|_| {
                    format!(
                        "Нет ответа на порту {port}. Запустите клиент и проверьте адрес SOCKS5."
                    )
                })?;
        tcp.set_read_timeout(Some(POLL))
            .map_err(|_| SOCKS_ERROR.to_owned())?;
        tcp.set_write_timeout(Some(TIMEOUT))
            .map_err(|_| SOCKS_ERROR.to_owned())?;
        let udp_port = associate(&mut tcp, deadline, cancel)?;
        let udp = UdpSocket::bind((LOOPBACK, 0))
            .map_err(|e| ProbeError::Socket("не удалось занять локальный порт", e))?;
        udp.connect((LOOPBACK, udp_port))
            .map_err(|e| ProbeError::Socket("сбой подключения", e))?;
        udp.set_write_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| ProbeError::Socket("не удалось задать тайм-аут отправки", e))?;
        Ok(Self { udp, _control: tcp })
    }

    pub fn send(&self, packet: &[u8]) -> ProbeResult<()> {
        self.udp
            .send(packet)
            .map(|_| ())
            .map_err(|e| ProbeError::Socket("сбой отправки", e))
    }

    // Only accept replies from the connected relay. Stale echoes and unrelated
    // datagrams never reset the original deadline.
    pub fn receive(
        &self,
        start: Instant,
        timeout: Duration,
        cancel: &AtomicBool,
        mut valid: impl FnMut(&[u8]) -> bool,
    ) -> ProbeResult<Option<Duration>> {
        let mut buf = [0u8; 65535];
        loop {
            check_cancel(cancel)?;
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(None);
            }
            self.udp
                .set_read_timeout(Some(POLL.min(left)))
                .map_err(|e| ProbeError::Socket("не удалось задать тайм-аут приёма", e))?;
            let n = match self.udp.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if retry(&e) => continue,
                Err(e) => return Err(ProbeError::Socket("сбой приёма", e)),
            };
            let elapsed = start.elapsed();
            if elapsed <= timeout && valid(&buf[..n]) {
                return Ok(Some(elapsed));
            }
        }
    }
}

fn dns_query(server: u8, id: [u8; 2]) -> [u8; 39] {
    // SOCKS5 IPv4 + DNS A example.com, sent to 1.1.1.1 or 8.8.8.8.
    let mut msg =
        *b"\0\0\0\x01\0\0\0\0\0\x35\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
    msg[4..8].fill(server);
    msg[10..12].copy_from_slice(&id);
    msg
}

fn dns_reply(query: &[u8; 39], reply: &[u8]) -> bool {
    reply.len() >= query.len()
        && reply[..12] == query[..12]
        && reply[12] & 128 != 0
        && reply[13] & 15 == 0
        && (reply[16] | reply[17]) != 0
}

pub(super) fn check_dns(port: u16, cancel: &AtomicBool) -> Result<(), String> {
    let received = with_relay(port, cancel, |relay| {
        for server in [1, 8] {
            check_cancel(cancel)?;
            let query = dns_query(server, random_id()?);
            relay.send(&query)?;
            let valid = |reply: &[u8]| dns_reply(&query, reply);
            if relay
                .receive(Instant::now(), TIMEOUT, cancel, valid)?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    })?;
    check_cancel(cancel)?;
    if received {
        return Ok(());
    }
    Err("Оба DNS не ответили через выбранный сервер. Проверьте поддержку UDP или выберите другой сервер.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_diagnostics_include_only_operation_and_code() {
        let err = ProbeError::Socket("сбой приёма", io::Error::from_raw_os_error(10054));
        assert!(err.transient() && err.association_lost());
        assert_eq!(
            String::from(err),
            "UDP-реле: сбой приёма (код Windows 10054)."
        );
        let denied = ProbeError::Socket("порт", io::Error::from_raw_os_error(10013));
        assert!(!denied.transient());
        let other = ProbeError::Socket("порт", io::Error::other("fixture-secret"));
        assert!(!String::from(other).contains("fixture-secret"));
    }

    #[test]
    fn closed_local_relay_reopens_and_restarts_epic_from_warmup() {
        use std::net::{SocketAddrV4, TcpListener};
        let server = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let responder = std::thread::spawn(move || {
            for attempt in 0..2 {
                let (mut control, _) = server.accept().unwrap();
                control
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let mut greeting = [0; 3];
                control.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                control.write_all(&[5, 0]).unwrap();
                let mut request = [0; 10];
                control.read_exact(&mut request).unwrap();
                assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                let udp = UdpSocket::bind((LOOPBACK, 0)).unwrap();
                udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                reply[8..].copy_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&reply).unwrap();
                // Lose the first relay after warmup. Windows reports the next
                // send to its closed port as a reset on the receiving socket.
                let last = if attempt == 0 { 0 } else { 7 };
                for sequence in 0..=last {
                    let mut packet = [0; 32];
                    let (n, peer) = udp.recv_from(&mut packet).unwrap();
                    assert_eq!(n, packet.len());
                    assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), sequence);
                    udp.send_to(&packet, peer).unwrap();
                }
                drop(udp);
                assert_eq!(control.read(&mut [0]).unwrap(), 0);
            }
        });
        let target = SocketAddrV4::new(LOOPBACK, super::super::epic::PORT);
        let score = super::super::epic::series(port, target, &AtomicBool::new(false))
            .unwrap()
            .expect("second association should complete the series");
        assert_eq!(score.loss, 0);
        responder.join().unwrap();
    }

    struct Mock<'a> {
        input: &'a [u8],
        output: Vec<u8>,
    }
    impl Read for Mock<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(&mut buf[..1])
        }
    }
    impl Write for Mock<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fragmented_associate_and_rejections() {
        let test = |input: &[u8]| {
            let mut stream = Mock {
                input,
                output: vec![],
            };
            let port = associate(
                &mut stream,
                Instant::now() + TIMEOUT,
                &AtomicBool::new(false),
            )?;
            assert_eq!(stream.output, [5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            Ok::<_, String>(port)
        };
        assert_eq!(test(&[5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 1, 2]).unwrap(), 258);
        assert_eq!(test(&[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 1, 2]).unwrap(), 258);
        assert!(test(&[5, 2]).is_err());
        assert!(test(&[5, 0, 5, 1, 0, 1]).is_err());
        assert!(test(&[5, 0, 5, 0, 0, 1, 192, 0, 2, 1, 1, 2]).is_err());
        assert!(test(&[5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).is_err());
        assert!(test(&[5, 0, 5, 0, 0, 1, 127]).is_err());
    }

    #[test]
    fn cancellation_and_timeout() {
        let mut stream = Mock {
            input: &[5, 0],
            output: vec![],
        };
        assert!(associate(
            &mut stream,
            Instant::now() + TIMEOUT,
            &AtomicBool::new(true)
        )
        .is_err());
        assert!(stream.output.is_empty());
        assert!(associate(&mut stream, Instant::now(), &AtomicBool::new(false)).is_err());
        assert_eq!(stream.input, [5, 0]);
    }

    #[test]
    fn dns_requires_matching_relay_header_id_and_answers() {
        let query = dns_query(8, [1, 2]);
        assert_eq!(query[..12], [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, 1, 2]);
        let mut reply = query;
        reply[12] |= 128;
        reply[17] = 1;
        assert!(dns_reply(&query, &reply));
        assert!(!dns_reply(&query, &reply[..20]));
        for (i, bit) in [(4, 1), (10, 1), (12, 128), (13, 1), (17, 1)] {
            let mut bad = reply;
            bad[i] ^= bit;
            assert!(!dns_reply(&query, &bad));
        }
    }
}
