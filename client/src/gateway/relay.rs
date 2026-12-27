use super::check_cancel;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TIMEOUT: Duration = Duration::from_millis(2500);
const POLL: Duration = Duration::from_millis(50);
const SOCKS_ERROR: &str = "Локальный клиент закрыл соединение или не ответил вовремя.";
const UDP_ERROR: &str = "Не удалось открыть локальное UDP-реле.";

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
    pub fn open(port: u16, cancel: &AtomicBool) -> Result<Self, String> {
        check_cancel(cancel)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut tcp =
            TcpStream::connect_timeout(&(LOOPBACK, port).into(), Duration::from_millis(500))
                .map_err(|_| {
                    format!(
                        "Нет ответа на порту {port}. Запустите клиент и проверьте адрес SOCKS5."
                    )
                })?;
        tcp.set_read_timeout(Some(POLL)).map_err(|_| SOCKS_ERROR)?;
        tcp.set_write_timeout(Some(TIMEOUT))
            .map_err(|_| SOCKS_ERROR)?;
        let udp_port = associate(&mut tcp, deadline, cancel)?;
        let udp = UdpSocket::bind((LOOPBACK, 0)).map_err(|_| UDP_ERROR)?;
        udp.connect((LOOPBACK, udp_port)).map_err(|_| UDP_ERROR)?;
        udp.set_write_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| UDP_ERROR)?;
        Ok(Self { udp, _control: tcp })
    }

    pub fn send(&self, packet: &[u8]) -> Result<(), String> {
        self.udp
            .send(packet)
            .map(|_| ())
            .map_err(|_| UDP_ERROR.into())
    }

    // Only accept replies from the connected relay. Stale echoes and unrelated
    // datagrams never reset the original deadline.
    pub fn receive(
        &self,
        start: Instant,
        timeout: Duration,
        cancel: &AtomicBool,
        valid: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<Duration>, String> {
        let mut buf = [0u8; 65535];
        loop {
            check_cancel(cancel)?;
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(None);
            }
            self.udp
                .set_read_timeout(Some(POLL.min(left)))
                .map_err(|_| UDP_ERROR)?;
            let n = match self.udp.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if retry(&e) => continue,
                Err(_) => return Err(UDP_ERROR.into()),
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
    let relay = Relay::open(port, cancel)?;
    for server in [1, 8] {
        check_cancel(cancel)?;
        let query = dns_query(server, random_id()?);
        if relay.send(&query).is_err() {
            continue;
        }
        let valid = |reply: &[u8]| dns_reply(&query, reply);
        if relay
            .receive(Instant::now(), TIMEOUT, cancel, valid)?
            .is_some()
        {
            return check_cancel(cancel);
        }
    }
    check_cancel(cancel)?;
    Err("Оба DNS не ответили через выбранный сервер. Проверьте поддержку UDP или выберите другой сервер.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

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
