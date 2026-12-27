//! Runtime Winsock reservations are process-local and disappear with the owner
//! socket. Never use a fixed source port range or change the system exclusions.
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    os::windows::io::AsRawSocket,
    ptr::null_mut,
};
use windows_sys::Win32::Networking::WinSock::*;

struct Block {
    _owner: Socket,
    kind: Type,
    protocol: Protocol,
    token: INET_PORT_RESERVATION_TOKEN,
    first: u16,
    last: u16,
}

impl Block {
    fn acquire(kind: Type, protocol: Protocol, count: u16) -> io::Result<Self> {
        let owner = Socket::new(Domain::IPV4, kind, Some(protocol))?;
        let request = INET_PORT_RANGE {
            StartPort: 0,
            NumberOfPorts: count,
        };
        let mut result = INET_PORT_RESERVATION_INSTANCE::default();
        let mut returned = 0;
        // Synchronous ioctl; StartPort is network order, NumberOfPorts is host order.
        if unsafe {
            WSAIoctl(
                owner.as_raw_socket() as _,
                SIO_ACQUIRE_PORT_RESERVATION,
                (&request as *const INET_PORT_RANGE).cast(),
                size_of_val(&request) as _,
                (&mut result as *mut INET_PORT_RESERVATION_INSTANCE).cast(),
                size_of_val(&result) as _,
                &mut returned,
                null_mut(),
                None,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let first = u16::from_be(result.Reservation.StartPort);
        if returned as usize != size_of_val(&result)
            || first < 1024
            || result.Reservation.NumberOfPorts != count
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let last = first
            .checked_add(count - 1)
            .ok_or(io::ErrorKind::InvalidData)?;
        let block = Self {
            _owner: owner,
            kind,
            protocol,
            token: result.Token,
            first,
            last,
        };
        block.socket()?; // Verify assignment before winws2 can start.
        Ok(block)
    }

    fn socket(&self) -> io::Result<Socket> {
        let socket = Socket::new(Domain::IPV4, self.kind, Some(self.protocol))?;
        if unsafe {
            WSAIoctl(
                socket.as_raw_socket() as _,
                SIO_ASSOCIATE_PORT_RESERVATION,
                (&self.token as *const INET_PORT_RESERVATION_TOKEN).cast(),
                size_of_val(&self.token) as _,
                null_mut(),
                0,
                &mut 0,
                null_mut(),
                None,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
        let addr = socket
            .local_addr()?
            .as_socket_ipv4()
            .ok_or(io::ErrorKind::InvalidData)?;
        if !(self.first..=self.last).contains(&addr.port()) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(socket)
    }
}

pub(super) struct Ports {
    tcp: Block,
    udp: Block,
}

impl Ports {
    pub fn acquire() -> io::Result<Self> {
        Ok(Self {
            tcp: Block::acquire(Type::STREAM, Protocol::TCP, 512)?,
            udp: Block::acquire(Type::DGRAM, Protocol::UDP, 320)?,
        })
    }

    pub fn filter(&self) -> String {
        // The constructor also asks for reverse TCP SYN/FIN/RST for conntrack.
        format!("--wf-raw-filter=ip and !loopback and ((outbound and tcp and tcp.SrcPort>={t} and tcp.SrcPort<={end}) or (inbound and tcp and tcp.DstPort>={t} and tcp.DstPort<={end} and (tcp.Syn or tcp.Fin or tcp.Rst)) or (outbound and udp and udp.SrcPort>={u} and udp.SrcPort<={last}))",
            t=self.tcp.first, end=self.tcp.last, u=self.udp.first, last=self.udp.last)
    }

    pub fn tcp(&self) -> io::Result<Socket> {
        self.tcp.socket()
    }
    pub fn udp(&self) -> io::Result<Socket> {
        self.udp.socket()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_ports_match_filter_and_exclude_other_binds() {
        let ports = Ports::acquire().unwrap();
        let filter = ports.filter();
        assert!(filter.starts_with("--wf-raw-filter=ip and !loopback and ((outbound and tcp and "));
        assert!(filter.contains(&format!(
            "inbound and tcp and tcp.DstPort>={} and tcp.DstPort<={}",
            ports.tcp.first, ports.tcp.last
        )));
        for (name, block) in [("tcp", &ports.tcp), ("udp", &ports.udp)] {
            assert!(filter.contains(&format!(
                "{name}.SrcPort>={} and {name}.SrcPort<={}",
                block.first, block.last
            )));
            let ordinary = Socket::new(Domain::IPV4, block.kind, Some(block.protocol)).unwrap();
            assert!(ordinary
                .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, block.first).into())
                .is_err());
            block.socket().unwrap();
        }
    }
}
