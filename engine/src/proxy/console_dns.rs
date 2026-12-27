//! Opt-in virtual DNS for the console. Each UDP request owns its SOCKS association;
//! the virtual source is never inferred from the public resolver or a shared port.

use super::{socks, ForwardDatagram, ForwardStream, ProxyConfig, StreamWorker};
use log::{info, warn};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const CONSOLE: Ipv4Addr = Ipv4Addr::new(10, 6, 0, 1);
const MAX_PENDING: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(5);
const DNS_HEADER: usize = 12;

#[derive(Default)]
pub(crate) struct ConsoleDns {
    slots: Option<Arc<Semaphore>>,
}

impl ConsoleDns {
    pub(crate) fn enable(&mut self) {
        self.slots
            .get_or_insert_with(|| Arc::new(Semaphore::new(MAX_PENDING)));
    }

    pub(crate) fn route(&self, client: SocketAddrV4, server: SocketAddrV4) -> Option<Route> {
        let slots = self.slots.as_ref()?;
        if *client.ip() != CONSOLE || server.port() != 53 {
            return None;
        }
        let ip = match server.ip().octets() {
            [10, 6, 1, 53] => Ipv4Addr::new(1, 1, 1, 1),
            [10, 6, 1, 54] => Ipv4Addr::new(8, 8, 8, 8),
            _ => return None,
        };
        Some(Route {
            client,
            server,
            resolver: SocketAddrV4::new(ip, 53),
            slots: Arc::clone(slots),
        })
    }
}

pub(crate) struct Route {
    client: SocketAddrV4,
    server: SocketAddrV4,
    resolver: SocketAddrV4,
    slots: Arc<Semaphore>,
}

impl Route {
    pub(crate) async fn connect(
        self,
        tx: Arc<Mutex<dyn ForwardStream>>,
        proxy: &ProxyConfig,
    ) -> io::Result<StreamWorker> {
        timeout(
            TIMEOUT,
            StreamWorker::connect_to(tx, self.client, self.server, self.resolver, proxy),
        )
        .await?
    }

    pub(crate) fn dispatch(
        self,
        tx: Arc<Mutex<dyn ForwardDatagram>>,
        proxy: &ProxyConfig,
        payload: &[u8],
    ) -> io::Result<()> {
        let end = question_end(payload)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS request"))?;
        // Reserve before copying or spawning. Don't queue behind a slow proxy on the pcap thread.
        let permit = Arc::clone(&self.slots).try_acquire_owned().map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "too many pending DNS requests")
        })?;
        let proxy = proxy.clone();
        let query = payload.to_vec();
        crate::metrics::COUNTERS.queries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        info!(
            "DNS query {} -> {} via {}",
            self.client, self.server, self.resolver
        );
        tokio::spawn(async move {
            let _permit = permit;
            let result = timeout(TIMEOUT, self.exchange(&proxy, &query, end)).await;
            match result {
                Ok(Ok(reply)) => match self.deliver(&tx, &reply) {
                    Ok(()) => {
                        crate::metrics::COUNTERS.replies.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        info!("DNS reply {} -> {}", self.server, self.client);
                    }
                    Err(e) => warn!("DNS delivery failed for {}: {}", self.server, e),
                },
                Ok(Err(e)) => warn!("DNS exchange failed for {}: {}", self.server, e),
                Err(_) => warn!("DNS timeout for {}", self.server),
            }
        });
        Ok(())
    }

    fn deliver(&self, tx: &Mutex<dyn ForwardDatagram>, reply: &[u8]) -> io::Result<()> {
        tx.lock().unwrap().forward(self.server, self.client, reply)
    }

    async fn exchange(&self, proxy: &ProxyConfig, query: &[u8], end: usize) -> io::Result<Vec<u8>> {
        let ProxyConfig::Socks(remote, options) = proxy;
        let local = if remote.ip().is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let (mut rx, mut tx, _) = socks::bind_at(*remote, options, local).await?;
        tx.send_to(query, self.resolver).await?;
        let mut reply = vec![0; u16::MAX as usize];
        loop {
            let (size, peer) = rx.recv_from(&mut reply).await?;
            if self.matches_reply(peer, query, end, &reply[..size]) {
                reply.truncate(size);
                return Ok(reply);
            }
        }
    }

    fn matches_reply(&self, peer: SocketAddrV4, query: &[u8], end: usize, reply: &[u8]) -> bool {
        peer == self.resolver
            && reply.len() >= end
            && reply[..2] == query[..2]
            && reply[2] & 0xf8 == 0x80
            && reply[4..6] == [0, 1]
            && reply[DNS_HEADER..end - 4].eq_ignore_ascii_case(&query[DNS_HEADER..end - 4])
            && reply[end - 4..end] == query[end - 4..end]
    }
}

// Standard single-question DNS. The first name has no preceding name to reference.
// Leave EDNS and the rest of the message untouched, including truncated replies (TCP retry).
fn question_end(query: &[u8]) -> Option<usize> {
    if query.len() < DNS_HEADER || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut offset = DNS_HEADER;
    loop {
        let len = *query.get(offset)? as usize;
        offset += 1 + len;
        if len > 63 || offset - DNS_HEADER > 255 {
            return None;
        }
        if len == 0 {
            query.get(offset..offset + 4)?; // QTYPE and QCLASS
            return Some(offset + 4);
        }
    }
}

#[cfg(test)]
mod tests;
