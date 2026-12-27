//! Fixed-size engine → GUI snapshot. Only counters, no payloads or peer addresses.
pub const FRAME_SIZE: usize = 4 + 9 * 8;
const MAGIC: &[u8; 4] = b"PSV2";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub arp: u64, // 0: no request, 1: replied, 2: failed
    pub seen: u64,
    pub ipv4: u64,
    pub sent: u64,
    pub received: u64,
    pub queries: u64,
    pub replies: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

impl Snapshot {
    #[allow(dead_code)] // Only the engine writes to the pipe.
    pub fn encode(&self) -> [u8; FRAME_SIZE] {
        let mut buf = [0; FRAME_SIZE];
        buf[..4].copy_from_slice(MAGIC);
        let values = [
            self.arp,
            self.seen,
            self.ipv4,
            self.sent,
            self.received,
            self.queries,
            self.replies,
            self.sent_bytes,
            self.received_bytes,
        ];
        for (chunk, value) in buf[4..].as_chunks_mut::<8>().0.iter_mut().zip(values) {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        buf
    }

    pub fn decode(buf: &[u8; FRAME_SIZE]) -> Option<Self> {
        if &buf[..4] != MAGIC {
            return None;
        }
        let mut fields = [0u64; 9];
        for (field, bytes) in fields.iter_mut().zip(buf[4..].as_chunks::<8>().0) {
            *field = u64::from_le_bytes(*bytes);
        }
        let [arp, seen, ipv4, sent, received, queries, replies, sent_bytes, received_bytes] =
            fields;
        Some(Self {
            arp,
            seen,
            ipv4,
            sent,
            received,
            queries,
            replies,
            sent_bytes,
            received_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versioned_binary_frame() {
        let snapshot = Snapshot {
            arp: 2,
            seen: 3,
            ipv4: 5,
            sent: 7,
            received: u64::MAX,
            queries: 13,
            replies: 11,
            sent_bytes: 1200,
            received_bytes: 3400,
        };
        assert_eq!(Snapshot::decode(&snapshot.encode()), Some(snapshot));
        assert_eq!(Snapshot::decode(&[0; FRAME_SIZE]), None);
    }
}
