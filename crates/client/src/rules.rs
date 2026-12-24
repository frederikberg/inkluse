//! Small rules shared by the stores, the writer and the reader.

use inkluse_core::record::Header;
use inkluse_core::stream::Head;
use sha2::Digest;

/// Whether a batch whose first record has `first` header continues `head`:
/// the next seq of an open epoch, or the open of the next epoch or of a later
/// generation after a final checkpoint (spec §4.4, §10.2). Whether that
/// generation is listed is the stream rules' to judge.
pub(crate) fn continues(head: Option<&Head>, first: &Header) -> bool {
    match head {
        None => first.seq == 0 && first.epoch == 0,
        Some(h) if first.seq == 0 => {
            h.is_final
                && ((first.generation == h.pos.generation && first.epoch == h.pos.epoch + 1)
                    || (first.generation > h.pos.generation && first.epoch == 0))
        }
        Some(h) => {
            !h.is_final
                && (first.generation, first.epoch) == (h.pos.generation, h.pos.epoch)
                && first.seq == h.pos.seq + 1
        }
    }
}

/// `H2` over a stream of bytes: SHA-512 and SHA3-512 side by side.
pub(crate) struct H2Stream(pub sha2::Sha512, pub sha3::Sha3_512);

pub(crate) fn h2_stream() -> H2Stream {
    H2Stream(sha2::Sha512::new(), sha3::Sha3_512::new())
}

impl H2Stream {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
        self.1.update(data);
    }

    pub fn finish(self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..64].copy_from_slice(&self.0.finalize());
        out[64..].copy_from_slice(&self.1.finalize());
        out
    }
}

/// Milliseconds since the Unix epoch, from the system clock.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
