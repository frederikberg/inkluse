//! Epoch keys and the `t` and `u` chains (spec/format.md §4.4, §4.5).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::h2;
use crate::keys::{DeviceId, TenantId};
use crate::primitives::{Key, Label, prf2_key};

/// The only suite of version 1.
pub const SUITE: u8 = 0;

/// `C[e]`: `C[0] = W[d,g]`, `C[e+1] = PRF2(C[e], Label("next"), 64)`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChainKey {
    key: Key,
    epoch: u32,
}

impl ChainKey {
    pub fn start(writer_key: Key) -> Self {
        ChainKey {
            key: writer_key,
            epoch: 0,
        }
    }

    /// `C[e]`, stepping forward from `C[0]`.
    pub fn at(writer_key: Key, epoch: u32) -> Self {
        let mut c = Self::start(writer_key);
        while c.epoch < epoch {
            c.advance();
        }
        c
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    #[cfg(test)]
    pub(crate) fn key_bytes(&self) -> &[u8; 64] {
        self.key.as_bytes()
    }

    /// Replaces `C[e]` by `C[e+1]`; the old key is wiped.
    pub fn advance(&mut self) {
        self.key = prf2_key(&self.key, &Label::new("next"));
        self.epoch = self.epoch.checked_add(1).expect("epoch counter overflow");
    }

    /// `EK[e] = PRF2(C[e], Label("epoch", tenant, device, u32(gen), u32(e), u8(suite)), 64)`.
    pub fn epoch_key(&self, tenant: &TenantId, device: &DeviceId, generation: u32) -> EpochKey {
        let label = Label::new("epoch")
            .field(tenant)
            .field(device)
            .u32(generation)
            .u32(self.epoch)
            .u8(SUITE);
        EpochKey {
            key: prf2_key(&self.key, &label),
            tenant: *tenant,
            device: *device,
            generation,
            epoch: self.epoch,
        }
    }
}

/// `EK[e]`, held in memory only, bound to the position it was derived for.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochKey {
    pub(crate) key: Key,
    #[zeroize(skip)]
    pub tenant: TenantId,
    #[zeroize(skip)]
    pub device: DeviceId,
    #[zeroize(skip)]
    pub generation: u32,
    #[zeroize(skip)]
    pub epoch: u32,
}

/// `t_i = H2(Label("chain", t_{i-1}, rh(record_i)))`.
pub fn t_next(t_prev: &[u8; 128], rh: &[u8; 128]) -> [u8; 128] {
    h2(Label::new("chain").field(t_prev).field(rh).as_bytes())
}

/// `u_k = H2(Label("epoch-chain", u_{k-1}, rh(final checkpoint)))`.
pub fn u_next(u_prev: &[u8; 128], final_rh: &[u8; 128]) -> [u8; 128] {
    h2(Label::new("epoch-chain")
        .field(u_prev)
        .field(final_rh)
        .as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_equals_stepping() {
        let w = Key::from_bytes([3; 64]);
        let mut c = ChainKey::start(w.clone());
        c.advance();
        c.advance();
        assert_eq!(c.key, ChainKey::at(w, 2).key);
    }

    #[test]
    fn epoch_keys_are_bound_to_position() {
        let c = ChainKey::start(Key::from_bytes([3; 64]));
        let a = c.epoch_key(&[1; 16], &[2; 16], 1);
        let b = c.epoch_key(&[1; 16], &[2; 16], 2);
        let d = c.epoch_key(&[1; 16], &[3; 16], 1);
        assert_ne!(a.key, b.key);
        assert_ne!(a.key, d.key);
    }
}
