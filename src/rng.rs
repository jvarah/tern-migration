//! OS-backed randomness that implements the `rand_core` 0.10 traits expected by `ff`/`group`.

use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};

pub struct OsRng;

impl TryRng for OsRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        getrandom::fill(dst).expect("OS randomness unavailable");
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

/// Uniformly random field element.
pub fn rand<F: ff::Field>() -> F {
    F::random(&mut OsRng)
}

/// Random 32-byte value (nonces, challenges).
pub fn rand_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}
