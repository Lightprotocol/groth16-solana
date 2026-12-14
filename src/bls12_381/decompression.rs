//! Compressed BLS12-381 points (Zcash big-endian: `x` with the
//! compression, infinity and sort flags in the top three bits of the
//! first byte). Decompression checks the flags, `x < q`, the curve
//! equation and subgroup membership, so a decompressed point is valid.

use super::syscalls;
use super::{G1, G2};
use crate::errors::Groth16Error;

/// Decompresses a 48-byte G1 point into the 96-byte uncompressed
/// encoding the verifier takes.
pub fn decompress_g1(g1_bytes: &[u8; 48]) -> Result<G1, Groth16Error> {
    syscalls::g1_decompress_be(g1_bytes)
}

/// Decompresses a 96-byte G2 point into the 192-byte uncompressed
/// encoding the verifier takes.
pub fn decompress_g2(g2_bytes: &[u8; 96]) -> Result<G2, Groth16Error> {
    syscalls::g2_decompress_be(g2_bytes)
}
