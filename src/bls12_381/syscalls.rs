//! BLS12-381 curve operations in the big-endian encoding: the SIMD-0388
//! `sol_curve_*` syscalls on the Solana target, Anza's host
//! implementation of the same syscalls (`solana-bls12-381-syscall`)
//! everywhere else.
//!
//! What each operation validates (SIMD-0388): `mul`, `pairing` and
//! `decompress` check field, curve and subgroup; `add` checks only field
//! and curve. Every operation rejects a malformed encoding, including
//! `[0u8; 96]`, which is not the point at infinity (see
//! [`super::G1_INFINITY_BE`]).

use super::{G1, G2};
use crate::errors::Groth16Error;

/// `Gt` element, 576 bytes big-endian.
pub(crate) type Gt = [u8; 576];

#[cfg(target_os = "solana")]
mod inner {
    use super::{Groth16Error, Gt, G1, G2};
    use solana_define_syscall::curve_constants::{
        BLS12_381_BE, BLS12_381_G1_BE, BLS12_381_G2_BE, GROUP_OP_ADD, GROUP_OP_MUL,
    };
    use solana_define_syscall::definitions::{
        sol_curve_decompress, sol_curve_group_op, sol_curve_pairing_map,
    };

    /// `p + q`. Field and curve checks only, no subgroup check.
    pub fn g1_addition_be(p: &G1, q: &G1) -> Result<G1, Groth16Error> {
        let mut result = [0u8; 96];
        // SAFETY: `p` and `q` are 96-byte G1 points and `result` is a
        // 96-byte buffer, the sizes the syscall reads and writes for
        // BLS12_381_G1_BE.
        let rc = unsafe {
            sol_curve_group_op(
                BLS12_381_G1_BE,
                GROUP_OP_ADD,
                p.as_ptr(),
                q.as_ptr(),
                result.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Groth16Error::PreparingInputsG1AdditionFailed);
        }
        Ok(result)
    }

    /// `scalar · point`. The syscall takes the scalar first (the host
    /// implementation takes the point first). Rejects `scalar >= r`.
    pub fn g1_multiplication_be(scalar: &[u8; 32], point: &G1) -> Result<G1, Groth16Error> {
        let mut result = [0u8; 96];
        // SAFETY: `scalar` is 32 bytes, `point` 96 bytes and `result` a
        // 96-byte buffer, the sizes the syscall reads and writes for
        // BLS12_381_G1_BE.
        let rc = unsafe {
            sol_curve_group_op(
                BLS12_381_G1_BE,
                GROUP_OP_MUL,
                scalar.as_ptr(),
                point.as_ptr(),
                result.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Groth16Error::PreparingInputsG1MulFailed);
        }
        Ok(result)
    }

    /// `e(g1[0], g2[0]) · … · e(g1[N-1], g2[N-1])`, at most 8 pairs.
    pub fn pairing_be<const N: usize>(g1: &[G1; N], g2: &[G2; N]) -> Result<Gt, Groth16Error> {
        let mut result = [0u8; 576];
        // SAFETY: `g1` holds N contiguous 96-byte points and `g2` N
        // contiguous 192-byte points, which the syscall reads for
        // `num_pairs = N`; `result` is the 576-byte Gt buffer it writes.
        let rc = unsafe {
            sol_curve_pairing_map(
                BLS12_381_BE,
                N as u64,
                g1.as_ptr() as *const u8,
                g2.as_ptr() as *const u8,
                result.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Groth16Error::ProofVerificationFailed);
        }
        Ok(result)
    }

    pub fn g1_decompress_be(input: &[u8; 48]) -> Result<G1, Groth16Error> {
        let mut result = [0u8; 96];
        // SAFETY: `input` is a 48-byte compressed G1 point and `result`
        // a 96-byte buffer, the sizes the syscall reads and writes for
        // BLS12_381_G1_BE.
        let rc =
            unsafe { sol_curve_decompress(BLS12_381_G1_BE, input.as_ptr(), result.as_mut_ptr()) };
        if rc != 0 {
            return Err(Groth16Error::DecompressingG1Failed);
        }
        Ok(result)
    }

    pub fn g2_decompress_be(input: &[u8; 96]) -> Result<G2, Groth16Error> {
        let mut result = [0u8; 192];
        // SAFETY: `input` is a 96-byte compressed G2 point and `result`
        // a 192-byte buffer, the sizes the syscall reads and writes for
        // BLS12_381_G2_BE.
        let rc =
            unsafe { sol_curve_decompress(BLS12_381_G2_BE, input.as_ptr(), result.as_mut_ptr()) };
        if rc != 0 {
            return Err(Groth16Error::DecompressingG2Failed);
        }
        Ok(result)
    }
}

#[cfg(not(target_os = "solana"))]
mod inner {
    use super::{Groth16Error, Gt, G1, G2};
    use solana_bls12_381_syscall::{
        bls12_381_g1_addition_unchecked, bls12_381_g1_decompress, bls12_381_g1_multiplication,
        bls12_381_g2_decompress, bls12_381_pairing_map, Endianness, PodG1Compressed, PodG1Point,
        PodG2Compressed, PodG2Point, PodScalar, Version,
    };

    pub fn g1_addition_be(p: &G1, q: &G1) -> Result<G1, Groth16Error> {
        bls12_381_g1_addition_unchecked(
            Version::V0,
            &PodG1Point(*p),
            &PodG1Point(*q),
            Endianness::BE,
        )
        .map(|r| r.0)
        .ok_or(Groth16Error::PreparingInputsG1AdditionFailed)
    }

    pub fn g1_multiplication_be(scalar: &[u8; 32], point: &G1) -> Result<G1, Groth16Error> {
        // Point first here, scalar first in the syscall.
        bls12_381_g1_multiplication(
            Version::V0,
            &PodG1Point(*point),
            &PodScalar(*scalar),
            Endianness::BE,
        )
        .map(|r| r.0)
        .ok_or(Groth16Error::PreparingInputsG1MulFailed)
    }

    pub fn pairing_be<const N: usize>(g1: &[G1; N], g2: &[G2; N]) -> Result<Gt, Groth16Error> {
        bls12_381_pairing_map(
            Version::V0,
            &g1.map(PodG1Point),
            &g2.map(PodG2Point),
            Endianness::BE,
        )
        .map(|r| r.0)
        .ok_or(Groth16Error::ProofVerificationFailed)
    }

    pub fn g1_decompress_be(input: &[u8; 48]) -> Result<G1, Groth16Error> {
        bls12_381_g1_decompress(Version::V0, &PodG1Compressed(*input), Endianness::BE)
            .map(|r| r.0)
            .ok_or(Groth16Error::DecompressingG1Failed)
    }

    pub fn g2_decompress_be(input: &[u8; 96]) -> Result<G2, Groth16Error> {
        bls12_381_g2_decompress(Version::V0, &PodG2Compressed(*input), Endianness::BE)
            .map(|r| r.0)
            .ok_or(Groth16Error::DecompressingG2Failed)
    }
}

pub(crate) use inner::*;
