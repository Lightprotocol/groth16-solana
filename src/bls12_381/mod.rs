//! Groth16 verification over BLS12-381 via the SIMD-0388 `sol_curve_*`
//! syscalls. Mirrors the BN254 API in [`crate::groth16`] with 96-byte
//! G1 and 192-byte G2 points and a 255-bit scalar field.
//!
//! Encoding: uncompressed big-endian in the Zcash layout (the one
//! arkworks, gnark-crypto and blst use), G2 coordinates as `c1 ‖ c0`.
//! The point at infinity is [`G1_INFINITY_BE`] / [`G2_INFINITY_BE`]
//! (infinity flag `0x40`); unlike BN254, all-zero bytes are not a
//! point and every syscall rejects them. Each point has exactly one
//! valid encoding.
//!
//! As with BN254, the caller passes `-A` (see [`negate_g1_be`]) and the
//! verifier checks `e(-A, B) · e(L, γ) · e(C, δ) · e(α, β) == 1` with
//! one 4-pair pairing call, where `L = ic[0] + Σ input_i · ic[i + 1]`.
//!
//! Subgroup checks: the proof points are not validated separately. The
//! pairing syscall checks field, curve and subgroup for every point it
//! takes (A, B, C and `L`), and the vk points are trusted constants.
//! `L` is built with the G1 `add` syscall, which skips the subgroup
//! check, but its terms come from `mul` (which checks it) and the vk.
//!
//! The verifier does not validate the vk. A vk assembled by hand must
//! come from a real setup: the point at infinity in α, β, γ or δ, for
//! example, makes its pairing term neutral, and `γ = ∞` stops binding
//! the public inputs to the proof. `vk::gnark::bls12_381::parse_gnark_vk_bytes`
//! (feature `gnark-vk`) checks every point of a gnark vk.

use crate::errors::Groth16Error;

pub mod decompression;
pub(crate) mod syscalls;

use syscalls::{g1_addition_be, g1_multiplication_be, pairing_be, Gt};

/// Uncompressed big-endian G1 point (`x‖y`, 48 bytes each).
pub type G1 = [u8; 96];
/// Uncompressed big-endian G2 point (`x.c1‖x.c0‖y.c1‖y.c0`).
pub type G2 = [u8; 192];

/// The G1 point at infinity: infinity flag `0x40`, all other bytes zero.
pub const G1_INFINITY_BE: G1 = {
    let mut p = [0u8; 96];
    p[0] = 0x40;
    p
};

/// The G2 point at infinity: infinity flag `0x40`, all other bytes zero.
pub const G2_INFINITY_BE: G2 = {
    let mut p = [0u8; 192];
    p[0] = 0x40;
    p
};

/// The `Gt` identity as `sol_curve_pairing_map` encodes it: 575 zero
/// bytes and `0x01`. A pairing result must equal it in full: the last
/// byte of a random `Gt` element is `0x01` with probability 1/256.
const GT_ONE_BE: Gt = {
    let mut one = [0u8; 576];
    one[575] = 1;
    one
};

/// BLS12-381 scalar field (Fr) modulus as 32 big-endian bytes:
/// 52435875175126190479447740508185965837690552500527637822603658699938581184513
/// = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001.
/// Pinned to `ark_bls12_381::Fr::MODULUS` by a test.
const FR_MODULUS_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// BLS12-381 base field (Fq) modulus as 48 big-endian bytes. Pinned to
/// `ark_bls12_381::Fq::MODULUS` by a test.
const FQ_MODULUS_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// BSB22 Pedersen commitment verifying key over BLS12-381.
/// `g2`             = pedersen.VerifyingKey.G
/// `g_sigma_neg_g2` = pedersen.VerifyingKey.GSigmaNeg
///
/// Not verified yet (see [`Groth16Verifyingkey::vk_commitment`]); the
/// type and field exist so that BSB22 can be added without a breaking
/// change to [`Groth16Verifyingkey`].
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub struct CommitmentVerifyingKey {
    pub g2: G2,
    pub g_sigma_neg_g2: G2,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Groth16Verifyingkey<'a> {
    pub nr_pubinputs: usize,
    pub vk_alpha_g1: G1,
    pub vk_beta_g2: G2,
    pub vk_gamma_g2: G2,
    pub vk_delta_g2: G2,
    pub vk_ic: &'a [G1],
    /// BSB22 Pedersen commitment key. BSB22 verification over BLS12-381
    /// is not implemented yet: [`Groth16Verifier::new`] rejects a vk that
    /// sets it with `UnexpectedCommitmentKey`.
    pub vk_commitment: Option<CommitmentVerifyingKey>,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Groth16Verifier<'a, const NR_INPUTS: usize> {
    proof_a: &'a G1,
    proof_b: &'a G2,
    proof_c: &'a G1,
    public_inputs: &'a [[u8; 32]; NR_INPUTS],
    prepared_public_inputs: G1,
    verifyingkey: &'a Groth16Verifyingkey<'a>,
}

impl<const NR_INPUTS: usize> Groth16Verifier<'_, NR_INPUTS> {
    /// `proof_a` is the negated proof point `-A`.
    pub fn new<'a>(
        proof_a: &'a G1,
        proof_b: &'a G2,
        proof_c: &'a G1,
        public_inputs: &'a [[u8; 32]; NR_INPUTS],
        verifyingkey: &'a Groth16Verifyingkey<'a>,
    ) -> Result<Groth16Verifier<'a, NR_INPUTS>, Groth16Error> {
        if verifyingkey.vk_commitment.is_some() {
            return Err(Groth16Error::UnexpectedCommitmentKey);
        }

        if public_inputs.len() + 1 != verifyingkey.vk_ic.len() {
            return Err(Groth16Error::InvalidPublicInputsLength);
        }

        Ok(Groth16Verifier {
            proof_a,
            proof_b,
            proof_c,
            public_inputs,
            prepared_public_inputs: G1_INFINITY_BE,
            verifyingkey,
        })
    }

    /// Computes `L = ic[0] + Σ public_inputs[i] · ic[i + 1]`. With
    /// `CHECK`, an input `>= r` fails with
    /// `PublicInputGreaterThanFieldSize`; without it the `mul` syscall
    /// rejects the input instead (`PreparingInputsG1MulFailed`), so on
    /// BLS12-381 an input is never reduced mod `r`.
    pub fn prepare_inputs<const CHECK: bool>(&mut self) -> Result<(), Groth16Error> {
        let mut prepared_public_inputs = *self
            .verifyingkey
            .vk_ic
            .first()
            .ok_or(Groth16Error::InvalidPublicInputsLength)?;

        for (i, input) in self.public_inputs.iter().enumerate() {
            if CHECK && !is_less_than_bls12_381_field_size_be(input) {
                return Err(Groth16Error::PublicInputGreaterThanFieldSize);
            }
            let input_ic = self
                .verifyingkey
                .vk_ic
                .get(i + 1)
                .ok_or(Groth16Error::InvalidPublicInputsLength)?;
            // A zero input yields the point at infinity, which `add`
            // accepts as the identity.
            let term = g1_multiplication_be(input, input_ic)?;
            prepared_public_inputs = g1_addition_be(&term, &prepared_public_inputs)?;
        }
        self.prepared_public_inputs = prepared_public_inputs;

        Ok(())
    }

    /// Verifies the proof, and checks that public inputs are smaller than
    /// field size.
    pub fn verify(&mut self) -> Result<(), Groth16Error> {
        self.verify_common::<true>()
    }

    /// Verifies the proof without the explicit public input range
    /// check. On BLS12-381 the `mul` syscall rejects inputs `>= r`, so
    /// this differs from [`Self::verify`] only in the error returned.
    pub fn verify_unchecked(&mut self) -> Result<(), Groth16Error> {
        self.verify_common::<false>()
    }

    fn verify_common<const CHECK: bool>(&mut self) -> Result<(), Groth16Error> {
        self.prepare_inputs::<CHECK>()?;

        let vk = self.verifyingkey;
        pairing_check(
            &[
                *self.proof_a,
                self.prepared_public_inputs,
                *self.proof_c,
                vk.vk_alpha_g1,
            ],
            &[*self.proof_b, vk.vk_gamma_g2, vk.vk_delta_g2, vk.vk_beta_g2],
        )
        .map_err(|_| Groth16Error::ProofVerificationFailed)
    }
}

/// Checks `Π e(g1[i], g2[i]) == 1`, comparing all 576 bytes of the
/// result. Fails if the syscall rejects a point (malformed, off the
/// curve or outside the subgroup) or the product is not the identity.
fn pairing_check<const N: usize>(g1: &[G1; N], g2: &[G2; N]) -> Result<(), Groth16Error> {
    if pairing_be(g1, g2)? != GT_ONE_BE {
        return Err(Groth16Error::ProofVerificationFailed);
    }
    Ok(())
}

/// Whether a 32-byte big-endian scalar is below the BLS12-381 scalar
/// field modulus `r`, i.e. a canonical public input.
pub fn is_less_than_bls12_381_field_size_be(bytes: &[u8; 32]) -> bool {
    // Fixed-width big-endian comparison is lexicographic byte order.
    *bytes < FR_MODULUS_BE
}

/// Negates a G1 point in the uncompressed big-endian encoding:
/// `(x, y) -> (x, q - y)`, the point at infinity maps to itself.
/// Gnark and arkworks emit `A` non-negated; the verifier takes `-A`.
///
/// The input is not validated: an invalid point gives an invalid
/// result, which the pairing syscall then rejects.
pub fn negate_g1_be(g1: &G1) -> G1 {
    // Infinity flag set: the identity is its own negation.
    if g1[0] & 0x40 != 0 {
        return *g1;
    }
    let mut result = *g1;
    let mut borrow = 0u16;
    for i in (0..48).rev() {
        let diff = (FQ_MODULUS_BE[i] as u16)
            .wrapping_sub(g1[48 + i] as u16)
            .wrapping_sub(borrow);
        result[48 + i] = diff as u8;
        borrow = (diff >> 15) & 1;
    }
    result
}

#[cfg(test)]
#[path = "../../tests/bls12-381-kat-gen/kat.rs"]
mod kat;

#[cfg(test)]
mod tests;
