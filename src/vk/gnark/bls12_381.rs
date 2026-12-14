//! BLS12-381 counterpart of the parser and generator in [`super`].
//!
//! gnark writes the same `WriteRawTo` sequence for BLS12-381
//! (`gnark/backend/groth16/bls12-381/marshal.go:99-148`, v0.14.0), with
//! 96-byte G1 and 192-byte G2 points from gnark-crypto's `RawBytes`
//! (`ecc/bls12-381/marshal.go:859-879,1122-1146`, v0.19.0): 48-byte
//! big-endian coordinates, G2 as `x.A1‖x.A0‖y.A1‖y.A0`, and the Zcash
//! flag bits (`:26-34`). That is the SIMD-0388 big-endian encoding
//! [`crate::bls12_381`] uses, so the points are copied unchanged.
//!
//! Unlike the BN254 parser, every point is validated with the host
//! implementation of the BLS12-381 syscalls (`solana-bls12-381-syscall`):
//! canonical coordinates (< q), on the curve, in the prime-order subgroup,
//! no compression flag. α, β, γ, δ and the commitment key must not be the
//! point at infinity. Any failure is
//! [`Groth16Error::Bsb22InvalidVerifyingKeyBinary`].

extern crate std;

use super::{parse_raw, ConstSource, ProvingKeySource, SetupKind};
use crate::bls12_381::{CommitmentVerifyingKey, Groth16Verifyingkey, G1, G2, G2_INFINITY_BE};
use crate::errors::Groth16Error;
use alloc::string::String;
use alloc::vec::Vec;
use solana_bls12_381_syscall::{
    bls12_381_g1_point_validation, bls12_381_g2_addition_unchecked, bls12_381_g2_point_validation,
    Endianness, PodG1Point, PodG2Point, Version,
};

/// Owned counterpart of [`crate::bls12_381::Groth16Verifyingkey`], as
/// [`super::Groth16VerifyingkeyOwned`] is for BN254.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groth16VerifyingkeyOwned {
    pub nr_pubinputs: usize,
    pub vk_alpha_g1: G1,
    pub vk_beta_g2: G2,
    pub vk_gamma_g2: G2,
    pub vk_delta_g2: G2,
    pub vk_ic: Vec<G1>,
    pub vk_commitment: Option<CommitmentVerifyingKey>,
}

impl Groth16VerifyingkeyOwned {
    /// Borrow this owned vk as a [`Groth16Verifyingkey`]; the owned
    /// struct must outlive the borrow.
    pub fn as_borrowed(&self) -> Groth16Verifyingkey<'_> {
        Groth16Verifyingkey {
            nr_pubinputs: self.nr_pubinputs,
            vk_alpha_g1: self.vk_alpha_g1,
            vk_beta_g2: self.vk_beta_g2,
            vk_gamma_g2: self.vk_gamma_g2,
            vk_delta_g2: self.vk_delta_g2,
            vk_ic: &self.vk_ic,
            vk_commitment: self.vk_commitment,
        }
    }
}

/// Parse a BLS12-381 gnark `WriteRawTo` binary. Rejects everything
/// [`super::parse_gnark_vk_bytes`] rejects, plus any point that fails
/// validation (see the module docs).
pub fn parse_gnark_vk_bytes(bytes: &[u8]) -> Result<Groth16VerifyingkeyOwned, Groth16Error> {
    let vk = parse_raw::<96, 192>(bytes)?;

    // [β]1 and [δ]1 are unused by the verifier but checked anyway: a
    // vk.bin with a bad point anywhere is not a gnark output.
    for p in [&vk.alpha_g1, &vk.beta_g1, &vk.delta_g1] {
        check_g1(p, false)?;
    }
    // K entries may be the point at infinity (e.g. a public input that
    // no constraint uses).
    for p in &vk.k {
        check_g1(p, true)?;
    }
    for p in [&vk.beta_g2, &vk.gamma_g2, &vk.delta_g2] {
        check_g2(p)?;
    }
    if let Some((g, g_sigma_neg)) = &vk.commitment_key {
        check_g2(g)?;
        check_g2(g_sigma_neg)?;
    }

    Ok(Groth16VerifyingkeyOwned {
        nr_pubinputs: vk.nr_pubinputs,
        vk_alpha_g1: vk.alpha_g1,
        vk_beta_g2: vk.beta_g2,
        vk_gamma_g2: vk.gamma_g2,
        vk_delta_g2: vk.delta_g2,
        vk_ic: vk.k,
        vk_commitment: vk
            .commitment_key
            .map(|(g2, g_sigma_neg_g2)| CommitmentVerifyingKey { g2, g_sigma_neg_g2 }),
    })
}

// A point that passed validation carries the 0x40 flag iff it is the
// point at infinity (Zcash encoding: the rest must then be zero).
const INFINITY_FLAG: u8 = 0x40;

fn check_g1(p: &G1, allow_infinity: bool) -> Result<(), Groth16Error> {
    let valid = bls12_381_g1_point_validation(Version::V0, &PodG1Point(*p), Endianness::BE);
    if !valid || (!allow_infinity && p[0] & INFINITY_FLAG != 0) {
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }
    Ok(())
}

fn check_g2(p: &G2) -> Result<(), Groth16Error> {
    let valid = bls12_381_g2_point_validation(Version::V0, &PodG2Point(*p), Endianness::BE);
    if !valid || p[0] & INFINITY_FLAG != 0 {
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }
    Ok(())
}

/// `delta == -gamma`, i.e. `gamma + delta` is the point at infinity.
/// Such a vk is as forgeable as one with `delta == gamma`:
/// `(A, B, C) = (α, β, L)` satisfies the Groth16 equation for any
/// public inputs.
fn delta_equals_neg_gamma(gamma_g2: &G2, delta_g2: &G2) -> bool {
    bls12_381_g2_addition_unchecked(
        Version::V0,
        &PodG2Point(*gamma_g2),
        &PodG2Point(*delta_g2),
        Endianness::BE,
    )
    .is_some_and(|sum| sum.0 == G2_INFINITY_BE)
}

/// Rust source declaring `pub const <const_name>:
/// groth16_solana::bls12_381::Groth16Verifyingkey` plus the setup
/// metadata of [`crate::vk::setup`], as [`super`] emits for BN254.
/// For [`SetupKind::Production`] it also rejects `delta == -gamma`,
/// on top of the `delta == gamma` check shared with BN254.
fn bls12_381_vk_to_rust_const(
    vk: &Groth16VerifyingkeyOwned,
    const_name: &str,
    setup: SetupKind,
    proving_key_sha256: &[u8; 32],
) -> Result<String, Groth16Error> {
    if setup == SetupKind::Production && delta_equals_neg_gamma(&vk.vk_gamma_g2, &vk.vk_delta_g2) {
        return Err(Groth16Error::ForgeableProductionVk);
    }
    let vk = ConstSource {
        module: "bls12_381",
        nr_pubinputs: vk.nr_pubinputs,
        alpha_g1: &vk.vk_alpha_g1,
        beta_g2: &vk.vk_beta_g2,
        gamma_g2: &vk.vk_gamma_g2,
        delta_g2: &vk.vk_delta_g2,
        ic: &vk.vk_ic,
        commitment_key: vk
            .vk_commitment
            .as_ref()
            .map(|ck| (&ck.g2, &ck.g_sigma_neg_g2)),
    };
    super::vk_to_rust_const(&vk, const_name, setup, proving_key_sha256)
}

/// [`super::generate_bsb22_vk_file`] for a BLS12-381 vk.bin: writes
/// `pub const <const_name>: groth16_solana::bls12_381::Groth16Verifyingkey`
/// with the same `<const_name>_PROVING_KEY_SHA256`,
/// `<const_name>_INSECURE_TEST_SETUP` and `<const_name>_SETUP_TXT`
/// metadata. Returns [`Groth16Error::ForgeableProductionVk`] for a
/// [`SetupKind::Production`] vk whose delta equals its gamma or its
/// negation.
///
/// A vk.bin with a BSB22 commitment key is accepted and written with
/// `vk_commitment: Some(..)`, but [`crate::bls12_381::Groth16Verifier`]
/// does not implement BSB22 yet and rejects such a vk at runtime with
/// [`Groth16Error::UnexpectedCommitmentKey`].
pub fn generate_vk_file(
    input_path: impl AsRef<std::path::Path>,
    output_dir: impl AsRef<std::path::Path>,
    output_filename: &str,
    const_name: &str,
    setup: SetupKind,
    proving_key: ProvingKeySource<'_>,
) -> Result<(), Groth16Error> {
    let bytes =
        std::fs::read(input_path.as_ref()).map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    let vk = parse_gnark_vk_bytes(&bytes)?;
    let proving_key_sha256 = proving_key
        .sha256()
        .map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    let rust = bls12_381_vk_to_rust_const(&vk, const_name, setup, &proving_key_sha256)?;
    std::fs::create_dir_all(output_dir.as_ref()).map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    std::fs::write(output_dir.as_ref().join(output_filename), rust)
        .map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::byte_list;
    use super::*;
    use crate::test_fixtures::bls12_381::{
        BSB22_VK_BYTES, PLAIN_PROOF_A_BYTES, PLAIN_PROOF_B_BYTES, PLAIN_PROOF_C_BYTES,
        PLAIN_PUBLIC_INPUTS, PLAIN_VK_BYTES,
    };
    use alloc::{format, vec};
    use ark_ff::{BigInteger, PrimeField};
    use solana_bls12_381_syscall::{
        bls12_381_g1_addition_unchecked, bls12_381_g1_multiplication, bls12_381_pairing_map,
        Endianness::BE, PodScalar,
    };

    // Byte offsets in a WriteRawTo binary (see the layout in `super`).
    const ALPHA_G1: usize = 0;
    const BETA_G1: usize = 96;
    const BETA_G2: usize = 192;
    const GAMMA_G2: usize = 384;
    const DELTA_G1: usize = 576;
    const DELTA_G2: usize = 672;
    const K: usize = 868; // after nbK
    /// Offset of the commitment key `G` in the `bsb22_1` vk: 3 K
    /// entries, then outerLen, innerLen and nbCommitmentKeys.
    const BSB22_CK: usize = K + 3 * 96 + 12;

    fn parse(bytes: &[u8]) -> Result<Groth16VerifyingkeyOwned, Groth16Error> {
        parse_gnark_vk_bytes(bytes)
    }

    /// Asserts that `bytes` still splits as a WriteRawTo binary but the
    /// BLS12-381 parser rejects it, i.e. the rejection comes from point
    /// validation.
    fn assert_rejected_point(bytes: &[u8]) {
        assert!(parse_raw::<96, 192>(bytes).is_ok());
        assert_eq!(
            parse(bytes).unwrap_err(),
            Groth16Error::Bsb22InvalidVerifyingKeyBinary
        );
    }

    fn with(bytes: &[u8], offset: usize, patch: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[offset..offset + patch.len()].copy_from_slice(patch);
        out
    }

    fn fq_be(x: ark_bls12_381::Fq) -> Vec<u8> {
        x.into_bigint().to_bytes_be()
    }

    /// `L = K[0] + Σ x_i·K[i+1]` with the host syscall implementation.
    fn l_of(vk: &Groth16VerifyingkeyOwned, inputs: &[[u8; 32]]) -> PodG1Point {
        let mut l = PodG1Point(vk.vk_ic[0]);
        for (x, k) in inputs.iter().zip(&vk.vk_ic[1..]) {
            let xk = bls12_381_g1_multiplication(Version::V0, &PodG1Point(*k), &PodScalar(*x), BE);
            l = bls12_381_g1_addition_unchecked(Version::V0, &l, &xk.unwrap(), BE).unwrap();
        }
        l
    }

    /// The Groth16 equation `e(A, B) == e(α, β)·e(L, γ)·e(C, δ)`.
    fn pairing_holds(
        vk: &Groth16VerifyingkeyOwned,
        (a, b, c): (&G1, &G2, &G1),
        inputs: &[[u8; 32]],
    ) -> bool {
        let g1 = [PodG1Point(vk.vk_alpha_g1), l_of(vk, inputs), PodG1Point(*c)];
        let g2 = [vk.vk_beta_g2, vk.vk_gamma_g2, vk.vk_delta_g2].map(PodG2Point);
        let lhs = bls12_381_pairing_map(Version::V0, &[PodG1Point(*a)], &[PodG2Point(*b)], BE);
        let rhs = bls12_381_pairing_map(Version::V0, &g1, &g2, BE);
        lhs.unwrap() == rhs.unwrap()
    }

    #[test]
    fn parse_plain_vk_layout() {
        let vk = parse(PLAIN_VK_BYTES).unwrap();
        assert_eq!(vk.nr_pubinputs, 2);
        assert_eq!(vk.vk_ic.len(), 3);
        assert_eq!(vk.vk_commitment, None);
        let b = PLAIN_VK_BYTES;
        assert_eq!(vk.vk_alpha_g1[..], b[ALPHA_G1..ALPHA_G1 + 96]);
        assert_eq!(vk.vk_beta_g2[..], b[BETA_G2..BETA_G2 + 192]);
        assert_eq!(vk.vk_gamma_g2[..], b[GAMMA_G2..GAMMA_G2 + 192]);
        assert_eq!(vk.vk_delta_g2[..], b[DELTA_G2..DELTA_G2 + 192]);
        assert_eq!(vk.vk_ic[2][..], b[K + 192..K + 288]);
        assert_eq!(vk.as_borrowed().vk_ic.len(), 3);
    }

    /// Round trip against gnark: the parsed vk accepts gnark's proof
    /// for X = [1, 2] in the Groth16 equation and rejects other inputs.
    #[test]
    fn parsed_plain_vk_verifies_gnark_proof() {
        let vk = parse(PLAIN_VK_BYTES).unwrap();
        let proof = (
            PLAIN_PROOF_A_BYTES,
            PLAIN_PROOF_B_BYTES,
            PLAIN_PROOF_C_BYTES,
        );
        assert!(pairing_holds(&vk, proof, &PLAIN_PUBLIC_INPUTS));
        let mut inputs = PLAIN_PUBLIC_INPUTS;
        inputs[1][31] = 3;
        assert!(!pairing_holds(&vk, proof, &inputs));
    }

    #[test]
    fn parse_bsb22_vk_commitment_key() {
        let vk = parse(BSB22_VK_BYTES).unwrap();
        // K: constant, X, commitment hash wire.
        assert_eq!(vk.nr_pubinputs, 1);
        assert_eq!(vk.vk_ic.len(), 3);
        let ck = vk.vk_commitment.unwrap();
        assert_eq!(ck.g2[..], BSB22_VK_BYTES[BSB22_CK..BSB22_CK + 192]);
        assert_eq!(ck.g_sigma_neg_g2[..], BSB22_VK_BYTES[BSB22_CK + 192..]);
    }

    #[test]
    fn rejects_truncated_or_trailing_bytes() {
        let err = Groth16Error::Bsb22InvalidVerifyingKeyBinary;
        assert_eq!(parse(&PLAIN_VK_BYTES[..PLAIN_VK_BYTES.len() - 1]), Err(err));
        let mut bytes = PLAIN_VK_BYTES.to_vec();
        bytes.push(0);
        assert_eq!(
            parse(&bytes),
            Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary)
        );
    }

    #[test]
    fn rejects_multi_commitment_and_committed_public_inputs() {
        // Keep the valid head and K column, replace the trailer.
        let head = &PLAIN_VK_BYTES[..PLAIN_VK_BYTES.len() - 8];
        let with_trailer = |words: &[u32]| {
            let mut bytes = head.to_vec();
            words
                .iter()
                .for_each(|w| bytes.extend_from_slice(&w.to_be_bytes()));
            bytes
        };
        // outerLen = 2
        assert_eq!(
            parse(&with_trailer(&[2])),
            Err(Groth16Error::Bsb22UnsupportedMultiCommitment)
        );
        // outerLen = 0, nbCommitmentKeys = 2
        assert_eq!(
            parse(&with_trailer(&[0, 2])),
            Err(Groth16Error::Bsb22UnsupportedMultiCommitment)
        );
        // outerLen = 1, innerLen = 1: commits to a public input
        assert_eq!(
            parse(&with_trailer(&[1, 1])),
            Err(Groth16Error::Bsb22CommittedPublicInputsUnsupported)
        );
    }

    #[test]
    fn rejects_off_curve_points() {
        // Flip the last bit of y: still canonical, no longer on the curve.
        for (bytes, y_last) in [
            (PLAIN_VK_BYTES, ALPHA_G1 + 95),
            (PLAIN_VK_BYTES, K + 96 + 95),
            (PLAIN_VK_BYTES, GAMMA_G2 + 191),
            (BSB22_VK_BYTES, BSB22_CK + 191),
        ] {
            let mut bytes = bytes.to_vec();
            bytes[y_last] ^= 1;
            assert_rejected_point(&bytes);
        }
    }

    #[test]
    fn rejects_points_outside_subgroup() {
        use ark_bls12_381::{Fq, Fq2, G1Affine, G2Affine};
        // The first curve points by x are not in the r-order subgroup
        // (the cofactors are > 1).
        let g1 = (1u64..)
            .filter_map(|x| G1Affine::get_point_from_x_unchecked(Fq::from(x), false))
            .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
            .unwrap();
        let g2 = (1u64..)
            .filter_map(|x| {
                G2Affine::get_point_from_x_unchecked(Fq2::new(Fq::from(x), Fq::from(0)), false)
            })
            .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
            .unwrap();
        let g1 = [fq_be(g1.x), fq_be(g1.y)].concat();
        let g2 = [
            fq_be(g2.x.c1),
            fq_be(g2.x.c0),
            fq_be(g2.y.c1),
            fq_be(g2.y.c0),
        ]
        .concat();
        assert_rejected_point(&with(PLAIN_VK_BYTES, ALPHA_G1, &g1));
        assert_rejected_point(&with(PLAIN_VK_BYTES, K + 96, &g1));
        assert_rejected_point(&with(PLAIN_VK_BYTES, DELTA_G2, &g2));
        assert_rejected_point(&with(BSB22_VK_BYTES, BSB22_CK + 192, &g2));
    }

    #[test]
    fn rejects_non_canonical_coordinates() {
        // Replace a coordinate c by c + q where that still fits below
        // the flag bits: same point mod q, but not the canonical encoding.
        let q = fq_be(ark_bls12_381::Fq::from(-1i64));
        let add_q = |c: &[u8]| {
            let mut out = vec![0u8; 48];
            let mut carry = 1u16; // q = (q - 1) + 1
            for i in (0..48).rev() {
                let sum = c[i] as u16 + q[i] as u16 + carry;
                out[i] = sum as u8;
                carry = sum >> 8;
            }
            (carry == 0 && out[0] & 0xe0 == 0).then_some(out)
        };
        let mut rejected = [false; 2];
        // Every G1 and G2 coordinate of the vk; about a fifth of them
        // are small enough.
        let g1_coords = [ALPHA_G1, BETA_G1, DELTA_G1]
            .into_iter()
            .chain((K..K + 3 * 96).step_by(96))
            .flat_map(|p| [p, p + 48]);
        let g2_coords = [BETA_G2, GAMMA_G2, DELTA_G2]
            .into_iter()
            .flat_map(|p| (p..p + 192).step_by(48));
        for (is_g2, offset) in g1_coords
            .map(|o| (false, o))
            .chain(g2_coords.map(|o| (true, o)))
        {
            if let Some(c) = add_q(&PLAIN_VK_BYTES[offset..offset + 48]) {
                assert_rejected_point(&with(PLAIN_VK_BYTES, offset, &c));
                rejected[is_g2 as usize] = true;
            }
        }
        assert_eq!(rejected, [true, true], "fixture has no small coordinate");
    }

    #[test]
    fn rejects_compression_flag() {
        for offset in [
            ALPHA_G1,
            BETA_G1,
            BETA_G2,
            GAMMA_G2,
            DELTA_G1,
            DELTA_G2,
            K,
            K + 96,
        ] {
            let mut bytes = PLAIN_VK_BYTES.to_vec();
            bytes[offset] |= 0x80;
            assert_rejected_point(&bytes);
        }
    }

    #[test]
    fn rejects_infinity_except_in_k() {
        let g1_inf = [&[INFINITY_FLAG][..], &[0u8; 95]].concat();
        let g2_inf = [&[INFINITY_FLAG][..], &[0u8; 191]].concat();
        for (bytes, offset, inf) in [
            (PLAIN_VK_BYTES, ALPHA_G1, &g1_inf),
            (PLAIN_VK_BYTES, BETA_G1, &g1_inf),
            (PLAIN_VK_BYTES, DELTA_G1, &g1_inf),
            (PLAIN_VK_BYTES, BETA_G2, &g2_inf),
            (PLAIN_VK_BYTES, GAMMA_G2, &g2_inf),
            (PLAIN_VK_BYTES, DELTA_G2, &g2_inf),
            (BSB22_VK_BYTES, BSB22_CK, &g2_inf),
            (BSB22_VK_BYTES, BSB22_CK + 192, &g2_inf),
        ] {
            assert_rejected_point(&with(bytes, offset, inf));
        }
        let vk = parse(&with(PLAIN_VK_BYTES, K + 96, &g1_inf)).unwrap();
        assert_eq!(vk.vk_ic[1][..], g1_inf[..]);
    }

    /// With delta == gamma, `A = α, B = β, C = -L(x)` satisfies the
    /// Groth16 equation for any x, so Production codegen refuses it.
    #[test]
    fn delta_equal_gamma_vk_is_forgeable_and_rejected_for_production() {
        let mut vk = parse(PLAIN_VK_BYTES).unwrap();
        vk.vk_delta_g2 = vk.vk_gamma_g2;
        let inputs = [[7u8; 32], [9u8; 32]];
        let r_minus_one = ark_bls12_381::Fr::from(-1i64).into_bigint().to_bytes_be();
        let r_minus_one = PodScalar(r_minus_one.try_into().unwrap());
        let l = l_of(&vk, &inputs);
        let c = bls12_381_g1_multiplication(Version::V0, &l, &r_minus_one, BE).unwrap();
        let forged = (&vk.vk_alpha_g1, &vk.vk_beta_g2, &c.0);
        assert!(pairing_holds(&vk, forged, &inputs));
        let honest = parse(PLAIN_VK_BYTES).unwrap();
        assert!(!pairing_holds(&honest, forged, &inputs));

        let err = bls12_381_vk_to_rust_const(&vk, "VK", SetupKind::Production, &[9u8; 32]);
        assert_eq!(err, Err(Groth16Error::ForgeableProductionVk));
        assert!(bls12_381_vk_to_rust_const(&vk, "VK", SetupKind::InsecureTest, &[9u8; 32]).is_ok());
    }

    /// With delta == -gamma, `A = α, B = β, C = L(x)` satisfies the
    /// Groth16 equation for any x. The bytes of gamma and delta differ,
    /// so this needs its own check; Production codegen refuses it.
    #[test]
    fn delta_equal_neg_gamma_vk_is_forgeable_and_rejected_for_production() {
        let mut vk = parse(PLAIN_VK_BYTES).unwrap();
        let mut neg_gamma = vk.vk_gamma_g2;
        for off in [96usize, 144] {
            let y = ark_bls12_381::Fq::from_be_bytes_mod_order(&vk.vk_gamma_g2[off..off + 48]);
            neg_gamma[off..off + 48].copy_from_slice(&fq_be(-y));
        }
        vk.vk_delta_g2 = neg_gamma;
        let inputs = [[7u8; 32], [9u8; 32]];
        let l = l_of(&vk, &inputs);
        let forged = (&vk.vk_alpha_g1, &vk.vk_beta_g2, &l.0);
        assert!(pairing_holds(&vk, forged, &inputs));
        let honest = parse(PLAIN_VK_BYTES).unwrap();
        assert!(!pairing_holds(&honest, forged, &inputs));

        let err = bls12_381_vk_to_rust_const(&vk, "VK", SetupKind::Production, &[9u8; 32]);
        assert_eq!(err, Err(Groth16Error::ForgeableProductionVk));
        assert!(bls12_381_vk_to_rust_const(&vk, "VK", SetupKind::InsecureTest, &[9u8; 32]).is_ok());
        // The honest vk passes the same check.
        assert!(
            bls12_381_vk_to_rust_const(&honest, "VK", SetupKind::Production, &[9u8; 32]).is_ok()
        );
    }

    /// A vk.bin for the other curve is rejected by each parser (the
    /// layouts differ in point size only).
    #[test]
    fn rejects_vk_of_other_curve() {
        use crate::test_fixtures::VK_BYTES as BN254_BSB22_VK_BYTES;
        assert!(parse(BN254_BSB22_VK_BYTES).is_err());
        assert!(super::super::parse_gnark_vk_bytes(PLAIN_VK_BYTES).is_err());
        assert!(super::super::parse_gnark_vk_bytes(BSB22_VK_BYTES).is_err());
    }

    #[test]
    fn bls12_381_vk_to_rust_const_roundtrip() {
        let vk = parse(BSB22_VK_BYTES).unwrap();
        let src =
            bls12_381_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::InsecureTest, &[9u8; 32])
                .unwrap();
        assert!(src.contains(
            "use groth16_solana::bls12_381::{CommitmentVerifyingKey, Groth16Verifyingkey};"
        ));
        assert!(src.contains("static VERIFYINGKEY_VK_IC: &[[u8; 96]] = &[\n"));
        assert!(src.contains("pub const VERIFYINGKEY: Groth16Verifyingkey"));
        assert!(src.contains("nr_pubinputs: 1,"));
        assert!(src.contains(&format!(
            "    vk_alpha_g1: [{}],\n",
            byte_list(&vk.vk_alpha_g1)
        )));
        assert!(src.contains("vk_commitment: Some(CommitmentVerifyingKey {"));
        assert_eq!(src.matches("    [").count(), 3);
        assert!(src.contains("// INSECURE TEST SETUP:"));
        assert!(src.contains("pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [9u8,"));
        assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = true;"));
        assert!(src.contains("pub static VERIFYINGKEY_SETUP_TXT: &str"));
        assert!(src.contains("#[cfg(not(feature = \"insecure-test-setup\"))]"));

        let vk = parse(PLAIN_VK_BYTES).unwrap();
        let src =
            bls12_381_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::Production, &[9u8; 32])
                .unwrap();
        assert!(src.contains("use groth16_solana::bls12_381::Groth16Verifyingkey;"));
        assert!(src.contains("vk_commitment: None,"));
        assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = false;"));
        assert!(!src.contains("compile_error!"));
    }

    #[test]
    fn generate_vk_file_pins_proving_key_sha256() {
        let dir = std::env::temp_dir();
        let tag = std::process::id();
        let vk_path = dir.join(format!("groth16-solana-gnark-bls-{tag}-vk.bin"));
        let pk_path = dir.join(format!("groth16-solana-gnark-bls-{tag}-pk.bin"));
        let out_name = format!("groth16-solana-gnark-bls-{tag}.rs");
        std::fs::write(&vk_path, PLAIN_VK_BYTES).unwrap();
        std::fs::write(&pk_path, b"abc").unwrap();
        generate_vk_file(
            &vk_path,
            &dir,
            &out_name,
            "VERIFYINGKEY",
            SetupKind::InsecureTest,
            ProvingKeySource::File(&pk_path),
        )
        .unwrap();
        let out_path = dir.join(&out_name);
        let src = std::fs::read_to_string(&out_path).unwrap();
        for path in [&vk_path, &pk_path, &out_path] {
            std::fs::remove_file(path).unwrap();
        }
        // SHA-256("abc"), FIPS 180-2.
        assert!(src.contains(
            "pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [186u8, 120u8, 22u8, 191u8,"
        ));

        let err = generate_vk_file(
            "/nonexistent/vk.bin",
            &dir,
            "verifying_key.rs",
            "VERIFYINGKEY",
            SetupKind::InsecureTest,
            ProvingKeySource::Sha256([0u8; 32]),
        );
        assert_eq!(err, Err(Groth16Error::Bsb22VkFileIoFailed));
    }
}
