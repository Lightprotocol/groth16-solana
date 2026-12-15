use super::decompression::{decompress_g1, decompress_g2};
use super::kat::*;
use super::syscalls::{g1_addition_be, g1_multiplication_be, pairing_be};
use super::*;
use ark_bls12_381::{Fq, Fr, G1Affine, G1Projective};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::vec::Vec;

const KAT_VK: Groth16Verifyingkey = Groth16Verifyingkey {
    nr_pubinputs: 3,
    vk_alpha_g1: KAT_VK_ALPHA_G1,
    vk_beta_g2: KAT_VK_BETA_G2,
    vk_gamma_g2: KAT_VK_GAMMA_G2,
    vk_delta_g2: KAT_VK_DELTA_G2,
    vk_ic: &KAT_VK_IC,
    vk_commitment: None,
};

fn verify_kat(a_neg: &G1, b: &G2, c: &G1, inputs: &[[u8; 32]; 3]) -> Result<(), Groth16Error> {
    Groth16Verifier::new(a_neg, b, c, inputs, &KAT_VK)?.verify()
}

fn to_ark_g1(p: &G1) -> G1Affine {
    G1Affine::deserialize_uncompressed(&p[..]).unwrap()
}

fn from_ark_g1(p: G1Affine) -> G1 {
    let mut out = [0u8; 96];
    p.serialize_uncompressed(&mut out[..]).unwrap();
    out
}

// --- Valid proofs ---

#[test]
fn kat_proof_verifies() {
    let mut verifier = Groth16Verifier::new(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        &KAT_VK,
    )
    .unwrap();
    verifier.verify().unwrap();
    verifier.verify_unchecked().unwrap();
}

#[test]
fn sf_program_examples_proof_verifies() {
    let vk = Groth16Verifyingkey {
        nr_pubinputs: 2,
        vk_alpha_g1: SF_VK_ALPHA_G1,
        vk_beta_g2: SF_VK_BETA_G2,
        vk_gamma_g2: SF_VK_GAMMA_G2,
        vk_delta_g2: SF_VK_DELTA_G2,
        vk_ic: &SF_VK_IC,
        vk_commitment: None,
    };
    Groth16Verifier::new(
        &SF_PROOF_A_NEG,
        &SF_PROOF_B,
        &SF_PROOF_C,
        &SF_PUBLIC_INPUTS,
        &vk,
    )
    .unwrap()
    .verify()
    .unwrap();
}

#[test]
fn kat_compressed_proof_verifies() {
    let a = decompress_g1(&KAT_PROOF_A_COMPRESSED).unwrap();
    let b = decompress_g2(&KAT_PROOF_B_COMPRESSED).unwrap();
    let c = decompress_g1(&KAT_PROOF_C_COMPRESSED).unwrap();
    let a_neg = negate_g1_be(&a);
    assert_eq!(a_neg, KAT_PROOF_A_NEG);
    assert_eq!(b, KAT_PROOF_B);
    assert_eq!(c, KAT_PROOF_C);
    verify_kat(&a_neg, &b, &c, &KAT_PUBLIC_INPUTS).unwrap();
}

// --- The pairing result is compared in full ---

#[test]
fn gt_one_matches_empty_pairing() {
    assert_eq!(pairing_be::<0>(&[], &[]).unwrap(), GT_ONE_BE);
}

#[test]
fn rejects_pairing_result_with_only_last_byte_one() {
    // e(-A + k·G1, B)·… = e(k·G1, B)^-1 ≠ 1, but the generator picked k
    // so that the raw result still ends in 0x01.
    let a_neg = g1_addition_be(&KAT_PROOF_A_NEG, &G1_GT_LAST_BYTE_ONE).unwrap();
    let mut verifier = Groth16Verifier::new(
        &a_neg,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        &KAT_VK,
    )
    .unwrap();
    verifier.prepare_inputs::<true>().unwrap();
    let raw = pairing_be(
        &[
            a_neg,
            verifier.prepared_public_inputs,
            KAT_PROOF_C,
            KAT_VK_ALPHA_G1,
        ],
        &[
            KAT_PROOF_B,
            KAT_VK_GAMMA_G2,
            KAT_VK_DELTA_G2,
            KAT_VK_BETA_G2,
        ],
    )
    .unwrap();
    assert_eq!(raw[575], 1);
    assert_ne!(raw, GT_ONE_BE);
    assert_eq!(
        verifier.verify(),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

// --- The point at infinity is the flagged encoding, not zeros ---

#[test]
fn g1_infinity_is_flagged_encoding() {
    let p = KAT_VK_IC[1];
    assert_eq!(
        g1_multiplication_be(&[0u8; 32], &p).unwrap(),
        G1_INFINITY_BE
    );
    assert_eq!(g1_addition_be(&G1_INFINITY_BE, &p).unwrap(), p);
    assert!(g1_addition_be(&[0u8; 96], &p).is_err());
    assert_eq!(
        pairing_be(&[G1_INFINITY_BE], &[G2_INFINITY_BE]).unwrap(),
        GT_ONE_BE
    );
    assert!(pairing_be(&[[0u8; 96]], &[KAT_PROOF_B]).is_err());
    assert!(pairing_be(&[KAT_PROOF_C], &[[0u8; 192]]).is_err());
}

#[test]
fn rejects_identity_proof_points() {
    let zero_g1 = [0u8; 96];
    let zero_g2 = [0u8; 192];
    for (a, b, c) in [
        (&G1_INFINITY_BE, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &G2_INFINITY_BE, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &G1_INFINITY_BE),
        (&zero_g1, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &zero_g2, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &zero_g1),
    ] {
        assert_eq!(
            verify_kat(a, b, c, &KAT_PUBLIC_INPUTS),
            Err(Groth16Error::ProofVerificationFailed)
        );
    }
}

/// Pairs with a point at infinity are neutral (and do not zero the
/// whole product): with `ic[0] = ∞` and input 0, `L = ∞`, and
/// `(A, B, C) = (α, β, ∞)` satisfies the equation; a wrong A does not.
#[test]
fn infinity_pairs_are_neutral() {
    let ic = [G1_INFINITY_BE, KAT_VK_IC[1]];
    let vk = Groth16Verifyingkey {
        nr_pubinputs: 1,
        vk_ic: &ic,
        ..KAT_VK
    };
    let inputs = [[0u8; 32]];
    let a_neg = negate_g1_be(&KAT_VK_ALPHA_G1);
    let mut v =
        Groth16Verifier::new(&a_neg, &KAT_VK_BETA_G2, &G1_INFINITY_BE, &inputs, &vk).unwrap();
    v.verify().unwrap();
    assert_eq!(v.prepared_public_inputs, G1_INFINITY_BE);
    assert_eq!(
        Groth16Verifier::new(
            &KAT_VK_ALPHA_G1,
            &KAT_VK_BETA_G2,
            &G1_INFINITY_BE,
            &inputs,
            &vk
        )
        .unwrap()
        .verify(),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

// --- Each point has exactly one accepted encoding ---

/// `c + q` for a 48-byte big-endian coordinate (never overflows 384
/// bits: 2q < 2^382).
fn add_q(c: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut carry = 0u16;
    for i in (0..48).rev() {
        let sum = c[i] as u16 + FQ_MODULUS_BE[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

fn g1_ops_reject(p: &G1) {
    assert!(g1_addition_be(p, &KAT_VK_IC[0]).is_err());
    assert!(g1_addition_be(&KAT_VK_IC[0], p).is_err());
    assert!(g1_multiplication_be(&KAT_PUBLIC_INPUTS[0], p).is_err());
    assert!(pairing_be(&[*p], &[KAT_PROOF_B]).is_err());
}

/// Every G1/G2 point has one accepted encoding: a coordinate `c + q`
/// (same point mod q) is rejected by add, mul and pairing, with or
/// without the result spilling into the flag bits.
#[test]
fn rejects_non_canonical_uncompressed_coordinates() {
    let mut seen_below_flags = [false; 2];
    let g1_points = [
        KAT_PROOF_A_NEG,
        KAT_PROOF_C,
        KAT_VK_ALPHA_G1,
        KAT_VK_IC[0],
        KAT_VK_IC[1],
        KAT_VK_IC[2],
        KAT_VK_IC[3],
        SF_PROOF_A_NEG,
        SF_PROOF_C,
    ];
    for p in g1_points {
        for off in [0usize, 48] {
            let mut bad = p;
            bad[off..off + 48].copy_from_slice(&add_q(&p[off..off + 48]));
            if off == 0 && bad[0] & 0xe0 == 0 {
                seen_below_flags[0] = true;
            }
            g1_ops_reject(&bad);
        }
    }
    for q2 in [
        KAT_PROOF_B,
        KAT_VK_GAMMA_G2,
        KAT_VK_DELTA_G2,
        KAT_VK_BETA_G2,
        SF_PROOF_B,
        SF_VK_GAMMA_G2,
        SF_VK_DELTA_G2,
        SF_VK_BETA_G2,
    ] {
        for off in [0usize, 48, 96, 144] {
            let mut bad = q2;
            bad[off..off + 48].copy_from_slice(&add_q(&q2[off..off + 48]));
            if off == 0 && bad[0] & 0xe0 == 0 {
                seen_below_flags[1] = true;
            }
            assert!(pairing_be(&[KAT_PROOF_C], &[bad]).is_err());
        }
    }
    assert_eq!(seen_below_flags, [true, true], "no small x in the vectors");
}

/// Flag bits on uncompressed points: 0x80 / 0x20 / 0x40 on a finite
/// point, and every non-canonical spelling of infinity, are rejected.
#[test]
fn rejects_flag_bits_on_uncompressed_points() {
    for flag in [0x80u8, 0x40, 0x20, 0xc0, 0xa0, 0x60, 0xe0] {
        let mut p = KAT_PROOF_C;
        assert_eq!(p[0] & 0xe0, 0);
        p[0] |= flag;
        g1_ops_reject(&p);
        let mut b = KAT_PROOF_B;
        assert_eq!(b[0] & 0xe0, 0);
        b[0] |= flag;
        assert!(pairing_be(&[KAT_PROOF_C], &[b]).is_err());
    }
    // Infinity: any other byte set, or any other flag.
    for i in [0usize, 1, 47, 48, 95] {
        let mut inf = G1_INFINITY_BE;
        inf[i] |= 1;
        g1_ops_reject(&inf);
    }
    for flag in [0x80u8, 0x20] {
        let mut inf = G1_INFINITY_BE;
        inf[0] |= flag;
        g1_ops_reject(&inf);
    }
    for i in [0usize, 1, 95, 96, 191] {
        let mut inf = G2_INFINITY_BE;
        inf[i] |= 1;
        assert!(pairing_be(&[KAT_PROOF_C], &[inf]).is_err());
    }
    for flag in [0x80u8, 0x20] {
        let mut inf = G2_INFINITY_BE;
        inf[0] |= flag;
        assert!(pairing_be(&[KAT_PROOF_C], &[inf]).is_err());
    }
    // The canonical one is accepted, and inf + inf stays canonical.
    assert_eq!(
        g1_addition_be(&G1_INFINITY_BE, &G1_INFINITY_BE).unwrap(),
        G1_INFINITY_BE
    );
}

// --- Public inputs must be < r ---

#[test]
fn rejects_public_input_ge_field_modulus() {
    for bad in [FR_MODULUS_BE, [0xff; 32]] {
        let inputs = [KAT_PUBLIC_INPUTS[0], bad, KAT_PUBLIC_INPUTS[2]];
        let mut verifier = Groth16Verifier::new(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
            &KAT_VK,
        )
        .unwrap();
        assert_eq!(
            verifier.verify(),
            Err(Groth16Error::PublicInputGreaterThanFieldSize)
        );
        // Without the range check the mul syscall rejects the scalar.
        assert_eq!(
            verifier.verify_unchecked(),
            Err(Groth16Error::PreparingInputsG1MulFailed)
        );
    }
    // r - 1 is a valid input (the proof just doesn't match it).
    let mut r_minus_1 = FR_MODULUS_BE;
    r_minus_1[31] -= 1;
    let inputs = [KAT_PUBLIC_INPUTS[0], r_minus_1, KAT_PUBLIC_INPUTS[2]];
    assert_eq!(
        verify_kat(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &KAT_PROOF_C, &inputs),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

#[test]
fn is_less_than_bls12_381_field_size_be_bounds() {
    let mut r_minus_1 = FR_MODULUS_BE;
    r_minus_1[31] -= 1;
    let mut r_plus_1 = FR_MODULUS_BE;
    r_plus_1[31] += 1;
    assert!(is_less_than_bls12_381_field_size_be(&[0u8; 32]));
    assert!(is_less_than_bls12_381_field_size_be(&r_minus_1));
    assert!(!is_less_than_bls12_381_field_size_be(&FR_MODULUS_BE));
    assert!(!is_less_than_bls12_381_field_size_be(&r_plus_1));
    assert!(!is_less_than_bls12_381_field_size_be(&[0xff; 32]));
}

// --- Moduli pinned to arkworks ---

#[test]
fn fr_modulus_constant_matches_ark() {
    assert_eq!(Fr::MODULUS.to_bytes_be(), FR_MODULUS_BE);
}

#[test]
fn fq_modulus_constant_matches_ark() {
    assert_eq!(Fq::MODULUS.to_bytes_be(), FQ_MODULUS_BE);
}

// --- L = ic[0] + Σ input_i · ic[i + 1] ---

#[test]
fn prepare_inputs_matches_arkworks_msm() {
    let mut verifier = Groth16Verifier::new(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        &KAT_VK,
    )
    .unwrap();
    verifier.prepare_inputs::<true>().unwrap();

    let mut expected = G1Projective::from(to_ark_g1(&KAT_VK_IC[0]));
    for (input, ic) in KAT_PUBLIC_INPUTS.iter().zip(&KAT_VK_IC[1..]) {
        expected += to_ark_g1(ic) * Fr::from_be_bytes_mod_order(input);
    }
    assert_eq!(
        verifier.prepared_public_inputs,
        from_ark_g1(G1Affine::from(expected))
    );
}

// --- Subgroup membership is enforced by the pairing ---

#[test]
fn rejects_proof_points_outside_subgroup() {
    for (a, b, c) in [
        (&G1_NOT_IN_SUBGROUP, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &G2_NOT_IN_SUBGROUP, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &G1_NOT_IN_SUBGROUP),
    ] {
        assert_eq!(
            verify_kat(a, b, c, &KAT_PUBLIC_INPUTS),
            Err(Groth16Error::ProofVerificationFailed)
        );
    }
    assert!(pairing_be(&[G1_NOT_IN_SUBGROUP], &[KAT_PROOF_B]).is_err());
    assert!(pairing_be(&[KAT_PROOF_C], &[G2_NOT_IN_SUBGROUP]).is_err());
}

#[test]
fn add_accepts_point_outside_subgroup_mul_rejects() {
    // Why the pairing has to be the subgroup check for `L`.
    assert!(g1_addition_be(&G1_NOT_IN_SUBGROUP, &KAT_VK_IC[0]).is_ok());
    assert!(g1_multiplication_be(&KAT_PUBLIC_INPUTS[0], &G1_NOT_IN_SUBGROUP).is_err());
}

/// A vk whose `ic` holds a point outside the subgroup cannot make the
/// verifier accept: `ic[0]` only goes through `add` (no subgroup check),
/// so `L` leaves the subgroup and the pairing rejects it; `ic[i + 1]`
/// is rejected by `mul`.
#[test]
fn ic_outside_subgroup_fails_closed() {
    let mut ic = KAT_VK_IC;
    ic[0] = G1_NOT_IN_SUBGROUP;
    let vk = Groth16Verifyingkey {
        vk_ic: &ic,
        ..KAT_VK
    };
    let mut v = Groth16Verifier::new(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        &vk,
    )
    .unwrap();
    // prepare succeeds (add_unchecked), the pairing is the gate.
    v.prepare_inputs::<true>().unwrap();
    assert!(pairing_be(&[v.prepared_public_inputs], &[KAT_VK_GAMMA_G2]).is_err());
    assert_eq!(v.verify(), Err(Groth16Error::ProofVerificationFailed));

    let mut ic = KAT_VK_IC;
    ic[1] = G1_NOT_IN_SUBGROUP;
    let vk = Groth16Verifyingkey {
        vk_ic: &ic,
        ..KAT_VK
    };
    let mut v = Groth16Verifier::new(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        &vk,
    )
    .unwrap();
    assert_eq!(v.verify(), Err(Groth16Error::PreparingInputsG1MulFailed));
}

// --- Input count must match the vk ---

#[test]
fn rejects_wrong_vk_ic_length() {
    let short = [KAT_PUBLIC_INPUTS[0], KAT_PUBLIC_INPUTS[1]];
    assert_eq!(
        Groth16Verifier::new(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &short,
            &KAT_VK
        ),
        Err(Groth16Error::InvalidPublicInputsLength)
    );
    let long = [KAT_PUBLIC_INPUTS[0]; 4];
    assert_eq!(
        Groth16Verifier::new(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &KAT_PROOF_C, &long, &KAT_VK),
        Err(Groth16Error::InvalidPublicInputsLength)
    );
}

#[test]
fn new_rejects_commitment_vk() {
    let vk = Groth16Verifyingkey {
        vk_commitment: Some(CommitmentVerifyingKey {
            g2: KAT_VK_GAMMA_G2,
            g_sigma_neg_g2: KAT_VK_DELTA_G2,
        }),
        ..KAT_VK
    };
    assert_eq!(
        Groth16Verifier::new(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &KAT_PUBLIC_INPUTS,
            &vk
        ),
        Err(Groth16Error::UnexpectedCommitmentKey)
    );
}

// --- A vk with delta == ±gamma is forgeable ---

#[test]
fn delta_equal_gamma_vk_accepts_forged_proof() {
    // Documents why a vk must come from a real setup: with δ = γ,
    // (A, B, C) = (α, β, -L) satisfies the equation for any inputs.
    let vk = Groth16Verifyingkey {
        vk_delta_g2: KAT_VK_GAMMA_G2,
        ..KAT_VK
    };
    let inputs = [[7u8; 32], [0u8; 32], [1u8; 32]];
    let mut verifier =
        Groth16Verifier::new(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &KAT_PROOF_C, &inputs, &vk).unwrap();
    verifier.prepare_inputs::<true>().unwrap();
    let a_neg = negate_g1_be(&vk.vk_alpha_g1);
    let c = negate_g1_be(&verifier.prepared_public_inputs);
    Groth16Verifier::new(&a_neg, &vk.vk_beta_g2, &c, &inputs, &vk)
        .unwrap()
        .verify()
        .unwrap();
}

/// `delta == -gamma` is as forgeable as `delta == gamma`:
/// `(A, B, C) = (α, β, L)` satisfies the equation for any inputs. The
/// verifier does not inspect the vk; the gnark codegen rejects such a
/// vk for production.
#[test]
fn delta_equal_neg_gamma_vk_accepts_forged_proof() {
    // -gamma: negate both y coordinates (c1 at 96.., c0 at 144..).
    let mut neg_gamma = KAT_VK_GAMMA_G2;
    for off in [96usize, 144] {
        let mut y = [0u8; 96];
        y[48..].copy_from_slice(&KAT_VK_GAMMA_G2[off..off + 48]);
        let neg = negate_g1_be(&y);
        neg_gamma[off..off + 48].copy_from_slice(&neg[48..]);
    }
    assert_ne!(neg_gamma, KAT_VK_GAMMA_G2);
    let vk = Groth16Verifyingkey {
        vk_delta_g2: neg_gamma,
        ..KAT_VK
    };
    let inputs = [[7u8; 32], [0u8; 32], [1u8; 32]];
    let mut v =
        Groth16Verifier::new(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &KAT_PROOF_C, &inputs, &vk).unwrap();
    v.prepare_inputs::<true>().unwrap();
    let a_neg = negate_g1_be(&vk.vk_alpha_g1);
    let c = v.prepared_public_inputs;
    Groth16Verifier::new(&a_neg, &vk.vk_beta_g2, &c, &inputs, &vk)
        .unwrap()
        .verify()
        .unwrap();
}

// --- Tampered proofs ---

#[test]
fn rejects_mutated_public_input() {
    let mut inputs = KAT_PUBLIC_INPUTS;
    inputs[0][31] ^= 1;
    assert_eq!(
        verify_kat(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &KAT_PROOF_C, &inputs),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

#[test]
fn rejects_non_negated_proof_a() {
    let a = negate_g1_be(&KAT_PROOF_A_NEG);
    assert_eq!(
        verify_kat(&a, &KAT_PROOF_B, &KAT_PROOF_C, &KAT_PUBLIC_INPUTS),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

#[test]
fn rejects_off_curve_proof_point() {
    let mut c = KAT_PROOF_C;
    c[95] ^= 1;
    assert_eq!(
        verify_kat(&KAT_PROOF_A_NEG, &KAT_PROOF_B, &c, &KAT_PUBLIC_INPUTS),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

#[test]
fn negate_g1_be_matches_arkworks() {
    let a = to_ark_g1(&KAT_PROOF_A_NEG);
    assert_eq!(negate_g1_be(&KAT_PROOF_A_NEG), from_ark_g1(-a));
    assert_eq!(negate_g1_be(&negate_g1_be(&KAT_PROOF_C)), KAT_PROOF_C);
    assert_eq!(negate_g1_be(&G1_INFINITY_BE), G1_INFINITY_BE);
}

/// The pair order is load-bearing: swapping A with C, or gamma with
/// delta in the vk, fails.
#[test]
fn rejects_swapped_proof_points() {
    // A and C swapped (both G1).
    assert_eq!(
        verify_kat(
            &KAT_PROOF_C,
            &KAT_PROOF_B,
            &KAT_PROOF_A_NEG,
            &KAT_PUBLIC_INPUTS
        ),
        Err(Groth16Error::ProofVerificationFailed)
    );
    // gamma and delta swapped in the vk.
    let vk = Groth16Verifyingkey {
        vk_gamma_g2: KAT_VK_DELTA_G2,
        vk_delta_g2: KAT_VK_GAMMA_G2,
        ..KAT_VK
    };
    assert_eq!(
        Groth16Verifier::new(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &KAT_PUBLIC_INPUTS,
            &vk
        )
        .unwrap()
        .verify(),
        Err(Groth16Error::ProofVerificationFailed)
    );
}

/// `negate_g1_be` on inputs it does not validate: the result is never
/// a valid point the pairing accepts.
#[test]
fn negate_g1_be_invalid_inputs_stay_invalid() {
    // y = 0 -> y' = q; y = q -> y' = 0; y > q wraps.
    let mut p = KAT_PROOF_C;
    p[48..].fill(0);
    let n = negate_g1_be(&p);
    assert_eq!(n[48..], FQ_MODULUS_BE);
    g1_ops_reject(&n);
    let mut p = KAT_PROOF_C;
    p[48..].copy_from_slice(&FQ_MODULUS_BE);
    let n = negate_g1_be(&p);
    assert_eq!(n[48..], [0u8; 48]);
    g1_ops_reject(&n);
    let mut p = KAT_PROOF_C;
    p[48..].fill(0xff);
    g1_ops_reject(&negate_g1_be(&p));
    // Non-canonical infinity is returned unchanged and stays rejected.
    let mut inf = G1_INFINITY_BE;
    inf[95] = 1;
    assert_eq!(negate_g1_be(&inf), inf);
    g1_ops_reject(&inf);
    // All-zero bytes (not a point) negate to (0, q), still rejected.
    g1_ops_reject(&negate_g1_be(&[0u8; 96]));
}

// --- Decompression rejects every non-canonical or invalid input ---

#[test]
fn decompress_g1_rejects_invalid_encodings() {
    let mut inf = [0u8; 48];
    inf[0] = 0xc0;
    assert_eq!(decompress_g1(&inf).unwrap(), G1_INFINITY_BE);

    let mut bad: Vec<[u8; 48]> = Vec::new();
    // Compression flag missing.
    let mut p = KAT_PROOF_C_COMPRESSED;
    p[0] &= 0x7f;
    bad.push(p);
    // Infinity with the sort flag, or with a nonzero tail.
    let mut p = inf;
    p[0] = 0xe0;
    bad.push(p);
    let mut p = inf;
    p[47] = 1;
    bad.push(p);
    // Infinity flag without compression flag.
    let mut p = [0u8; 48];
    p[0] = 0x40;
    bad.push(p);
    // All zeros.
    bad.push([0u8; 48]);
    // x = q, x > q.
    let mut p = [0u8; 48];
    p.copy_from_slice(&FQ_MODULUS_BE);
    p[0] |= 0x80;
    bad.push(p);
    let mut p = [0xff; 48];
    p[0] = 0x9f;
    bad.push(p);
    // x with no point on the curve; point outside the subgroup.
    bad.push(G1_X_NOT_ON_CURVE_COMPRESSED);
    bad.push(G1_NOT_IN_SUBGROUP_COMPRESSED);

    for p in bad {
        assert_eq!(decompress_g1(&p), Err(Groth16Error::DecompressingG1Failed));
    }
}

#[test]
fn decompress_g2_rejects_invalid_encodings() {
    let mut inf = [0u8; 96];
    inf[0] = 0xc0;
    assert_eq!(decompress_g2(&inf).unwrap(), G2_INFINITY_BE);

    let mut bad: Vec<[u8; 96]> = Vec::new();
    let mut p = KAT_PROOF_B_COMPRESSED;
    p[0] &= 0x7f;
    bad.push(p);
    let mut p = inf;
    p[0] = 0xe0;
    bad.push(p);
    let mut p = inf;
    p[95] = 1;
    bad.push(p);
    let mut p = [0u8; 96];
    p[0] = 0x40;
    bad.push(p);
    bad.push([0u8; 96]);
    // x.c1 = q, x.c0 = q (each coordinate must be < q).
    let mut p = KAT_PROOF_B_COMPRESSED;
    p[..48].copy_from_slice(&FQ_MODULUS_BE);
    p[0] |= 0x80 | (KAT_PROOF_B_COMPRESSED[0] & 0x20);
    bad.push(p);
    let mut p = KAT_PROOF_B_COMPRESSED;
    p[48..].copy_from_slice(&FQ_MODULUS_BE);
    bad.push(p);
    bad.push(G2_X_NOT_ON_CURVE_COMPRESSED);
    bad.push(G2_NOT_IN_SUBGROUP_COMPRESSED);

    for p in bad {
        assert_eq!(decompress_g2(&p), Err(Groth16Error::DecompressingG2Failed));
    }
}

#[test]
fn decompress_matches_arkworks() {
    let a = G1Affine::deserialize_compressed(&KAT_PROOF_A_COMPRESSED[..]).unwrap();
    assert_eq!(
        decompress_g1(&KAT_PROOF_A_COMPRESSED).unwrap(),
        from_ark_g1(a)
    );
}

/// Compressed `x + q` (same x mod q, flags intact) is rejected.
#[test]
fn decompress_g1_rejects_non_canonical_x() {
    let mut tested = 0;
    for p in [
        KAT_PROOF_A_NEG,
        KAT_PROOF_C,
        KAT_VK_ALPHA_G1,
        KAT_VK_IC[0],
        KAT_VK_IC[1],
        KAT_VK_IC[2],
        KAT_VK_IC[3],
        SF_PROOF_A_NEG,
        SF_PROOF_C,
    ] {
        let x: [u8; 48] = p[..48].try_into().unwrap();
        let xq = add_q(&x);
        if xq[0] & 0xe0 != 0 {
            continue;
        }
        for sort in [0u8, 0x20] {
            let mut ok = x;
            ok[0] |= 0x80 | sort;
            let d = decompress_g1(&ok).unwrap();
            assert_eq!(d[..48], x);
            let mut bad = xq;
            bad[0] |= 0x80 | sort;
            assert_eq!(
                decompress_g1(&bad),
                Err(Groth16Error::DecompressingG1Failed)
            );
        }
        tested += 1;
    }
    assert!(tested > 0);
}
