//! Negative tests for the BLS12-381 verifier, executed under mollusk.
//! The unit tests in `src/bls12_381/tests.rs` run on the host, where
//! `solana-bls12-381-syscall` (blst) implements the syscalls; mollusk
//! runs `agave-bls12-381` through the real SBF syscall ABI. The key
//! negatives are repeated here, and every one is also run through the
//! host verifier and must give the same error code there.
//!
//!     cargo build-sbf --manifest-path tests/program-bls12-381/Cargo.toml
//!     cargo test --manifest-path tests/program-bls12-381/Cargo.toml --test failing

mod common;

use bls12_381_integration_program::{
    bench_fixtures::{
        build_ix_data, fixtures, verify_ix_data, DECOMPRESS_G1_SELECTOR, DECOMPRESS_G2_SELECTOR,
        KAT_SELECTOR, KAT_UNCHECKED_SELECTOR,
    },
    kat::*,
    KAT_VK,
};
use common::{custom, expect_err, run, setup, FQ_MODULUS_BE, FR_MODULUS_BE};
use groth16_solana::{
    bls12_381::{
        decompression::{decompress_g1, decompress_g2},
        negate_g1_be, Groth16Verifier, G1, G1_INFINITY_BE, G2, G2_INFINITY_BE,
    },
    errors::Groth16Error,
};
use mollusk_svm::result::ProgramResult;
use solana_program_error::ProgramError;

type Inputs = [[u8; 32]; 3];

/// Runs the arkworks vector on the host verifier.
fn host_kat(a_neg: &G1, b: &G2, c: &G1, inputs: &Inputs, selector: u8) -> Result<(), Groth16Error> {
    let mut verifier = Groth16Verifier::new(a_neg, b, c, inputs, &KAT_VK)?;
    if selector == KAT_UNCHECKED_SELECTOR {
        verifier.verify_unchecked()
    } else {
        verifier.verify()
    }
}

/// Runs the vector on SBF and on the host and pins the same error.
fn expect_kat_err(
    selector: u8,
    a_neg: &G1,
    b: &G2,
    c: &G1,
    inputs: &Inputs,
    expected: Groth16Error,
) {
    let (mollusk, program_id) = setup();
    let flat: Vec<u8> = inputs.iter().flatten().copied().collect();
    let data = verify_ix_data(selector, a_neg, b, c, &flat);
    assert_eq!(
        host_kat(a_neg, b, c, inputs, selector).as_ref(),
        Err(&expected),
        "host verifier disagrees with the pinned error"
    );
    expect_err(&mollusk, program_id, data, custom(expected));
}

fn kat_err(a_neg: &G1, b: &G2, c: &G1, inputs: &Inputs, expected: Groth16Error) {
    expect_kat_err(KAT_SELECTOR, a_neg, b, c, inputs, expected);
}

// =========================================================================
// Dispatch / parsing
// =========================================================================

#[test]
fn rejects_unknown_selector() {
    let (mollusk, program_id) = setup();
    let mut data = build_ix_data(&fixtures()[0]);
    data[0] = 8; // first selector past the valid 0..=7 range
    expect_err(
        &mollusk,
        program_id,
        data,
        ProgramError::InvalidInstructionData,
    );
}

#[test]
fn rejects_empty_instruction_data() {
    let (mollusk, program_id) = setup();
    expect_err(
        &mollusk,
        program_id,
        Vec::new(),
        ProgramError::InvalidInstructionData,
    );
}

#[test]
fn rejects_wrong_payload_length() {
    let (mollusk, program_id) = setup();
    let mut datas: Vec<Vec<u8>> = fixtures().iter().map(build_ix_data).collect();
    let inputs: Vec<u8> = KAT_PUBLIC_INPUTS.iter().flatten().copied().collect();
    for selector in [KAT_SELECTOR, KAT_UNCHECKED_SELECTOR] {
        datas.push(verify_ix_data(
            selector,
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
        ));
    }
    for data in datas {
        let mut short = data.clone();
        short.pop();
        expect_err(
            &mollusk,
            program_id,
            short,
            ProgramError::InvalidInstructionData,
        );
        let mut long = data;
        long.push(0);
        expect_err(
            &mollusk,
            program_id,
            long,
            ProgramError::InvalidInstructionData,
        );
    }
    // Decompression takes exactly 48 / 96 bytes.
    for (selector, len) in [(DECOMPRESS_G1_SELECTOR, 48), (DECOMPRESS_G2_SELECTOR, 96)] {
        for len in [len - 1, len + 1] {
            let mut data = vec![selector];
            data.resize(1 + len, 0);
            expect_err(
                &mollusk,
                program_id,
                data,
                ProgramError::InvalidInstructionData,
            );
        }
    }
}

// =========================================================================
// Tampered proofs
// =========================================================================

#[test]
fn rejects_mutated_public_input() {
    let (mollusk, program_id) = setup();
    for f in fixtures() {
        let mut data = build_ix_data(&f);
        *data.last_mut().unwrap() ^= 1;
        expect_err(
            &mollusk,
            program_id,
            data,
            custom(Groth16Error::ProofVerificationFailed),
        );
    }
    let mut inputs = KAT_PUBLIC_INPUTS;
    inputs[0][31] ^= 1;
    kat_err(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &inputs,
        Groth16Error::ProofVerificationFailed,
    );
}

#[test]
fn rejects_swapped_public_inputs() {
    let mut inputs = KAT_PUBLIC_INPUTS;
    inputs.swap(0, 1);
    kat_err(
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &inputs,
        Groth16Error::ProofVerificationFailed,
    );
}

#[test]
fn rejects_non_negated_proof_a() {
    let (mollusk, program_id) = setup();
    for f in fixtures() {
        // `A` as gnark emits it, without the negation `build_ix_data` applies.
        let mut data = build_ix_data(&f);
        data[1..97].copy_from_slice(f.proof_a);
        expect_err(
            &mollusk,
            program_id,
            data,
            custom(Groth16Error::ProofVerificationFailed),
        );
    }
    kat_err(
        &negate_g1_be(&KAT_PROOF_A_NEG),
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        Groth16Error::ProofVerificationFailed,
    );
}

#[test]
fn rejects_off_curve_proof_point() {
    let mut a = KAT_PROOF_A_NEG;
    a[95] ^= 1;
    let mut b = KAT_PROOF_B;
    b[191] ^= 1;
    let mut c = KAT_PROOF_C;
    c[95] ^= 1;
    for (a, b, c) in [
        (&a, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &b, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &c),
    ] {
        kat_err(
            a,
            b,
            c,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

/// Valid subgroup points in the wrong proof positions (`C` as `A`,
/// `A` as `C`).
#[test]
fn rejects_swapped_proof_points() {
    let a = negate_g1_be(&KAT_PROOF_C);
    kat_err(
        &a,
        &KAT_PROOF_B,
        &negate_g1_be(&KAT_PROOF_A_NEG),
        &KAT_PUBLIC_INPUTS,
        Groth16Error::ProofVerificationFailed,
    );
}

// =========================================================================
// Gt result compared in full
// =========================================================================

/// `A' = -A + k·G1` is chosen so the raw pairing result is not the
/// identity but still ends in `0x01` (see `G1_GT_LAST_BYTE_ONE`). A
/// verifier that only looks at the last byte accepts it.
#[test]
fn rejects_pairing_result_with_only_last_byte_one() {
    use solana_bls12_381_syscall::{
        bls12_381_g1_addition_unchecked, Endianness::BE, PodG1Point, Version,
    };
    let a = bls12_381_g1_addition_unchecked(
        Version::V0,
        &PodG1Point(KAT_PROOF_A_NEG),
        &PodG1Point(G1_GT_LAST_BYTE_ONE),
        BE,
    )
    .unwrap()
    .0;
    kat_err(
        &a,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &KAT_PUBLIC_INPUTS,
        Groth16Error::ProofVerificationFailed,
    );
}

// =========================================================================
// Infinity is the flagged encoding, zeros are not a point
// =========================================================================

#[test]
fn rejects_zero_bytes_instead_of_infinity() {
    let (zero_g1, zero_g2) = ([0u8; 96], [0u8; 192]);
    for (a, b, c) in [
        (&zero_g1, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &zero_g2, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &zero_g1),
    ] {
        kat_err(
            a,
            b,
            c,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

#[test]
fn rejects_infinity_proof_points() {
    for (a, b, c) in [
        (&G1_INFINITY_BE, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &G2_INFINITY_BE, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &G1_INFINITY_BE),
        (&G1_INFINITY_BE, &G2_INFINITY_BE, &G1_INFINITY_BE),
    ] {
        kat_err(
            a,
            b,
            c,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

// =========================================================================
// Each point has exactly one accepted encoding
// =========================================================================

/// `c + q` for a 48-byte big-endian coordinate.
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

/// Non-canonical coordinates (`c + q`), stray flag bits and
/// non-canonical infinity in A, B and C: same rejection on SBF
/// (agave-bls12-381) and on the host (solana-bls12-381-syscall).
#[test]
fn rejects_non_canonical_proof_encodings() {
    let mut g1_bad: Vec<G1> = Vec::new();
    for off in [0usize, 48] {
        let mut p = KAT_PROOF_C;
        p[off..off + 48].copy_from_slice(&add_q(&KAT_PROOF_C[off..off + 48]));
        g1_bad.push(p);
    }
    for flag in [0x80u8, 0x40, 0x20] {
        let mut p = KAT_PROOF_C;
        p[0] |= flag;
        g1_bad.push(p);
    }
    for (i, v) in [(95usize, 1u8), (0, 0x20), (0, 0x80), (1, 1)] {
        let mut p = G1_INFINITY_BE;
        p[i] |= v;
        g1_bad.push(p);
    }
    for p in &g1_bad {
        kat_err(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            p,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
    // The same for A, with A's own bytes.
    for off in [0usize, 48] {
        let mut p = KAT_PROOF_A_NEG;
        p[off..off + 48].copy_from_slice(&add_q(&KAT_PROOF_A_NEG[off..off + 48]));
        kat_err(
            &p,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
    let mut g2_bad: Vec<G2> = Vec::new();
    for off in [0usize, 48, 96, 144] {
        let mut p = KAT_PROOF_B;
        p[off..off + 48].copy_from_slice(&add_q(&KAT_PROOF_B[off..off + 48]));
        g2_bad.push(p);
    }
    for flag in [0x80u8, 0x40, 0x20] {
        let mut p = KAT_PROOF_B;
        p[0] |= flag;
        g2_bad.push(p);
    }
    for (i, v) in [(191usize, 1u8), (0, 0x20), (0, 0x80)] {
        let mut p = G2_INFINITY_BE;
        p[i] |= v;
        g2_bad.push(p);
    }
    for p in &g2_bad {
        kat_err(
            &KAT_PROOF_A_NEG,
            p,
            &KAT_PROOF_C,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

// =========================================================================
// Public inputs must be < r
// =========================================================================

#[test]
fn rejects_public_input_ge_field_modulus() {
    let mut r_plus_1 = FR_MODULUS_BE;
    r_plus_1[31] += 1;
    for bad in [FR_MODULUS_BE, r_plus_1, [0xff; 32]] {
        let inputs = [KAT_PUBLIC_INPUTS[0], bad, KAT_PUBLIC_INPUTS[2]];
        // verify(): the explicit range check fires before any syscall.
        kat_err(
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
            Groth16Error::PublicInputGreaterThanFieldSize,
        );
        // verify_unchecked(): the mul syscall rejects the scalar.
        expect_kat_err(
            KAT_UNCHECKED_SELECTOR,
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
            Groth16Error::PreparingInputsG1MulFailed,
        );
    }
}

/// `r - 1` is a valid scalar: it passes `prepare_inputs` and fails
/// only the pairing.
#[test]
fn accepts_largest_scalar_up_to_pairing() {
    let mut r_minus_1 = FR_MODULUS_BE;
    r_minus_1[31] -= 1;
    let inputs = [KAT_PUBLIC_INPUTS[0], r_minus_1, KAT_PUBLIC_INPUTS[2]];
    for selector in [KAT_SELECTOR, KAT_UNCHECKED_SELECTOR] {
        expect_kat_err(
            selector,
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

// =========================================================================
// Subgroup membership is enforced by the pairing syscall
// =========================================================================

#[test]
fn rejects_proof_points_outside_subgroup() {
    for (a, b, c) in [
        (&G1_NOT_IN_SUBGROUP, &KAT_PROOF_B, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &G2_NOT_IN_SUBGROUP, &KAT_PROOF_C),
        (&KAT_PROOF_A_NEG, &KAT_PROOF_B, &G1_NOT_IN_SUBGROUP),
    ] {
        kat_err(
            a,
            b,
            c,
            &KAT_PUBLIC_INPUTS,
            Groth16Error::ProofVerificationFailed,
        );
    }
}

// =========================================================================
// Decompression of bad points
// =========================================================================

fn g1_decompress_sbf(p: &[u8; 48]) -> mollusk_svm::result::InstructionResult {
    let (mollusk, program_id) = setup();
    let mut data = vec![DECOMPRESS_G1_SELECTOR];
    data.extend_from_slice(p);
    run(&mollusk, program_id, data)
}

fn g2_decompress_sbf(p: &[u8; 96]) -> mollusk_svm::result::InstructionResult {
    let (mollusk, program_id) = setup();
    let mut data = vec![DECOMPRESS_G2_SELECTOR];
    data.extend_from_slice(p);
    run(&mollusk, program_id, data)
}

#[test]
fn decompress_g1_rejects_invalid_encodings() {
    let mut inf = [0u8; 48];
    inf[0] = 0xc0;
    let res = g1_decompress_sbf(&inf);
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data, G1_INFINITY_BE);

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
    let mut p = FQ_MODULUS_BE;
    p[0] |= 0x80;
    bad.push(p);
    let mut p = [0xff; 48];
    p[0] = 0x9f;
    bad.push(p);
    // x with no point on the curve; point outside the subgroup.
    bad.push(G1_X_NOT_ON_CURVE_COMPRESSED);
    bad.push(G1_NOT_IN_SUBGROUP_COMPRESSED);

    for p in bad {
        assert_eq!(
            g1_decompress_sbf(&p).program_result,
            ProgramResult::Failure(custom(Groth16Error::DecompressingG1Failed)),
            "{p:02x?}"
        );
        assert_eq!(decompress_g1(&p), Err(Groth16Error::DecompressingG1Failed));
    }
}

#[test]
fn decompress_g2_rejects_invalid_encodings() {
    let mut inf = [0u8; 96];
    inf[0] = 0xc0;
    let res = g2_decompress_sbf(&inf);
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data, G2_INFINITY_BE);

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
        assert_eq!(
            g2_decompress_sbf(&p).program_result,
            ProgramResult::Failure(custom(Groth16Error::DecompressingG2Failed)),
            "{p:02x?}"
        );
        assert_eq!(decompress_g2(&p), Err(Groth16Error::DecompressingG2Failed));
    }
}
