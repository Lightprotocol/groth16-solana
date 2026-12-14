//! Positive path under mollusk: every variant verifies on the SBF
//! target, so the syscalls run for real (argument order, encodings and
//! the Gt comparison), and the CU is within the instruction budget.
//!
//!     cargo build-sbf --manifest-path tests/program-bls12-381/Cargo.toml
//!     cargo test --manifest-path tests/program-bls12-381/Cargo.toml

mod common;

use bls12_381_integration_program::{
    bench_fixtures::{
        build_ix_data, fixtures, verify_ix_data, DECOMPRESS_G1_SELECTOR, DECOMPRESS_G2_SELECTOR,
        KAT_SELECTOR, KAT_UNCHECKED_SELECTOR,
    },
    kat::*,
};
use common::{expect_ok, setup};

fn kat_data(selector: u8) -> Vec<u8> {
    let inputs: Vec<u8> = KAT_PUBLIC_INPUTS.iter().flatten().copied().collect();
    verify_ix_data(
        selector,
        &KAT_PROOF_A_NEG,
        &KAT_PROOF_B,
        &KAT_PROOF_C,
        &inputs,
    )
}

#[test]
fn gnark_fixtures_verify() {
    let (mollusk, program_id) = setup();
    for f in fixtures() {
        let res = expect_ok(&mollusk, program_id, build_ix_data(&f));
        eprintln!("{}: {} CU", f.label, res.compute_units_consumed);
    }
}

/// The arkworks vector has public inputs `[15, r - 2, 0]`: a large
/// scalar, and a zero scalar whose `mul` yields the point at infinity.
/// Passing needs the syscall's scalar-first argument order.
#[test]
fn kat_verifies() {
    let (mollusk, program_id) = setup();
    expect_ok(&mollusk, program_id, kat_data(KAT_SELECTOR));
    expect_ok(&mollusk, program_id, kat_data(KAT_UNCHECKED_SELECTOR));
}

#[test]
fn decompression_matches_arkworks_vectors() {
    let (mollusk, program_id) = setup();
    for (compressed, uncompressed) in [
        (&KAT_PROOF_A_COMPRESSED[..], negate_a_back(&KAT_PROOF_A_NEG)),
        (&KAT_PROOF_C_COMPRESSED[..], KAT_PROOF_C.to_vec()),
    ] {
        let mut data = vec![DECOMPRESS_G1_SELECTOR];
        data.extend_from_slice(compressed);
        let res = expect_ok(&mollusk, program_id, data);
        assert_eq!(res.return_data, uncompressed);
    }
    let mut data = vec![DECOMPRESS_G2_SELECTOR];
    data.extend_from_slice(&KAT_PROOF_B_COMPRESSED);
    let res = expect_ok(&mollusk, program_id, data);
    assert_eq!(res.return_data, KAT_PROOF_B);
}

/// `-A` back to `A`: `(x, y) -> (x, q - y)`.
fn negate_a_back(a_neg: &[u8; 96]) -> Vec<u8> {
    groth16_solana::bls12_381::negate_g1_be(a_neg).to_vec()
}
