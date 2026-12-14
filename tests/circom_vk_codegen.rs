//! Integration tests for the circom/snarkjs vk codegen
//! (`groth16_solana::vk::circom`): the generated const must include the
//! un-gated `vk_commitment` field and the setup metadata consts,
//! malformed JSON must produce meaningful `VkParseError`s instead of
//! integer-underflow panics, a forgeable vk must not be labelled
//! production, and coordinates, z components and the curve name must be
//! checked instead of silently truncated or dropped.
#![cfg(feature = "circom-vk")]

use groth16_solana::vk::circom::{parse_vk_json_to_rust_string, VkParseError};
use groth16_solana::vk::setup::SetupKind;

/// Minimal well-formed snarkjs-shaped JSON: projective points with a
/// trailing z component, one IC entry (constant K[0] only, so zero
/// public inputs). The coordinate values are dummies — the generator
/// range-checks coordinates and z but does no curve validation. Delta equals gamma,
/// like a zkey exported before any phase-2 contribution.
const MINIMAL_VK_JSON: &str = r#"{
    "vk_alpha_1": ["1", "2", "1"],
    "vk_beta_2": [["1", "2"], ["3", "4"], ["1", "0"]],
    "vk_gamma_2": [["1", "2"], ["3", "4"], ["1", "0"]],
    "vk_delta_2": [["1", "2"], ["3", "4"], ["1", "0"]],
    "IC": [["1", "2", "1"]]
}"#;

/// [`MINIMAL_VK_JSON`] with delta moved off gamma, as after a
/// phase-2 contribution.
fn contributed_vk_json() -> String {
    MINIMAL_VK_JSON.replace(
        r#""vk_delta_2": [["1", "2"], ["3", "4"], ["1", "0"]]"#,
        r#""vk_delta_2": [["5", "6"], ["7", "8"], ["1", "0"]]"#,
    )
}

#[test]
fn generates_const_with_vk_commitment_none() {
    let src =
        parse_vk_json_to_rust_string(MINIMAL_VK_JSON, SetupKind::InsecureTest, &[0u8; 32]).unwrap();
    assert!(src.contains("pub const VERIFYINGKEY: Groth16Verifyingkey"));
    assert!(src.contains("nr_pubinputs: 0,"));
    assert!(src.contains("vk_commitment: None,"));
}

#[test]
fn insecure_test_setup_emits_flag_header_and_compile_guard() {
    let src =
        parse_vk_json_to_rust_string(MINIMAL_VK_JSON, SetupKind::InsecureTest, &[3u8; 32]).unwrap();
    assert!(src.contains("// INSECURE TEST SETUP:"));
    assert!(src.contains("pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [3u8, 3u8,"));
    assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = true;"));
    assert!(src.contains("#[cfg(not(feature = \"insecure-test-setup\"))]\ncompile_error!("));
}

#[test]
fn production_setup_emits_flag_without_compile_guard() {
    let src =
        parse_vk_json_to_rust_string(&contributed_vk_json(), SetupKind::Production, &[3u8; 32])
            .unwrap();
    assert!(src.contains("pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [3u8, 3u8,"));
    assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = false;"));
    assert!(!src.contains("INSECURE TEST SETUP:"));
    assert!(!src.contains("compile_error!"));
}

#[test]
fn rejects_production_vk_with_delta_equal_gamma() {
    let err = parse_vk_json_to_rust_string(MINIMAL_VK_JSON, SetupKind::Production, &[0u8; 32])
        .unwrap_err();
    assert!(
        matches!(err, VkParseError::ForgeableProductionVk),
        "unexpected error: {}",
        err
    );
}

#[test]
fn rejects_empty_ic() {
    let json = MINIMAL_VK_JSON.replace(r#"[["1", "2", "1"]]"#, "[]");
    let err = parse_vk_json_to_rust_string(&json, SetupKind::InsecureTest, &[0u8; 32]).unwrap_err();
    let msg = format!("{}", err);
    assert!(msg.contains("IC is empty"), "unexpected error: {}", msg);
}

#[test]
fn rejects_empty_point_coordinates() {
    let json = MINIMAL_VK_JSON.replace(r#""vk_alpha_1": ["1", "2", "1"]"#, r#""vk_alpha_1": []"#);
    let err = parse_vk_json_to_rust_string(&json, SetupKind::InsecureTest, &[0u8; 32]).unwrap_err();
    let msg = format!("{}", err);
    assert!(
        msg.contains("vk_alpha_1 is empty"),
        "unexpected error: {}",
        msg
    );
}

/// BN254 base field modulus p, decimal.
const FQ_MODULUS: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";

fn assert_invalid_data(json: &str, expected: &str) {
    let err = parse_vk_json_to_rust_string(json, SetupKind::InsecureTest, &[0u8; 32]).unwrap_err();
    let msg = format!("{}", err);
    assert!(
        matches!(err, VkParseError::InvalidData(_)) && msg.contains(expected),
        "unexpected error: {}",
        msg
    );
}

#[test]
fn rejects_coordinate_wider_than_32_bytes() {
    // 2^256: the old LE resize to 32 bytes dropped the top byte and
    // emitted x = 0 instead of failing.
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_alpha_1": ["1", "2", "1"]"#,
        r#""vk_alpha_1": ["115792089237316195423570985008687907853269984665640564039457584007913129639936", "2", "1"]"#,
    );
    assert_invalid_data(&json, "not below the BN254 base field modulus");
}

#[test]
fn rejects_g1_coordinate_equal_to_base_field_modulus() {
    let json = MINIMAL_VK_JSON.replace(
        r#""IC": [["1", "2", "1"]]"#,
        &format!(r#""IC": [["1", "{}", "1"]]"#, FQ_MODULUS),
    );
    assert_invalid_data(&json, "not below the BN254 base field modulus");
}

#[test]
fn rejects_g2_coordinate_equal_to_base_field_modulus() {
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_beta_2": [["1", "2"], ["3", "4"], ["1", "0"]]"#,
        &format!(
            r#""vk_beta_2": [["1", "{}"], ["3", "4"], ["1", "0"]]"#,
            FQ_MODULUS
        ),
    );
    assert_invalid_data(&json, "not below the BN254 base field modulus");
}

#[test]
fn accepts_largest_canonical_coordinate() {
    // p - 1 = 0x30644e...cfd46, big-endian in the generated const.
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_alpha_1": ["1", "2", "1"]"#,
        r#""vk_alpha_1": ["21888242871839275222246405745257275088696311157297823662689037894645226208582", "2", "1"]"#,
    );
    let src = parse_vk_json_to_rust_string(&json, SetupKind::InsecureTest, &[0u8; 32]).unwrap();
    assert!(src.contains("vk_alpha_g1: [48u8, 100u8, 78u8, 114u8,"));
    assert!(src.contains("216u8, 124u8, 253u8, 70u8, 0u8,"));
}

#[test]
fn rejects_g1_point_at_infinity() {
    // snarkjs writes the G1 identity as ["0", "1", "0"]; dropping z
    // would emit the off-curve affine point (0, 1).
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_alpha_1": ["1", "2", "1"]"#,
        r#""vk_alpha_1": ["0", "1", "0"]"#,
    );
    assert_invalid_data(&json, "vk_alpha_1 has z = \"0\", expected \"1\"");
}

#[test]
fn rejects_ic_point_at_infinity() {
    let json = MINIMAL_VK_JSON.replace(
        r#""IC": [["1", "2", "1"]]"#,
        r#""IC": [["1", "2", "1"], ["0", "1", "0"]]"#,
    );
    assert_invalid_data(&json, "IC[1] has z = \"0\"");
}

#[test]
fn rejects_g1_point_with_non_unit_z() {
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_alpha_1": ["1", "2", "1"]"#,
        r#""vk_alpha_1": ["1", "2", "2"]"#,
    );
    assert_invalid_data(&json, "vk_alpha_1 has z = \"2\"");
}

#[test]
fn rejects_g2_point_at_infinity() {
    // snarkjs writes the G2 identity with z = ["0", "0"].
    let json = MINIMAL_VK_JSON.replace(
        r#""vk_gamma_2": [["1", "2"], ["3", "4"], ["1", "0"]]"#,
        r#""vk_gamma_2": [["0", "0"], ["1", "0"], ["0", "0"]]"#,
    );
    assert_invalid_data(&json, "vk_gamma_2 has z = [\"0\", \"0\"]");
}

#[test]
fn rejects_g2_point_with_non_unit_z() {
    let json = contributed_vk_json().replace(
        r#""vk_delta_2": [["5", "6"], ["7", "8"], ["1", "0"]]"#,
        r#""vk_delta_2": [["5", "6"], ["7", "8"], ["1", "1"]]"#,
    );
    assert_invalid_data(&json, "vk_delta_2 has z = [\"1\", \"1\"]");
}

#[test]
fn rejects_non_bn254_curve() {
    // A snarkjs `--prime bls12381` key; its 381-bit coordinates must not
    // be reduced into BN254 bytes.
    let json = MINIMAL_VK_JSON.replacen('{', r#"{ "curve": "bls12381","#, 1);
    assert_invalid_data(&json, "curve is \"bls12381\"");
}

#[test]
fn accepts_bn254_curve_names() {
    for curve in ["bn128", "BN254"] {
        let json = MINIMAL_VK_JSON.replacen('{', &format!(r#"{{ "curve": "{}","#, curve), 1);
        parse_vk_json_to_rust_string(&json, SetupKind::InsecureTest, &[0u8; 32]).unwrap();
    }
}
