//! Parser for gnark v0.14's `VerifyingKey.WriteRawTo` binary layout.
//!
//! This is the on-disk format produced by `vk.WriteRawTo(w)` in
//! gnark; it differs from the snarkjs JSON format that
//! [`crate::vk::circom`] handles. The light-protocol/xtask
//! `create_vkeyrs_from_gnark_key.rs` parses the same head-of-file
//! layout but stops at the K array — it does NOT read the trailing
//! BSB22 sections (`PublicAndCommitmentCommitted` and `CommitmentKeys`)
//! that gnark always emits, even for circuits without commitments. This module
//! reads everything and rejects multi-commitment vks
//! ([`Groth16Error::Bsb22UnsupportedMultiCommitment`]).
//!
//! Layout — `gnark/backend/groth16/bn254/marshal.go::writeTo`:
//!
//! ```text
//! [α]1                              G1 64 BE
//! [β]1                              G1 64 BE   (unused by verifier)
//! [β]2                              G2 128 BE
//! [γ]2                              G2 128 BE
//! [δ]1                              G1 64 BE   (unused by verifier)
//! [δ]2                              G2 128 BE
//! nbK                               u32 BE
//! K[]                               nbK × G1 64 BE
//! PublicAndCommitmentCommitted: [][]uint64 encoded as
//!   outerLen                        u32 BE       -- ALWAYS PRESENT, may be 0
//!   for i in 0..outerLen:
//!     innerLen                      u32 BE
//!     innerLen × u64 BE
//! nbCommitmentKeys                  u32 BE       -- ALWAYS PRESENT, may be 0
//! for each commitmentKey:
//!   G                               G2 128 BE
//!   GSigmaNeg                       G2 128 BE
//! ```
//!
//! Multi-commitment circuits (`outerLen > 1` or `nbCommitmentKeys > 1`)
//! are rejected. Commitment-free circuits parse and produce a
//! [`Groth16VerifyingkeyOwned`] with `vk_commitment` set to `None`.
//!
//! With the `bls12-381` feature, [`bls12_381`] has the same parser and
//! generator for BLS12-381 vks: the same layout with 96-byte G1 and
//! 192-byte G2 points, and every point is validated.

#[cfg(not(target_os = "solana"))]
extern crate std;

use crate::errors::Groth16Error;
use crate::groth16::{CommitmentVerifyingKey, Groth16Verifyingkey};
#[cfg(not(target_os = "solana"))]
use crate::vk::setup::{self, ProvingKeySource, SetupKind};
#[cfg(not(target_os = "solana"))]
use alloc::format;
#[cfg(not(target_os = "solana"))]
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(feature = "bls12-381")]
pub mod bls12_381;

/// Owned counterpart of [`Groth16Verifyingkey`]. The borrowed form
/// holds `&'a [[u8; 64]]` slices, which suits embedding as a
/// `pub const` in downstream programs but is inconvenient
/// for runtime construction (e.g., the integration tests in
/// `tests/gnark-ffi/`). This struct owns its `vk_ic` vector and exposes
/// [`Self::as_borrowed`] to materialise a borrowed view that the
/// verifier consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groth16VerifyingkeyOwned {
    pub nr_pubinputs: usize,
    pub vk_alpha_g1: [u8; 64],
    pub vk_beta_g2: [u8; 128],
    pub vk_gamma_g2: [u8; 128],
    pub vk_delta_g2: [u8; 128],
    pub vk_ic: Vec<[u8; 64]>,
    pub vk_commitment: Option<CommitmentVerifyingKey>,
}

impl Groth16VerifyingkeyOwned {
    /// Borrow this owned vk as a [`Groth16Verifyingkey`] suitable for
    /// constructing a [`crate::groth16::Groth16Verifier`]. The
    /// borrowed view shares the underlying `vk_ic` slice — the owned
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

/// Parse gnark's `WriteRawTo` binary into an owned vk struct.
///
/// Rejects:
/// - any input shorter than the fixed-head size, or with trailing
///   bytes, or `nbK == 0`, or mismatched `outerLen` /
///   `nbCommitmentKeys` (gnark emits both in lockstep — 0/0 or 1/1)
///   → [`Groth16Error::Bsb22InvalidVerifyingKeyBinary`].
/// - `outerLen > 1` or `nbCommitmentKeys > 1`
///   → [`Groth16Error::Bsb22UnsupportedMultiCommitment`].
/// - a non-empty committed-wires list (the circuit commits to public
///   inputs) → [`Groth16Error::Bsb22CommittedPublicInputsUnsupported`].
pub fn parse_gnark_vk_bytes(bytes: &[u8]) -> Result<Groth16VerifyingkeyOwned, Groth16Error> {
    let vk = parse_raw::<64, 128>(bytes)?;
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

/// A `WriteRawTo` binary split into its points: `G1`/`G2` are the
/// curve's uncompressed point sizes (64/128 for BN254, 96/192 for
/// BLS12-381). gnark writes the same sequence for both curves.
struct RawVk<const G1: usize, const G2: usize> {
    alpha_g1: [u8; G1],
    // [β]1 and [δ]1 are unused by the verifier; only the BLS12-381
    // parser reads them, to validate them.
    #[allow(dead_code)]
    beta_g1: [u8; G1],
    beta_g2: [u8; G2],
    gamma_g2: [u8; G2],
    #[allow(dead_code)]
    delta_g1: [u8; G1],
    delta_g2: [u8; G2],
    k: Vec<[u8; G1]>,
    /// `(G, GSigmaNeg)` of the single BSB22 commitment key.
    commitment_key: Option<([u8; G2], [u8; G2])>,
    nr_pubinputs: usize,
}

/// Splits a `WriteRawTo` binary; the rejections are the ones listed on
/// [`parse_gnark_vk_bytes`]. Points are copied, not checked.
fn parse_raw<const G1: usize, const G2: usize>(
    bytes: &[u8],
) -> Result<RawVk<G1, G2>, Groth16Error> {
    let mut cursor = Cursor::new(bytes);

    let alpha_g1 = cursor.array()?;
    let beta_g1 = cursor.array()?; // unused by the verifier
    let beta_g2 = cursor.array()?;
    let gamma_g2 = cursor.array()?;
    let delta_g1 = cursor.array()?; // unused by the verifier
    let delta_g2 = cursor.array()?;

    let nb_k = cursor.u32()? as usize;
    if nb_k == 0 {
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }
    // nbK is untrusted input: prove the buffer actually holds nbK
    // G1-sized K entries before using it as an allocation size, so a
    // malformed blob cannot force a huge allocation.
    if nb_k > cursor.remaining() / G1 {
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }
    let mut k = Vec::with_capacity(nb_k);
    for _ in 0..nb_k {
        k.push(cursor.array()?);
    }

    // Trailing PublicAndCommitmentCommitted: [][]uint64
    let outer_len = cursor.u32()? as usize;
    if outer_len > 1 {
        return Err(Groth16Error::Bsb22UnsupportedMultiCommitment);
    }
    // Even though we only support outer_len in {0, 1} with empty
    // committed_wires, we must still consume the inner slice to keep
    // the cursor aligned for the commitment-key section.
    for _ in 0..outer_len {
        let inner_len = cursor.u32()? as usize;
        // committed_wires must be empty for our supported circuits
        // (logderivlookup over private wires). A non-empty list means
        // the circuit commits to public inputs, whose values would
        // have to be concatenated into the verifier's BSB22 hash
        // preimage — unsupported until someone threads those wire
        // indices through.
        if inner_len != 0 {
            return Err(Groth16Error::Bsb22CommittedPublicInputsUnsupported);
        }
    }

    let nb_commitments = cursor.u32()? as usize;
    if nb_commitments > 1 {
        return Err(Groth16Error::Bsb22UnsupportedMultiCommitment);
    }
    if nb_commitments != outer_len {
        // gnark writes outerLen and nbCommitmentKeys in lockstep:
        // both 0 (no commitment) or both 1 (BSB22). A mismatch is a
        // malformed binary, not a multi-commitment circuit.
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    let commitment_key = if nb_commitments == 1 {
        Some((cursor.array()?, cursor.array()?))
    } else {
        None
    };

    // Reject trailing garbage: gnark's WriteRawTo output has a
    // known fixed structure and the cursor must land exactly at
    // the end. Anything else is a corrupted or malformed vk.bin.
    if cursor.pos != bytes.len() {
        return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    // gnark's `nbK` includes the constant K[0]; the verifier-facing
    // `nr_pubinputs` is K excluding K[0] minus the trailing K column
    // for the commitment hash wire (one extra K entry per commitment).
    //
    //   nr_pubinputs = nbK - 1 - nbCommitments
    //
    // For BSB22 single-commitment: nr_pubinputs = nbK - 2.
    // For standard Groth16:                 nr_pubinputs = nbK - 1.
    let nr_pubinputs = if commitment_key.is_some() {
        if nb_k < 2 {
            return Err(Groth16Error::Bsb22InvalidVerifyingKeyBinary);
        }
        nb_k - 2
    } else {
        nb_k - 1
    };

    Ok(RawVk {
        alpha_g1,
        beta_g1,
        beta_g2,
        gamma_g2,
        delta_g1,
        delta_g2,
        k,
        commitment_key,
        nr_pubinputs,
    })
}

// =============================================================================
// Build-script helper: emit a Groth16Verifyingkey const from gnark vk.bin
// =============================================================================

#[cfg(not(target_os = "solana"))]
fn byte_list(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{}u8", b))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Emit a Rust source string containing a `pub const VERIFYINGKEY:
/// Groth16Verifyingkey = …;` declaration built from a parsed
/// [`Groth16VerifyingkeyOwned`]. Used by downstream programs that
/// want to bake a gnark verifying key into their `.rodata` at build
/// time (the program reads a borrowed `&'static` vk that
/// way, avoiding any runtime allocation).
///
/// The generated source also includes the necessary `use
/// groth16_solana::groth16::…` import(s) so it can be `include!`d
/// directly into a downstream program's `src/verifying_key.rs`, and
/// the `<const_name>_PROVING_KEY_SHA256` and
/// `<const_name>_INSECURE_TEST_SETUP` consts (see [`crate::vk::setup`]).
///
/// Returns [`Groth16Error::ForgeableProductionVk`] when `setup` is
/// [`SetupKind::Production`] but the vk's delta equals its gamma.
///
/// # Feature gating
///
/// The `vk_commitment` field is un-gated on `Groth16Verifyingkey`, so
/// the generated const compiles regardless of whether the `bsb22`
/// feature is enabled on the downstream runtime dependency. The
/// build-dependency on `groth16-solana` still needs
/// `features = ["gnark-vk"]` because this parser module itself lives
/// behind that feature.
#[cfg(not(target_os = "solana"))]
fn bsb22_vk_to_rust_const(
    vk: &Groth16VerifyingkeyOwned,
    const_name: &str,
    setup: SetupKind,
    proving_key_sha256: &[u8; 32],
) -> Result<String, Groth16Error> {
    let vk = ConstSource {
        module: "groth16",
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
    vk_to_rust_const(&vk, const_name, setup, proving_key_sha256)
}

/// What the const generator needs from a parsed vk of either curve.
/// `module` names the `groth16_solana` module holding the curve's
/// `Groth16Verifyingkey` and `CommitmentVerifyingKey`.
#[cfg(not(target_os = "solana"))]
struct ConstSource<'a, const G1: usize, const G2: usize> {
    module: &'a str,
    nr_pubinputs: usize,
    alpha_g1: &'a [u8; G1],
    beta_g2: &'a [u8; G2],
    gamma_g2: &'a [u8; G2],
    delta_g2: &'a [u8; G2],
    ic: &'a [[u8; G1]],
    commitment_key: Option<(&'a [u8; G2], &'a [u8; G2])>,
}

#[cfg(not(target_os = "solana"))]
fn vk_to_rust_const<const G1: usize, const G2: usize>(
    vk: &ConstSource<'_, G1, G2>,
    const_name: &str,
    setup: SetupKind,
    proving_key_sha256: &[u8; 32],
) -> Result<String, Groth16Error> {
    if setup == SetupKind::Production && setup::delta_equals_gamma(vk.gamma_g2, vk.delta_g2) {
        return Err(Groth16Error::ForgeableProductionVk);
    }

    let module = vk.module;
    let mut out = String::new();
    out.push_str("// This file is generated by groth16_solana::vk::gnark.\n");
    out.push_str("// Do not edit by hand.\n\n");
    out.push_str(setup::header_warning(setup));
    // Import `CommitmentVerifyingKey` only when the vk contains one;
    // otherwise a commitment-free vk would trip the unused-import lint.
    if vk.commitment_key.is_some() {
        out.push_str(&format!(
            "use groth16_solana::{module}::{{CommitmentVerifyingKey, Groth16Verifyingkey}};\n\n"
        ));
    } else {
        out.push_str(&format!(
            "use groth16_solana::{module}::Groth16Verifyingkey;\n\n"
        ));
    }

    // The K-column slice needs a separate `static` binding because a
    // const can only borrow from another const / static with a
    // matching `'static` lifetime.
    out.push_str(&format!(
        "static {const_name}_VK_IC: &[[u8; {G1}]] = &[\n",
        const_name = const_name
    ));
    for row in vk.ic {
        out.push_str(&format!("    [{}],\n", byte_list(row)));
    }
    out.push_str("];\n\n");

    out.push_str(&format!(
        "pub const {}: Groth16Verifyingkey = Groth16Verifyingkey {{\n",
        const_name
    ));
    out.push_str(&format!("    nr_pubinputs: {},\n", vk.nr_pubinputs));

    out.push_str(&format!("    vk_alpha_g1: [{}],\n", byte_list(vk.alpha_g1)));
    out.push_str(&format!("    vk_beta_g2: [{}],\n", byte_list(vk.beta_g2)));
    out.push_str(&format!("    vk_gamma_g2: [{}],\n", byte_list(vk.gamma_g2)));
    out.push_str(&format!("    vk_delta_g2: [{}],\n", byte_list(vk.delta_g2)));
    out.push_str(&format!("    vk_ic: {}_VK_IC,\n", const_name));

    match vk.commitment_key {
        Some((g2, g_sigma_neg_g2)) => {
            out.push_str("    vk_commitment: Some(CommitmentVerifyingKey {\n");
            out.push_str(&format!("        g2: [{}],\n", byte_list(g2)));
            out.push_str(&format!(
                "        g_sigma_neg_g2: [{}],\n",
                byte_list(g_sigma_neg_g2)
            ));
            out.push_str("    }),\n");
        }
        None => out.push_str("    vk_commitment: None,\n"),
    }

    out.push_str("};\n");
    let metadata = setup::metadata_rust_source(&out, const_name, setup, proving_key_sha256);
    out.push_str(&metadata);
    Ok(out)
}

/// Parse a gnark vk.bin file and write a Rust source file declaring
/// `pub const <const_name>: Groth16Verifyingkey` matching it, plus the
/// `<const_name>_PROVING_KEY_SHA256` and `<const_name>_INSECURE_TEST_SETUP`
/// consts (see [`crate::vk::setup`]). Typical use is from a downstream
/// program's `build.rs` or xtask command:
///
/// ```rust,ignore
/// use groth16_solana::vk::setup::{ProvingKeySource, SetupKind};
/// use std::path::Path;
///
/// fn main() {
///     let out_dir = std::env::var("OUT_DIR").unwrap();
///     groth16_solana::vk::gnark::generate_bsb22_vk_file(
///         "fixtures/vk.bin",
///         &out_dir,
///         "verifying_key.rs",
///         "VERIFYINGKEY",
///         SetupKind::Production,
///         ProvingKeySource::File(Path::new("fixtures/pk.bin")),
///     ).unwrap();
/// }
/// ```
///
/// The program source then picks up the generated file with:
///
/// ```rust,ignore
/// include!(concat!(env!("OUT_DIR"), "/verifying_key.rs"));
/// ```
///
/// A [`SetupKind::InsecureTest`] vk compiles only in a crate that
/// enables an `insecure-test-setup` feature.
#[cfg(not(target_os = "solana"))]
pub fn generate_bsb22_vk_file(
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
    let rust = bsb22_vk_to_rust_const(&vk, const_name, setup, &proving_key_sha256)?;
    std::fs::create_dir_all(output_dir.as_ref()).map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    let out_path = output_dir.as_ref().join(output_filename);
    std::fs::write(&out_path, rust).map_err(|_| Groth16Error::Bsb22VkFileIoFailed)?;
    Ok(())
}

// =============================================================================
// Cursor helper
// =============================================================================

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Groth16Error> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.buf.len())
            .ok_or(Groth16Error::Bsb22InvalidVerifyingKeyBinary)?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Groth16Error> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, Groth16Error> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;

    /// Baked, reproducible `bsb22_1` vk snapshot shared with the
    /// `bsb22_e2e` tests in `src/groth16.rs` (see
    /// `crate::test_fixtures` for provenance and regeneration). The
    /// parser tests only assert the shape (K column count,
    /// commitment-key presence), not the actual coordinates.
    use crate::test_fixtures::VK_BYTES;

    #[test]
    fn parse_bsb22_vk_shape() {
        let bytes = VK_BYTES;
        assert_eq!(bytes.len(), 1040);
        let vk = parse_gnark_vk_bytes(bytes).expect("parse");

        // 1 user public input (X), 3 K columns (constant, X, commitment hash).
        assert_eq!(vk.nr_pubinputs, 1);
        assert_eq!(vk.vk_ic.len(), 3);

        // BSB22 commitment key is populated for the bsb22_1 fixture.
        assert!(vk.vk_commitment.is_some());

        // The borrowed view round-trips.
        let borrowed = vk.as_borrowed();
        assert_eq!(borrowed.nr_pubinputs, 1);
        assert_eq!(borrowed.vk_ic.len(), 3);
    }

    #[test]
    fn rejects_truncated_input() {
        let bytes = VK_BYTES;
        let err = parse_gnark_vk_bytes(&bytes[..bytes.len() - 8]).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    #[test]
    fn rejects_trailing_bytes() {
        // Gnark emits a fixed-shape WriteRawTo blob; any bytes past
        // the last commitment key indicate corruption.
        let mut bytes = VK_BYTES.to_vec();
        bytes.push(0xab);
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    #[test]
    fn rejects_oversized_nb_k_without_allocating() {
        // nbK = u32::MAX with no K entries behind it: the parser must
        // reject on the remaining-bytes check instead of attempting a
        // u32::MAX * 64-byte allocation.
        let mut bytes = vec![0u8; 576]; // alpha/beta/gamma/delta heads (zeroed)
        bytes.extend_from_slice(&u32::MAX.to_be_bytes()); // nbK -- REJECT
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    #[test]
    fn rejects_multi_commitment() {
        // Build a synthetic vk: fixed head + 1 K entry + outerLen=2.
        // The parser must reject before reading the second commitment.
        let mut bytes = vec![0u8; 576]; // alpha/beta/gamma/delta heads (zeroed)
        bytes.extend_from_slice(&1u32.to_be_bytes()); // nbK = 1
        bytes.extend_from_slice(&[0u8; 64]); // K[0]
        bytes.extend_from_slice(&2u32.to_be_bytes()); // outerLen = 2 -- REJECT
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22UnsupportedMultiCommitment);
    }

    #[test]
    fn rejects_multi_commitment_keys() {
        let mut bytes = vec![0u8; 576];
        bytes.extend_from_slice(&1u32.to_be_bytes()); // nbK = 1
        bytes.extend_from_slice(&[0u8; 64]); // K[0]
        bytes.extend_from_slice(&0u32.to_be_bytes()); // outerLen = 0
        bytes.extend_from_slice(&2u32.to_be_bytes()); // nbCommitmentKeys = 2 -- REJECT
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22UnsupportedMultiCommitment);
    }

    #[test]
    fn bsb22_vk_to_rust_const_roundtrip() {
        let bytes = VK_BYTES;
        let vk = parse_gnark_vk_bytes(bytes).unwrap();
        // The fixture comes from a seeded gnark setup.
        let src = bsb22_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::InsecureTest, &[9u8; 32])
            .unwrap();
        // Spot-check the shape without pinning exact whitespace: the
        // generated source must include the const declaration, the
        // nr_pubinputs value, and both commitment-key fields.
        assert!(src.contains(
            "use groth16_solana::groth16::{CommitmentVerifyingKey, Groth16Verifyingkey};"
        ));
        assert!(src.contains("pub const VERIFYINGKEY: Groth16Verifyingkey"));
        assert!(src.contains("nr_pubinputs: 1,"));
        assert!(src.contains("vk_ic: VERIFYINGKEY_VK_IC,"));
        assert!(src.contains("vk_commitment: Some(CommitmentVerifyingKey {"));
        // The bsb22_1 vk has 3 K-column entries.
        assert_eq!(src.matches("    [").count(), 3);
        // Setup metadata: warning header, both consts, compile guard.
        assert!(src.contains("// INSECURE TEST SETUP:"));
        assert!(src.contains("pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [9u8,"));
        assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = true;"));
        assert!(src.contains("#[cfg(not(feature = \"insecure-test-setup\"))]"));
    }

    #[test]
    fn bsb22_vk_to_rust_const_production_has_no_guard() {
        let vk = parse_gnark_vk_bytes(VK_BYTES).unwrap();
        let src =
            bsb22_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::Production, &[9u8; 32]).unwrap();
        assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = false;"));
        assert!(!src.contains("INSECURE TEST SETUP:"));
        assert!(!src.contains("compile_error!"));
    }

    #[test]
    fn bsb22_vk_to_rust_const_rejects_production_vk_with_delta_equal_gamma() {
        // Delta still at gamma: no phase-2 contribution, forgeable.
        let mut vk = parse_gnark_vk_bytes(VK_BYTES).unwrap();
        vk.vk_delta_g2 = vk.vk_gamma_g2;
        let err = bsb22_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::Production, &[9u8; 32])
            .unwrap_err();
        assert_eq!(err, Groth16Error::ForgeableProductionVk);
    }

    #[test]
    fn bsb22_vk_to_rust_const_accepts_insecure_test_vk_with_delta_equal_gamma() {
        let mut vk = parse_gnark_vk_bytes(VK_BYTES).unwrap();
        vk.vk_delta_g2 = vk.vk_gamma_g2;
        let src = bsb22_vk_to_rust_const(&vk, "VERIFYINGKEY", SetupKind::InsecureTest, &[9u8; 32])
            .unwrap();
        assert!(src.contains("pub const VERIFYINGKEY_INSECURE_TEST_SETUP: bool = true;"));
    }

    /// Writes `contents` to a per-process temp file named `name`.
    fn temp_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "groth16-solana-gnark-{}-{}",
            std::process::id(),
            name
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn generate_bsb22_vk_file_pins_proving_key_sha256() {
        let vk_path = temp_file("pin_vk.bin", VK_BYTES);
        let pk_path = temp_file("pin_pk.bin", b"abc");
        let out_name = format!("groth16-solana-gnark-{}-pin.rs", std::process::id());
        generate_bsb22_vk_file(
            &vk_path,
            std::env::temp_dir(),
            &out_name,
            "VERIFYINGKEY",
            SetupKind::InsecureTest,
            ProvingKeySource::File(&pk_path),
        )
        .unwrap();
        let out_path = std::env::temp_dir().join(&out_name);
        let src = std::fs::read_to_string(&out_path).unwrap();
        for path in [&vk_path, &pk_path, &out_path] {
            std::fs::remove_file(path).unwrap();
        }
        // SHA-256("abc"), FIPS 180-2.
        assert!(src.contains(
            "pub const VERIFYINGKEY_PROVING_KEY_SHA256: [u8; 32] = [186u8, 120u8, 22u8, 191u8,"
        ));
    }

    #[test]
    fn generate_bsb22_vk_file_reports_io_error_for_missing_proving_key() {
        let vk_path = temp_file("missing_pk_vk.bin", VK_BYTES);
        let err = generate_bsb22_vk_file(
            &vk_path,
            std::env::temp_dir(),
            "verifying_key.rs",
            "VERIFYINGKEY",
            SetupKind::InsecureTest,
            ProvingKeySource::File(std::path::Path::new("/nonexistent/pk.bin")),
        )
        .unwrap_err();
        std::fs::remove_file(&vk_path).unwrap();
        assert_eq!(err, Groth16Error::Bsb22VkFileIoFailed);
    }

    #[test]
    fn rejects_lockstep_mismatch() {
        // outerLen = 1 but nbCommitmentKeys = 0 -- gnark never emits
        // this, so it is a malformed binary.
        let mut bytes = vec![0u8; 576];
        bytes.extend_from_slice(&1u32.to_be_bytes()); // nbK = 1
        bytes.extend_from_slice(&[0u8; 64]); // K[0]
        bytes.extend_from_slice(&1u32.to_be_bytes()); // outerLen = 1
        bytes.extend_from_slice(&0u32.to_be_bytes()); // innerLen = 0
        bytes.extend_from_slice(&0u32.to_be_bytes()); // nbCommitmentKeys = 0 -- REJECT
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22InvalidVerifyingKeyBinary);
    }

    #[test]
    fn rejects_committed_public_inputs() {
        // innerLen = 1: the circuit commits to a public input, which
        // this verifier's fixed 64-byte hash preimage cannot express.
        let mut bytes = vec![0u8; 576];
        bytes.extend_from_slice(&1u32.to_be_bytes()); // nbK = 1
        bytes.extend_from_slice(&[0u8; 64]); // K[0]
        bytes.extend_from_slice(&1u32.to_be_bytes()); // outerLen = 1
        bytes.extend_from_slice(&1u32.to_be_bytes()); // innerLen = 1 -- REJECT
        let err = parse_gnark_vk_bytes(&bytes).unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22CommittedPublicInputsUnsupported);
    }

    #[test]
    fn generate_bsb22_vk_file_reports_io_error_for_missing_input() {
        let err = generate_bsb22_vk_file(
            "/nonexistent/vk.bin",
            std::env::temp_dir(),
            "verifying_key.rs",
            "VERIFYINGKEY",
            SetupKind::InsecureTest,
            ProvingKeySource::Sha256([0u8; 32]),
        )
        .unwrap_err();
        assert_eq!(err, Groth16Error::Bsb22VkFileIoFailed);
    }
}
