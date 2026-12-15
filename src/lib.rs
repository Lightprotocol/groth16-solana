//! Groth16 zero-knowledge proof verification with Solana alt_bn128 (BN254) and
//! BLS12-381 syscalls.
//!
//! A plain Groth16 verify costs 78,293–108,762 CU and a BSB22 verify
//! 134,766–165,238 CU, for 1 to 8 public inputs (see
//! [Benchmarks](#benchmarks)).
//!
//! The alt_bn128 syscalls ship with Solana 1.18 onward and are active on
//! mainnet-beta.
//!
//! Inputs are big-endian `u8` arrays.
//!
//! See the integration tests in `tests/program` for an example of how to use
//! this library.
//!
//! This crate is `no_std` and compatible with Groth16 proofs from circom and
//! gnark circuits.
//!
//! The verifying key can be generated from a snarkjs `verification_key.json`
//! or a gnark vk binary.
//!
//! Note: This open-source crate is provided "as-is" without warranties. Use
//! at your own risk.
//!
//! # Features
//!
//! - `bsb22` — verifies gnark proofs that include a single BSB22
//!   (Bowe-Sankaranarayanan-Bonneau 2022) Pedersen commitment, via
//!   `Groth16Verifier::new_with_commitment`. Every gnark circuit takes this
//!   shape once it uses `std/lookup/logderivlookup` or an emulated-field
//!   range check: gnark's `multicommit` merges the deferred commits into
//!   one `api.Commit()` at finalization (`std/multicommit/nativecommit.go:89`).
//! - `gnark-vk` — generates the `Groth16Verifyingkey` const from a gnark vk
//!   binary (`vk.WriteRawTo`) in `build.rs`; parses plain and BSB22 vks.
//!   [src/vk/gnark.rs](src/vk/gnark.rs)
//! - `circom-vk` — generates the `Groth16Verifyingkey` const from a snarkjs
//!   `verification_key.json`. [src/vk/circom.rs](src/vk/circom.rs)
//! - `circom` — converts circom-prover proofs to the verifier's byte format.
//!   [src/proof_parser.rs](src/proof_parser.rs)
//! - `bls12-381` — Groth16 over BLS12-381 in `groth16_solana::bls12_381`,
//!   through the SIMD-0388 `sol_curve_*` syscalls (active on mainnet since
//!   epoch 986). Plain proofs only. With `gnark-vk`, `vk::gnark::bls12_381`
//!   parses and generates BLS12-381 vks. [src/bls12_381](src/bls12_381)
//! - `bsb22-test` — re-exports the hash-to-field internals for the
//!   differential FFI tests. Test-only, not a stable API.
//!
//! # BLS12-381
//!
//! `bls12_381::Groth16Verifier` mirrors the BN254 API with 96-byte G1 and
//! 192-byte G2 points (uncompressed big-endian, Zcash layout, G2 as
//! `c1 ‖ c0`, the layout of arkworks and gnark-crypto) and 32-byte scalars.
//! As with BN254, the caller passes `-A` (`negate_g1_be`). Differences that
//! matter when porting:
//!
//! - The point at infinity is `G1_INFINITY_BE` / `G2_INFINITY_BE` (flag
//!   `0x40`). All-zero bytes are not a point: every syscall rejects them.
//! - A public input `>= r` is rejected, never reduced.
//! - The 576-byte `Gt` pairing result is compared in full against the
//!   identity, not by its last byte.
//! - The curve syscalls come from `solana-define-syscall` 5.4, whose
//!   `sol_curve_pairing_map` signature differs from the one `pinocchio`
//!   0.10 re-exports.
//!
//! On the host, the same API runs on Anza's `solana-bls12-381-syscall`. The
//! SBF tests in `tests/program-bls12-381` run it under `mollusk-svm`
//! 0.13.4 (Agave 4.0).
//!
//! | Public inputs | Groth16 (BLS12-381) |
//! |--------------:|--------------------:|
//! | 1 | 69,824 |
//! | 2 | 74,861 |
//! | 4 | 84,810 |
//! | 8 | 104,390 |
//!
//! Whole-instruction CU under mollusk, see
//! [BENCHMARKS-bls12-381.md](./BENCHMARKS-bls12-381.md) for toolchain
//! versions and the other instructions.
//!
//! # Verifying key setup metadata
//!
//! Both vk generators take a `SetupKind` and the proving key, and write
//! next to the vk const:
//!
//! - `<NAME>_PROVING_KEY_SHA256` — a prover hashes the proving key it is
//!   about to load (`vk::setup::proving_key_sha256`) and compares, so a
//!   stale or mismatched key fails before proving.
//! - `<NAME>_INSECURE_TEST_SETUP` — `true` for `SetupKind::InsecureTest`
//!   (seeded or otherwise untrusted setup randomness: whoever knows it
//!   can make the vk accept a proof for any public inputs). Such a vk
//!   only compiles in a crate that enables an `insecure-test-setup`
//!   feature. Declaring `SetupKind::Production` for a vk whose delta
//!   equals its gamma (no phase-2 contribution) is an error.
//! - `<NAME>_SETUP_TXT` — both values as an exported, delimited string
//!   (the `security.txt` technique), so they can be read back from a
//!   program binary after deployment with `vk::setup::find_setup_txts`,
//!   or by hand:
//!
//! ```sh
//! solana program dump <PROGRAM_ID> program.so
//! strings program.so | grep -A7 "BEGIN GROTH16 VK SETUP"
//! ```
//!
//! # Benchmarks
//!
//! End-to-end verification cost (proof parsing, verifier construction,
//! `verify()`) in compute units:
//!
//! | Public inputs | Groth16 | Groth16-BSB22 |
//! |--------------:|--------:|--------------:|
//! | 1 | 78,293 | 134,766 |
//! | 2 | 82,704 | 139,182 |
//! | 4 | 91,448 | 147,923 |
//! | 8 | 108,762 | 165,238 |

#![no_std]

// The verification path (default and `bsb22` features on the
// Solana target) is heap-allocation-free; `alloc` is only needed by
// host-side tooling (vk parsers, proof parser) and tests. Gating the
// extern makes that a compile-time guarantee: any allocation
// reintroduced there fails to build for SBF.
#[cfg(any(not(target_os = "solana"), feature = "circom"))]
extern crate alloc;

// proptest (dev-dependency) expands to std-using code; the crate
// itself stays no_std, this only affects `cargo test` builds.
#[cfg(test)]
extern crate std;

pub mod decompression;
pub mod errors;
pub mod groth16;
pub(crate) mod syscalls;

#[cfg(feature = "bls12-381")]
pub mod bls12_381;

#[cfg(feature = "circom")]
pub mod proof_parser;

#[cfg(feature = "bsb22")]
pub(crate) mod hash_to_field;

// Baked, reproducible BSB22 fixture bytes shared by the lib-internal
// unit tests (see the module docs for regeneration). Lives in
// tests/gnark-ffi/ next to the generator that produces it because it
// is test-only data, not crate source; the `#[path]` include is what
// lets `#[cfg(test)]` modules in src/ reach it as a crate-internal
// module.
#[cfg(all(test, feature = "gnark-vk"))]
#[path = "../tests/gnark-ffi/test_fixtures.rs"]
pub(crate) mod test_fixtures;

/// Test-only escape hatch (`bsb22-test` feature): the differential
/// proptests in `tests/gnark-ffi/` compare this against gnark-crypto's
/// `fr/hash_to_field` via FFI. Not a stable API surface.
#[cfg(feature = "bsb22-test")]
pub use hash_to_field::hash_to_field_bn254_fr;

/// Verifying-key parsers and Rust-const generators, one submodule per
/// proving stack: [`vk::circom`] for snarkjs JSON keys, [`vk::gnark`]
/// for gnark `WriteRawTo` binaries (incl. BSB22 commitment keys).
pub mod vk {
    #[cfg(feature = "circom-vk")]
    pub mod circom;

    // Shared by both generators, so gated on the union of their cfgs.
    #[cfg(any(
        feature = "circom-vk",
        all(feature = "gnark-vk", not(target_os = "solana"))
    ))]
    pub mod setup;

    // Host-only: the parser owns its IC column as a `Vec` and the
    // generator writes files; neither belongs in an SBF build, and
    // excluding them keeps that build free of `alloc`.
    #[cfg(all(feature = "gnark-vk", not(target_os = "solana")))]
    pub mod gnark;
}
