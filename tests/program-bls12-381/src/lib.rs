//! BLS12-381 Groth16 verifier program for the mollusk tests and the CU
//! bench of `groth16_solana::bls12_381`.
//!
//! The first instruction-data byte selects the variant:
//!
//!   selector 0..=3  plain gnark Groth16, N = 1/2/4/8 public inputs
//!   selector 4      plain arkworks known-answer vector, N = 3
//!   selector 7      the same, through `verify_unchecked`
//!     proof_a (negated)  [  0..96)
//!     proof_b            [ 96..288)
//!     proof_c            [288..384)
//!     public_inputs      [384..384 + N*32)
//!
//!   selector 5      decompress a G1 point: 48 bytes in, 96 bytes of
//!                   return data
//!   selector 6      decompress a G2 point: 96 bytes in, 192 bytes of
//!                   return data
//!
//! Failures return `ProgramError::Custom(u32::from(Groth16Error))`,
//! malformed instruction data `InvalidInstructionData`.
//!
//! The gnark verifying keys are baked into `.rodata` via `build.rs`,
//! which regenerates the deterministic fixtures and runs
//! `vk::gnark::bls12_381::generate_vk_file` per variant.

use groth16_solana::bls12_381::{
    decompression::{decompress_g1, decompress_g2},
    Groth16Verifier, Groth16Verifyingkey,
};
use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};

// Each generated file has its own `use` imports, so each gets a
// private module to avoid E0252 collisions.
macro_rules! include_vk {
    ($module:ident, $file:expr, $name:ident) => {
        mod $module {
            include!(concat!(env!("OUT_DIR"), $file));
        }
        use $module::$name;
    };
}

include_vk!(vk_plain_1, "/vk_plain_1.rs", VK_PLAIN_1);
include_vk!(vk_plain_2, "/vk_plain_2.rs", VK_PLAIN_2);
include_vk!(vk_plain_4, "/vk_plain_4.rs", VK_PLAIN_4);
include_vk!(vk_plain_8, "/vk_plain_8.rs", VK_PLAIN_8);

/// Arkworks known-answer vectors, shared with the unit tests.
#[path = "../../bls12-381-kat-gen/kat.rs"]
pub mod kat;

pub const KAT_VK: Groth16Verifyingkey = Groth16Verifyingkey {
    nr_pubinputs: 3,
    vk_alpha_g1: kat::KAT_VK_ALPHA_G1,
    vk_beta_g2: kat::KAT_VK_BETA_G2,
    vk_gamma_g2: kat::KAT_VK_GAMMA_G2,
    vk_delta_g2: kat::KAT_VK_DELTA_G2,
    vk_ic: &kat::KAT_VK_IC,
    vk_commitment: None,
};

/// proof_a + proof_b + proof_c
pub const PROOF_LEN: usize = 96 + 192 + 96;

/// Payload length (excluding the selector byte) of a verify variant.
pub const fn payload_len(nr_inputs: usize) -> usize {
    PROOF_LEN + nr_inputs * 32
}

/// Fixture table for the mollusk tests and bench. Host-only so the
/// fixture bytes are not baked into the .so.
#[cfg(not(target_os = "solana"))]
pub mod bench_fixtures {
    use groth16_solana::bls12_381::negate_g1_be;

    /// The id the test harnesses deploy the program under.
    pub const PROGRAM_ID_BYTES: [u8; 32] = [
        0xb5, 0xb2, 0x20, 0x00, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
        0xab, 0xcd,
    ];

    pub struct Fixture {
        pub label: &'static str,
        pub selector: u8,
        pub nr_inputs: usize,
        /// `A`, not negated.
        pub proof_a: &'static [u8; 96],
        pub proof_b: &'static [u8],
        pub proof_c: &'static [u8],
        pub public_inputs: &'static [u8],
    }

    macro_rules! fixture {
        ($name:expr) => {
            include_bytes!(concat!(env!("OUT_DIR"), "/bench-fixtures/", $name))
        };
    }

    macro_rules! plain {
        ($n:expr) => {
            Fixture {
                label: concat!("plain_", $n),
                selector: match $n {
                    1 => 0,
                    2 => 1,
                    4 => 2,
                    _ => 3,
                },
                nr_inputs: $n,
                proof_a: fixture!(concat!("bls12_381_plain_", $n, "_proof_a.bin")),
                proof_b: fixture!(concat!("bls12_381_plain_", $n, "_proof_b.bin")),
                proof_c: fixture!(concat!("bls12_381_plain_", $n, "_proof_c.bin")),
                public_inputs: fixture!(concat!("bls12_381_plain_", $n, "_public_inputs.bin")),
            }
        };
    }

    /// The gnark fixtures, `plain_{1,2,4,8}`.
    pub fn fixtures() -> [Fixture; 4] {
        [plain!(1), plain!(2), plain!(4), plain!(8)]
    }

    /// Selector of the arkworks known-answer variant.
    pub const KAT_SELECTOR: u8 = 4;
    pub const DECOMPRESS_G1_SELECTOR: u8 = 5;
    pub const DECOMPRESS_G2_SELECTOR: u8 = 6;
    pub const KAT_UNCHECKED_SELECTOR: u8 = 7;

    /// Instruction data from a selector and the proof parts. `proof_a_neg`
    /// is `-A`, as the program expects.
    pub fn verify_ix_data(
        selector: u8,
        proof_a_neg: &[u8; 96],
        proof_b: &[u8],
        proof_c: &[u8],
        public_inputs: &[u8],
    ) -> Vec<u8> {
        let mut data = vec![selector];
        data.extend_from_slice(proof_a_neg);
        data.extend_from_slice(proof_b);
        data.extend_from_slice(proof_c);
        data.extend_from_slice(public_inputs);
        data
    }

    /// Full instruction data for a gnark fixture (negates `A`).
    pub fn build_ix_data(f: &Fixture) -> Vec<u8> {
        let data = verify_ix_data(
            f.selector,
            &negate_g1_be(f.proof_a),
            f.proof_b,
            f.proof_c,
            f.public_inputs,
        );
        assert_eq!(data.len(), 1 + super::payload_len(f.nr_inputs));
        data
    }
}

pinocchio::entrypoint!(process_instruction);

fn process_instruction(
    _program_id: &Address,
    _accounts: &[AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let (&selector, payload) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match selector {
        0 => verify::<1>(payload, &VK_PLAIN_1),
        1 => verify::<2>(payload, &VK_PLAIN_2),
        2 => verify::<4>(payload, &VK_PLAIN_4),
        3 => verify::<8>(payload, &VK_PLAIN_8),
        4 => verify::<3>(payload, &KAT_VK),
        7 => verify_unchecked::<3>(payload, &KAT_VK),
        5 => decompress_g1_ix(payload),
        6 => decompress_g2_ix(payload),
        _ => Err(invalid_data()),
    }
}

fn invalid_data() -> ProgramError {
    ProgramError::InvalidInstructionData
}

fn custom(e: groth16_solana::errors::Groth16Error) -> ProgramError {
    ProgramError::Custom(u32::from(e))
}

/// Split a fixed-size array off the front of `data`.
fn take<'a, const K: usize>(data: &mut &'a [u8]) -> Result<&'a [u8; K], ProgramError> {
    let (head, rest) = data.split_at_checked(K).ok_or_else(invalid_data)?;
    *data = rest;
    head.try_into().map_err(|_| invalid_data())
}

/// Parse exactly `N` 32-byte public inputs from the remaining payload.
fn parse_public_inputs<const N: usize>(data: &[u8]) -> Result<[[u8; 32]; N], ProgramError> {
    if data.len() != N * 32 {
        return Err(invalid_data());
    }
    let mut out = [[0u8; 32]; N];
    for (dst, src) in out.iter_mut().zip(data.chunks_exact(32)) {
        dst.copy_from_slice(src);
    }
    Ok(out)
}

// Not inlined into the entrypoint: the inlined verify frames would add
// up past the 4096-byte SBF stack frame limit (cargo build-sbf reports
// "Stack offset of 4696 exceeded max offset of 4096" otherwise).
#[inline(never)]
fn decompress_g1_ix(payload: &[u8]) -> ProgramResult {
    let point = decompress_g1(payload.try_into().map_err(|_| invalid_data())?).map_err(custom)?;
    set_return_data(&point);
    Ok(())
}

#[inline(never)]
fn decompress_g2_ix(payload: &[u8]) -> ProgramResult {
    let point = decompress_g2(payload.try_into().map_err(|_| invalid_data())?).map_err(custom)?;
    set_return_data(&point);
    Ok(())
}

#[inline(never)]
fn verify<const N: usize>(mut payload: &[u8], vk: &Groth16Verifyingkey) -> ProgramResult {
    let proof_a: &[u8; 96] = take(&mut payload)?;
    let proof_b: &[u8; 192] = take(&mut payload)?;
    let proof_c: &[u8; 96] = take(&mut payload)?;
    let public_inputs: [[u8; 32]; N] = parse_public_inputs(payload)?;

    let mut verifier =
        Groth16Verifier::new(proof_a, proof_b, proof_c, &public_inputs, vk).map_err(custom)?;
    verifier.verify().map_err(custom)
}

#[inline(never)]
fn verify_unchecked<const N: usize>(mut payload: &[u8], vk: &Groth16Verifyingkey) -> ProgramResult {
    let proof_a: &[u8; 96] = take(&mut payload)?;
    let proof_b: &[u8; 192] = take(&mut payload)?;
    let proof_c: &[u8; 96] = take(&mut payload)?;
    let public_inputs: [[u8; 32]; N] = parse_public_inputs(payload)?;

    let mut verifier =
        Groth16Verifier::new(proof_a, proof_b, proof_c, &public_inputs, vk).map_err(custom)?;
    verifier.verify_unchecked().map_err(custom)
}
