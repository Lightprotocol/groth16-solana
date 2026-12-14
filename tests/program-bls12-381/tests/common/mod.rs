//! Shared mollusk setup for the BLS12-381 program tests.
#![allow(dead_code)]

use bls12_381_integration_program::bench_fixtures::PROGRAM_ID_BYTES;
use groth16_solana::errors::Groth16Error;
use mollusk_svm::{result::InstructionResult, result::ProgramResult, Mollusk};
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

const SBF_OUT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/deploy");

/// BLS12-381 scalar field modulus r, 32 big-endian bytes.
pub const FR_MODULUS_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// BLS12-381 base field modulus q, 48 big-endian bytes.
pub const FQ_MODULUS_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// The BLS12-381 syscalls are fairly expensive; the default 200k-CU
/// limit is too low for the 8-input variant.
const COMPUTE_UNIT_LIMIT: u64 = 1_400_000;

pub fn setup() -> (Mollusk, Pubkey) {
    std::env::set_var("SBF_OUT_DIR", SBF_OUT_DIR);
    let program_id = Pubkey::new_from_array(PROGRAM_ID_BYTES);
    let mut mollusk = Mollusk::new(&program_id, "bls12_381_integration_program");
    mollusk.compute_budget.compute_unit_limit = COMPUTE_UNIT_LIMIT;
    (mollusk, program_id)
}

pub fn run(mollusk: &Mollusk, program_id: Pubkey, data: Vec<u8>) -> InstructionResult {
    mollusk.process_instruction(&Instruction::new_with_bytes(program_id, &data, vec![]), &[])
}

pub fn custom(e: Groth16Error) -> ProgramError {
    ProgramError::Custom(u32::from(e))
}

pub fn expect_ok(mollusk: &Mollusk, program_id: Pubkey, data: Vec<u8>) -> InstructionResult {
    let res = run(mollusk, program_id, data);
    assert_eq!(res.program_result, ProgramResult::Success);
    res
}

pub fn expect_err(mollusk: &Mollusk, program_id: Pubkey, data: Vec<u8>, expected: ProgramError) {
    let res = run(mollusk, program_id, data);
    assert_eq!(res.program_result, ProgramResult::Failure(expected));
}
