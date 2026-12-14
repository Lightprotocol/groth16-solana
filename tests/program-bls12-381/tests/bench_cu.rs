//! Per-instruction CU for the BLS12-381 verifier, generating
//! BENCHMARKS-bls12-381.md at the repo root. Mollusk executes the SBF
//! build and reports `compute_units_consumed` per instruction; there is
//! no light-program-profiler here (it sits on mollusk 0.3, which does
//! not register the SIMD-0388 syscalls).
//!
//!     cargo build-sbf --manifest-path tests/program-bls12-381/Cargo.toml
//!     cargo test --manifest-path tests/program-bls12-381/Cargo.toml --test bench_cu -- --ignored --nocapture
//!
//! CI reruns this and fails on any uncommitted BENCHMARKS-bls12-381.md
//! diff, so cost changes (or a toolchain/mollusk bump) must be
//! re-baselined by committing the regenerated file.

mod common;

use bls12_381_integration_program::{
    bench_fixtures::{
        build_ix_data, fixtures, verify_ix_data, DECOMPRESS_G1_SELECTOR, DECOMPRESS_G2_SELECTOR,
        KAT_SELECTOR,
    },
    kat::*,
};
use common::{expect_ok, run, setup};
use std::fmt::Write;
use std::process::Command;

const OUTPUT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../BENCHMARKS-bls12-381.md");
const LIB_RS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../src/lib.rs");
const LOCK_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock");

/// Version of crate `name` in this crate's Cargo.lock.
fn locked_version(name: &str) -> String {
    let lock = std::fs::read_to_string(LOCK_PATH).expect("read Cargo.lock");
    let needle = format!("name = \"{name}\"\nversion = \"");
    let start = lock
        .find(&needle)
        .unwrap_or_else(|| panic!("{name} not in lock"))
        + needle.len();
    lock[start..].split('"').next().unwrap().to_string()
}

/// `cargo-build-sbf --version`, one line per component.
fn build_sbf_version() -> Vec<String> {
    let out = Command::new("cargo-build-sbf")
        .arg("--version")
        .output()
        .expect("run cargo-build-sbf --version");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// Thousands separators, as in BENCHMARKS.md.
fn fmt(n: u64) -> String {
    let digits = n.to_string();
    let groups: Vec<&str> = digits
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|g| std::str::from_utf8(g).unwrap())
        .collect();
    groups.join(",")
}

#[test]
#[ignore]
fn bench_cu() {
    let (mollusk, program_id) = setup();

    // Entrypoint, instruction-data parsing and the error return, with
    // no curve operation: the floor under every number below.
    let overhead = run(&mollusk, program_id, vec![255]).compute_units_consumed;

    let mut rows = Vec::new();
    for f in fixtures() {
        let cu = expect_ok(&mollusk, program_id, build_ix_data(&f)).compute_units_consumed;
        rows.push((f.nr_inputs, cu));
    }

    let inputs: Vec<u8> = KAT_PUBLIC_INPUTS.iter().flatten().copied().collect();
    let kat_cu = expect_ok(
        &mollusk,
        program_id,
        verify_ix_data(
            KAT_SELECTOR,
            &KAT_PROOF_A_NEG,
            &KAT_PROOF_B,
            &KAT_PROOF_C,
            &inputs,
        ),
    )
    .compute_units_consumed;

    let mut g1 = vec![DECOMPRESS_G1_SELECTOR];
    g1.extend_from_slice(&KAT_PROOF_C_COMPRESSED);
    let g1_cu = expect_ok(&mollusk, program_id, g1).compute_units_consumed;
    let mut g2 = vec![DECOMPRESS_G2_SELECTOR];
    g2.extend_from_slice(&KAT_PROOF_B_COMPRESSED);
    let g2_cu = expect_ok(&mollusk, program_id, g2).compute_units_consumed;

    let mut md = String::new();
    writeln!(md, "# groth16-solana CU Benchmarks: BLS12-381\n").unwrap();
    writeln!(
        md,
        "Compute units of `groth16_solana::bls12_381` (feature `bls12-381`, SIMD-0388 \
         `sol_curve_*` syscalls), measured per instruction with mollusk against the SBF build of \
         `tests/program-bls12-381`. Each instruction parses its payload and runs \
         `Groth16Verifier::new` plus `verify()`. Proofs and verifying keys are the gnark \
         `plain` sets regenerated deterministically by build.rs (same circuit family as \
         `BENCHMARKS.md`, over BLS12-381).\n"
    )
    .unwrap();
    writeln!(
        md,
        "Regenerate with `just bench-bls`, or `cargo build-sbf --manifest-path \
         tests/program-bls12-381/Cargo.toml && cargo test --manifest-path \
         tests/program-bls12-381/Cargo.toml --test bench_cu -- --ignored --nocapture`.\n"
    )
    .unwrap();

    writeln!(md, "## Toolchain\n").unwrap();
    writeln!(md, "- `mollusk-svm` {}", locked_version("mollusk-svm")).unwrap();
    writeln!(
        md,
        "- `agave-bls12-381` {} (the syscall implementation mollusk runs)",
        locked_version("agave-bls12-381")
    )
    .unwrap();
    for line in build_sbf_version() {
        writeln!(md, "- `{line}`").unwrap();
    }
    writeln!(md).unwrap();

    writeln!(md, "## Plain Groth16, by number of public inputs\n").unwrap();
    writeln!(md, "| Public inputs | CU (instruction) |").unwrap();
    writeln!(md, "| --- | ---: |").unwrap();
    for (n, cu) in &rows {
        writeln!(md, "| {n} | {} |", fmt(*cu)).unwrap();
    }
    writeln!(md).unwrap();
    writeln!(
        md,
        "Each figure is the whole instruction. The entrypoint adds little: an instruction that \
         fails on its selector, with no curve work, costs {} CU.\n",
        fmt(overhead)
    )
    .unwrap();

    writeln!(md, "## Other instructions\n").unwrap();
    writeln!(md, "| Instruction | CU |").unwrap();
    writeln!(md, "| --- | ---: |").unwrap();
    writeln!(
        md,
        "| verify, arkworks vector, 3 public inputs (one is zero) | {} |",
        fmt(kat_cu)
    )
    .unwrap();
    writeln!(md, "| `decompress_g1` | {} |", fmt(g1_cu)).unwrap();
    writeln!(md, "| `decompress_g2` | {} |", fmt(g2_cu)).unwrap();
    writeln!(
        md,
        "| floor: unknown selector, no curve work | {} |",
        fmt(overhead)
    )
    .unwrap();

    std::fs::write(OUTPUT_PATH, md).expect("write BENCHMARKS-bls12-381.md");
    eprintln!("wrote {OUTPUT_PATH}");

    // The crate docs (src/lib.rs, rendered into README.md by cargo-rdme)
    // quote these totals; fail here so a CU change cannot leave them stale.
    let lib_rs = std::fs::read_to_string(LIB_RS_PATH).expect("read src/lib.rs");
    for (n, cu) in &rows {
        let row = format!("//! | {n} | {} |", fmt(*cu));
        assert!(
            lib_rs.contains(&row),
            "src/lib.rs is missing the BLS12-381 CU row {row:?}; update the \
             table in the crate docs and run `just readme`"
        );
    }
}
