# groth16-solana CU Benchmarks: BLS12-381

Compute units of `groth16_solana::bls12_381` (feature `bls12-381`, SIMD-0388 `sol_curve_*` syscalls), measured per instruction with mollusk against the SBF build of `tests/program-bls12-381`. Each instruction parses its payload and runs `Groth16Verifier::new` plus `verify()`. Proofs and verifying keys are the gnark `plain` sets regenerated deterministically by build.rs (same circuit family as `BENCHMARKS.md`, over BLS12-381).

Regenerate with `just bench-bls`, or `cargo build-sbf --manifest-path tests/program-bls12-381/Cargo.toml && cargo test --manifest-path tests/program-bls12-381/Cargo.toml --test bench_cu -- --ignored --nocapture`.

## Toolchain

- `mollusk-svm` 0.13.4
- `agave-bls12-381` 4.0.0 (the syscall implementation mollusk runs)
- `solana-cargo-build-sbf 3.1.14`
- `platform-tools v1.52`
- `rustc 1.89.0`

## Plain Groth16, by number of public inputs

| Public inputs | CU (instruction) |
| --- | ---: |
| 1 | 69,824 |
| 2 | 74,861 |
| 4 | 84,810 |
| 8 | 104,390 |

Each figure is the whole instruction. The entrypoint adds little: an instruction that fails on its selector, with no curve work, costs 16 CU.

## Other instructions

| Instruction | CU |
| --- | ---: |
| verify, arkworks vector, 3 public inputs (one is zero) | 79,848 |
| `decompress_g1` | 2,360 |
| `decompress_g2` | 3,309 |
| floor: unknown selector, no curve work | 16 |
