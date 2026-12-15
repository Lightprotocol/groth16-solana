# CLAUDE.md

## Test coverage

`cargo test --workspace` runs the unit tests, the codegen tests and the
FFI differential tests. The `circom-vk`-gated codegen tests only run
there because `tests/rust-vk` enables `circom-vk` through a
dev-dependency; the all-features invocation below does not depend on
that. The mollusk suites need `cargo build-sbf` first, and
`tests/rust-vk` needs its npm build. CI runs `just ci` with
`PROPTEST_CASES=1000000`: lint (fmt check, clippy, also on the root
crate with `bls12-381`, the feature-matrix compile, README sync via
cargo-rdme), the no_std compile check (`check-nostd`), circuit build,
workspace build and tests, the all-features unit run, the BLS12-381
mollusk tests, then
BENCHMARKS.md and BENCHMARKS-bls12-381.md regeneration, each with a diff
check.

### Unit and codegen tests (src/, tests/)

`cargo test -p groth16-solana --features "bsb22 gnark-vk circom-vk bls12-381"`

1. `decompression::tests::apply_bitmask`
2. `groth16::tests::proof_verification_should_succeed`
3. `groth16::tests::proof_verification_with_compressed_inputs_should_succeed`
4. `groth16::tests::wrong_proof_verification_should_not_succeed`
5. `groth16::tests::public_input_greater_than_field_size_should_not_suceed`
6. `groth16::tests::test_is_less_than_bn254_field_size_be`
7. `groth16::tests::fr_modulus_constant_matches_ark` — pins
   `FR_MODULUS_BE` to `ark_bn254::Fr::MODULUS`
8. `groth16::tests::delta_equal_gamma_vk_accepts_forged_proof` — the
   test vk has delta == gamma (no phase-2 contribution), so
   `A = α, B = β, C = -L(x)` verifies for arbitrary inputs; the same
   forgery fails once delta differs
9. `groth16::tests::bsb22_e2e::bsb22_e2e_verifies` — deterministic
   gnark fixture, positive path
10. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_mutated_public_input`
11. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_public_input_greater_than_field_size`
12. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_substituted_on_curve_commitment`
13. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_substituted_on_curve_pok`
14. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_swapped_commitment_and_pok`
15. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_identity_commitment_and_pok`
16. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_not_on_curve_commitment`
17. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_not_on_curve_pok`
18. `groth16::tests::bsb22_e2e::bsb22_e2e_rejects_tampered_commitment_key`
19. `groth16::tests::bsb22_e2e::bsb22_e2e_new_rejects_bsb22_vk`
20. `groth16::tests::bsb22_e2e::bsb22_e2e_new_with_commitment_rejects_standard_vk`
21. `groth16::tests::bsb22_e2e::bsb22_e2e_new_with_commitment_rejects_short_vk_ic`
22. `hash_to_field::tests::matches_gnark_empty` — gnark-crypto golden
    vector
23. `hash_to_field::tests::matches_gnark_abc` — golden vector
24. `hash_to_field::tests::matches_gnark_zero_g1` — golden vector
25. `hash_to_field::tests::matches_gnark_sequential` — golden vector
26. `hash_to_field::tests::reference_matches_rfc9380_vectors` —
    validates the RustCrypto reference expander against all 10 RFC
    9380 CFRG vectors
27. `hash_to_field::tests::expander_matches_reference_grid` —
    deterministic msg/dst-length grid vs that reference at L = 48
28. `hash_to_field::tests::prop_expander_bsb22_shape` — proptest,
    64/16-byte shape (`PROPTEST_CASES`, default 1000)
29. `hash_to_field::tests::prop_expander_max_msg` — proptest,
    187/1-byte shape
30. `hash_to_field::tests::prop_reduce_be_l48_matches_single_buffer`
    — proptest, production halved reduction vs arkworks'
    whole-buffer reduction
31. `hash_to_field::tests::reduce_be_l48_matches_single_buffer_at_bounds`
32. `hash_to_field::tests::reduce_be_l48_wraps_on_final_add` — r,
    r + 1 and the largest multiple of r below 2^384, where the final
    add wraps past r
33. `vk::gnark::tests::parse_bsb22_vk_shape`
34. `vk::gnark::tests::rejects_truncated_input`
35. `vk::gnark::tests::rejects_trailing_bytes`
36. `vk::gnark::tests::rejects_oversized_nb_k_without_allocating`
37. `vk::gnark::tests::rejects_multi_commitment`
38. `vk::gnark::tests::rejects_multi_commitment_keys`
39. `vk::gnark::tests::rejects_lockstep_mismatch`
40. `vk::gnark::tests::rejects_committed_public_inputs`
41. `vk::gnark::tests::bsb22_vk_to_rust_const_roundtrip` — includes the
    insecure-test-setup header, consts and compile guard
42. `vk::gnark::tests::bsb22_vk_to_rust_const_production_has_no_guard`
43. `vk::gnark::tests::bsb22_vk_to_rust_const_rejects_production_vk_with_delta_equal_gamma`
44. `vk::gnark::tests::bsb22_vk_to_rust_const_accepts_insecure_test_vk_with_delta_equal_gamma`
45. `vk::gnark::tests::generate_bsb22_vk_file_pins_proving_key_sha256`
    — the SHA-256 of an "abc" proving key file appears in the
    generated const
46. `vk::gnark::tests::generate_bsb22_vk_file_reports_io_error_for_missing_proving_key`
47. `vk::gnark::tests::generate_bsb22_vk_file_reports_io_error_for_missing_input`
48. `vk::setup::tests::proving_key_sha256_matches_known_vector` — FIPS
    180-2 "abc"
49. `vk::setup::tests::proving_key_sha256_streams_across_chunks` —
    multi-chunk file vs one-shot SHA-256
50. `vk::setup::tests::proving_key_sha256_reports_missing_file`
51. `vk::setup::tests::metadata_marks_insecure_test_setup_with_compile_guard`
52. `vk::setup::tests::metadata_production_has_no_compile_guard`
53. `vk::setup::tests::metadata_export_name_depends_on_vk_source` —
    two vks with the same const name export different symbols
54. `vk::setup::tests::find_setup_txts_reads_markers_between_other_bytes`
55. `vk::setup::tests::find_setup_txts_returns_empty_without_markers`
56. `vk::setup::tests::find_setup_txts_rejects_unterminated_marker`
57. `vk::setup::tests::find_setup_txts_rejects_malformed_fields`
58. `circom_vk_codegen::generates_const_with_vk_commitment_none`
59. `circom_vk_codegen::insecure_test_setup_emits_flag_header_and_compile_guard`
60. `circom_vk_codegen::production_setup_emits_flag_without_compile_guard`
61. `circom_vk_codegen::rejects_production_vk_with_delta_equal_gamma`
62. `circom_vk_codegen::rejects_empty_ic`
63. `circom_vk_codegen::rejects_empty_point_coordinates`
64. `readme_benchmarks::crate_docs_cu_table_matches_benchmarks` — pins
    the CU table in the src/lib.rs crate docs (rendered into README.md
    by cargo-rdme) to the BENCHMARKS.md totals
65. `bls12_381::tests::kat_proof_verifies` — arkworks vector, `verify`
    and `verify_unchecked`
66. `bls12_381::tests::sf_program_examples_proof_verifies` —
    solana-foundation/program-examples vector
67. `bls12_381::tests::kat_compressed_proof_verifies` — compressed
    proof, decompressed then verified
68. `bls12_381::tests::gt_one_matches_empty_pairing` — pins `GT_ONE_BE`
    to the empty pairing
69. `bls12_381::tests::rejects_pairing_result_with_only_last_byte_one` —
    raw result ends in `0x01` but is not the identity
70. `bls12_381::tests::g1_infinity_is_flagged_encoding` — `0x40`
    infinity is accepted, all-zero bytes are rejected by every syscall
71. `bls12_381::tests::rejects_identity_proof_points` — flagged infinity
    and zeros in A, B and C
72. `bls12_381::tests::infinity_pairs_are_neutral` — a pair with the
    point at infinity is neutral: `ic[0] = ∞` and input 0 give `L = ∞`,
    and `(α, β, ∞)` passes
73. `bls12_381::tests::rejects_non_canonical_uncompressed_coordinates` —
    `c + q` in any coordinate of G1 and G2 is rejected by `add`, `mul`
    and the pairing
74. `bls12_381::tests::rejects_flag_bits_on_uncompressed_points` —
    `0x80`/`0x40`/`0x20` on a finite point and every non-canonical
    infinity
75. `bls12_381::tests::rejects_public_input_ge_field_modulus` — `r` and
    `0xff…`: `verify` and `verify_unchecked` give different codes; `r - 1`
    passes `prepare_inputs`
76. `bls12_381::tests::is_less_than_bls12_381_field_size_be_bounds`
77. `bls12_381::tests::fr_modulus_constant_matches_ark` — pins
    `FR_MODULUS_BE` to `ark_bls12_381::Fr::MODULUS`
78. `bls12_381::tests::fq_modulus_constant_matches_ark` — pins
    `FQ_MODULUS_BE` to `ark_bls12_381::Fq::MODULUS`
79. `bls12_381::tests::prepare_inputs_matches_arkworks_msm`
80. `bls12_381::tests::rejects_proof_points_outside_subgroup` — G1 and
    G2, caught by the pairing syscall
81. `bls12_381::tests::add_accepts_point_outside_subgroup_mul_rejects` —
    why the pairing is the subgroup check for `L`
82. `bls12_381::tests::ic_outside_subgroup_fails_closed` — `ic[0]`
    outside the subgroup fails in the pairing, `ic[1]` in `mul`
83. `bls12_381::tests::rejects_wrong_vk_ic_length`
84. `bls12_381::tests::new_rejects_commitment_vk` — BSB22 over BLS12-381
    is not implemented
85. `bls12_381::tests::delta_equal_gamma_vk_accepts_forged_proof` — as
    the BN254 test 8
86. `bls12_381::tests::delta_equal_neg_gamma_vk_accepts_forged_proof` —
    `δ = −γ` is forgeable too, with `C = L`
87. `bls12_381::tests::rejects_mutated_public_input`
88. `bls12_381::tests::rejects_non_negated_proof_a`
89. `bls12_381::tests::rejects_off_curve_proof_point`
90. `bls12_381::tests::negate_g1_be_matches_arkworks`
91. `bls12_381::tests::rejects_swapped_proof_points` — A with C, and γ
    with δ in the vk
92. `bls12_381::tests::negate_g1_be_invalid_inputs_stay_invalid` — no
    invalid input negates to a point the syscalls accept
93. `bls12_381::tests::decompress_g1_rejects_invalid_encodings` —
    missing flags, bad infinity, `x >= q`, off curve, outside subgroup
94. `bls12_381::tests::decompress_g2_rejects_invalid_encodings` — same,
    per coordinate of `x`
95. `bls12_381::tests::decompress_matches_arkworks`
96. `bls12_381::tests::decompress_g1_rejects_non_canonical_x` —
    compressed `x + q`, both sort flags
97. `vk::gnark::bls12_381::tests::parse_plain_vk_layout`
98. `vk::gnark::bls12_381::tests::parsed_plain_vk_verifies_gnark_proof`
    — pairing on the host syscalls
99. `vk::gnark::bls12_381::tests::parse_bsb22_vk_commitment_key`
100. `vk::gnark::bls12_381::tests::rejects_truncated_or_trailing_bytes`
101. `vk::gnark::bls12_381::tests::rejects_multi_commitment_and_committed_public_inputs`
     — as the BN254 parser
102. `vk::gnark::bls12_381::tests::rejects_off_curve_points`
103. `vk::gnark::bls12_381::tests::rejects_points_outside_subgroup`
104. `vk::gnark::bls12_381::tests::rejects_non_canonical_coordinates` —
     every coordinate of G1 and G2 plus `q`
105. `vk::gnark::bls12_381::tests::rejects_compression_flag` — α, β, γ,
     δ (G1 and G2) and K entries
106. `vk::gnark::bls12_381::tests::rejects_infinity_except_in_k` — α, β
     and δ in G1 and G2, γ and the commitment key
107. `vk::gnark::bls12_381::tests::delta_equal_gamma_vk_is_forgeable_and_rejected_for_production`
108. `vk::gnark::bls12_381::tests::delta_equal_neg_gamma_vk_is_forgeable_and_rejected_for_production`
     — the bytes differ from γ, the codegen still refuses it
109. `vk::gnark::bls12_381::tests::rejects_vk_of_other_curve` — a BN254
     vk.bin in the BLS12-381 parser and the reverse
110. `vk::gnark::bls12_381::tests::bls12_381_vk_to_rust_const_roundtrip`
111. `vk::gnark::bls12_381::tests::generate_vk_file_pins_proving_key_sha256`

The numbering continues with the BLS12-381 tests (`bls12-381` feature,
host syscalls from `solana-bls12-381-syscall`): 65–96 are the verifier
(`src/bls12_381/tests.rs`, vectors from `tests/bls12-381-kat-gen/kat.rs`),
97–111 the gnark vk parser and generator. The KAT file is generated
by `tests/bls12-381-kat-gen` (arkworks 0.6, standalone crate):

```sh
cargo run --manifest-path tests/bls12-381-kat-gen/Cargo.toml > tests/bls12-381-kat-gen/kat.rs
rustfmt --edition 2021 tests/bls12-381-kat-gen/kat.rs
```

The generator is deterministic; `just check-kat` (not part of `just ci`)
regenerates the file into a temporary path and fails if it differs from
the committed one.

### Circom proof conversion (tests/circom_proof_conversion.rs)

`cargo test -p groth16-solana --features circom --test circom_proof_conversion`

These also run with `cargo test --workspace`, where the rust-vk member
enables `circom`. The converter accepts circom-prover's integer
coordinates and validates them as Arkworks 0.6 points.

1. `converts_generators_to_expected_verifier_bytes`
2. `preserves_points_at_infinity`
3. `rejects_coordinate_larger_than_32_bytes`
4. `rejects_coordinate_equal_to_base_field_modulus`
5. `rejects_g1_point_off_curve`
6. `rejects_g2_point_off_curve`

### FFI differential tests (tests/gnark-ffi, requires Go)

`cargo test -p groth16-solana-gnark-ffi`, plus `go test ./...` in
`tests/gnark-ffi/gnark-fixture` for the Go side. Each Rust test
generates fresh proofs and confirms gnark's own verifier accepts them
first.

1. `tests::variant_1_verifies`
2. `tests::variant_2_verifies`
3. `tests::variant_3_verifies`
4. `tests::variant_1_rejects_mutated_public_input`
5. `tests::variant_2_rejects_mutated_commitment`
6. `tests::variant_3_rejects_mutated_pok`
7. `tests::variant_1_rejects_cross_proof_commitment_and_pok`
8. `bind::bindgen_test_layout_C_ProveResult` — bindgen-generated
   struct-layout check
9. `hash_to_field::matches_gnark_bsb22_shape` — 1M-case differential
   proptest vs gnark-crypto through cgo
10. `hash_to_field::matches_gnark_odd_offsets` — 1M-case differential
    proptest, non-block-aligned lengths
11. Go: `TestVariantsCompileProveVerify` — gnark-only
    compile/prove/verify smoke test
12. Go: `TestHashToFieldGoldenVectors` — prints the golden vectors
    baked into `src/hash_to_field.rs`
13. Go: `TestGenerateIsDeterministic` — bench-generator determinism,
    proving keys included
14. Go: `TestGenerateBLS12381IsDeterministic` — the same for the
    BLS12-381 sets (`benchgen -curve bls12-381`)

### Mollusk program tests (tests/program, requires Go + Solana toolchain)

Build the .so first; do not use `cargo test-sbf` for the bench, it
overwrites the profiled build:

```sh
cargo build-sbf --manifest-path tests/program/Cargo.toml -- --features profile-program
cargo test -p bsb22-integration-program --test failing --test setup_txt
cargo test -p bsb22-integration-program --test bench_cu -- --ignored --nocapture
```

The baked vks come from a seeded gnark setup, so they are generated
as `SetupKind::InsecureTest` and the crate enables its
`insecure-test-setup` feature by default. Each `failing.rs` test pins
the exact `ProgramError` the client sees.

1. `rejects_unknown_selector`
2. `rejects_empty_instruction_data`
3. `rejects_wrong_payload_length` — one byte short and one byte long,
   all 8 variants
4. `rejects_cross_mode_payload` — BSB22 payload on a plain selector
   and vice versa
5. `rejects_mutated_public_input`
6. `rejects_non_negated_proof_a`
7. `rejects_off_curve_proof_point`
8. `rejects_public_input_ge_field_modulus`
9. `rejects_proof_for_different_vk`
10. `rejects_swapped_public_inputs`
11. `rejects_mutated_public_input_bsb22`
12. `rejects_substituted_on_curve_commitment`
13. `rejects_off_curve_commitment`
14. `rejects_mutated_pok`
15. `rejects_swapped_commitment_and_pok`
16. `offsets_match_program_layout` — guards the test-side offsets
    against instruction-format drift
17. `setup_txt_readable_from_program_binary` (`setup_txt.rs`) — reads
    the exported `*_SETUP_TXT` markers back from the built .so: one
    per vk, all flagged insecure, each with the SHA-256 of its
    fixture pk.bin
18. `bench_cu` (`--ignored`) — executes all 8 variants successfully
    under mollusk and regenerates BENCHMARKS.md

Deploy tooling reads the same markers with
`vk::setup::find_setup_txts`, from a local build or a
`solana program dump`; `strings program.so | grep -A7 "BEGIN GROTH16 VK SETUP"`
shows them by hand.

### Mollusk BLS12-381 program tests (tests/program-bls12-381, requires Go + Solana toolchain)

A standalone crate: not a workspace member (`exclude` in the root
`Cargo.toml`, empty `[workspace]` in the crate), with its own
`Cargo.lock`, because it needs `mollusk-svm =0.13.4` with
`solana-bpf-loader-program =4.0.0` (Agave 4.0 registers the SIMD-0388
curve syscalls; mollusk 0.3 in `tests/program` does not). Its
`rust-version` must stay at 1.89 or lower, the rustc of platform-tools
v1.52: a higher one makes `cargo build-sbf` refuse the manifest. Fmt
and clippy for it and for `tests/bls12-381-kat-gen` run through
`just fmt-check-standalone` and `just clippy-standalone`, since the
workspace-wide recipes do not reach them.

```sh
just test-program-bls   # build-sbf, then verify.rs and failing.rs
just bench-bls          # regenerates BENCHMARKS-bls12-381.md
```

mollusk runs `agave-bls12-381`, the host tests run Anza's
`solana-bls12-381-syscall` (blst), so the key negatives are repeated on
SBF; `failing.rs` pins each error code and also runs the vector through
the host verifier, which must return the same code. Each `failing.rs`
test pins the exact `ProgramError`.

verify.rs:

1. `gnark_fixtures_verify` — gnark plain sets, 1/2/4/8 inputs
2. `kat_verifies` — arkworks vector (inputs `[15, r - 2, 0]`) through
   `verify` and `verify_unchecked`; needs the syscall's scalar-first
   `mul` argument order
3. `decompression_matches_arkworks_vectors` — G1 and G2, via return data

failing.rs:

1. `rejects_unknown_selector`
2. `rejects_empty_instruction_data`
3. `rejects_wrong_payload_length` — one byte short and one byte long,
   every verify and decompress variant
4. `rejects_mutated_public_input`
5. `rejects_swapped_public_inputs`
6. `rejects_non_negated_proof_a`
7. `rejects_off_curve_proof_point` — A, B and C
8. `rejects_swapped_proof_points`
9. `rejects_pairing_result_with_only_last_byte_one` — the whole `Gt`
   result is compared
10. `rejects_zero_bytes_instead_of_infinity`
11. `rejects_infinity_proof_points`
12. `rejects_non_canonical_proof_encodings` — `c + q` coordinates, stray
    flag bits and non-canonical infinity in A, B and C
13. `rejects_public_input_ge_field_modulus` — `r`, `r + 1`, `0xff…`:
    `verify` fails the range check, `verify_unchecked` fails in the
    `mul` syscall
14. `accepts_largest_scalar_up_to_pairing` — `r - 1` reaches the pairing
15. `rejects_proof_points_outside_subgroup` — G1 and G2
16. `decompress_g1_rejects_invalid_encodings`
17. `decompress_g2_rejects_invalid_encodings`

bench_cu.rs:

1. `bench_cu` (`--ignored`) — executes every variant under mollusk and
   regenerates BENCHMARKS-bls12-381.md (CU per instruction, toolchain
   versions in the header).
   It also fails when the BLS12-381 table in the `src/lib.rs` crate docs
   differs from the measured totals; edit the table and run `just readme`.

### Circom end-to-end (tests/rust-vk, requires npm + circom)

`npm install && npm run build-all` in `tests/rust-vk`, then
`cargo test -p rust-vk-integration-test`.

1. `test_compressed_account_proof_with_groth16_solana` — checks the
   zkey's SHA-256 against `VERIFYINGKEY_PROVING_KEY_SHA256`, builds a
   compressed-account Merkle-proof witness, proves with circom-prover,
   and verifies with the vk const generated by `vk::circom` in
   `build.rs`
