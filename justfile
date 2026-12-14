# groth16-solana workspace

export RUST_BACKTRACE := env_var_or_default("RUST_BACKTRACE", "0")

default:
    @just --list

# === Rust workspace ===

build:
    cargo build --workspace

build-release:
    cargo build --release --workspace

check:
    cargo check --workspace

check-all:
    cargo check --workspace --all-targets

# === CI ===

# The full CI sequence; CI sets PROPTEST_CASES=1000000 to soak the
# hash_to_field proptests (local default: 1000). The profiled .so must
# exist before test-workspace because the mollusk failing.rs tests
# load it.

# The BLS12-381 SBF program (tests/program-bls12-381) is outside the
# workspace: it builds, tests and benches through its own recipes.

# Everything CI runs after toolchain setup
ci: lint check-nostd build-circuit build build-program-profiled test-workspace test-unit test-program-bls bench check-benchmarks bench-bls check-benchmarks-bls

# Compile the rust-vk test circuit and generate its keys (requires npm + circom)
build-circuit:
    cd tests/rust-vk && npm install && npm run build-all

# Fail on uncommitted BENCHMARKS.md changes (bench regenerates it)
check-benchmarks:
    git diff --exit-code BENCHMARKS.md

# Fail on uncommitted BENCHMARKS-bls12-381.md changes (bench-bls regenerates it)
check-benchmarks-bls:
    git diff --exit-code BENCHMARKS-bls12-381.md

# Regenerate the BLS12-381 known-answer vectors into a temporary file and
# fail if they differ from the committed tests/bls12-381-kat-gen/kat.rs.
# Not part of `ci`: run it after changing the generator.
check-kat:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp=$(mktemp)
    trap 'rm -f "$tmp"' EXIT
    cargo run --quiet --manifest-path tests/bls12-381-kat-gen/Cargo.toml > "$tmp"
    rustfmt --edition 2021 "$tmp"
    cmp "$tmp" tests/bls12-381-kat-gen/kat.rs

# === Tests (per-suite test list in CLAUDE.md) ===

# The workspace run reaches the `circom-vk`-gated codegen tests only
# through tests/rust-vk's dev-dependency, so `test` chains the
# all-features unit run, mirroring CI.

# Workspace tests plus the all-features unit run
test: test-workspace test-unit

test-workspace:
    cargo test --workspace

# Unit + codegen tests with every feature enabled
test-unit:
    cargo test -p groth16-solana --features "bsb22 gnark-vk circom-vk bls12-381"

# FFI differential tests against gnark (requires Go)
test-ffi:
    cargo test -p groth16-solana-gnark-ffi

# Go-side fixture tests: gnark smoke test + generator determinism
test-go:
    cd tests/gnark-ffi/gnark-fixture && go test ./...

# Mollusk negative tests for every verifier variant, plus the vk setup
# markers read back from the .so
test-program: build-program
    cargo test -p bsb22-integration-program --test failing --test setup_txt

# === SBF program (tests/program) ===

# build.rs regenerates the gnark fixtures, so both builds need the Go
# toolchain. The profiled .so runs only under mollusk with the
# profiling syscalls registered; do not deploy it.

# Plain SBF build of the verifier program into target/deploy
build-program:
    cargo build-sbf --manifest-path tests/program/Cargo.toml

# Profiled SBF build for the CU bench
build-program-profiled:
    cargo build-sbf --manifest-path tests/program/Cargo.toml -- --features profile-program

# === BLS12-381 SBF program (tests/program-bls12-381) ===

# Standalone crate on mollusk-svm 0.13.4 (Agave 4.0, which executes the
# SIMD-0388 curve syscalls); build.rs needs the Go toolchain like
# tests/program. Its Cargo.lock is separate from the workspace's.

# SBF build of the BLS12-381 verifier program
build-program-bls:
    cargo build-sbf --manifest-path tests/program-bls12-381/Cargo.toml

# Mollusk tests: verification on every variant plus the negatives
test-program-bls: build-program-bls
    cargo test --manifest-path tests/program-bls12-381/Cargo.toml --test verify --test failing

# Regenerate BENCHMARKS-bls12-381.md with the mollusk CU bench
bench-bls: build-program-bls
    cargo test --manifest-path tests/program-bls12-381/Cargo.toml --test bench_cu -- --ignored --nocapture

# === Bench ===

# Regenerate BENCHMARKS.md with the mollusk CU profiler
bench: build-program-profiled
    cargo test -p bsb22-integration-program --test bench_cu -- --ignored --nocapture

# === Formatting and linting ===

# Format check, clippy, feature-matrix compile, README sync
lint: fmt-check clippy fmt-check-standalone clippy-standalone check-features check-readme

format: fmt

fmt:
    cargo fmt --all
    for m in {{ standalone }}; do cargo fmt --manifest-path $m/Cargo.toml; done

fmt-check:
    cargo fmt --all -- --check

# No workspace member enables `bls12-381`, so the second run lints the
# BLS12-381 code of the root crate.
clippy:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p groth16-solana --all-targets --features "bsb22 gnark-vk circom-vk bls12-381" -- -D warnings

# Crates outside the workspace (see `exclude` in Cargo.toml): the
# workspace-wide fmt/clippy above do not reach them.
standalone := "tests/program-bls12-381 tests/bls12-381-kat-gen"

fmt-check-standalone:
    for m in {{ standalone }}; do cargo fmt --manifest-path $m/Cargo.toml -- --check; done

clippy-standalone:
    for m in {{ standalone }}; do cargo clippy --manifest-path $m/Cargo.toml --all-targets -- -D warnings; done

# Prove the solana-target dependency graph is really no_std: compile
# against a sysroot containing only core and alloc (nightly build-std)
# for a BPF target spec with os = "solana" (ci/solana-nostd.json), so
# the cfg(target_os = "solana") branch is active and any std usage
# anywhere in the dep graph fails with E0463. Neither host builds nor
# `cargo build-sbf` can catch this: both sysroots ship a std crate
# (platform-tools' is a stub, but it links). Only the on-chain surface
# is checked; the build-time/host features (circom-vk, gnark-vk,
# circom) don't need to be no_std and are excluded.
#
# Requires: rustup toolchain install nightly --component rust-src

nostd_check := "cargo +nightly check -p groth16-solana --target ci/solana-nostd.json -Z build-std=core,alloc -Z json-target-spec"

# Compile the on-chain feature surface against a core+alloc-only sysroot
check-nostd:
    {{ nostd_check }}
    {{ nostd_check }} --features bsb22
    {{ nostd_check }} --features bls12-381

# Compile groth16-solana with no features, each feature alone, and all features
check-features:
    cargo check -p groth16-solana
    cargo check -p groth16-solana --features circom-vk
    cargo check -p groth16-solana --features gnark-vk
    cargo check -p groth16-solana --features circom
    cargo check -p groth16-solana --features bsb22
    cargo check -p groth16-solana --features bsb22-test
    cargo check -p groth16-solana --features bls12-381
    cargo check -p groth16-solana --features "gnark-vk bls12-381"
    cargo check -p groth16-solana --all-features

# === README generation (cargo-rdme) ===

# Regenerate README.md from the src/lib.rs crate docs
readme:
    cargo rdme --force

# Fail when README.md is out of sync with the src/lib.rs crate docs
check-readme:
    #!/usr/bin/env bash
    set -euo pipefail
    # --locked: a fresh resolve pulls deps whose MSRV exceeds the
    # pinned CI toolchain; cargo-rdme's own lockfile compiles on it.
    # --version: cargo-rdme 2.2.3 requires rustc 1.96, above that
    # toolchain.
    command -v cargo-rdme >/dev/null || cargo install --locked cargo-rdme --version 2.1.0
    cargo rdme --check

# === Maintenance ===

clean:
    cargo clean
