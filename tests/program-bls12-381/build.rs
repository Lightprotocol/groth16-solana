// Regenerate the BLS12-381 plain fixture sets ({1,2,4,8} public inputs)
// into OUT_DIR with the deterministic gnark generator, then bake each
// verifying key as a `pub const` source file that `src/lib.rs`
// includes. Same scheme as tests/program/build.rs; requires Go.
//
// The seeded setup makes the toxic waste public, so each vk is
// generated as `SetupKind::InsecureTest`.

use groth16_solana::vk::gnark::bls12_381::generate_vk_file;
use groth16_solana::vk::setup::{ProvingKeySource, SetupKind};
use std::path::PathBuf;
use std::process::Command;

const PUBLIC_INPUT_COUNTS: [usize; 4] = [1, 2, 4, 8];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gnark_dir = manifest_dir
        .parent()
        .unwrap()
        .join("gnark-ffi")
        .join("gnark-fixture");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let fixture_dir = out_dir.join("bench-fixtures");

    if Command::new("go").arg("version").status().is_err() {
        println!(
            "cargo:warning=`go` not found in PATH; tests/program-bls12-381 requires the Go toolchain"
        );
        panic!("missing Go toolchain");
    }

    let status = Command::new("go")
        .current_dir(&gnark_dir)
        .args(["run", "./cmd/benchgen", "-curve", "bls12-381"])
        .arg(&fixture_dir)
        .status()
        .expect("run `go run ./cmd/benchgen`");
    assert!(status.success(), "benchgen failed with {status}");

    for n in PUBLIC_INPUT_COUNTS {
        let label = format!("bls12_381_plain_{n}");
        generate_vk_file(
            fixture_dir.join(format!("{label}_vk.bin")),
            &out_dir,
            &format!("vk_plain_{n}.rs"),
            &format!("VK_PLAIN_{n}"),
            SetupKind::InsecureTest,
            ProvingKeySource::File(&fixture_dir.join(format!("{label}_pk.bin"))),
        )
        .unwrap_or_else(|e| panic!("generate vk const for {label}: {e:?}"));
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../gnark-ffi/gnark-fixture/bench");
    println!("cargo:rerun-if-changed=../gnark-ffi/gnark-fixture/cmd/benchgen");
    println!("cargo:rerun-if-changed=../gnark-ffi/gnark-fixture/go.mod");
    println!("cargo:rerun-if-changed=../gnark-ffi/gnark-fixture/go.sum");
}
