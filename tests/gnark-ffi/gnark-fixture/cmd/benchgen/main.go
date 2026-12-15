// benchgen writes the deterministic Groth16 bench fixture sets into
// the directory given as the single argument. Invoked by
// tests/program/build.rs:
//
//	go run ./cmd/benchgen <out-dir>
//
// `-curve bls12-381` writes the BLS12-381 sets instead
// (bench.GenerateAllBLS12381).
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/lightprotocol/groth16-solana/tests/gnark-ffi/gnark-fixture/bench"
)

func main() {
	curve := flag.String("curve", "bn254", "bn254 or bls12-381")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: benchgen [-curve bn254|bls12-381] <out-dir>")
		os.Exit(2)
	}
	generate := bench.GenerateAll
	switch *curve {
	case "bn254":
	case "bls12-381":
		generate = bench.GenerateAllBLS12381
	default:
		fmt.Fprintf(os.Stderr, "benchgen: unknown curve %q\n", *curve)
		os.Exit(2)
	}
	if err := generate(flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "benchgen:", err)
		os.Exit(1)
	}
}
