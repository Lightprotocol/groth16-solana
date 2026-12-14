package bench

// Determinism gate for the fixture generator. The whole design of
// tests/program rests on GenerateAll producing byte-identical
// output on every run (the SBF program build and the host test build
// each regenerate the fixtures independently and must agree). If a
// gnark upgrade starts drawing randomness concurrently or outside
// crypto/rand.Reader, this test fails.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateIsDeterministic(t *testing.T) {
	// 4 plain sets x 6 files + 4 bsb22 sets x 8 files
	assertDeterministic(t, GenerateAll, 4*6+4*8)
}

func TestGenerateBLS12381IsDeterministic(t *testing.T) {
	// 4 plain sets x 6 files + 1 bsb22 set x 8 files
	assertDeterministic(t, GenerateAllBLS12381, 4*6+1*8)
}

func assertDeterministic(t *testing.T, generate func(string) error, want int) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	if err := generate(dirA); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := generate(dirB); err != nil {
		t.Fatalf("second run: %v", err)
	}

	entries, err := os.ReadDir(dirA)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no fixture files generated")
	}
	if len(entries) != want {
		t.Fatalf("expected %d fixture files, got %d", want, len(entries))
	}

	for _, e := range entries {
		a, err := os.ReadFile(filepath.Join(dirA, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dirB, e.Name()))
		if err != nil {
			t.Fatalf("%s missing from second run: %v", e.Name(), err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between runs (%d vs %d bytes)", e.Name(), len(a), len(b))
		}
	}
}
