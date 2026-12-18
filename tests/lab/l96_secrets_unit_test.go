//go:build lab

package lab

import (
	"slices"
	"testing"
)

// The values below are invented sentinels, never a real secret. A failure message names a position, not a value.

func TestEvidenceSecretsHoldTheRunsOwn(t *testing.T) {
	runSeedsMu.Lock()
	saved := runExtraSecretsList
	runExtraSecretsList = nil
	runSeedsMu.Unlock()
	t.Cleanup(func() {
		runSeedsMu.Lock()
		runExtraSecretsList = saved
		runSeedsMu.Unlock()
	})

	const own, other = "l96-sentinel-own", "l96-sentinel-hash"
	minted := []string{"minted-by-port49d"}

	if got := withRunSecrets(minted); !slices.Equal(got, minted) {
		t.Fatalf("with no run secrets the list changed: %d entries", len(got))
	}
	addRunSecret(own)
	addRunSecret(other)
	addRunSecret(own) // twice is once
	addRunSecret("")  // an empty value would match everything; it is never added
	got := withRunSecrets(minted)
	for _, want := range []string{own, other, minted[0]} {
		if !slices.Contains(got, want) {
			t.Fatalf("the evidence list lacks an expected secret (%d entries)", len(got))
		}
	}
	if n := len(got); n != 3 {
		t.Fatalf("the evidence list has %d entries, want 3 (no duplicate, no empty)", n)
	}
	if slices.Contains(got, "") {
		t.Fatal("an empty secret reached the evidence list")
	}
	// The caller's slice is not written through.
	if len(minted) != 1 || minted[0] != "minted-by-port49d" {
		t.Fatal("withRunSecrets changed its argument")
	}
	if !slices.Contains(runExtraSecrets(), own) {
		t.Fatal("runExtraSecrets lacks the value")
	}
}
