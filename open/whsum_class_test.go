package open

import (
	"testing"

	"github.com/CarboniBank/green-verifier/whsum/whsumcheck"
)

// EVERY Wh SUM A VERDICT COMPARES GOES THROUGH whsum (the overflow class): no bare int64 `+=` or `+` in the open
// verifier's sources. The empty case is meaningful because the checker errors on a package it cannot type-check.
func TestTheOpenVerifierAddsEnergyOnlyThroughWhsum(t *testing.T) {
	bare, err := whsumcheck.BareSums(".", "open")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bare {
		t.Errorf("a bare int64 sum at %s: route it through whsum (a verifier must never wrap)", b)
	}
}
