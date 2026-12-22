package didres

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/multibase"
)

func doc(t *testing.T, id string, k ed25519.PublicKey) map[string]any {
	t.Helper()
	enc, err := multibase.EncodeMulticodecEd25519(k)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": id,
		"verificationMethod": []any{map[string]any{"id": id + "#key-1", "type": "Multikey", "controller": id, "publicKeyMultibase": enc}},
		"assertionMethod":    []any{id + "#key-1"}}
}

// Each version runs from its own ValidFrom to its successor's, whatever order the caller supplies; before the first
// nothing resolves.
func TestTheVersionInForceResolves(t *testing.T) {
	k1, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k2, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := "did:hedera:testnet:z6Mk_0.0.7"
	t0 := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	vs := []Version{{ValidFrom: t1, Document: doc(t, id, k2)}, {ValidFrom: t0, Document: doc(t, id, k1)}}
	for _, c := range []struct {
		at   time.Time
		want ed25519.PublicKey
	}{{t0, k1}, {t1.Add(-time.Nanosecond), k1}, {t1, k2}} {
		got, err := KeyAt(vs, c.at)
		if err != nil || !got.Equal(c.want) {
			t.Fatalf("at %s: %v %v", c.at, got, err)
		}
	}
	if _, err := KeyAt(vs, t0.Add(-time.Nanosecond)); err == nil {
		t.Fatal("an instant before the genesis resolved a key")
	}
}
