package multibase

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// The multibase specification's own worked example for base58btc: the `z` prefix names the
// base, and the body is bitcoin-alphabet base58. Using a PUBLISHED vector rather than a
// round-trip against our own encoder is the point — a round-trip proves the two halves agree
// with each other, not that either agrees with the standard the column is written in.
func TestDecodeMultibaseAgainstThePublishedVector(t *testing.T) {
	got, err := Decode("z2NEpo7TZRRrLZSi2U")
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if string(got) != "Hello World!" {
		t.Errorf("Decode() = %q, want %q", got, "Hello World!")
	}
}

// Leading zero bytes are the classic base58 defect: they carry no value in the big-integer
// body and are encoded positionally as leading '1's. An implementation that forgets them
// returns a SHORT key, which then fails ed25519.Verify's size check — reaching the operator
// as BATCH_SIGNATURE_INVALID for a key that was registered correctly.
func TestDecodeMultibasePreservesLeadingZeroBytes(t *testing.T) {
	got, err := Decode("z111" + "2NEpo7TZRRrLZSi2U")
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(got) < 3 || !bytes.Equal(got[:3], []byte{0, 0, 0}) {
		t.Errorf("leading bytes = %v, want three zero bytes", got)
	}
}

func TestDecodeMultibaseRejectsAnUnknownBase(t *testing.T) {
	// 'f' is base16 in multibase. We accept exactly one base, and an unannounced change of
	// base must be refused rather than silently mis-decoded into a wrong key.
	if _, err := Decode("f48656c6c6f"); err == nil {
		t.Fatal("Decode() error = nil for a non-base58btc prefix")
	}
}

func TestParseOperatorKeyRejectsAKeyOfTheWrongSize(t *testing.T) {
	// ed25519.Verify PANICS on a wrong-sized key, and this value comes from the database —
	// so the size gate belongs here, before the key ever reaches the verifier.
	if _, err := ParseEd25519("z2NEpo7TZRRrLZSi2U"); err == nil {
		t.Fatal("ParseEd25519() error = nil for a 12-byte key")
	}
}

func TestParseOperatorKeyAcceptsARealEd25519Key(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseEd25519(Encode(pub))
	if err != nil {
		t.Fatalf("ParseEd25519() error = %v", err)
	}
	if !bytes.Equal(got, pub) {
		t.Errorf("round trip lost the key")
	}
}

// The did:key specification's Ed25519 vector: public key
// 2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6 renders as
// z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK — the multicodec-prefixed form a Multikey
// verification method carries, which a bare-key encoding of the same bytes does not produce.
func TestEncodeMulticodecEd25519MatchesTheDIDKeyVector(t *testing.T) {
	raw, err := hex.DecodeString("2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6")
	if err != nil {
		t.Fatal(err)
	}
	got, err := EncodeMulticodecEd25519(ed25519.PublicKey(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got != "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" {
		t.Fatalf("got %s", got)
	}
	if bare := Encode(raw); bare == got {
		t.Fatal("the multicodec form must differ from the bare-key form")
	}
	if _, err := EncodeMulticodecEd25519(ed25519.PublicKey(raw[:31])); err == nil {
		t.Fatal("a 31-byte key was encoded")
	}
}

func TestAMultikeyRoundTripsAndTheBareFormIsRefused(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := EncodeMulticodecEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseMulticodecEd25519(mk)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseMulticodecEd25519(Encode(pub)); err == nil {
		t.Fatal("the bare-key form parsed as a Multikey")
	}
}
