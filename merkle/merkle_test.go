package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// A2 §2's golden vector: three correction_hour_effects rows, deliberately odd so promotion is
// exercised, worked to the root in the document. The bytes are the document's; a construction
// that differs on the leaf prefix, the odd node or the operand form differs here.
var vectorMembers = []string{
	"2026-07-01T10:00:00Z|11111111-1111-4111-8111-111111111111|9000|8000|1000|0|7501-8500|7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c",
	"2026-07-01T11:00:00Z|22222222-2222-4222-8222-222222222222|9000|8600|0|400|null|a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
	"2026-07-01T12:00:00Z|33333333-3333-4333-8333-333333333333|9000|8700|300|0|8701-9000|3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e",
}

func TestTheThreeMemberVectorReproducesToTheRoot(t *testing.T) {
	if got := Root(vectorMembers); got != "sha256:281ea88978a28381d4ac327105fa9b944d6dd17ff4bf8a1ed61ae317d62cb202" {
		t.Fatalf("root = %s", got)
	}
	// The intermediate lines the document prints, so a divergence names the level.
	if l := hex.EncodeToString(func() []byte { b := leaf(vectorMembers[0]); return b[:] }()); l != "f52f86072e7430c5d46a4f3e459a9cd197f8c5093edcb3724d6e08e16bb8eb89" {
		t.Fatalf("leaf[0] = %s", l)
	}
	n := node(leaf(vectorMembers[0]), leaf(vectorMembers[1]))
	if hex.EncodeToString(n[:]) != "59221705eaa7ff04d2b3d55533e640b019fe1c987b9fd06df3cc7436b85f9e25" {
		t.Fatalf("node = %x", n)
	}
	// The sort is over the member STRINGS: the same set in any order gives the same root.
	if got := Root([]string{vectorMembers[2], vectorMembers[0], vectorMembers[1]}); got != Root(vectorMembers) {
		t.Fatal("the root depends on the input order")
	}
}

// The three counter-vectors A2 §2 names, each a construction that is self-consistent and wrong.
// Each must FAIL to reproduce the root — differ, and in the named direction.
func TestTheCounterVectorsAreRefused(t *testing.T) {
	// (1) the duplicated singleton: pairing a lone leaf with a copy of itself.
	single := vectorMembers[:1]
	if got := Root(single); got != "sha256:f52f86072e7430c5d46a4f3e459a9cd197f8c5093edcb3724d6e08e16bb8eb89" {
		t.Fatalf("singleton root = %s; the root of a one-member set is the leaf itself", got)
	}
	l := leaf(single[0])
	dup := node(l, l)
	if hex.EncodeToString(dup[:]) != "e01d2459170f149e4a4c4f90457a1b5ae0a98410cbf74dad44fee616d23adf95" {
		t.Fatalf("the duplicated-singleton counter-vector is not the document's: %x", dup)
	}
	if "sha256:"+hex.EncodeToString(dup[:]) == Root(single) {
		t.Fatal("the construction duplicates a lone leaf — the CVE-2012-2459 shape")
	}
	// (2) hex-string node operands: concatenating the 64-character renderings instead of the
	// 32 raw bytes. Self-consistent, and a different root.
	hexNode := func(a, b [32]byte) [32]byte {
		return sha256.Sum256(append(append([]byte{0x01}, []byte(hex.EncodeToString(a[:]))...), []byte(hex.EncodeToString(b[:]))...))
	}
	l0, l1, l2 := leaf(vectorMembers[0]), leaf(vectorMembers[1]), leaf(vectorMembers[2])
	hexRoot := hexNode(hexNode(l0, l1), l2)
	if hex.EncodeToString(hexRoot[:]) != "8946f2879704380e5e38196f7364bc2e1e916bc1eec942a4ec6de1771a4d2d62" {
		t.Fatalf("the hex-operand counter-vector is not the document's: %x", hexRoot)
	}
	if "sha256:"+hex.EncodeToString(hexRoot[:]) == Root(vectorMembers) {
		t.Fatal("the construction concatenates hex renderings, not raw digest bytes")
	}
	// (3) the empty set: SHA-256("") with no domain-separation prefix — not SHA-256(0x00), not
	// a leaf over the empty string.
	if got := Root(nil); got != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty root = %s", got)
	}
	if e := leaf(""); "sha256:"+hex.EncodeToString(e[:]) == Root(nil) {
		t.Fatal("the empty root carried a leaf prefix")
	}
}

// Members are NFC-normalised before the sort, as JCS normalises keys: two renderings of one
// string are one member.
func TestMembersAreNormalisedBeforeSorting(t *testing.T) {
	composed := "EG-0001-F01-M01-SOLAR-20260701T10-B01-é"    // é precomposed
	decomposed := "EG-0001-F01-M01-SOLAR-20260701T10-B01-é" // e + combining acute
	if Root([]string{composed}) != Root([]string{decomposed}) {
		t.Fatal("NFC-equivalent members produced different roots")
	}
}
