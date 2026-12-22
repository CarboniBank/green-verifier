// Package merkle is A2 §2's Merkle construction: the one rule every anchored count-plus-root uses — the
// period release's `released_root` (A2 §3.6), the corrections' effects roots, the storage roots — and the
// one the open verifier checks an inclusion proof against (A2 §10.1). It is a leaf: the registry's writers
// and the third party's verifier resolve through the same bytes.
package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"golang.org/x/text/unicode/norm"
)

// Root is A2 §2's Merkle construction, the one rule every anchored count-plus-root uses:
// RFC 6962 domain separation over the member strings sorted ascending as UTF-8 NFC —
// `leaf = SHA-256(0x00 ‖ member)`, `node = SHA-256(0x01 ‖ left ‖ right)` — an odd node PROMOTED,
// never duplicated (duplication is the CVE-2012-2459 forgery), a one-member set's root the leaf
// itself with no node computed, and the empty set's root SHA-256("") with no prefix at all.
//
// `‖` is byte concatenation and a node's operands are the 32 RAW digest bytes, never their hex
// renderings: over the published three-member vector the hex form gives c5ad55… where the rule
// gives 9d2f78…, and a root is regulator-signed (`released_root`) and serves inclusion proofs
// forever, so the reading is frozen (A2 §2). The sort is over the member strings, never over
// the leaf digests. Returns the `sha256:<lowercase hex>` rendering every hash column stores.
func Root(members []string) string {
	sum := RootBytes(members)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Ordered is the member list in the order Root takes it: each member NFC-normalised, then sorted
// ascending by byte. It is the order A2 §3.6 requires the archived leaf list to carry — "the exact
// order that produced the signed root" — and it is computed here, never taken from a database
// ORDER BY, whose collation is the server's locale (glibc ignores `-` at the first level).
func Ordered(members []string) []string {
	sorted := make([]string, len(members))
	for i, m := range members {
		sorted[i] = norm.NFC.String(m)
	}
	sort.Strings(sorted)
	return sorted
}

// RootBytes is Root as the 32 raw bytes.
func RootBytes(members []string) [32]byte {
	if len(members) == 0 {
		return sha256.Sum256(nil)
	}
	sorted := Ordered(members)
	level := make([][32]byte, len(sorted))
	for i, m := range sorted {
		level[i] = leaf(m)
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i+1 < len(level); i += 2 {
			next = append(next, node(level[i], level[i+1]))
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1]) // promoted, unchanged
		}
		level = next
	}
	return level[0]
}

func leaf(member string) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write([]byte(member))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func node(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
