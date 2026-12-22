package merkle

import (
	"encoding/hex"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Proof is an inclusion proof under A2 §2's construction: the member's position in the ordered member list and the
// sibling digests from its leaf up, `sha256:<hex>` each. A promoted node consumes no sibling, so a verifier needs the
// set's size beside the proof — the approval states it as `released_count` (A2 §3.6).
type Proof struct {
	LeafIndex int
	Siblings  []string
}

// ProofFor builds member's inclusion proof in members; ok is false when member is not one of them.
func ProofFor(members []string, member string) (Proof, bool) {
	sorted := Ordered(members)
	target := norm.NFC.String(member)
	idx := -1
	for i, m := range sorted {
		if m == target {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Proof{}, false
	}
	level := make([][32]byte, len(sorted))
	for i, m := range sorted {
		level[i] = leaf(m)
	}
	p := Proof{LeafIndex: idx}
	i := idx
	for len(level) > 1 {
		if sib := i ^ 1; sib < len(level) {
			p.Siblings = append(p.Siblings, "sha256:"+hex.EncodeToString(level[sib][:]))
		}
		next := make([][32]byte, 0, (len(level)+1)/2)
		for j := 0; j+1 < len(level); j += 2 {
			next = append(next, node(level[j], level[j+1]))
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1])
		}
		level, i = next, i/2
	}
	return p, true
}

// VerifyProof reports whether member, at p.LeafIndex of a set of count members, reaches root (`sha256:<hex>`) through
// p.Siblings — every sibling consumed, none left over.
func VerifyProof(member string, count int, p Proof, root string) bool {
	if count < 1 || p.LeafIndex < 0 || p.LeafIndex >= count {
		return false
	}
	h := leaf(norm.NFC.String(member))
	i, size, used := p.LeafIndex, count, 0
	for size > 1 {
		sib := i ^ 1
		if sib < size {
			if used >= len(p.Siblings) {
				return false
			}
			s, ok := digest(p.Siblings[used])
			if !ok {
				return false
			}
			used++
			if i%2 == 0 {
				h = node(h, s)
			} else {
				h = node(s, h)
			}
		}
		i, size = i/2, (size+1)/2
	}
	return used == len(p.Siblings) && "sha256:"+hex.EncodeToString(h[:]) == root
}

func digest(s string) ([32]byte, bool) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "sha256:"))
	if err != nil || len(b) != 32 || !strings.HasPrefix(s, "sha256:") {
		return out, false
	}
	copy(out[:], b)
	return out, true
}
