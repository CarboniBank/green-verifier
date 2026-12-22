package merkle

import (
	"encoding/hex"
	"sort"

	"golang.org/x/text/unicode/norm"
)

// A MULTIPROOF is the fewest digests from which a root recomputes with every cited member in place (A4 §4.1a, the
// statement's verification record): under A2 §2's construction, level by level from the leaves up, and within a level
// left to right, the sibling of each node the cited members determine that they do not determine themselves. A promoted
// node consumes none. One path per member carries every shared ancestor's sibling once per member; the multiproof
// carries it once.

// MultiproofFor is the multiproof of cited in members: each cited member's position in the ordered list (ascending,
// once each) and the digests, `sha256:<hex>`. ok is false when a cited member is not one of members or none is cited.
func MultiproofFor(members, cited []string) (indices []int, digests []string, ok bool) {
	sorted := Ordered(members)
	at := make(map[string]int, len(sorted))
	for i, m := range sorted {
		at[m] = i
	}
	known := map[int]bool{}
	for _, c := range cited {
		i, found := at[norm.NFC.String(c)]
		if !found {
			return nil, nil, false
		}
		known[i] = true
	}
	if len(known) == 0 {
		return nil, nil, false
	}
	for i := range known {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	level := make([][32]byte, len(sorted))
	for i, m := range sorted {
		level[i] = leaf(m)
	}
	for len(level) > 1 {
		next := map[int]bool{}
		for _, i := range keys(known) {
			if j := i ^ 1; j < len(level) && !known[j] {
				digests = append(digests, "sha256:"+hex.EncodeToString(level[j][:]))
			}
			next[i/2] = true
		}
		up := make([][32]byte, 0, (len(level)+1)/2)
		for j := 0; j+1 < len(level); j += 2 {
			up = append(up, node(level[j], level[j+1]))
		}
		if len(level)%2 == 1 {
			up = append(up, level[len(level)-1])
		}
		level, known = up, next
	}
	if digests == nil {
		digests = []string{}
	}
	return indices, digests, true
}

// ExpandMultiproof recomputes the root of a set of count members from the cited members at their positions and the
// multiproof's digests, consumed in MultiproofFor's order, every one consumed and none missing; and from the nodes it
// recomputed, each cited member's own inclusion path, which VerifyProof checks against the same root. ok is false on a
// position outside the set, a digest that does not parse, or digests too few or too many — a multiproof that does not
// recompute is never repaired.
func ExpandMultiproof(count int, cited map[int]string, digests []string) (paths map[int]Proof, root string, ok bool) {
	if count < 1 || len(cited) == 0 {
		return nil, "", false
	}
	known := map[int][32]byte{}
	for i, m := range cited {
		if i < 0 || i >= count {
			return nil, "", false
		}
		known[i] = leaf(norm.NFC.String(m))
	}
	var levels []map[int][32]byte // every node known at each level: computed, or supplied by the multiproof
	used := 0
	for size := count; size > 1; size = (size + 1) / 2 {
		next := map[int][32]byte{}
		for _, i := range keysOf(known) {
			if _, done := next[i/2]; done {
				continue
			}
			j := i ^ 1
			if j >= size {
				next[i/2] = known[i] // promoted, unchanged
				continue
			}
			s, have := known[j]
			if !have {
				if used >= len(digests) {
					return nil, "", false
				}
				d, good := digest(digests[used])
				if !good {
					return nil, "", false
				}
				used++
				s = d
				known[j] = s
			}
			if i%2 == 0 {
				next[i/2] = node(known[i], s)
			} else {
				next[i/2] = node(s, known[i])
			}
		}
		levels = append(levels, known)
		known = next
	}
	if used != len(digests) || len(known) != 1 {
		return nil, "", false
	}
	top := known[0]
	paths = make(map[int]Proof, len(cited))
	for i := range cited {
		p := Proof{LeafIndex: i}
		k, size := i, count
		for _, lv := range levels {
			if j := k ^ 1; j < size {
				s := lv[j]
				p.Siblings = append(p.Siblings, "sha256:"+hex.EncodeToString(s[:]))
			}
			k, size = k/2, (size+1)/2
		}
		paths[i] = p
	}
	return paths, "sha256:" + hex.EncodeToString(top[:]), true
}

func keys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func keysOf(m map[int][32]byte) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
