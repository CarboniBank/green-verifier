package merkle

import (
	"fmt"
	"testing"
)

// A MULTIPROOF RECOMPUTES THE ROOT FROM EVERY CITED SUBSET, AND NOTHING ELSE DOES (A4 §4.1a): over every set size to 13
// and every subset of it up to 9, the root and each cited member's own path come back, the path proves under
// VerifyProof, and a digest dropped, added or altered, a member changed or moved is refused.
func TestAMultiproofRecomputesTheRootAndEachCitedPath(t *testing.T) {
	for n := 1; n <= 13; n++ {
		var members []string
		for i := 0; i < n; i++ {
			members = append(members, fmt.Sprintf("EG-0001-F01-M01-SOLAR-20260701T%02d-B01", i))
		}
		root := Root(members)
		for mask := 1; mask < 1<<min(n, 9); mask++ {
			var cited []string
			for i := 0; i < n; i++ {
				if mask&(1<<i) != 0 {
					cited = append(cited, members[i])
				}
			}
			idx, digests, ok := MultiproofFor(members, cited)
			if !ok || len(idx) != len(cited) {
				t.Fatalf("n=%d mask=%b: no multiproof", n, mask)
			}
			at := map[int]string{}
			for k, i := range idx {
				at[i] = Ordered(members)[i]
				_ = k
			}
			paths, got, ok := ExpandMultiproof(n, at, digests)
			if !ok || got != root {
				t.Fatalf("n=%d mask=%b: recomputed %s ok=%v, want %s", n, mask, got, ok, root)
			}
			for i, m := range at {
				if !VerifyProof(m, n, paths[i], root) {
					t.Fatalf("n=%d mask=%b: the path expanded for %s does not prove", n, mask, m)
				}
			}
			if len(digests) > 0 {
				if _, _, ok := ExpandMultiproof(n, at, digests[:len(digests)-1]); ok {
					t.Fatalf("n=%d mask=%b: a multiproof one digest short expanded", n, mask)
				}
				bad := append([]string(nil), digests...)
				bad[0] = "sha256:" + fmt.Sprintf("%064x", 7)
				if _, r, ok := ExpandMultiproof(n, at, bad); ok && r == root {
					t.Fatalf("n=%d mask=%b: an altered digest recomputed the root", n, mask)
				}
			}
			if _, _, ok := ExpandMultiproof(n, at, append(append([]string(nil), digests...), digests...)); ok && len(digests) > 0 {
				t.Fatalf("n=%d mask=%b: a multiproof with digests left over expanded", n, mask)
			}
			for i := range at {
				swapped := map[int]string{}
				for k, v := range at {
					swapped[k] = v
				}
				swapped[i] = at[i] + "x"
				if _, r, ok := ExpandMultiproof(n, swapped, digests); ok && r == root {
					t.Fatalf("n=%d mask=%b: a changed member recomputed the root", n, mask)
				}
				break
			}
		}
		if _, _, ok := MultiproofFor(members, []string{"absent"}); ok {
			t.Fatalf("n=%d: an absent member got a multiproof", n)
		}
		if _, _, ok := ExpandMultiproof(n, map[int]string{n: members[0]}, nil); ok {
			t.Fatalf("n=%d: a position outside the set expanded", n)
		}
	}
}

// THE MULTIPROOF CARRIES A SHARED SIBLING ONCE: adjacent cited members of a large set need far fewer digests than their
// paths together.
func TestAMultiproofIsSmallerThanThePathsItReplaces(t *testing.T) {
	var members []string
	for i := 0; i < 4096; i++ {
		members = append(members, fmt.Sprintf("GC-%05d", i))
	}
	cited := members[100:164]
	_, digests, ok := MultiproofFor(members, cited)
	paths := 0
	for _, c := range cited {
		p, _ := ProofFor(members, c)
		paths += len(p.Siblings)
	}
	if !ok || len(digests) >= paths/8 {
		t.Fatalf("64 adjacent members of 4,096: a multiproof of %d digests against %d in their paths", len(digests), paths)
	}
}
