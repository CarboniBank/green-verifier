package merkle

import (
	"fmt"
	"testing"
)

// EVERY MEMBER OF EVERY SET SIZE PROVES INTO THE ROOT (A2 §2, §10.1), odd levels promoted, and a proof does not prove
// another member, another position or along a truncated path.
func TestEveryMemberProvesIntoTheRootAndNothingElseDoes(t *testing.T) {
	for n := 1; n <= 11; n++ {
		var members []string
		for i := 0; i < n; i++ {
			members = append(members, fmt.Sprintf("EG-0001-F01-M01-SOLAR-20260701T%02d-B01", i))
		}
		root := Root(members)
		for _, m := range members {
			p, ok := ProofFor(members, m)
			if !ok || !VerifyProof(m, n, p, root) {
				t.Fatalf("n=%d: %s does not prove into its root", n, m)
			}
			if VerifyProof(m+"x", n, p, root) {
				t.Fatalf("n=%d: a proof proved another member", n)
			}
			if len(p.Siblings) > 0 && VerifyProof(m, n, Proof{LeafIndex: p.LeafIndex, Siblings: p.Siblings[:len(p.Siblings)-1]}, root) {
				t.Fatalf("n=%d: a truncated path proved", n)
			}
			if n > 1 && VerifyProof(m, n, Proof{LeafIndex: (p.LeafIndex + 1) % n, Siblings: p.Siblings}, root) {
				t.Fatalf("n=%d: a proof proved at another position", n)
			}
		}
		if _, ok := ProofFor(members, "absent"); ok {
			t.Fatal("an absent member got a proof")
		}
	}
}
