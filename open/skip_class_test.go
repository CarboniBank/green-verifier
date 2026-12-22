package open

import (
	"testing"

	"github.com/CarboniBank/green-verifier/skipcheck"
)

// keptSkips is the comma-ok misses the open walk answers with a bare continue, each a scope and not a drop.
var keptSkips = map[string]struct {
	n   int
	why string
}{
	"storage.go g": {1, "W11.6: a draw on a charge of another hour, already tied to an anchored charge of the battery by id and " +
		"sequence; its own hour's group holds it"},
	"record_claims.go figure": {1, "S8: an hour of the correction outside the statement's period, keyed by the one hour key"},
}

// A WALK REFUSES WHAT IT CANNOT MATCH, BY NAME (the class "identity from one field"): no comma-ok lookup in the open
// walk's sources answers a miss with a bare continue, but the scopes listed above, each at its count.
func TestTheOpenWalkDropsNothingItCannotMatch(t *testing.T) {
	hits, err := skipcheck.SilentSkips(".")
	if err != nil {
		t.Fatal(err)
	}
	allow := map[string]int{}
	for k, v := range keptSkips {
		allow[k] = v.n
	}
	for _, x := range skipcheck.Unlisted(hits, allow) {
		t.Errorf("%s: refuse the item by name, or keep the miss here with its reason", x)
	}
}
