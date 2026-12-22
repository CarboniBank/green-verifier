package bundlefmt

import (
	"os"
	"slices"
	"testing"

	"github.com/CarboniBank/green-verifier/canonical"
)

// A2 §11.3's published bundle (sv 3: its ingest node stating operator_key_custody, its storage members empty), held byte for byte on this side
// of the module boundary.
const bundleHash = "sha256:e30e5d109cf13868645c77d6f63ef52541da441f3de796a5fe9726ecf96abe3c"

func TestTheBundleVectorHashesToItsPublishedHash(t *testing.T) {
	b, err := os.ReadFile("../testdata/bundle-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 7562 {
		t.Fatalf("the published bundle is %d bytes; A2 §11.3 states 7 562", len(b))
	}
	hashed, doc, err := HashedOf(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(hashed) != string(b) {
		t.Fatal("the published bundle is not already its own canonical hashed form")
	}
	if h := Hash(hashed); h != bundleHash {
		t.Fatalf("bundle_hash %s, A2 §11.3 publishes %s", h, bundleHash)
	}
	var members []string
	for k := range doc {
		members = append(members, k)
	}
	want := slices.DeleteFunc(slices.Clone(MemberSet), func(m string) bool { return slices.Contains(Excluded, m) })
	slices.Sort(members)
	slices.Sort(want)
	if !slices.Equal(members, want) {
		t.Fatalf("members %v, want %v", members, want)
	}
	st, ok := doc["regulatory_standing"].(map[string]any)
	if !ok || st["statement"] != StandingStatement || st["is"] != StandingIs || st["is_not"] != StandingIsNot {
		t.Fatal("the vector's regulatory_standing is not this package's")
	}
}

func TestTheRulesHashCommitsToTheBuild(t *testing.T) {
	params := []byte(`{"b":1,"a":2}`)
	h1, err := RulesHash(params, "abc")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := RulesHash([]byte(`{"a":2,"b":1}`), "abc")
	if err != nil || h1 != h2 {
		t.Fatal("the rules hash depends on member order, not on the canonical form")
	}
	v, err := canonical.Parse([]byte(`{"b":1,"a":2}`))
	if err != nil {
		t.Fatal(err)
	}
	jcs, err := canonical.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != Hash(append(append(jcs, '|'), "abc"...)) {
		t.Fatal("the rules hash is not SHA-256(JCS(params) | build)")
	}
	if _, err := RulesHash(params, ""); err != ErrNoBuildStamp {
		t.Fatalf("an empty build answered %v", err)
	}
}
