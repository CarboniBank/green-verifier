package open

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/stmt"
)

// perturb is a member's value changed but kept well-formed: a list gains one element, an object one member, a scalar
// moves. A verifying step that consumes the member must notice.
func perturb(v any) any {
	switch x := v.(type) {
	case []any:
		return append(slices.Clone(x), map[string]any{"pre_image": map[string]any{"gc_id": "EG-9999-F01-M01-SOLAR-20260701T10-B01"},
			"checks": map[string]any{"mirror_seq": map[string]any{"topic_id": "0.0.12", "seq": 1}}})
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			m[k] = e
		}
		m["unchecked"] = true
		return m
	default:
		return "changed"
	}
}

// resign re-hashes and re-signs a bundle document under the world's issuer, so only a step that reads the member can
// catch a change to it.
func resign(t *testing.T, w *world, doc map[string]any) []byte {
	t.Helper()
	delete(doc, "bundle_hash")
	delete(doc, "bundle_sig")
	h := hashOf(jcs(t, doc))
	raw, err := stmt.Digest(h)
	if err != nil {
		t.Fatal(err)
	}
	doc["bundle_hash"], doc["bundle_sig"] = h, sign(w.issuer, raw)
	return jcs(t, doc)
}

// EVERY BUNDLE MEMBER IS CONSUMED BY A VERIFYING STEP (the class "a format member has its verifying step in the same
// commit"): for each member of A2 §11.2's set but the two outside the hash, the honest bundle re-signed with that member
// perturbed does not pass. Derived from bundlefmt.MemberSet, so a member added there without a step fails here.
func TestEveryBundleMemberIsConsumedByAStep(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "CBAM")
	w.registerOperator(t, TopicDSV, "CARBONI")
	honest := bundleWithCustody(t, w, "CARBONI")
	if r := w.open().Bundle(ctx, honest); r.Exit() != 0 {
		t.Fatalf("the honest bundle: exit %d\n%s", r.Exit(), verdicts(r))
	}
	for _, m := range bundlefmt.MemberSet {
		if slices.Contains(bundlefmt.Excluded, m) {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(honest, &doc); err != nil {
			t.Fatal(err)
		}
		doc[m] = perturb(doc[m])
		if r := w.open().Bundle(ctx, resign(t, w, doc)); r.Exit() == 0 {
			t.Errorf("the member %q, changed, still passes: no step consumes it", m)
		}
	}
}
