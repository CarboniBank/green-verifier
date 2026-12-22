package open

import (
	"context"
	"strings"
	"testing"
)

// endTerm posts the EXCLUSIVITY_ENDED of the world's term, ending at `until` (A2 §3.4).
func (w *world) endTerm(t testing.TB, until string) {
	t.Helper()
	seq := obj(w.base["exclusivity_term"])["seq"]
	p := map[string]any{"event_type": "EXCLUSIVITY_ENDED", "facility_id": "EG-0001-F01", "effective_until": until, "end_kind": "WITHDRAWN",
		"acceptance": map[string]any{"topic": "D", "seq": seq}}
	w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf([]byte("term end "+until)))
}

// W17 — BR-GC-04(e): THE FACILITY'S EXCLUSIVITY TERM IN FORCE AT THE HOUR, ANCHORED BEFORE THE ISSUED. The honest
// term passes; a term anchored after the ISSUED, another facility's, one starting after the hour, and one whose end at or
// before the hour was anchored before the ISSUED each fail; an end anchored after the ISSUED that reaches back is a
// disclosure line; a file naming no term is incomplete.
func TestW17HoldsTheExclusityTermInForceAtIssuance(t *testing.T) {
	ctx := context.Background()
	honest := newWorld(t, "SCOPE2")
	if r := honest.open().Certificate(ctx, inRootFile(t, honest)); r.Exit() != 0 || !hasLine(r, "W17", Pass) || !strings.Contains(stepLine(r, "W17"), "registry's record of the owner's act") {
		t.Errorf("the honest term: exit %d %s", r.Exit(), stepLine(r, "W17"))
	}
	for name, c := range map[string]struct {
		o    worldOpts
		says string
	}{
		"a term anchored after the ISSUED":                   {worldOpts{termLate: true}, "not before the ISSUED"},
		"another facility's term":                            {worldOpts{term: func(p map[string]any) { p["facility_id"] = "EG-0001-F02" }}, "not the certificate's"},
		"a term starting after the hour":                     {worldOpts{term: func(p map[string]any) { p["effective_from"] = "2026-07-01T11:00:00Z" }}, "after the production hour"},
		"an end before the hour, anchored before the ISSUED": {worldOpts{beforeIssue: func(w *world) { w.endTerm(t, "2026-07-01T10:00:00Z") }}, "ended at"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, c.o)
		if r := w.open().Certificate(ctx, inRootFile(t, w)); !hasLine(r, "W17", Fail) || !strings.Contains(stepLine(r, "W17"), c.says) {
			t.Errorf("%s: want W17 FAIL naming %q: %s", name, c.says, stepLine(r, "W17"))
		}
	}
	back := buildWorldWith(t, "SCOPE2", true, worldOpts{between: func(w *world) { w.endTerm(t, "2026-06-15T00:00:00Z") }})
	if r := back.open().Certificate(ctx, inRootFile(t, back)); r.Exit() != 0 || !strings.Contains(verdicts(r), "disclosure: the term's EXCLUSIVITY_ENDED") {
		t.Errorf("an end reaching back after the ISSUED: exit %d\n%s", r.Exit(), verdicts(r))
	}
	none := newWorld(t, "SCOPE2")
	none.base["exclusivity_term"] = nil
	if r := none.open().Certificate(ctx, inRootFile(t, none)); !hasLine(r, "W17", Incomplete) {
		t.Errorf("no term named: %s", stepLine(r, "W17"))
	}
}
