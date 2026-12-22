package open

import (
	"context"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/head"
)

// W7 (i) READS A CLASHING CERTIFICATE'S HOUR BY THE ONE PARSER (one parser, one key): a device at the point that
// certifies the hour under another spelling of it — a zone offset, a fractional second — still clashes, and one whose
// hour is no whole canonical hour cannot be cleared, so it fails too. A raw-string match would let either pass.
func TestW7iReadsAClashingHourByTheOneParser(t *testing.T) {
	ctx := context.Background()
	for _, spelling := range []string{"2026-07-01T12:00:00+02:00", "2026-07-01T10:00:00.000Z", "2026-07-01T10:30:00Z", ""} {
		clash := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
			w.register(t, "EG-0001-F01-M02", "SUBMETER_NET")
			pre := map[string]any{}
			for k, v := range w.certPre {
				pre[k] = v
			}
			pre["gc_id"], pre["production_hour"] = "EG-0001-F01-M02-SOLAR-20260701T10-B01", spelling
			w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, issuedPayload(pre, w.root.IssuerDID), hashOf([]byte(spelling)))
		}})
		if r := clash.open().Certificate(ctx, inRootFile(t, clash)); !hasLine(r, "W7", Fail) {
			t.Errorf("a clash at the hour spelled %q: %s", spelling, stepLine(r, "W7"))
		}
	}
}

// PARSEHOUR IS THE ONE STRICT READER OF AN HOUR: the whole UTC hour in its canonical spelling, or refused by name.
func TestParseHourAdmitsOnlyTheCanonicalWholeHour(t *testing.T) {
	if _, k, why := ParseHour("2026-07-01T10:00:00Z"); why != "" || k != "2026-07-01T10:00:00Z" {
		t.Errorf("the canonical hour: %q %q", k, why)
	}
	for _, s := range []string{"", "2026-07-01T12:00:00+02:00", "2026-07-01T10:00:00.000Z", "2026-07-01T10:00:00.5Z",
		"2026-07-01T10:30:00Z", "2026-07-01T10:00:01Z", "2026-07-01 10:00:00Z", "2026-07-01T10:00:00z", "not an hour"} {
		if _, k, why := ParseHour(s); why == "" {
			t.Errorf("%q keyed %q, not refused", s, k)
		}
	}
}

// THE ONE LEAF PARSER CARRIES A BATCH'S HOUR ONCE: two entries for one batch's hour — the same leaf twice, or two leaves
// — are refused by name, never kept as the last one read; a non-whole hour is not a leaf at all.
func TestParseCarriedLeavesRefusesABatchHourTwice(t *testing.T) {
	salt := strings.Repeat("0", 64)
	entry := func(seq int64, leaf string) any {
		return map[string]any{"batch": map[string]any{"seq": float64(seq)}, "leaf": leaf,
			"inclusion_proof": map[string]any{"leaf_index": float64(0), "siblings": []any{}}}
	}
	ok := func(int, map[string]any) string { return "" }
	a := head.Leaf(hour10, 5, nil, salt)
	b := head.Leaf(hour10, 7, nil, salt)
	if l, why := ParseCarriedLeaves([]any{entry(1, a), entry(2, a)}, ok); why != "" || len(l) != 2 || l[0].Hour != "2026-07-01T10:00:00Z" {
		t.Fatalf("two batches' leaves for one hour: %v %q", l, why)
	}
	for name, list := range map[string][]any{"the same leaf twice": {entry(1, a), entry(1, a)}, "two leaves of one batch's hour": {entry(1, a), entry(1, b)}} {
		if l, why := ParseCarriedLeaves(list, ok); !strings.Contains(why, "two leaves") {
			t.Errorf("%s: %v %q", name, l, why)
		}
	}
}
