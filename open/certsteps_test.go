package open

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
)

// lineOf is the first line a step wrote, for a failure message.
func stepLine(r Report, step string) string {
	for _, l := range r.Lines {
		if l.Step == step {
			return string(l.Verdict) + " " + l.Text
		}
	}
	return "no " + step + " line"
}

// register posts a DEVICE_REGISTERED of another meter at the world's connection point, issuer-signed.
func (w *world) register(t testing.TB, meter, position string) {
	t.Helper()
	d := map[string]any{}
	for k, v := range w.device {
		d[k] = v
	}
	d["device_id"], d["meter_position"] = meter, position
	w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", meter), w.issuer, d, hashOf([]byte(meter)))
}

// issue posts an ISSUED of another meter's batch for the world's hour, issuer-signed.
func (w *world) issue(t testing.TB, gc string) {
	t.Helper()
	pre := map[string]any{}
	for k, v := range w.certPre {
		pre[k] = v
	}
	pre["gc_id"] = gc
	h, err := time.Parse("20060102T15", splitGC(gc).hour)
	if err != nil {
		t.Fatal(err)
	}
	pre["production_hour"] = h.UTC().Format(time.RFC3339)
	w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, issuedPayload(pre, w.root.IssuerDID), hashOf([]byte(gc)))
}

// W7 (i) — BR-GC-04(i)'s disjointness over the point's devices the echo finds (A2 §10.1): two submeters behind one fence
// never clash, and the meter at the point clashes with every device at it.
func TestTheDisjointnessOfAConnectionPointsDevices(t *testing.T) {
	ctx := context.Background()
	// A submeter pair: the certificate's device and another submeter at its point both certify the hour.
	pair := buildWorldWith(t, "SCOPE2", true, worldOpts{device: func(d map[string]any) { d["meter_position"] = "SUBMETER_NET" },
		beforeIssue: func(w *world) {
			w.register(t, "EG-0001-F01-M02", "SUBMETER_NET")
			w.issue(t, "EG-0001-F01-M02-SOLAR-20260701T10-B01")
		}})
	if r := pair.open().Certificate(ctx, inRootFile(t, pair)); r.Exit() != 0 || !hasLine(r, "W7", Pass) {
		t.Errorf("a submeter pair: exit %d %s", r.Exit(), stepLine(r, "W7"))
	}
	// A clash: the certificate's device is the meter at the point, and a submeter behind it certifies the same hour.
	clash := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		w.register(t, "EG-0001-F01-M02", "SUBMETER_NET")
		w.issue(t, "EG-0001-F01-M02-SOLAR-20260701T10-B01")
	}})
	if r := clash.open().Certificate(ctx, inRootFile(t, clash)); r.Exit() != 1 || !hasLine(r, "W7", Fail) {
		t.Errorf("a point meter's clash: exit %d %s", r.Exit(), stepLine(r, "W7"))
	}
	// The same clash for another hour is none.
	other := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		w.register(t, "EG-0001-F01-M02", "SUBMETER_NET")
		w.issue(t, "EG-0001-F01-M02-SOLAR-20260701T11-B01")
	}})
	if r := other.open().Certificate(ctx, inRootFile(t, other)); !hasLine(r, "W7", Pass) {
		t.Errorf("a clashing device's other hour: %s", stepLine(r, "W7"))
	}
}

// W12 — BR-GC-04(c): an act in force at either level that is not a grant refuses the hour.
func TestALapsedAccreditationFailsW12(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ name, kind, id string }{
		{"the device suspended before the hour", "DEVICE", "EG-0001-F01-M01"},
		{"the facility suspended before the hour", "FACILITY", "EG-0001-F01"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
			p := map[string]any{"event_type": "ACCREDITATION_SUSPENDED", "accreditation_id": "14141414-1414-4141-8141-141414141414",
				"subject": map[string]any{"type": c.kind, "id": c.id, "facility_id": "EG-0001-F01"}, "scheme_id": "CARBONI-EG-C1",
				"accreditation_status": "SUSPENDED", "effective_from": "2026-06-15T00:00:00Z", "evidence_hash": nil, "order_ref": "ERA-SUS-1", "supersedes": nil}
			w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", w.era, p, hashOf([]byte("suspension")))
		}})
		if r := w.open().Certificate(ctx, inRootFile(t, w)); r.Exit() != 1 || !hasLine(r, "W12", Fail) || !strings.Contains(stepLine(r, "W12"), "SUSPENDED") {
			t.Errorf("%s: exit %d %s", c.name, r.Exit(), stepLine(r, "W12"))
		}
	}
	// A suspension from after the hour leaves it accredited.
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		p := map[string]any{"event_type": "ACCREDITATION_SUSPENDED", "accreditation_id": "14141414-1414-4141-8141-141414141414",
			"subject": map[string]any{"type": "DEVICE", "id": "EG-0001-F01-M01", "facility_id": "EG-0001-F01"}, "scheme_id": "CARBONI-EG-C1",
			"accreditation_status": "SUSPENDED", "effective_from": "2026-07-01T11:00:00Z", "evidence_hash": nil, "order_ref": "ERA-SUS-1", "supersedes": nil}
		w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", w.era, p, hashOf([]byte("suspension")))
	}})
	if r := w.open().Certificate(ctx, inRootFile(t, w)); !hasLine(r, "W12", Pass) {
		t.Errorf("a suspension after the hour: %s", stepLine(r, "W12"))
	}
}

// W10 — a REVOKED's authorization is EgyptERA's order: one signed by any other key FAILs, and the honest one discloses.
func TestAForgedRevocationOrderFailsW10(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		forged bool
	}{{"EgyptERA's order", false}, {"an order signed by the Carboni-held shard", true}} {
		w := newWorld(t, "SCOPE2")
		gc := stmt.Str(w.certPre, "gc_id")
		k := w.era
		if c.forged {
			k = w.carboniShard
		}
		order := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": gc, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0042", "order_hash": hashOf([]byte("o"))}
		seq := w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", k, order, hashOf([]byte("order pre-image"))).Seq
		w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, map[string]any{"event": "REVOKED", "gc_id": gc, "revoked_wh": 1, "live_range_count": 1,
			"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": seq}}, hashOf(jcs(t, w.certPre)))
		r := w.open().Certificate(ctx, inRootFile(t, w))
		switch {
		case c.forged && (!hasLine(r, "W10", Fail) || r.Exit() != 1):
			t.Errorf("%s: exit %d %s", c.name, r.Exit(), stepLine(r, "W10"))
		case !c.forged && (!hasLine(r, "W10", Pass) || !strings.Contains(stepLine(r, "W10"), "REVOKED")):
			t.Errorf("%s: %s", c.name, stepLine(r, "W10"))
		}
	}
}

// W15 and W9 — a supplement is minted from its anchored correction: issued before that anchor, it lies outside the
// correction's extension and FAILs; issued after, with the hour's effect leaf carried, it passes.
func TestASupplementOutsideItsExtensionFailsW15(t *testing.T) {
	ctx := context.Background()
	const id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	leaf := "2026-07-01T10:00:00Z|dddddddd-dddd-4ddd-8ddd-dddddddddddd|8500|9000|0|0|null|" + strings.Repeat("5e", 32)
	correction := func(w *world) int64 {
		p := map[string]any{"event_type": "METER_CORRECTION", "correction_id": id, "device_id": "EG-0001-F01-M01", "side": "PRODUCTION",
			"correction_type": "UPWARD", "period_start": "2026-07-01T00:00:00Z", "period_end": "2026-07-02T00:00:00Z", "allocation_method": "PRO_RATA_VOLUME",
			"original_wh": 8500, "corrected_wh": 9000, "withdrawn_wh": 0, "carried_debt_wh": 0, "affected_hour_count": 1,
			"effects_root": merkle.Root([]string{leaf}), "corrected_topic_a_seq": nil, "evidence_hash": hashOf([]byte("report")), "approval_id_touched": false}
		return w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "METER_CORRECTION", id), w.issuer, p, hashOf([]byte("mc"))).Seq
	}
	file := func(w *world, seq int64) []byte {
		p, _ := merkle.ProofFor([]string{leaf}, leaf)
		f := map[string]any{}
		v, err := parseJSON(inRootFile(t, w))
		if err != nil {
			t.Fatal(err)
		}
		for k, x := range v {
			f[k] = x
		}
		f["correction_effects"] = []any{map[string]any{"correction": pointer("D", w.root.Topics["D"], seq), "leaf": leaf,
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}}
		return jcs(t, f)
	}
	stated := func(pre map[string]any) { pre["correction_id"] = id }
	var seq int64
	in := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: stated, beforeIssue: func(w *world) { seq = correction(w) }})
	if r := in.open().Certificate(ctx, file(in, seq)); r.Exit() != 0 || !hasLine(r, "W15", Pass) || !hasLine(r, "W9", Pass) {
		t.Errorf("a supplement issued from its anchored correction: exit %d %s / %s", r.Exit(), stepLine(r, "W15"), verdicts(r))
	}
	out := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: stated})
	seq = correction(out) // anchored only after the supplement's ISSUED
	if r := out.open().Certificate(ctx, file(out, seq)); r.Exit() != 1 || !hasLine(r, "W15", Fail) {
		t.Errorf("a supplement issued before its correction anchored: exit %d %s", r.Exit(), stepLine(r, "W15"))
	}
	none := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: stated})
	if r := none.open().Certificate(ctx, inRootFile(t, none)); r.Exit() != 1 || !hasLine(r, "W9", Fail) {
		t.Errorf("a supplement of no anchored correction: exit %d %s", r.Exit(), stepLine(r, "W9"))
	}
	// An effect leaf without its salt is not ADR-009's leaf, even under a root built over it: W9 FAILs (A2 §3.4).
	leaf = strings.TrimSuffix(leaf, "|"+strings.Repeat("5e", 32))
	bare := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: stated, beforeIssue: func(w *world) { seq = correction(w) }})
	if r := bare.open().Certificate(ctx, file(bare, seq)); !hasLine(r, "W9", Fail) || !strings.Contains(verdicts(r), "is not a leaf of the hour") {
		t.Errorf("an unsalted effect leaf: %s", verdicts(r))
	}
}

func parseJSON(b []byte) (map[string]any, error) {
	v, err := canonical.Parse(b)
	m, ok := v.(map[string]any)
	if err == nil && !ok {
		err = errors.New("not a JSON object")
	}
	return m, err
}

// NO STEP PASSES OVER AN EMPTY INPUT (fail closed): a registration whose echo is empty or outside its closed domain judges
// nothing, so W6 fails and no step that reads the echo passes over it — W7 (i) least of all, whose device set it decides.
func TestAnEmptyOrUnknownEchoFailsAndPassesNothing(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		echo func(d map[string]any)
	}{
		{"an empty connection point", func(d map[string]any) { d["connection_point_id"] = "" }},
		{"a null connection point", func(d map[string]any) { d["connection_point_id"] = nil }},
		{"an unknown position", func(d map[string]any) { d["meter_position"] = "ROOF" }},
		{"a null position on a producing device", func(d map[string]any) { d["meter_position"] = nil }},
		{"an empty topology", func(d map[string]any) { d["topology"] = "" }},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{device: c.echo})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if r.Exit() != 1 || !hasLine(r, "W6", Fail) || hasLine(r, "W7", Pass) || hasLine(r, "W4", Pass) {
			t.Errorf("%s: exit %d W6 %s / W7 %s / W4 %s", c.name, r.Exit(), stepLine(r, "W6"), stepLine(r, "W7"), stepLine(r, "W4"))
		}
	}
}

// A MALFORMED MESSAGE IN A STRETCH IS NEVER SKIPPED: a signed envelope with no integer sv, planted on a topic a walk
// reads whole, makes every line resting on that stretch FAIL by name; it does not vanish from the replay.
func TestAMalformedMessageInAStretchFailsByName(t *testing.T) {
	ctx := context.Background()
	for _, letter := range []string{"B", "D"} {
		w := newWorld(t, "SCOPE2")
		gc := stmt.Str(w.certPre, "gc_id")
		p := map[string]any{"event": "REVOKED", "event_type": "CLAIM_VERIFIER_APPOINTED", "gc_id": gc}
		d := sha256.Sum256(jcs(t, p))
		w.m.post(w.root.Topics[letter], jcs(t, map[string]any{"sv": "two", "topic": letter, "nonce": "n", "payload": p, "actor": "0.0.1234",
			"actor_sig": sign(w.issuer, d[:]), "record_hash": hashOf([]byte("x"))}))
		for what, r := range map[string]Report{"certificate": w.open().Certificate(ctx, inRootFile(t, w)), "statement": w.open().Statement(ctx, w.statementBytes)} {
			if r.Exit() != 1 || !strings.Contains(verdicts(r), "MALFORMED") {
				t.Errorf("a malformed Topic %s message, the %s: exit %d\n%s", letter, what, r.Exit(), verdicts(r))
			}
		}
	}
}

// A WANTED MESSAGE AT ANOTHER SV IS NEVER PASSED OVER: a suspension EgyptERA signed at Topic R sv 1, a
// production correction at Topic D sv 2 and a REVOKED at Topic B sv 1 each make the step resting on that scan FAIL by
// name — none of them vanishes and lets the step pass.
func TestAWantedMessageAtAnotherSVFailsByName(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, step string
		post       func(w *world)
	}{
		{"a suspension at Topic R sv 1", "W12", func(w *world) {
			p := map[string]any{"event_type": "ACCREDITATION_SUSPENDED", "accreditation_id": "15151515-1515-4151-8151-151515151515",
				"subject": map[string]any{"type": "DEVICE", "id": "EG-0001-F01-M01", "facility_id": "EG-0001-F01"}, "scheme_id": "CARBONI-EG-C1",
				"accreditation_status": "SUSPENDED", "effective_from": "2026-06-15T00:00:00Z", "evidence_hash": nil, "order_ref": "ERA-SUS-2", "supersedes": nil}
			w.envelopeSV(t, 1, "0.0.20", "R", "EG-ERA", w.era, p, hashOf([]byte("suspension")))
		}},
		{"a correction at the retired Topic D sv", "W9", func(w *world) {
			p := map[string]any{"event_type": "METER_CORRECTION", "correction_id": "16161616-1616-4161-8161-161616161616", "device_id": "EG-0001-F01-M01",
				"side": "PRODUCTION", "correction_type": "DOWNWARD", "period_start": "2026-07-01T00:00:00Z", "period_end": "2026-07-02T00:00:00Z",
				"affected_hour_count": 1, "effects_root": hashOf([]byte("r"))}
			w.envelopeSV(t, TopicDSV-1, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf([]byte("mc")))
		}},
		{"a REVOKED at the retired Topic B sv", "W10", func(w *world) {
			p := map[string]any{"event": "REVOKED", "gc_id": stmt.Str(w.certPre, "gc_id"), "revoked_wh": 1, "live_range_count": 1, "reason": "REGULATORY_ORDER",
				"authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": 1}}
			w.envelopeSV(t, TopicBSV-1, w.root.Topics["B"], "B", "0.0.1234", w.issuer, p, hashOf(jcs(t, w.certPre)))
		}},
	} {
		w := newWorld(t, "SCOPE2")
		c.post(w)
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if r.Exit() != 1 || !hasLine(r, c.step, Fail) || hasLine(r, c.step, Pass) || !strings.Contains(stepLine(r, c.step), "sv") {
			t.Errorf("%s: exit %d %s", c.name, r.Exit(), stepLine(r, c.step))
		}
	}
}

// W15'S RULE, ORDER BY ORDER: each honest order passes, on the ledger or on the registry's record, and each
// dishonest one fails. The hour is 2026-07-01T10:00Z and the window 30 days, so it ends 2026-07-31T10:00Z.
func TestW15JudgesEveryOrder(t *testing.T) {
	hour := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	anchor := at("2026-08-15T09:00:00Z")
	for _, c := range []struct {
		name, issue, consensus string
		anchor                 *time.Time
		want                   string
		readings               time.Time
	}{
		{"issued and anchored inside the window", "2026-07-01", "2026-07-01T11:00:00Z", nil, string(Pass), at("2026-07-01T11:00:00Z")},
		{"minted before midnight, anchored after it", "2026-07-01", "2026-07-02T00:00:05Z", nil, string(Pass), at("2026-07-01T11:00:00Z")},
		{"minted inside the window, anchored after it", "2026-07-31", "2026-07-31T10:30:00Z", nil, passOnRecord, at("2026-07-01T11:00:00Z")},
		{"both after the window", "2026-08-01", "2026-08-01T00:10:00Z", nil, string(Fail), at("2026-07-01T11:00:00Z")},
		{"issue_date after its consensus date", "2026-07-02", "2026-07-01T11:00:00Z", nil, string(Fail), at("2026-07-01T11:00:00Z")},
		{"issue_date before the production hour's date", "2026-06-30", "2026-07-01T11:00:00Z", nil, string(Fail), at("2026-07-01T11:00:00Z")},
		{"a supplement after its correction's anchor, past the window", "2026-08-15", "2026-08-15T09:05:00Z", &anchor, string(Pass), at("2026-07-01T11:00:00Z")},
		{"a supplement before its correction's anchor", "2026-08-15", "2026-08-15T08:55:00Z", &anchor, string(Fail), at("2026-07-01T11:00:00Z")},
		// The ledger's floor: the hour's readings anchored on 07-02, after midnight.
		{"issue_date on the day its readings anchored", "2026-07-02", "2026-07-02T02:00:00Z", nil, string(Pass), at("2026-07-02T01:00:00Z")},
		{"issue_date before the day its readings anchored", "2026-07-01", "2026-07-02T02:00:00Z", nil, string(Fail), at("2026-07-02T01:00:00Z")},
	} {
		if got, text := judgeW15(hour, c.issue, at(c.consensus), 30, c.anchor, c.readings); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, text, c.want)
		}
	}
}

// A certificate minted before midnight whose ISSUED anchored after it is honest, and passes W15.
func TestACertificateAnchoredAfterMidnightPassesW15(t *testing.T) {
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) { w.m.clock = time.Date(2026, 7, 2, 0, 0, 3, 0, time.UTC) }})
	if r := w.open().Certificate(context.Background(), inRootFile(t, w)); !hasLine(r, "W15", Pass) || r.Exit() != 0 {
		t.Errorf("exit %d %s", r.Exit(), stepLine(r, "W15"))
	}
}

// W14: a grid certificate's factor is an anchored Topic D factor — in force at the ISSUED, PASS; an earlier
// one, however many successors anchored since, PASS on the registry's record with the gap (L17); one anchored only after
// the ISSUED, or never, FAIL.
func TestW14JudgesTheGridFactorByItsAnchor(t *testing.T) {
	ctx := context.Background()
	factor := func(w *world, v string) {
		p := map[string]any{"event_type": "EMISSION_FACTOR_UPDATED", "valid_from": "2026-01-01", "valid_to": nil, "factor_value": v,
			"unit": "TCO2E_PER_MWH", "method": "GRID_DEFAULT", "source": "S", "effective_from": "2026-06-01T00:00:00Z"}
		w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf([]byte(v)))
	}
	grid := func(pre map[string]any) {
		pre["emission_factor_method"], pre["emission_factor"], pre["emission_factor_source"] = "GRID_DEFAULT", "0.3870", "S"
	}
	for _, c := range []struct {
		name   string
		before []string
		after  []string
		want   Verdict
		says   string
	}{
		{"in force at the ISSUED", []string{"0.3870"}, nil, Pass, "in force"},
		{"two successors anchored before the ISSUED", []string{"0.3870", "0.4000", "0.4100"}, nil, PassOnRecord, "L17"},
		{"anchored only after the ISSUED", nil, []string{"0.3870"}, Fail, "no grid factor"},
		{"never anchored", []string{"0.5000"}, nil, Fail, "no grid factor"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: grid, beforeIssue: func(w *world) {
			for _, v := range c.before {
				factor(w, v)
			}
		}})
		for _, v := range c.after {
			factor(w, v)
		}
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W14", c.want) || !strings.Contains(stepLine(r, "W14"), c.says) {
			t.Errorf("%s: %s", c.name, stepLine(r, "W14"))
		}
	}
}

// A PASS ON THE REGISTRY'S RECORD IS NEVER A PLAIN PASS: W15's anchor after the window with issue_date inside it, and
// W14's earlier anchored factor, each print PASS_ON_RECORD with the gap, distinguishable from PASS, and the run exits 3 —
// never 0, which is a full ledger pass.
func TestAPassOnTheRecordIsItsOwnVerdict(t *testing.T) {
	ctx := context.Background()
	// W15: the ISSUED anchors a day after the 30-day window ended, its issue_date the window's last day.
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: func(pre map[string]any) { pre["issue_date"] = "2026-07-31" },
		beforeIssue: func(w *world) { w.m.clock = time.Date(2026, 7, 31, 23, 0, 0, 0, time.UTC) }})
	r := w.open().Certificate(ctx, inRootFile(t, w))
	if !hasLine(r, "W15", PassOnRecord) || hasLine(r, "W15", Pass) || r.Exit() != 3 || r.OnRecord() != 1 || !strings.Contains(stepLine(r, "W15"), "after it") {
		t.Errorf("W15 on the record: exit %d %s", r.Exit(), stepLine(r, "W15"))
	}
	// W14: two successors anchored before the ISSUED.
	g := buildWorldWith(t, "SCOPE2", true, worldOpts{
		certStated: func(pre map[string]any) {
			pre["emission_factor_method"], pre["emission_factor"], pre["emission_factor_source"] = "GRID_DEFAULT", "0.3870", "S"
		},
		beforeIssue: func(w *world) {
			for _, v := range []string{"0.3870", "0.4000", "0.4100"} {
				p := map[string]any{"event_type": "EMISSION_FACTOR_UPDATED", "valid_from": "2026-01-01", "valid_to": nil, "factor_value": v,
					"unit": "TCO2E_PER_MWH", "method": "GRID_DEFAULT", "source": "S", "effective_from": "2026-06-01T00:00:00Z"}
				w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf([]byte(v)))
			}
		}})
	r = g.open().Certificate(ctx, inRootFile(t, g))
	if !hasLine(r, "W14", PassOnRecord) || hasLine(r, "W14", Pass) || r.Exit() != 3 || r.OnRecord() != 1 || !strings.Contains(stepLine(r, "W14"), "before the ISSUED") {
		t.Errorf("W14 on the record: exit %d %s", r.Exit(), stepLine(r, "W14"))
	}
}

// W15'S LEDGER FLOOR: the hour's readings anchored on Topic A after midnight, so a certificate stating the day
// before as its issue_date cannot have been minted from them: FAIL, naming both dates; stating that day, PASS.
func TestW15HoldsIssueDateToItsReadingsAnchor(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		issue string
		want  Verdict
	}{{"2026-07-01", Fail}, {"2026-07-02", Pass}} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{
			certStated: func(pre map[string]any) { pre["issue_date"] = c.issue },
			beforeIssue: func(w *world) {
				w.m.clock = time.Date(2026, 7, 2, 1, 0, 0, 0, time.UTC)
				seq := w.postHead(t, w.operator, "EG-0001-F01-M01", "EXPORT", head.KindRead, 60,
					[]head.Interval{{T: time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC), Wh: 8600, Flags: []string{}}}, hashOf([]byte("late batch")))
				w.certPre["source_topic_a_seqs"] = []any{seq}
			}})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W15", c.want) || (c.want == Fail && !strings.Contains(stepLine(r, "W15"), "2026-07-02")) {
			t.Errorf("issue_date %s: %s", c.issue, stepLine(r, "W15"))
		}
	}
}
