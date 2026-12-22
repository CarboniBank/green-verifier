package open

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/pdfattach"
	"github.com/CarboniBank/green-verifier/stmt"
)

// postB posts a registry-signed Topic B event of the world's certificate.
func (w *world) postB(t testing.TB, payload map[string]any) int64 {
	t.Helper()
	payload["gc_id"] = stmt.Str(w.certPre, "gc_id")
	return w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, payload, hashOf(jcs(t, payload))).Seq
}

func lineOf(r Report, step string) (Line, bool) {
	for _, l := range r.Lines {
		if l.Step == step {
			return l, true
		}
	}
	return Line{}, false
}

// S6b ON AN HONEST WORLD (A2 §10.2): the producer transferred the batch, the consumer retired it, and the line says who
// held it, over which stretch, and that the retirement's instant sits between the release and the statement's anchor.
func TestTheConsumerHeldEachCitedRangeAtItsCancellation(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	r := w.open().Statement(context.Background(), w.statementBytes)
	if r.Exit() != 0 {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
	l, ok := lineOf(r, "S6b[0]")
	if !ok || l.Verdict != Pass {
		t.Fatalf("no PASS S6b[0]:\n%s", verdicts(r))
	}
	for _, want := range []string{"held by EG-0002", "from the ISSUED's holder EG-0001", "P8 read whole", "finished by form (C)", "ERA-APR-2026-07"} {
		if !strings.Contains(l.Text, want) {
			t.Errorf("S6b[0] does not say %q: %s", want, l.Text)
		}
	}
}

// THE OWNERSHIP WALK'S NAMED FAILING CASES (A2 §10.2), each on a ledger the registry signed throughout: the
// walk fails the statement at S6b and names the event that made its CANCELLED invalid.
func TestS6bFailsEachDishonestLedgerByName(t *testing.T) {
	for name, c := range map[string]struct {
		opts   worldOpts
		cert   func(map[string]any)
		reason string
	}{
		// pair-CC-double: another statement's CANCELLED of the same serials landed first; the later one is invalid.
		"a double CANCELLED": {opts: worldOpts{between: func(w *world) {
			w.postB(t, map[string]any{"event": "CANCELLED", "serial_start": 1, "serial_end": 100, "purpose": "STATEMENT",
				"statement_id": "STMT-EG-0003-20260701-0001", "topic_c_seq": 99, "cancellation_full": false, "colouring": nil})
		}}, reason: "already cancelled by the event at Topic B"},
		// pair-TC-sender: the consumer passed the batch on to EG-0003, then retired it as if it still held it.
		"a retirement by the sender after a transfer": {opts: worldOpts{between: func(w *world) {
			w.postB(t, map[string]any{"event": "TRANSFERRED", "serial_start": 1, "serial_end": 8500, "from_account": "EG-0002",
				"to_account": "EG-0003", "transfer_id": "t2"})
		}}, reason: "its holder EG-0002 does not hold every serial"},
		// The consumer never received it at all: the producer still holds it.
		"a retirement of a batch never transferred": {opts: worldOpts{noTransfer: true}, reason: "its holder EG-0002 does not hold every serial"},
		// pair-CR-overdraw: a REVOKED stating the whole batch landed first; the retirement overdraws the total.
		"the overdraw on the total rule": {opts: worldOpts{between: func(w *world) {
			w.postB(t, map[string]any{"event": "REVOKED", "revoked_wh": 8500, "live_range_count": 1, "reason": "DATA_ERROR",
				"authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": 1}})
		}}, reason: "the batch total"},
		// pair-CE-after: the batch expired before the retirement's recorded instant (the fixture's clock: the release at
		// 00:00:11, the transfer and the retirement at 00:00:12).
		"a retirement after expiry by record": {cert: func(pre map[string]any) { pre["expires_at"] = "2026-06-01T00:00:11.5Z" },
			reason: "retired after expiry by its record"},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldOpts(t, "SCOPE2", true, c.cert, nil, c.opts)
			r := w.open().Statement(context.Background(), w.statementBytes)
			l, ok := lineOf(r, "S6b[0]")
			if r.Exit() != 1 || !ok || l.Verdict != Fail || !strings.Contains(l.Text, c.reason) {
				t.Fatalf("exit %d, want FAIL S6b[0] naming %q:\n%s", r.Exit(), c.reason, verdicts(r))
			}
			if !strings.Contains(l.Text, "invalid by A2 §10.2") {
				t.Errorf("the line does not say which rule: %s", l.Text)
			}
		})
	}
}

// A void never invalidates a transfer by its position, and a retirement before expiry whose statement anchored
// after it rests on the registry's record (L12): both pass, and the second says so in the planner's words.
func TestS6bPassesTheHonestOrdersTheRuleNames(t *testing.T) {
	// The batch expires between the retirement's record (07-01 11:00) and the statement's anchor (07-02 09:00).
	w := buildWorldOpts(t, "SCOPE2", true, func(pre map[string]any) { pre["expires_at"] = "2026-07-01T12:00:00Z" }, nil, worldOpts{})
	r := statementLinesOnly(w.open().Statement(context.Background(), w.statementBytes))
	l, _ := lineOf(r, "S6b[0]")
	// The on-record line is PASS_ON_RECORD and the run exits 3, never a plain pass. The fixture
	// moves expires_at off the rule set's, which the certificate's own walk fails at W5; the statement's lines are judged.
	if r.Exit() != 3 || l.Verdict != PassOnRecord {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
	for _, want := range []string{"Retired before expiry on the registry's record", "after expiry at", "nothing on the ledger bounds that gap", "L12"} {
		if !strings.Contains(l.Text, want) {
			t.Errorf("the on-record line does not say %q: %s", want, l.Text)
		}
	}
	// Events that conflict with nothing the statement cites leave its retirement valid: a transfer naming serials outside
	// the batch is itself invalid, and an EXPIRED of an empty live remainder voids nothing.
	w = buildWorldOpts(t, "SCOPE2", true, nil, nil, worldOpts{between: func(w *world) {
		w.postB(t, map[string]any{"event": "TRANSFERRED", "serial_start": 8000, "serial_end": 9000, "from_account": "EG-0002",
			"to_account": "EG-0003", "transfer_id": "t3"})
		w.postB(t, map[string]any{"event": "EXPIRED", "expired_wh": 0, "live_range_count": 0})
	}})
	if r := w.open().Statement(context.Background(), w.statementBytes); r.Exit() != 0 {
		t.Fatalf("an invalid transfer outside the batch and an empty EXPIRED failed an honest retirement:\n%s", verdicts(r))
	}
}

// WITHHELD DATA NEVER PASSES (A2 §10.1): a statement whose record does not carry a cancellation record, or a
// certificate's data, or comes with no record at all, is INCOMPLETE at S6b, the item named, exit 1 — through the PDF's
// attachment as through the served document.
func TestAWithheldCancellationIsIncomplete(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	hashed, err := stmt.HashedOf(w.statementBytes)
	if err != nil {
		t.Fatal(err)
	}
	pdf := []byte("%PDF-1.7\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size " + strconv.Itoa(len(hashed)) +
		">> /Length " + strconv.Itoa(len(hashed)) + ">>\nstream\n" + string(hashed) + "\nendstream\nendobj\n%%EOF\n")
	att, err := pdfattach.Extract(pdf)
	if err != nil {
		t.Fatal(err)
	}
	with := func(edit func(rec map[string]any)) []byte {
		rec := map[string]any{}
		for k, v := range w.record {
			rec[k] = v
		}
		edit(rec)
		return jcs(t, rec)
	}
	for name, c := range map[string]struct {
		record []byte
		names  string
	}{
		"the cancellation record withheld": {with(func(rec map[string]any) { rec["cancellations"] = []any{} }), "does not carry the cancellation record"},
		"the certificate's data withheld":  {with(func(rec map[string]any) { rec["certificates"] = []any{} }), "carries no certificate data for"},
		"another statement's record":       {with(func(rec map[string]any) { rec["statement_hash"] = "sha256:" + strings.Repeat("0", 64) }), "not this statement's"},
		"no record at all":                 {nil, "was not supplied"},
	} {
		t.Run(name, func(t *testing.T) {
			ow := w.open()
			ow.Record = c.record
			for via, r := range map[string]Report{"pdf": ow.StatementPDF(ctx, att), "document": ow.Statement(ctx, w.statementBytes)} {
				var l Line
				for _, x := range r.Lines {
					if strings.HasPrefix(x.Step, "S6b") {
						l = x
					}
				}
				if r.Exit() != 1 || l.Verdict != Incomplete || !strings.Contains(l.Text, c.names) {
					t.Errorf("%s: exit %d, want INCOMPLETE S6b naming %q:\n%s", via, r.Exit(), c.names, verdicts(r))
				}
			}
		})
	}
	// The record that is carried passes through the PDF as through the document.
	if r := w.open().StatementPDF(ctx, att); r.Exit() != 0 {
		t.Fatalf("the PDF with its record: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// A cancellation record that does not state the CANCELLED's range is the registry's own contradiction, and fails.
func TestACancellationRecordOfAnotherRangeFails(t *testing.T) {
	w := buildWorldOpts(t, "SCOPE2", true, nil, func(d map[string]any) {
		c := obj(arr(d["cancelled_serials"])[0])
		c["serial_end"], c["wh"] = 8499, 8499
	}, worldOpts{})
	r := w.open().Statement(context.Background(), w.statementBytes)
	if l, ok := lineOf(r, "S6b[0]"); r.Exit() != 1 || !ok || l.Verdict != Fail || !strings.Contains(l.Text, "states serials 1–8500, not the cited 1–8499") {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
}

// A WITHDRAWN names a meter, not a batch. One whose correction's period does not hold the cited batch's hour voided
// nothing of it and leaves S6b to pass; one whose period holds the hour is weighed only by its leaf for the batch, which
// step W9 proves, so without it S6b is INCOMPLETE, never a pass.
func TestAWithdrawalIsWeighedOnlyWhereItsCorrectionHoldsTheHour(t *testing.T) {
	for name, c := range map[string]struct {
		from, to string
		want     Verdict
	}{
		"a correction of other hours": {"2026-08-01T00:00:00Z", "2026-09-01T00:00:00Z", Pass},
		"a correction of the hour":    {"2026-06-01T00:00:00Z", "2026-09-01T00:00:00Z", Incomplete},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldOpts(t, "SCOPE2", true, nil, nil, worldOpts{between: func(w *world) {
				mc := map[string]any{"event_type": "METER_CORRECTION", "correction_id": "c-1", "device_id": "EG-0001-F01-M01",
					"side": "PRODUCTION", "period_start": c.from, "period_end": c.to, "withdrawn_wh": 10, "effects_root": "sha256:" + strings.Repeat("a", 64)}
				seq := w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, mc, hashOf(jcs(t, mc))).Seq
				wd := map[string]any{"event": "WITHDRAWN", "correction_id": "c-1", "device_id": "EG-0001-F01-M01", "reason": "DOWNWARD_CORRECTION",
					"affected_hour_count": 1, "withdrawn_wh": 10, "effects_root": mc["effects_root"], "correction": map[string]any{"topic": "D", "seq": seq}}
				w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, wd, hashOf(jcs(t, wd)))
			}})
			r := w.open().Statement(context.Background(), w.statementBytes)
			if l, ok := lineOf(r, "S6b[0]"); !ok || l.Verdict != c.want {
				t.Fatalf("want %s S6b[0]:\n%s", c.want, verdicts(r))
			}
		})
	}
}

// The bundle walk runs the statement walk (A2 §10.1 *A bundle*), S6b included, from the bundle's own nodes: its
// `cancellations` pre-images and its `gc_batches` pre-images with their ISSUED at `mirror_seq`.
func TestABundlesStatementIsHeldByItsConsumerFromTheBundlesNodes(t *testing.T) {
	w := newWorld(t, "CBAM")
	r := w.open().Bundle(context.Background(), bundleOf(t, w))
	if l, ok := lineOf(r, "S6b[0]"); r.Exit() != 0 || !ok || l.Verdict != Pass {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
}

// The releasing approval is the one Topic R's chain assigns (A2 §3.6): the home when the ISSUED confirmed by its cutoff,
// else the approval whose late window holds the ISSUED's consensus; none when no approval has released it yet.
func TestTheReleaseIsTheApprovalTheChainAssigns(t *testing.T) {
	u := func(s string) time.Time {
		x, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	july := approval{ref: "JUL", periodStart: u("2026-07-01T00:00:00Z"), periodEnd: u("2026-08-01T00:00:00Z"),
		lateAfter: lateAfterEpoch, cutoff: u("2026-08-02T00:00:00Z")}
	aug := approval{ref: "AUG", periodStart: u("2026-08-01T00:00:00Z"), periodEnd: u("2026-09-01T00:00:00Z"),
		lateAfter: july.cutoff, cutoff: u("2026-09-02T00:00:00Z")}
	links := []approval{aug, july}
	hour := u("2026-07-15T10:00:00Z")
	for issued, want := range map[string]string{
		"2026-07-15T11:00:00Z": "JUL", // in its home's set
		"2026-08-02T00:00:00Z": "JUL", // at the home's cutoff, inclusive
		"2026-08-10T00:00:00Z": "AUG", // after the cutoff: the next approval's late set
		"2026-09-05T00:00:00Z": "",    // no approval's window holds it yet
	} {
		a, why := releaseOf(links, hour, u(issued))
		if (want == "") != (why != "") || a.ref != want {
			t.Errorf("ISSUED at %s: released by %q (%s), want %q", issued, a.ref, why, want)
		}
	}
	// A2 §3.6: the chain is ordered by cutoff, never by period. June approved after July carries a July batch confirmed
	// after July's cutoff and before June's; a June batch confirmed before June's cutoff is in June's own set.
	jul2 := approval{ref: "JUL", periodStart: u("2026-07-01T00:00:00Z"), periodEnd: u("2026-08-01T00:00:00Z"), lateAfter: lateAfterEpoch, cutoff: u("2026-08-02T00:00:00Z")}
	jun2 := approval{ref: "JUN", periodStart: u("2026-06-01T00:00:00Z"), periodEnd: u("2026-07-01T00:00:00Z"), lateAfter: jul2.cutoff, cutoff: u("2026-08-20T00:00:00Z")}
	oos := []approval{jun2, jul2}
	for _, c := range []struct{ name, hour, issued, want string }{
		{"a July batch late against July, carried by June", "2026-07-15T10:00:00Z", "2026-08-10T00:00:00Z", "JUN"},
		{"a June batch in June's own set, whatever the order", "2026-06-15T10:00:00Z", "2026-08-10T00:00:00Z", "JUN"},
		{"a July batch in its home's set", "2026-07-15T10:00:00Z", "2026-07-20T00:00:00Z", "JUL"},
		{"an hour no approved period holds", "2026-09-15T10:00:00Z", "2026-08-10T00:00:00Z", ""},
	} {
		if a, why := releaseOf(oos, u(c.hour), u(c.issued)); (c.want == "") != (why != "") || a.ref != c.want {
			t.Errorf("%s: released by %q (%s), want %q", c.name, a.ref, why, c.want)
		}
	}
	// A chain that does not tile, or two approvals holding one hour, releases nothing: the choice fails closed.
	gap := aug
	gap.lateAfter = u("2026-08-05T00:00:00Z")
	overlap := aug
	overlap.lateAfter = u("2026-08-01T00:00:00Z")
	twin := aug
	twin.periodStart = u("2026-07-01T00:00:00Z")
	notEpoch := july
	notEpoch.lateAfter = u("2026-01-01T00:00:00Z")
	for name, ls := range map[string][]approval{"a gap": {gap, july}, "an overlap": {overlap, july}, "two homes": {twin, july},
		"a first window not at the epoch": {aug, notEpoch}} {
		if a, why := releaseOf(ls, hour, u("2026-08-10T00:00:00Z")); why == "" {
			t.Errorf("%s: released by %q", name, a.ref)
		}
	}
}

// A SIZE-ONLY VOID STATES ITS SIZE, OR IT IS INVALID (A2 §10.2, the batch total): a REVOKED or EXPIRED whose figure is
// missing, negative, not an integer or larger than the batch is never read as voiding 0 Wh. An invalid void is not
// counted, so it never fails the retirement either; the line still names nothing taken on trust: the rule's own verdict on
// the void is INVALID, which the table test pins, and the walk carries no silent zero.
func TestASizeOnlyVoidWithoutAValidSizeIsInvalid(t *testing.T) {
	b := ownBatch{Start: 1, End: 100, Holder: "EG-0001", ReleasedAt: time.Unix(0, 0), ExpiresAt: time.Unix(1<<40, 0)}
	for _, wh := range []int64{-1, 101} {
		if got := judgeOwnership(b, []ownEvent{{Kind: "REVOKED", WH: wh}}); got[0].Verdict != ownInvalid {
			t.Errorf("a REVOKED of %d Wh on a 100-serial batch: %v", wh, got)
		}
	}
	if got := judgeOwnership(b, []ownEvent{{Kind: "EXPIRED", WH: -5}, {Kind: "REVOKED", WH: 100}}); got[0].Verdict != ownInvalid || got[1].Verdict != ownValid {
		t.Errorf("a negative EXPIRED made room for a later void: %v", got)
	}
	// On the ledger: a REVOKED whose revoked_wh is missing or malformed is an invalid event, never one of 0 Wh — so the
	// walk weighs it as the rule says and names it, rather than reading the absence as nothing voided.
	for name, v := range map[string]any{"missing": nil, "negative": -1, "a string": "8500", "fractional": 1.5, "over the batch": 8501} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldOpts(t, "SCOPE2", true, nil, nil, worldOpts{between: func(w *world) {
				p := map[string]any{"event": "REVOKED", "live_range_count": 1, "reason": "DATA_ERROR",
					"authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": 1}}
				if v != nil {
					p["revoked_wh"] = v
				}
				w.postB(t, p)
			}})
			r := w.open().Statement(context.Background(), w.statementBytes)
			l, _ := lineOf(r, "S6b[0]")
			if !strings.Contains(l.Text, "invalid in the stretch and not counted") || !strings.Contains(l.Text, "REVOKED") ||
				!strings.Contains(l.Text, "states no valid size") && !strings.Contains(l.Text, "outside 0–8500") {
				t.Fatalf("the malformed REVOKED is not named:\n%s", verdicts(r))
			}
		})
	}
}

// THE WITHDRAWN → METER_CORRECTION BINDING FAILS CLOSED: a WITHDRAWN is skipped only when its correction is the
// issuer's METER_CORRECTION on the root's Topic D, of the same correction and the same meter, whose period does not
// overlap the batch's hour. Any doubt about the binding is a FAIL; an overlap, at either end of the hour, is weighed.
func TestAWithdrawalsCorrectionIsBoundBeforeItIsSkipped(t *testing.T) {
	for name, c := range map[string]struct {
		mc   func(mc map[string]any)
		ptr  func(p map[string]any)
		want Verdict
	}{
		"bound, other hours":                {nil, nil, Pass},
		"another meter's correction":        {func(mc map[string]any) { mc["device_id"] = "EG-0009-F01-M01" }, nil, Fail},
		"another correction":                {func(mc map[string]any) { mc["correction_id"] = "c-2" }, nil, Fail},
		"a pointer naming another topic":    {nil, func(p map[string]any) { p["topic"] = "A" }, Fail},
		"a pointer naming another topic id": {nil, func(p map[string]any) { p["topic_id"] = "0.0.99" }, Fail},
		"a period starting inside the hour": {func(mc map[string]any) { mc["period_start"] = "2026-07-01T10:30:00Z" }, nil, Incomplete},
		"a period ending inside the hour": {func(mc map[string]any) {
			mc["period_start"], mc["period_end"] = "2026-06-01T00:00:00Z", "2026-07-01T10:30:00Z"
		}, nil, Incomplete},
		"a period that does not parse": {func(mc map[string]any) { mc["period_end"] = "soon" }, nil, Fail},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldOpts(t, "SCOPE2", true, nil, nil, worldOpts{between: func(w *world) {
				mc := map[string]any{"event_type": "METER_CORRECTION", "correction_id": "c-1", "device_id": "EG-0001-F01-M01",
					"side": "PRODUCTION", "period_start": "2026-08-01T00:00:00Z", "period_end": "2026-09-01T00:00:00Z",
					"withdrawn_wh": 10, "effects_root": "sha256:" + strings.Repeat("a", 64)}
				if c.mc != nil {
					c.mc(mc)
				}
				seq := w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, mc, hashOf(jcs(t, mc))).Seq
				ptr := map[string]any{"topic": "D", "topic_id": w.root.Topics["D"], "seq": seq}
				if c.ptr != nil {
					c.ptr(ptr)
				}
				wd := map[string]any{"event": "WITHDRAWN", "correction_id": "c-1", "device_id": "EG-0001-F01-M01", "reason": "DOWNWARD_CORRECTION",
					"affected_hour_count": 1, "withdrawn_wh": 10, "effects_root": mc["effects_root"], "correction": ptr}
				w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, wd, hashOf(jcs(t, wd)))
			}})
			r := w.open().Statement(context.Background(), w.statementBytes)
			if l, ok := lineOf(r, "S6b[0]"); !ok || l.Verdict != c.want {
				t.Fatalf("want %s S6b[0]:\n%s", c.want, verdicts(r))
			}
		})
	}
}

// THE HOLDER'S DATA IS READ AS IT IS, NEVER AT ITS MOST FAVOURABLE: two certificate entries for one gc_id are a
// contradiction the walk refuses, whichever of them would hold to the ISSUED.
func TestTwoEntriesForOneCertificateFail(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	rec := map[string]any{}
	for k, v := range w.record {
		rec[k] = v
	}
	c := obj(arr(w.record["certificates"])[0])
	other := map[string]any{}
	for k, v := range c {
		other[k] = v
	}
	other["pre_image"] = map[string]any{"gc_id": c["gc_id"], "expires_at": "2099-01-01T00:00:00Z"}
	for name, list := range map[string][]any{"the forged one first": {other, c}, "the forged one last": {c, other}} {
		rec["certificates"] = list
		ow := w.open()
		ow.Record = jcs(t, rec)
		r := ow.Statement(context.Background(), w.statementBytes)
		if l, ok := lineOf(r, "S6b[0]"); r.Exit() != 1 || !ok || l.Verdict != Fail || !strings.Contains(l.Text, "2 entries") {
			t.Errorf("%s: exit %d\n%s", name, r.Exit(), verdicts(r))
		}
	}
}

// THE P8 REPLAY NEVER SKIPS A MESSAGE: an unparsable message inside the stretch is MALFORMED, and an event of the batch
// not signed by the issuer key in force at its consensus is UNSIGNED; either makes S6b FAIL, named, because the stretch
// decides ownership and a message it cannot read could be the event that decides it.
func TestTheOwnershipReplayFailsOnAMessageItCannotRead(t *testing.T) {
	for name, c := range map[string]struct {
		plant func(w *world)
		names string
	}{
		"an unparsable message": {func(w *world) { w.m.post(w.root.Topics["B"], []byte("{not json")) }, "MALFORMED"},
		"an envelope with no sv": {func(w *world) {
			w.m.post(w.root.Topics["B"], jcs(t, map[string]any{"topic": "B", "payload": map[string]any{"event": "TRANSFERRED"}}))
		}, "MALFORMED"},
		"an event of the batch signed by another key": {func(w *world) {
			p := map[string]any{"event": "TRANSFERRED", "gc_id": stmt.Str(w.certPre, "gc_id"), "serial_start": 1, "serial_end": 8500,
				"from_account": "EG-0002", "to_account": "EG-0009", "transfer_id": "t9"}
			w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.operator, p, hashOf(jcs(t, p)))
		}, "UNSIGNED"},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldOpts(t, "SCOPE2", true, nil, nil, worldOpts{between: c.plant})
			r := w.open().Statement(context.Background(), w.statementBytes)
			if l, ok := lineOf(r, "S6b[0]"); r.Exit() != 1 || !ok || l.Verdict != Fail || !strings.Contains(l.Text, c.names) {
				t.Fatalf("want FAIL S6b[0] naming %s:\n%s", c.names, verdicts(r))
			}
		})
	}
}

// statementLinesOnly is a statement run's own lines, without its cited certificates' walks (step names carrying a gc_id).
func statementLinesOnly(r Report) Report {
	var out Report
	for _, l := range r.Lines {
		if !strings.Contains(l.Step, "[EG-") {
			out.Lines = append(out.Lines, l)
		}
	}
	return out
}
