package open

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/stmt"
)

var hour10 = time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)

// hourly is n hourly readings from the day's start, each wh, with flags at the positions given.
func hourly(n int, wh int64, flags map[int][]string) []head.Interval {
	day := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	var out []head.Interval
	for i := 0; i < n; i++ {
		f := flags[i]
		if f == nil {
			f = []string{}
		}
		out = append(out, head.Interval{T: day.Add(time.Duration(i) * time.Hour), Wh: wh, Flags: f})
	}
	return out
}

// clearReading posts the operator's ANOMALY_RESOLVED CLEARED naming the reading on Topic D (A2 §3.4), signed by k.
func (w *world) clearReading(t testing.TB, readingID string) {
	t.Helper()
	p := map[string]any{"event_type": "ANOMALY_RESOLVED", "reading_id": readingID, "reason": "inspected on site", "verdict": "CLEARED"}
	w.envelope(t, w.root.Topics["D"], "D", "OP-EG-0007", w.operator, p, hashOf([]byte("clear "+readingID)))
}

// WHAT THE HEAD PROVES IS WORDED BY KEY CUSTODY (A2 §3.1): an operator-held key is independent evidence; a key
// Carboni holds shows only that the registry's records agree with each other. W3 prints which.
func TestW3PrintsWhatTheOperatorsSignatureProvesByCustody(t *testing.T) {
	ctx := context.Background()
	for custody, says := range map[string]string{"CARBONI": "the registry's own records agree with each other", "OPERATOR": "independent evidence"} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{operatorCustody: custody})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if r.Exit() != 0 || !hasLine(r, "W3", Pass) || !strings.Contains(stepLine(r, "W3"), says) {
			t.Errorf("%s custody: exit %d %s", custody, r.Exit(), stepLine(r, "W3"))
		}
	}
}

// R2 — W3: A BATCH SIGNED BY ANOTHER OPERATOR FAILS, and so does one of another meter, one for another network, and a
// source that is not a head. The honest world passes W3, W4, W7 (a) and W15.
func TestW3HoldsEachSourceBatchToTheMetersOperator(t *testing.T) {
	ctx := context.Background()
	honest := newWorld(t, "SCOPE2")
	r := honest.open().Certificate(ctx, inRootFile(t, honest))
	for _, s := range []string{"W3", "W4", "W7", "W15"} {
		if !hasLine(r, s, Pass) || hasLine(r, s, Fail) {
			t.Errorf("the honest world: %s %s", s, stepLine(r, s))
		}
	}
	if !strings.Contains(stepLine(r, "W4"), "signed period") {
		t.Errorf("W4's pass names what it checks: %s", stepLine(r, "W4"))
	}
	for name, c := range map[string]struct {
		post func(w *world) int64
		says string
	}{
		"signed by another operator's key": {func(w *world) int64 {
			return w.postHead(t, w.consumer, "EG-0001-F01-M01", "EXPORT", head.KindRead, 60, hourly(24, 8600, nil), hashOf([]byte("x")))
		}, "does not verify"},
		"another meter's batch": {func(w *world) int64 {
			return w.postHead(t, w.operator, "EG-0001-F01-M09", "EXPORT", head.KindRead, 60, hourly(24, 8600, nil), hashOf([]byte("x")))
		}, "not of the certificate's meter"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
			w.certPre["source_topic_a_seqs"] = []any{c.post(w)}
		}})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W3", Fail) || !strings.Contains(stepLine(r, "W3"), c.says) {
			t.Errorf("%s: want W3 FAIL naming %q: %s", name, c.says, stepLine(r, "W3"))
		}
	}
	// A registration naming no operator: no batch of the device can be the door's.
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{device: func(d map[string]any) { d["operator_account"] = nil }})
	if r := w.open().Certificate(ctx, inRootFile(t, w)); !hasLine(r, "W3", Fail) || !strings.Contains(stepLine(r, "W3"), "names no operator") {
		t.Errorf("a registration naming no operator: %s", stepLine(r, "W3"))
	}
}

// W15 FAILS A SOURCE THAT IS NOT A READ BATCH OF THE METER: a corrected re-read or an import of the meter anchors
// nothing the mint read.
func TestW15FailsASourceThatIsNotAReadBatchOfTheMeter(t *testing.T) {
	ctx := context.Background()
	for name, post := range map[string]func(w *world) int64{
		"a corrected re-read": func(w *world) int64 {
			return w.postHead(t, w.operator, "EG-0001-F01-M01", "EXPORT", head.KindReread, 60, hourly(24, 8600, nil), hashOf([]byte("x")))
		},
		"an import batch": func(w *world) int64 {
			return w.postHead(t, w.operator, "EG-0001-F01-M01", "IMPORT", head.KindRead, 60, hourly(24, 8600, nil), hashOf([]byte("x")))
		},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
			w.certPre["source_topic_a_seqs"] = []any{post(w)}
		}})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W15", Fail) || !strings.Contains(stepLine(r, "W15"), "not a READ EXPORT batch") {
			t.Errorf("%s: want W15 FAIL: %s", name, stepLine(r, "W15"))
		}
	}
}

// R2 — W7 (a): AN OVER-ISSUED HOUR FAILS. The hour's signed leaves sum to less than the volume issued; a leaf that does
// not reach its signed root, a missing leaf, two READ batches over one span and a head for another network each fail
// or are incomplete; a REREAD head over the hour is never summed.
func TestW7aHoldsTheIssuedVolumeToTheSignedLeaves(t *testing.T) {
	ctx := context.Background()
	// Over-issued: the hour measured 8,000 Wh, the certificate issues 8,500.
	over := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: func(ivs []head.Interval) []head.Interval {
		ivs[10].Wh, ivs[11].Wh = 8000, ivs[11].Wh+600
		return ivs
	}})
	if r := over.open().Certificate(ctx, inRootFile(t, over)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), "over-issued by 500 Wh") {
		t.Errorf("an over-issued hour: %s", stepLine(r, "W7"))
	}
	// The leaf carried is not the signed one.
	forged := newWorld(t, "SCOPE2")
	forged.base["topic_a_leaves"] = []any{func() map[string]any {
		e := forged.leafEntry(t, forged.ingestSeq, hour10)
		e["leaf"] = strings.Replace(stmt.Str(e, "leaf"), "|8600|", "|9000|", 1)
		return e
	}()}
	if r := forged.open().Certificate(ctx, inRootFile(t, forged)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), "does not reach") {
		t.Errorf("a forged leaf: %s", stepLine(r, "W7"))
	}
	// No leaf carried.
	bare := newWorld(t, "SCOPE2")
	bare.base["topic_a_leaves"] = []any{}
	if r := bare.open().Certificate(ctx, inRootFile(t, bare)); !hasLine(r, "W7", Incomplete) {
		t.Errorf("no leaf carried: %s", stepLine(r, "W7"))
	}
	// A second READ batch over the hour: a first reading is anchored once.
	twice := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		w.postHead(t, w.operator, "EG-0001-F01-M01", "EXPORT", head.KindRead, 60, hourly(24, 100, nil), hashOf([]byte("twice")))
	}})
	if r := twice.open().Certificate(ctx, inRootFile(t, twice)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), "two READ batches") {
		t.Errorf("two READ batches: %s", stepLine(r, "W7"))
	}
	// A REREAD head over the hour is not summed, and the line says so.
	reread := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		w.postHead(t, w.operator, "EG-0001-F01-M01", "EXPORT", head.KindReread, 60, hourly(24, 1, nil), hashOf([]byte("reread")))
	}})
	if r := reread.open().Certificate(ctx, inRootFile(t, reread)); !hasLine(r, "W7", Pass) || !strings.Contains(stepLine(r, "W7"), "REREAD") {
		t.Errorf("a REREAD over the hour: %s", stepLine(r, "W7"))
	}
}

// A MARKED INTERVAL IN AN ISSUED HOUR NEEDS THE CLEARING THAT NAMES IT, ANCHORED BEFORE THE ISSUED. An estimated
// interval has none and fails its hour; a clearing anchored before the ISSUED passes; one anchored after fails.
func TestAMarkedIntervalInAnIssuedHourNeedsItsClearingBeforeTheISSUED(t *testing.T) {
	ctx := context.Background()
	const id = "EG-0001-F01-M01@2026-07-01T10:00Z/EXP"
	flagged := func(f string) func([]head.Interval) []head.Interval {
		return func(ivs []head.Interval) []head.Interval { ivs[10].Flags = []string{f}; return ivs }
	}
	est := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged("ESTIMATED")})
	if r := est.open().Certificate(ctx, inRootFile(t, est)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), id) {
		t.Errorf("an estimated interval: %s", stepLine(r, "W7"))
	}
	drift := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged("CLOCK_DRIFT")})
	if r := drift.open().Certificate(ctx, inRootFile(t, drift)); !hasLine(r, "W7", Pass) {
		t.Errorf("CLOCK_DRIFT is not marked: %s", stepLine(r, "W7"))
	}
	before := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged("TAMPER_EVENT"), beforeIssue: func(w *world) { w.clearReading(t, id) }})
	if r := before.open().Certificate(ctx, inRootFile(t, before)); !hasLine(r, "W7", Pass) || r.Exit() != 0 {
		t.Errorf("cleared before the ISSUED: exit %d %s", r.Exit(), stepLine(r, "W7"))
	}
	after := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged("TAMPER_EVENT"), between: func(w *world) { w.clearReading(t, id) }})
	if r := after.open().Certificate(ctx, inRootFile(t, after)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), "before the ISSUED") {
		t.Errorf("cleared after the ISSUED: %s", stepLine(r, "W7"))
	}
}

// fenceWorld is a SELF_CONSUMED certificate's world: the certificate's device a submeter behind the meter, the point's
// own meter EG-0001-F01-M02 registered, and its EXPORT readings over the day signed as given; the hour's leaf is carried
// unless carry is false.
func fenceWorld(t *testing.T, fence []head.Interval, k func(w *world) []byte, carry bool, more worldOpts) *world {
	o := more
	o.certStated = func(pre map[string]any) { pre["dissemination_level"] = "SELF_CONSUMED" }
	o.device = func(d map[string]any) { d["meter_position"], d["topology"] = "SUBMETER_NET", "BEHIND_METER" }
	before := more.beforeIssue
	o.beforeIssue = func(w *world) {
		w.register(t, "EG-0001-F01-M02", "CONNECTION_POINT")
		signer := w.operator
		if k != nil {
			signer = w.consumer
		}
		seq := w.postHead(t, signer, "EG-0001-F01-M02", "EXPORT", head.KindRead, 60, fence, hashOf([]byte("fence")))
		if carry {
			w.base["topic_a_leaves"] = append(arr(w.base["topic_a_leaves"]), w.leafEntry(t, seq, hour10))
		}
		if before != nil {
			before(w)
		}
	}
	return buildWorldWith(t, "SCOPE2", true, o)
}

// R6 / M6 — W13 FROM THE FENCE METER'S OPERATOR-SIGNED ZERO LEAF (BR-GC-04(j)): a fence at zero for the hour passes; an
// export inside the hour fails; a fence that does not cover the hour, one its operator did not sign, an uncarried leaf
// and an uncleared marked interval each fail or are incomplete.
func TestW13PassesOnTheFencesSignedZeroLeaf(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		fence []head.Interval
		other bool
		carry bool
		want  Verdict
		says  string
	}{
		{"the fence at zero over the day", hourly(24, 0, nil), false, true, Pass, "sum to 0 Wh"},
		{"an export inside the hour", func() []head.Interval { f := hourly(24, 0, nil); f[10].Wh = 500; return f }(), false, true, Fail, "exported 500 Wh"},
		{"a fence that stops before the hour", hourly(10, 0, nil), false, true, Fail, "do not cover"},
		{"a zero batch another key signed", hourly(24, 0, nil), true, true, Fail, "does not verify"},
		{"the leaf not carried", hourly(24, 0, nil), false, false, Incomplete, "carries no leaf"},
		{"an estimated fence interval", hourly(24, 0, map[int][]string{10: {"ESTIMATED"}}), false, true, Fail, "no clearing by its operator"},
	} {
		var k func(*world) []byte
		if c.other {
			k = func(*world) []byte { return nil }
		}
		if c.name == "a fence that stops before the hour" {
			w := fenceWorld(t, c.fence, k, false, worldOpts{})
			r := w.open().Certificate(ctx, inRootFile(t, w))
			if !hasLine(r, "W13", c.want) || !strings.Contains(stepLine(r, "W13"), c.says) {
				t.Errorf("%s: want W13 %s naming %q: %s", c.name, c.want, c.says, stepLine(r, "W13"))
			}
			continue
		}
		w := fenceWorld(t, c.fence, k, c.carry, worldOpts{})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W13", c.want) || !strings.Contains(stepLine(r, "W13"), c.says) {
			t.Errorf("%s: want W13 %s naming %q: %s", c.name, c.want, c.says, stepLine(r, "W13"))
		}
		if c.want == Pass && r.Exit() != 0 {
			t.Errorf("%s: exit %d\n%s", c.name, r.Exit(), verdicts(r))
		}
	}
	// The fence anchored only after the ISSUED.
	late := buildWorldWith(t, "SCOPE2", true, worldOpts{
		certStated: func(pre map[string]any) { pre["dissemination_level"] = "SELF_CONSUMED" },
		device:     func(d map[string]any) { d["meter_position"], d["topology"] = "SUBMETER_NET", "BEHIND_METER" },
		beforeIssue: func(w *world) {
			w.register(t, "EG-0001-F01-M02", "CONNECTION_POINT")
		},
		between: func(w *world) {
			seq := w.postHead(t, w.operator, "EG-0001-F01-M02", "EXPORT", head.KindRead, 60, hourly(24, 0, nil), hashOf([]byte("fence")))
			w.base["topic_a_leaves"] = append(arr(w.base["topic_a_leaves"]), w.leafEntry(t, seq, hour10))
		}})
	if r := late.open().Certificate(ctx, inRootFile(t, late)); !hasLine(r, "W13", Fail) || !strings.Contains(stepLine(r, "W13"), "not before the ISSUED") {
		t.Errorf("a fence anchored after the ISSUED: %s", stepLine(r, "W13"))
	}
}

// W12 JUDGES ACCREDITATION BY WHAT WAS ANCHORED AT ISSUANCE: a device grant anchored only after the ISSUED
// fails, naming it; a suspension anchored after the ISSUED that reaches back over the hour is a disclosure line, and the
// verdict stands.
func TestW12JudgesAccreditationByWhatWasAnchoredAtIssuance(t *testing.T) {
	ctx := context.Background()
	late := buildWorldWith(t, "SCOPE2", true, worldOpts{deviceGrantLate: true})
	if r := late.open().Certificate(ctx, inRootFile(t, late)); !hasLine(r, "W12", Fail) || !strings.Contains(stepLine(r, "W12"), "after the ISSUED") {
		t.Errorf("a grant anchored after the ISSUED: %s", stepLine(r, "W12"))
	}
	back := buildWorldWith(t, "SCOPE2", true, worldOpts{between: func(w *world) {
		p := map[string]any{"event_type": "ACCREDITATION_SUSPENDED", "accreditation_id": "15151515-1515-4151-8151-151515151515",
			"subject": map[string]any{"type": "DEVICE", "id": "EG-0001-F01-M01", "facility_id": "EG-0001-F01"}, "scheme_id": "CARBONI-EG-C1",
			"accreditation_status": "SUSPENDED", "effective_from": "2026-06-15T00:00:00Z", "evidence_hash": nil, "order_ref": "ERA-SUS-2", "supersedes": nil}
		w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", w.era, p, hashOf([]byte("suspension")))
	}})
	r := back.open().Certificate(ctx, inRootFile(t, back))
	if r.Exit() != 0 || hasLine(r, "W12", Fail) || !strings.Contains(verdicts(r), "disclosure: device EG-0001-F01-M01's SUSPENDED") {
		t.Errorf("a suspension reaching back after the ISSUED: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// S10 — THE CONSUMPTION IS MEASURED BY THE CONSUMER METER'S OPERATOR-SIGNED LEAVES: the honest statement passes; a
// consumption above the signed leaves, a batch of another direction, one another key signed, and a record without the
// leaves each fail or are incomplete.
func TestS10HoldsTheConsumptionToTheSignedLeaves(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "SCOPE2")
	if r := w.open().Statement(ctx, w.statementBytes); r.Exit() != 0 || !strings.Contains(stepLine(r, "S10"), "signed leaves are at least") {
		t.Errorf("the honest statement: exit %d %s", r.Exit(), stepLine(r, "S10"))
	}
	short := buildWorldWith(t, "SCOPE2", true, worldOpts{consumption: func(ivs []head.Interval) []head.Interval { ivs[0].Wh = 8000; return ivs }})
	if r := short.open().Statement(ctx, short.statementBytes); !hasLine(r, "S10", Fail) || !strings.Contains(verdicts(r), "states consumption_wh 8600") {
		t.Errorf("consumption above the leaves:\n%s", verdicts(r))
	}
	bare := newWorld(t, "SCOPE2")
	rec := bare.record
	delete(rec, "topic_a_leaves")
	o := bare.open()
	o.Record = jcs(t, rec)
	if r := o.Statement(ctx, bare.statementBytes); !hasLine(r, "S10", Incomplete) {
		t.Errorf("a record without leaves:\n%s", verdicts(r))
	}
	for name, st := range map[string]func(d map[string]any, w *world){
		"an export batch cited": func(d map[string]any, w *world) {
			seq := w.postHead(t, w.operator, "EG-0002-F01-M01", "EXPORT", head.KindRead, 60, hourly(11, 8600, nil)[10:], hashOf([]byte("e")))
			obj(d["consumption_evidence"])["reading_batch_refs"] = []any{"topicA:seq:" + strconv.FormatInt(seq, 10)}
		},
		"a batch another key signed": func(d map[string]any, w *world) {
			seq := w.postHead(t, w.consumer, "EG-0002-F01-M01", "IMPORT", head.KindRead, 60, hourly(11, 8600, nil)[10:], hashOf([]byte("f")))
			obj(d["consumption_evidence"])["reading_batch_refs"] = []any{"topicA:seq:" + strconv.FormatInt(seq, 10)}
		},
	} {
		var cur *world
		ww := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) { cur = w }, stmtStated: func(d map[string]any) { st(d, cur) }})
		if r := ww.open().Statement(ctx, ww.statementBytes); !hasLine(r, "S10", Fail) {
			t.Errorf("%s:\n%s", name, verdicts(r))
		}
	}
}

// R6 — A RETIREMENT OVER THE POINT'S CEILING FAILS (BR-GC-14a): the consumer's meter a submeter behind a fence, the
// claim bounded by the fence's signed import plus the energy certified SELF_CONSUMED at the point for the hour.
func TestARetirementOverThePointsCeilingFails(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		importWh int64
		btmWh    int64
		want     Verdict
	}{{"within the ceiling", 9000, 0, Pass}, {"over the ceiling", 1000, 0, Fail},
		{"the fence's import and the point's self-consumed certificate", 1000, 8000, Pass},
		{"over both", 1000, 7000, Fail}} {
		ww := buildWorldWith(t, "SCOPE2", true, worldOpts{consumerDevice: func(cons map[string]any, w *world) {
			cons["meter_position"] = "SUBMETER_NET"
			fence := map[string]any{}
			for k, v := range cons {
				fence[k] = v
			}
			fence["device_id"], fence["meter_position"] = "EG-0002-F01-M02", "CONNECTION_POINT"
			w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", "99999999-0000-4000-8000-000000000003"), w.issuer, fence, hashOf([]byte("fence device")))
			seq := w.postHead(t, w.operator, "EG-0002-F01-M02", "IMPORT", head.KindRead, 60,
				[]head.Interval{{T: hour10, Wh: c.importWh, Flags: []string{}}}, hashOf([]byte("fence import")))
			w.extraLeaves = append(w.extraLeaves, w.leafEntry(t, seq, hour10))
			if c.btmWh > 0 {
				array := map[string]any{}
				for k, v := range cons {
					array[k] = v
				}
				array["device_id"], array["topology"], array["technology"] = "EG-0002-F01-M03", "BEHIND_METER", "SOLAR_PV"
				w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", "99999999-0000-4000-8000-000000000004"), w.issuer, array, hashOf([]byte("array")))
				w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, map[string]any{"event": "ISSUED", "gc_id": "EG-0002-F01-M03-SOLAR-20260701T10-B01",
					"production_hour": "2026-07-01T10:00:00Z", "volume_wh": c.btmWh, "serial_start": 1, "serial_end": c.btmWh}, hashOf([]byte("array batch")))
			}
		}})
		r := ww.open().Statement(ctx, ww.statementBytes)
		if !hasLine(r, "S10", c.want) || !strings.Contains(verdicts(r), "ceiling") || (c.want == Pass && hasLine(r, "S10", Fail)) {
			t.Errorf("%s:\n%s", c.name, verdicts(r))
		}
		// The line is a bound on this statement, never the site's ceiling.
		if c.want == Pass && (!strings.Contains(verdicts(r), "ceiling, this statement only") || !strings.Contains(verdicts(r), "other statements at the site are not visible")) {
			t.Errorf("%s: the ceiling line does not say it bounds this statement only:\n%s", c.name, verdicts(r))
		}
	}
}

// REPORT.GO PRINTS THE SPECIFICATION'S LIMITS TABLE (A2 §10.1): every row of the table, numbered as it numbers them, in
// order, and no retired number. Derived from the table, so a row added to the specification fails here until printed.
func TestTheLimitsAreTheSpecificationsTable(t *testing.T) {
	b, err := os.ReadFile("../GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile(`(?m)^\| \*\*(L[0-9]+)\*\* \|`).FindAllStringSubmatch(string(b), -1)
	if len(rows) < 10 {
		t.Fatalf("only %d limits rows found in A2: the derivation found nothing", len(rows))
	}
	var want, got []string
	for _, m := range rows {
		want = append(want, m[1])
	}
	for _, l := range Limits {
		if n, _, ok := strings.Cut(l, " — "); ok && strings.HasPrefix(n, "L") {
			got = append(got, n)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("report.go prints limits %v; A2 §10.1's table is %v", got, want)
	}
}

// clearAs posts an ANOMALY_RESOLVED CLEARED naming the reading, with the actor and key given.
func (w *world) clearAs(t testing.TB, readingID, actor string, k ed25519.PrivateKey) {
	t.Helper()
	p := map[string]any{"event_type": "ANOMALY_RESOLVED", "reading_id": readingID, "reason": "inspected on site", "verdict": "CLEARED"}
	w.envelope(t, w.root.Topics["D"], "D", actor, k, p, hashOf([]byte("clear "+readingID+actor)))
}

// ONLY THE METER'S OPERATOR CLEARS ITS READING, ONCE: a clearing signed by another registered account, one naming
// another meter's reading, and two clearings of one reading each leave the marked interval failing its hour.
func TestOnlyTheMetersOperatorClearsItsMarkedIntervalOnce(t *testing.T) {
	ctx := context.Background()
	const id = "EG-0001-F01-M01@2026-07-01T10:00Z/EXP"
	flagged := func(ivs []head.Interval) []head.Interval { ivs[10].Flags = []string{"TAMPER_EVENT"}; return ivs }
	for name, c := range map[string]struct {
		clear func(w *world)
		says  string
	}{
		"a clearing by another registered account": {func(w *world) { w.clearAs(t, id, "EG-0002", w.consumer) }, "no clearing by its operator"},
		"a clearing of another meter's reading":    {func(w *world) { w.clearReading(t, "EG-0001-F01-M09@2026-07-01T10:00Z/EXP") }, "no clearing by its operator"},
		"two clearings of one reading by its operator": {func(w *world) {
			w.clearReading(t, id)
			w.clearAs(t, id, "OP-EG-0007", w.operator)
		}, "both clear the reading"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged, beforeIssue: c.clear})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), c.says) {
			t.Errorf("%s: want W7 FAIL naming %q: %s", name, c.says, stepLine(r, "W7"))
		}
	}
}

// S10 IN A BUNDLE RUNS ITS MEASURED HALF AND THE CEILING FROM THE RECORD SUPPLIED BESIDE IT, AND IS INCOMPLETE WITHOUT ONE:
// never a pass for a check that did not run.
func TestABundlesS10IsWalkedFromTheRecordOrIsIncomplete(t *testing.T) {
	ctx := context.Background()
	over := buildWorldWith(t, "CBAM", true, worldOpts{consumerDevice: func(cons map[string]any, w *world) {
		cons["meter_position"] = "SUBMETER_NET"
		fence := map[string]any{}
		for k, v := range cons {
			fence[k] = v
		}
		fence["device_id"], fence["meter_position"] = "EG-0002-F01-M02", "CONNECTION_POINT"
		w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", "99999999-0000-4000-8000-000000000003"), w.issuer, fence, hashOf([]byte("fence device")))
		seq := w.postHead(t, w.operator, "EG-0002-F01-M02", "IMPORT", head.KindRead, 60, []head.Interval{{T: hour10, Wh: 1000, Flags: []string{}}}, hashOf([]byte("fence import")))
		w.extraLeaves = append(w.extraLeaves, w.leafEntry(t, seq, hour10))
	}})
	if r := over.open().Bundle(ctx, bundleOf(t, over)); hasLine(r, "S10", Pass) && !hasLine(r, "S10", Fail) {
		t.Errorf("a bundle over the point's ceiling passes S10:\n%s", verdicts(r))
	}
	honest := newWorld(t, "CBAM")
	o := honest.open()
	o.Record = nil
	if r := o.Bundle(ctx, bundleOf(t, honest)); !hasLine(r, "S10", Incomplete) || hasLine(r, "S10", Pass) {
		t.Errorf("a bundle without its record: %s", stepLine(r, "S10"))
	}
}

// THE CENSUS ROWS X3 MOVED FROM PENDING TO STEP ARE EACH BACKED BY A FAILING WALK: for each clause and
// kind row the batch cleared, a ledger on which the row's claim is false makes the step it names FAIL, and the row is a
// step with no pending batch. A row missing from the census, or still pending, fails here.
func TestTheClauseAndKindRowsX3ClearedAreFailingSteps(t *testing.T) {
	ctx := context.Background()
	raw, err := os.ReadFile("../testdata/claims_census.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Clauses map[string]censusRow `json:"certificate_clauses"`
		Kinds   map[string]censusRow `json:"certificate_kinds"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	census := map[string]map[string]censusRow{"certificate_clauses": c.Clauses, "certificate_kinds": c.Kinds}
	overIssued := func(t *testing.T) Report {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: func(ivs []head.Interval) []head.Interval { ivs[10].Wh = 100; return ivs }})
		return w.open().Certificate(ctx, inRootFile(t, w))
	}
	falsify := map[string]struct {
		section, step string
		run           func(t *testing.T) Report
	}{
		"BR-GC-04(a)": {"certificate_clauses", "W7", overIssued},
		"BR-GC-04(e)": {"certificate_clauses", "W17", func(t *testing.T) Report {
			w := buildWorldWith(t, "SCOPE2", true, worldOpts{termLate: true})
			return w.open().Certificate(ctx, inRootFile(t, w))
		}},
		"BR-GC-04(j)": {"certificate_clauses", "W13", func(t *testing.T) Report {
			w := fenceWorld(t, func() []head.Interval { f := hourly(24, 0, nil); f[10].Wh = 1; return f }(), nil, true, worldOpts{})
			return w.open().Certificate(ctx, inRootFile(t, w))
		}},
		"ordinary (PUBLIC_GRID/PRIVATE_GRID)": {"certificate_kinds", "W3", func(t *testing.T) Report {
			w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
				w.certPre["source_topic_a_seqs"] = []any{w.postHead(t, w.consumer, "EG-0001-F01-M01", "EXPORT", head.KindRead, 60, hourly(24, 8600, nil), hashOf([]byte("x")))}
			}})
			return w.open().Certificate(ctx, inRootFile(t, w))
		}},
		"self-consumed (dissemination_level SELF_CONSUMED, BR-GC-14a)": {"certificate_kinds", "W13", func(t *testing.T) Report {
			w := fenceWorld(t, hourly(10, 0, nil), nil, false, worldOpts{})
			return w.open().Certificate(ctx, inRootFile(t, w))
		}},
		"supplement (correction_id set)": {"certificate_kinds", "W7", func(t *testing.T) Report {
			w := buildWorldWith(t, "SCOPE2", true, worldOpts{certStated: func(pre map[string]any) { pre["correction_id"] = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" }})
			w.base["topic_a_leaves"] = []any{func() map[string]any {
				e := w.leafEntry(t, w.ingestSeq, hour10)
				e["leaf"] = strings.Replace(stmt.Str(e, "leaf"), "|8600|", "|9999|", 1)
				return e
			}()}
			return w.open().Certificate(ctx, inRootFile(t, w))
		}},
	}
	for name, f := range falsify {
		row, ok := census[f.section][name]
		switch {
		case !ok:
			t.Errorf("census %s has no row %q", f.section, name)
			continue
		case row.Kind != "step" || row.Pending != "":
			t.Errorf("census row %q is %s pending %q, not a step", name, row.Kind, row.Pending)
		}
		if r := f.run(t); !hasLine(r, f.step, Fail) {
			t.Errorf("row %q: a false ledger does not FAIL %s:\n%s", name, f.step, verdicts(r))
		}
	}
}

// A MESSAGE THAT DOES NOT AUTHENTICATE DECIDES NOTHING: beside the operator's honest clearing anchored before the ISSUED,
// a clearing of the same reading by another account, one signed by no key the operator holds, and one at another
// Topic D sv each leave W7 (a) passing; and the operator's clearing anchored after the decision instant does not count.
func TestAnUnauthenticatedClearingDoesNotTurnAnHonestVerdict(t *testing.T) {
	ctx := context.Background()
	const id = "EG-0001-F01-M01@2026-07-01T10:00Z/EXP"
	flagged := func(ivs []head.Interval) []head.Interval { ivs[10].Flags = []string{"TAMPER_EVENT"}; return ivs }
	for name, forge := range map[string]func(w *world){
		"a foreign actor's clearing":        func(w *world) { w.clearAs(t, id, "EG-0002", w.consumer) },
		"the operator's actor, another key": func(w *world) { w.clearAs(t, id, "OP-EG-0007", w.consumer) },
		"the operator's clearing at another sv": func(w *world) {
			p := map[string]any{"event_type": "ANOMALY_RESOLVED", "reading_id": id, "reason": "x", "verdict": "CLEARED"}
			w.envelopeSV(t, TopicDSV-1, w.root.Topics["D"], "D", "OP-EG-0007", w.operator, p, hashOf([]byte("old sv")))
		},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged, beforeIssue: func(w *world) {
			w.clearReading(t, id)
			forge(w)
		}})
		if r := w.open().Certificate(ctx, inRootFile(t, w)); !hasLine(r, "W7", Pass) || hasLine(r, "W7", Fail) {
			t.Errorf("%s beside the honest clearing: %s", name, stepLine(r, "W7"))
		}
	}
	late := buildWorldWith(t, "SCOPE2", true, worldOpts{sourceReadings: flagged, between: func(w *world) {
		w.clearReading(t, id)
		w.clearAs(t, id, "OP-EG-0007", w.operator) // a second, after the ISSUED too: neither counts
	}})
	if r := late.open().Certificate(ctx, inRootFile(t, late)); !hasLine(r, "W7", Fail) || !strings.Contains(stepLine(r, "W7"), "before the ISSUED") {
		t.Errorf("clearings anchored after the ISSUED: %s", stepLine(r, "W7"))
	}
}

// AN HOUR IS MEASURED ONCE (the shared-quantity sweep, security finding on X6a): a statement whose per_hour_match carries
// one hour twice FAILs S10 by name, rather than holding each row to the same signed leaves.
func TestS10MeasuresAnHourOnce(t *testing.T) {
	ww := buildWorldWith(t, "SCOPE2", true, worldOpts{stmtStated: func(d map[string]any) {
		rows := arr(d["per_hour_match"])
		d["per_hour_match"] = append(rows, rows[0])
	}})
	r := ww.open().Statement(context.Background(), ww.statementBytes)
	if !hasLine(r, "S10", Fail) || !strings.Contains(verdicts(r), "measure it once") {
		t.Fatalf("one hour carried twice:\n%s", verdicts(r))
	}
	// S6c keys the cited certificates' hours and the rows by one function, and refuses the second row of an hour.
	if !hasLine(r, "S6c", Fail) || !strings.Contains(verdicts(r), "one row per hour") {
		t.Fatalf("S6c over one hour carried twice:\n%s", verdicts(r))
	}
	// A row whose hour is not a whole UTC hour is refused, never keyed apart from the hour its leaves measure.
	half := buildWorldWith(t, "SCOPE2", true, worldOpts{stmtStated: func(d map[string]any) {
		obj(arr(d["per_hour_match"])[0])["hour"] = "2026-07-01T10:00:00.5Z"
	}})
	r = half.open().Statement(context.Background(), half.statementBytes)
	if !hasLine(r, "S10", Fail) || !hasLine(r, "S6c", Fail) {
		t.Fatalf("a row at 10:00:00.5:\n%s", verdicts(r))
	}
}
