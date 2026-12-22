package open

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
)

// A storage fixture on the world's ledger, in the shapes A2 §3.2.1 specifies (Topic B, at the sv this verifier reads):
// a battery EG-0001-F02-M01 with two charge records of the world certificate's own hour (10:00Z) in its zone, each
// coloured by retiring its own range of that certificate (one shared input, BR-STR-03: same hour, same zone, at least the
// charge), measured by one IMPORT batch for the hour, discharged at 18:00 drawing on both, and the storage certificate's
// ISSUED joining the discharge.
// Built against the specified shapes, not a server's output: the registry's storage writers are W5's.
type storageFixture struct {
	w                       *world
	c                       *cert
	sdr                     string
	scr                     [2]string
	scrSeq                  [2]int64
	allocSeq, recSeq        int64
	members, inputs0, input []string
	stretch                 []any
	// The bundle's view: each colouring CANCELLED's sequence and record, the SD-GC's ISSUED, the battery's registration.
	cancelSeq         [2]int64
	cancelPre         [2]map[string]any
	issuedSeq, devSeq int64
	pre               map[string]any
}

const battery = "EG-0001-F02-M01"

func (w *world) postStorage(t testing.TB, payload map[string]any) int64 {
	t.Helper()
	return w.envelopeSV(t, TopicBSV, w.root.Topics["B"], "B", "0.0.1234", w.issuer, payload, hashOf(jcs(t, payload))).Seq
}

type storageOpts struct {
	energyIn     [2]int64
	drawn        [2]int64 // allocated_wh on each charge
	out          int64
	efficiency   string
	before       func(f *storageFixture) // posted after the charges, before the discharge
	alterMembers bool
	// noCancel leaves charge 0's input without its colouring CANCELLED (W11.7).
	noCancel bool
	// transferAway transfers the input to another account before the colouring, so the battery's owner did not hold it.
	transferAway bool
	// chargeShort is how many Wh charge 0's signed IMPORT leaf falls short of its energy_in_wh (W11.4).
	chargeShort int64
	// after posts on the ledger after the storage certificate's ISSUED (a later void of an input).
	after func(f *storageFixture)
	// status is the SDR_RECORDED's verdict at recording; RECORDED when empty.
	status string
	// inputShort retires that many Wh less than charge 0 records (BR-STR-03's floor).
	inputShort int64
	// chargeHour is the charges' hour; the input certificate's 10:00Z when empty.
	chargeHour string
	// zone is the battery's registered zone; the input's when empty.
	zone string
	// sameSite sources both charges and the discharge behind the meter (SAME_SITE, facility:{the input's device_id}), its battery naming
	// sourceMeter as its co-located source.
	sameSite    bool
	sourceMeter string
}

// rangeOf is charge i's input range in the honest fixture: consecutive serials of the world's certificate, one per Wh.
func rangeOf(o storageOpts, i int) (int64, int64) {
	lo := int64(1)
	for j := 0; j < i; j++ {
		lo += o.energyIn[j]
	}
	wh := o.energyIn[i]
	if i == 0 {
		wh -= o.inputShort
	}
	return lo, lo + wh - 1
}

// inputStep is the W11.7 line of charge i's input range.
func (f *storageFixture) inputStep(o storageOpts, i int) string {
	lo, hi := rangeOf(o, i)
	return colouringStep(colouringInput{stmt.Str(f.w.certPre, "gc_id"), lo, hi})
}

func newStorage(t *testing.T, o storageOpts) *storageFixture {
	t.Helper()
	if o.efficiency == "" {
		o.efficiency = "90.00"
	}
	f := &storageFixture{sdr: "5d0e0000-0000-4000-8000-000000000001",
		scr: [2]string{"5c0e0000-0000-4000-8000-000000000001", "5c0e0000-0000-4000-8000-000000000002"}}
	var leaves []any
	var cancels [2][]any
	// The charges and their colouring land after the input's release and before the statement the world anchors last;
	// the input stays with its ISSUED holder EG-0001, the battery's owner (transferAway: the world's own transfer to
	// EG-0002 lands first).
	charges := func(w *world) {
		f.w = w
		in := stmt.Str(w.certPre, "gc_id")
		chargeHour := firstOf(o.chargeHour, stmt.Str(w.certPre, "production_hour"))
		hour, err := time.Parse(time.RFC3339, chargeHour)
		if err != nil {
			t.Fatal(err)
		}
		// One IMPORT batch measures the hour: both charges are its records, measured against its leaf together.
		aSeq := w.postHead(t, w.operator, battery, "IMPORT", head.KindRead, 60,
			[]head.Interval{{T: hour, Wh: o.energyIn[0] + o.energyIn[1] - o.chargeShort, Flags: []string{}}}, hashOf([]byte("charge readings")))
		leaves = append(leaves, w.leafEntry(t, aSeq, hour))
		cancelledAt := w.m.clock
		for i := range f.scr {
			lo, hi := rangeOf(o, i)
			inputs := []string{fmt.Sprintf("%s#%d-%d:%d", in, lo, hi, hi-lo+1)}
			if i == 0 {
				f.inputs0 = inputs
			}
			source, matching := "grid", "GRID_ZONE"
			if o.sameSite {
				source, matching = "facility:"+stmt.Str(w.certPre, "device_id"), "SAME_SITE"
			}
			f.scrSeq[i] = w.postStorage(t, map[string]any{"event": "SCR_COLOURED", "scr_id": f.scr[i], "storage_device": battery,
				"charge_hour": chargeHour, "interval_minutes": 60, "energy_in_wh": o.energyIn[i], "source": source,
				"coloring_status": "COLORED_RENEWABLE", "geographic_matching_type": matching, "input_batch_count": 1, "input_wh_total": hi - lo + 1,
				"inputs_root": merkle.Root(inputs), "source_readings": map[string]any{"meter_id": battery, "topic_a_seq": aSeq}})
			f.input = append(f.input, inputs...)
		}
		for i := range f.scr {
			if i == 0 && o.noCancel {
				continue
			}
			lo, hi := rangeOf(o, i)
			pre := map[string]any{"sv": 1, "cancelled_at": at(cancelledAt), "cancelled_serial_start": lo, "cancelled_serial_end": hi,
				"gc_batch_id": "66666666-6666-4666-8666-666666666666", "purpose": "STORAGE_COLOURING"}
			cancels[i] = append(cancels[i], pre)
			f.cancelPre[i] = pre
			f.cancelSeq[i] = w.postStorageHashed(t, map[string]any{"event": "CANCELLED", "cancellation_id": fmt.Sprintf("c0100000-0000-4000-8000-00000000000%d", i),
				"gc_id": in, "serial_start": lo, "serial_end": hi, "cancellation_full": false, "purpose": "STORAGE_COLOURING",
				"statement_id": nil, "topic_c_seq": nil, "colouring": map[string]any{"scr_id": f.scr[i], "topic_b_scr_seq": f.scrSeq[i]}}, hashOf(jcs(t, pre)))
		}
		if o.before != nil {
			o.before(f)
		}
	}
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{noTransfer: !o.transferAway, between: charges})
	dSeq := w.postHead(t, w.operator, battery, "EXPORT", head.KindRead, 60,
		[]head.Interval{{T: time.Date(2026, 7, 1, 18, 0, 0, 0, time.UTC), Wh: o.out, Flags: []string{}}}, hashOf([]byte("discharge readings")))
	leaves = append(leaves, w.leafEntry(t, dSeq, time.Date(2026, 7, 1, 18, 0, 0, 0, time.UTC)))
	f.recSeq = w.postStorage(t, map[string]any{"event": "SDR_RECORDED", "sdr_id": f.sdr, "storage_device": battery,
		"discharge_hour": "2026-07-01T18:00:00Z", "interval_minutes": 60, "energy_out_wh": o.out, "efficiency_pct": o.efficiency,
		"status": firstOf(o.status, "RECORDED"), "geographic_matching_type": map[bool]string{true: "SAME_SITE", false: "GRID_ZONE"}[o.sameSite], "allocation_method_ref": "CARBONI-SP-COLOURED-OLDEST-1.0",
		"loss_methodology_ref": "CARBONI-SP-LOSS-1.0", "loss_measurement_interval_minutes": 60,
		"source_readings": map[string]any{"meter_id": battery, "topic_a_seq": dSeq}})
	var total int64
	for i := range f.scr {
		f.members = append(f.members, fmt.Sprintf("%s:%d:%d", f.scr[i], f.scrSeq[i], o.drawn[i]))
		total += o.drawn[i]
	}
	f.allocSeq = w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": f.sdr, "sdr_hcs_seq": f.recSeq, "storage_device": battery,
		"allocation_count": 2, "allocated_wh_total": total, "loss_wh": total - o.out, "allocations_root": merkle.Root(f.members)})
	gc := battery + "-STORAGE-20260701T18-B01"
	pre := map[string]any{"gc_id": gc, "production_hour": "2026-07-01T18:00:00Z", "volume_wh": o.out, "is_storage_gc": true, "storage_tag_ref": f.sdr}
	for _, k := range inheritedAttributes { // inherited from the charge's inputs (A3 §5)
		pre[k] = w.certPre[k]
	}
	zone := firstOf(o.zone, stmt.Str(w.certPre, "grid_zone_code"))
	var source any
	if o.sameSite {
		source = firstOf(o.sourceMeter, splitGC(stmt.Str(w.certPre, "gc_id")).meter)
	}
	devP := map[string]any{"event_type": "DEVICE_REGISTERED", "device_id": battery, "facility_id": "EG-0001-F02", "entity_id": "EG-0001",
		"technology": "STORAGE", "direction": "BIDIRECTIONAL", "operator_account": "OP-EG-0007", "grid_zone_code": zone,
		"btm_source_device_id": source}
	f.devSeq = w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", "99999999-0000-4000-8000-0000000000b1"),
		w.issuer, devP, hashOf([]byte("battery pre-image"))).Seq
	iseq := w.postStorageHashed(t, map[string]any{"event": "ISSUED", "gc_id": gc, "volume_wh": o.out, "issuer_did": w.root.IssuerDID,
		"storage": map[string]any{"sdr_id": f.sdr, "allocation_hcs_seq": f.allocSeq}, "source_readings": nil}, hashOf(jcs(t, pre)))
	f.issuedSeq, f.pre = iseq, pre
	ev, _, err := w.open().read(context.Background(), w.root.Topics["B"], iseq)
	if err != nil {
		t.Fatal(err)
	}
	members := f.members
	if o.alterMembers {
		members = append([]string(nil), members...)
		members[0] = strings.Replace(members[0], fmt.Sprintf(":%d", o.drawn[0]), fmt.Sprintf(":%d", o.drawn[0]+1), 1)
	}
	f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", w.root.Topics["B"], f.allocSeq), "members": anyOf(f.members)})
	// The battery's registration as the walk reads it from W6: its owner EG-0001, its operator the meter door's signer.
	dev := map[string]any{"device_id": battery, "entity_id": "EG-0001", "operator_account": "OP-EG-0007", "technology": "STORAGE",
		"grid_zone_code": zone, "btm_source_device_id": source}
	f.c = &cert{gc: gc, pre: asJSON(t, pre), issued: ev, hour: time.Date(2026, 7, 1, 18, 0, 0, 0, time.UTC), ids: splitGC(gc), dev: dev,
		file: asJSON(t, map[string]any{"topic_a_leaves": leaves, "storage": map[string]any{"sdr_allocated": pointer("B", w.root.Topics["B"], f.allocSeq),
			"sdr_recorded": pointer("B", w.root.Topics["B"], f.recSeq), "allocation_members": anyOf(members),
			"stretch": f.stretch,
			"charges": []any{map[string]any{"scr_coloured": pointer("B", w.root.Topics["B"], f.scrSeq[0]), "inputs": anyOf(f.input[:1]), "cancellations": cancels[0]},
				map[string]any{"scr_coloured": pointer("B", w.root.Topics["B"], f.scrSeq[1]), "inputs": anyOf(f.input[1:]), "cancellations": cancels[1]}}}})}
	if o.after != nil {
		o.after(f)
	}
	return f
}

// postStorageHashed is postStorage with the record_hash the event anchors stated (a CANCELLED's is its cancellation
// record's).
func (w *world) postStorageHashed(t testing.TB, payload map[string]any, recordHash string) int64 {
	t.Helper()
	return w.envelopeSV(t, TopicBSV, w.root.Topics["B"], "B", "0.0.1234", w.issuer, payload, recordHash).Seq
}

// asJSON is a map as a verifier is handed it: through JSON, numbers as json.Number.
func asJSON(t testing.TB, m map[string]any) map[string]any {
	t.Helper()
	v, err := parseJSON(jcs(t, m))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func anyOf(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// cone is the holder's flat cone: the world's ordinary certificate, every charge's one input.
func (f *storageFixture) cone(t *testing.T) coneSource {
	return func(gc string) (map[string]any, *Line, bool) {
		if gc != stmt.Str(f.w.certPre, "gc_id") {
			return nil, nil, false
		}
		v, err := parseJSON(inRootFile(t, f.w))
		if err != nil {
			t.Fatal(err)
		}
		return v, nil, true
	}
}

func (f *storageFixture) walk(t *testing.T, depth int) Report {
	var r Report
	f.w.open().walkStorage(context.Background(), &r, f.c, f.cone(t), map[string]bool{}, depth)
	return r
}

// honest: two 2,000 Wh charges of 10:00Z, each coloured with exactly its 2,000 Wh of the world's 10:00Z certificate; the
// discharge draws 600 Wh of each, and 1,080 Wh out is floor(1,200 × 90 / 100).
var honest = storageOpts{energyIn: [2]int64{2000, 2000}, drawn: [2]int64{600, 600}, out: 1080}

// THE STORAGE WALK HOLDS AN HONEST DISCHARGE TO THE LEDGER (A2 §10.1 W11.1–W11.7): the join, the member list, the
// discharge's figures under BR-STR-05, the charges, conservation over the stretch, and each input walked once — the one
// certificate both charges retired is walked one time only (the visited set).
func TestAnHonestStorageCertificateWalksW11(t *testing.T) {
	f := newStorage(t, honest)
	r := f.walk(t, 0)
	for _, step := range []string{"W11.1", "W11.2", "W11.3", "W11.5", "W11.6", "W11.7"} {
		if !hasLine(r, step, Pass) {
			t.Errorf("no PASS %s:\n%s", step, verdicts(r))
		}
	}
	in := stmt.Str(f.w.certPre, "gc_id")
	n := 0
	for _, l := range r.Lines {
		if l.Step == "W11.7["+in+"] W1" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the input both charges retired was walked %d times, not once:\n%s", n, verdicts(r))
	}
	for _, l := range r.Lines {
		if strings.HasPrefix(l.Step, "W11.7[") && l.Verdict != Pass && l.Verdict != PassOnRecord {
			t.Errorf("the shared input's walk: %s %s %s", l.Step, l.Verdict, l.Text)
		}
	}
	// W11.4 holds the discharge and both charges to the battery's operator-signed leaves (A2 §10.1 W11.4).
	if l, _ := lineOf(r, "W11.4"); l.Verdict != Pass || !strings.Contains(l.Text, "the discharge of 2026-07-01T18:00:00Z") ||
		!strings.Contains(l.Text, "charge "+f.scr[0]) || !strings.Contains(l.Text, "charge "+f.scr[1]) {
		t.Errorf("W11.4 does not hold the discharge and both charges to their signed leaves: %v", l)
	}
	// W11.7 holds each input range to its STORAGE_COLOURING CANCELLED and the battery owner's holding (form (C)).
	for i := range f.scr {
		step := f.inputStep(honest, i)
		if l, ok := lineOf(r, step); !ok || l.Verdict != Pass || !strings.Contains(l.Text, "STORAGE_COLOURING") || !strings.Contains(l.Text, "held by the battery's owner EG-0001") {
			t.Errorf("%s: %v\n%s", step, l, verdicts(r))
		}
	}
}

// THE COLOURING PROOF FAILS CLOSED (A2 §10.1 W11.7, §10.2; R5): an input range with no STORAGE_COLOURING CANCELLED naming
// its charge, and an input the battery's owner did not hold when it was cancelled (transferred away first), each FAIL on
// the input's own line.
func TestW11_7HoldsEachInputToItsColouringCancellationAndItsHolder(t *testing.T) {
	o := honest
	o.noCancel = true
	f := newStorage(t, o)
	r := f.walk(t, 0)
	if l, ok := lineOf(r, f.inputStep(o, 0)); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "not retired for the colouring") {
		t.Errorf("an input not cancelled for colouring: %v\n%s", l, verdicts(r))
	}
	if l, ok := lineOf(r, f.inputStep(o, 1)); !ok || l.Verdict != Pass {
		t.Errorf("the other input, cancelled, does not pass: %v", l)
	}
	o = honest
	o.transferAway = true
	f = newStorage(t, o)
	r = f.walk(t, 0)
	if l, ok := lineOf(r, f.inputStep(o, 0)); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "invalid by A2 §10.2") {
		t.Errorf("an input the battery's owner did not hold at its colouring: %v\n%s", l, verdicts(r))
	}
}

// A CHARGE ITS READINGS DO NOT MEASURE FAILS W11.4 (R5): charge 0's signed IMPORT leaf is one Wh short of its energy_in_wh.
func TestAChargeShortOfItsSignedReadingsFailsW11_4(t *testing.T) {
	o := honest
	o.chargeShort = 1
	f := newStorage(t, o)
	r := f.walk(t, 0)
	if l, ok := lineOf(r, "W11.4"); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "short of the 4000 Wh recorded by 1 Wh") {
		t.Fatalf("a charge one Wh short of its signed leaves: %v\n%s", l, verdicts(r))
	}
}

// A VOIDED INPUT IS DISCLOSED, NEVER CASCADED (A3 §5, decision-log E333; cascade cases C1–C3): EgyptERA revokes the input
// after it coloured the charges, and its meter's correction withdraws its unused serials; each act prints a disclosure on
// the input's line, the colouring cancellation stands, and nothing on the storage certificate's walk fails.
func TestAVoidedInputIsDisclosedAndTheVerdictStands(t *testing.T) {
	o := honest
	o.after = func(f *storageFixture) {
		in := stmt.Str(f.w.certPre, "gc_id")
		op := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": in, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0050", "order_hash": hashOf([]byte("o"))}
		oseq := f.w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", f.w.era, op, hashOf([]byte("order"))).Seq
		f.w.postStorage(t, map[string]any{"event": "REVOKED", "gc_id": in, "revoked_wh": 4500, "live_range_count": 1,
			"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": oseq}})
	}
	f := newStorage(t, o)
	r := f.walk(t, 0)
	in := stmt.Str(f.w.certPre, "gc_id")
	for i := range f.scr {
		step := f.inputStep(honest, i)
		found := false
		for _, l := range r.Lines {
			if l.Step == step && l.Verdict == Pass && strings.HasPrefix(l.Text, "disclosure: "+in+" was later revoked") && strings.Contains(l.Text, "stands") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s carries no revocation disclosure:\n%s", step, verdicts(r))
		}
	}
	for _, l := range r.Lines {
		if strings.HasPrefix(l.Step, "W11") && !strings.Contains(l.Step, "] W") && l.Verdict != Pass {
			t.Errorf("a voided input moved the storage certificate's own verdict: %s %s %s", l.Step, l.Verdict, l.Text)
		}
	}
}

// ALTERED MEMBERS FAIL W11.2: a holder's member list that does not re-hash to the anchored allocations_root.
func TestAlteredAllocationMembersFailW11_2(t *testing.T) {
	o := honest
	o.alterMembers = true
	r := newStorage(t, o).walk(t, 0)
	if !hasLine(r, "W11.2", Fail) {
		t.Fatalf("altered members passed:\n%s", verdicts(r))
	}
}

// A SHORT STRETCH LIST IS INCOMPLETE AT W11.6: another discharge of the device drew on the charge inside the stretch and
// the holder's data does not carry its list.
func TestAShortStretchListIsIncompleteAtW11_6(t *testing.T) {
	o := honest
	o.before = func(f *storageFixture) {
		other := []string{fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0], 1000)}
		f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": "5d0e0000-0000-4000-8000-000000000009", "sdr_hcs_seq": 1,
			"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1000, "loss_wh": 100, "allocations_root": merkle.Root(other)})
	}
	r := newStorage(t, o).walk(t, 0)
	if l, ok := lineOf(r, "W11.6"); !ok || l.Verdict != Incomplete || !strings.Contains(l.Text, "carries no member list") {
		t.Fatalf("a stretch allocation's list withheld: %v\n%s", l, verdicts(r))
	}
}

// AN OVER-DRAWN CHARGE FAILS W11.6, AND A DRAW IS NETTED ONLY BY A REVOKED: an earlier discharge drew 1,500 of charge 0's
// 2,000 Wh and this one draws 600 — over-drawn, FAIL. With the earlier discharge's 1,350 Wh certificate 270 Wh retired and
// then REVOKED before this allocation, stating the 1,080 Wh remainder, its draw holds ceil(1,500 × 270 / 1,350) = 300 and
// the charge holds. A WITHDRAWN states no remainder: counted whole, over-drawn, and the walk says it cannot decide.
func TestAnOverdrawnChargeFailsAndOnlyARevokedNets(t *testing.T) {
	for name, c := range map[string]struct {
		void string
		want Verdict
	}{"no void": {"", Fail}, "revoked": {"REVOKED", Pass}, "withdrawn": {"WITHDRAWN", Incomplete}} {
		t.Run(name, func(t *testing.T) {
			var earlier []string
			o := honest
			o.before = func(f *storageFixture) {
				earlier = []string{fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0], 1500)}
				sdr := "5d0e0000-0000-4000-8000-000000000002"
				seq := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": sdr, "sdr_hcs_seq": 1,
					"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1500, "loss_wh": 150, "allocations_root": merkle.Root(earlier)})
				gc := battery + "-STORAGE-20260701T16-B01"
				f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": gc, "volume_wh": 1350, "storage": map[string]any{"sdr_id": sdr, "allocation_hcs_seq": seq}})
				retire(t, f, gc, 270)
				switch c.void {
				case "REVOKED":
					op := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": gc, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0044", "order_hash": hashOf([]byte("o"))}
					oseq := f.w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", f.w.era, op, hashOf([]byte("order"))).Seq
					f.w.postStorage(t, map[string]any{"event": "REVOKED", "gc_id": gc, "revoked_wh": 1080, "live_range_count": 1,
						"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": oseq}})
				case "WITHDRAWN":
					f.w.postStorage(t, map[string]any{"event": "WITHDRAWN", "gc_id": gc, "device_id": battery})
				}
				f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], seq), "members": anyOf(earlier)})
			}
			f := newStorage(t, o)
			r := f.walk(t, 0)
			l, ok := lineOf(r, "W11.6")
			if !ok || l.Verdict != c.want {
				t.Fatalf("%s: W11.6 %v, want %s\n%s", name, l, c.want, verdicts(r))
			}
		})
	}
}

// retire posts an issuer-signed retirement of a storage certificate's first n serials: the part a later REVOKED leaves
// standing (A2 §8).
func retire(t *testing.T, f *storageFixture, gc string, n int64) {
	t.Helper()
	f.w.postStorage(t, map[string]any{"event": "CANCELLED", "cancellation_id": "c0200000-0000-4000-8000-000000000001", "gc_id": gc,
		"serial_start": 1, "serial_end": n, "cancellation_full": false, "purpose": "SCOPE2", "statement_id": "STMT-EG-0002-20260701-0099",
		"topic_c_seq": 7, "colouring": nil})
}

// THE DEPTH CAP (A3 §5): an input that would sit past three storage levels below the cited certificate FAILs W11.7 by name.
func TestAnInputPastTheDepthCapFails(t *testing.T) {
	r := newStorage(t, honest).walk(t, MaxStorageDepth)
	if l, ok := lineOf(r, "W11.7"); !ok || !hasLine(r, "W11.7", Fail) || !strings.Contains(verdicts(r), "depth cap") {
		t.Fatalf("past the depth cap: %v\n%s", l, verdicts(r))
	}
}

// BR-STR-05 AND THE JOIN: a discharge whose output exceeds floor(drawn × efficiency / 100), and a pre-image whose
// storage_tag_ref is not the discharge its ISSUED joins, each fail their step.
func TestTheDischargeCapAndTheTagAreHeld(t *testing.T) {
	o := honest
	o.out = 1081 // floor(1,200 × 90 / 100) = 1,080
	if r := newStorage(t, o).walk(t, 0); !hasLine(r, "W11.3", Fail) {
		t.Errorf("an output past BR-STR-05's cap passed:\n%s", verdicts(r))
	}
	f := newStorage(t, honest)
	f.c.pre["storage_tag_ref"] = "5d0e0000-0000-4000-8000-0000000000ff"
	if r := f.walk(t, 0); !hasLine(r, "W11.1", Fail) {
		t.Errorf("a storage_tag_ref naming another discharge passed:\n%s", verdicts(r))
	}
}

// THE STORAGE WALK FAILS CLOSED (security findings on W11.6): a REVOKED that is not the registry's signed event, or
// whose order is not EgyptERA's, nets nothing; two signed ISSUEDs joining one discharge decide nothing; a charge anchored
// after the allocation that draws on it, and a draw past a charge's own size, each fail rather than sum to a pass.
func TestTheStorageWalkFailsClosed(t *testing.T) {
	ctx := context.Background()
	_ = ctx
	overdrawnWith := func(post func(f *storageFixture, gc, sdr string, seq int64)) Report {
		o := honest
		o.before = func(f *storageFixture) {
			earlier := []string{fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0], 1500)}
			sdr := "5d0e0000-0000-4000-8000-000000000002"
			seq := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": sdr, "sdr_hcs_seq": 1,
				"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1500, "loss_wh": 150, "allocations_root": merkle.Root(earlier)})
			gc := battery + "-STORAGE-20260701T16-B01"
			f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": gc, "volume_wh": 1350, "storage": map[string]any{"sdr_id": sdr, "allocation_hcs_seq": seq}})
			retire(t, f, gc, 270)
			post(f, gc, sdr, seq)
			f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], seq), "members": anyOf(earlier)})
		}
		return newStorage(t, o).walk(t, 0)
	}
	order := func(f *storageFixture, gc string, k []byte) map[string]any {
		p := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": gc, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0043", "order_hash": hashOf([]byte("o"))}
		seq := f.w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", k, p, hashOf([]byte("order"))).Seq
		return map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": seq}
	}
	revoked := func(gc string, auth map[string]any) map[string]any {
		return map[string]any{"event": "REVOKED", "gc_id": gc, "revoked_wh": 1080, "live_range_count": 1, "reason": "REGULATORY_ORDER", "authorization": auth}
	}
	for name, post := range map[string]func(f *storageFixture, gc, sdr string, seq int64){
		"a REVOKED not signed by the issuer": func(f *storageFixture, gc, _ string, _ int64) {
			f.w.envelopeSV(t, TopicBSV, f.w.root.Topics["B"], "B", "0.0.1234", f.w.consumer, revoked(gc, order(f, gc, f.w.era)), hashOf([]byte("r")))
		},
		"a REVOKED whose order is not EgyptERA's": func(f *storageFixture, gc, _ string, _ int64) {
			f.w.postStorage(t, revoked(gc, order(f, gc, f.w.carboniShard)))
		},
		"two signed ISSUEDs for one discharge": func(f *storageFixture, gc, sdr string, seq int64) {
			f.w.postStorage(t, revoked(gc, order(f, gc, f.w.era)))
			f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": gc + "X", "volume_wh": 1350, "storage": map[string]any{"sdr_id": sdr, "allocation_hcs_seq": seq}})
		},
	} {
		r := overdrawnWith(post)
		if l, ok := lineOf(r, "W11.6"); !ok || l.Verdict == Pass {
			t.Errorf("%s: W11.6 %v — an over-drawn charge passed\n%s", name, l, verdicts(r))
		}
	}
	// The honest revocation still nets (the control).
	if r := overdrawnWith(func(f *storageFixture, gc, _ string, _ int64) { f.w.postStorage(t, revoked(gc, order(f, gc, f.w.era))) }); !hasLine(r, "W11.6", Pass) {
		t.Errorf("an honest REVOKED no longer nets:\n%s", verdicts(r))
	}
	// A draw past the charge's own size fails, whatever the sum would wrap to: a stretch allocation's member list (whose
	// total no envelope states) carries a draw near 2^63, which added to this discharge's would wrap negative.
	o := honest
	o.before = func(f *storageFixture) {
		huge := []string{fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0], int64(9223372036854775000))}
		seq := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": "5d0e0000-0000-4000-8000-000000000003", "sdr_hcs_seq": 1,
			"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1, "loss_wh": 0, "allocations_root": merkle.Root(huge)})
		f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], seq), "members": anyOf(huge)})
	}
	if r := newStorage(t, o).walk(t, 0); !hasLine(r, "W11.6", Fail) {
		t.Errorf("a draw past its charge's size did not fail:\n%s", verdicts(r))
	}
}

// AN EMPTY STRETCH NEVER PASSES (security finding): a charge whose SCR_COLOURED anchored after the allocation that draws on
// it leaves the stretch empty, and W11.6 fails rather than pass on a sum of nothing.
func TestAChargeAnchoredAfterItsDrawFails(t *testing.T) {
	f := newStorage(t, honest)
	late := f.w.postStorage(t, map[string]any{"event": "SCR_COLOURED", "scr_id": f.scr[1], "storage_device": battery,
		"charge_hour": "2026-07-01T10:00:00Z", "interval_minutes": 60, "energy_in_wh": 2000, "source": "grid",
		"coloring_status": "COLORED_RENEWABLE", "geographic_matching_type": "GRID_ZONE", "input_batch_count": 1, "input_wh_total": 2000,
		"inputs_root": merkle.Root(f.input[1:]), "source_readings": map[string]any{"meter_id": battery, "topic_a_seq": 7}})
	ch := charge{scr: f.scr[1], seq: late, energyIn: 2000}
	var r Report
	f.w.open().storageConservation(context.Background(), &r, f.c, []charge{ch}, f.allocSeq, obj(f.c.file["storage"]))
	if hasLine(r, "W11.6", Pass) || len(r.Lines) == 0 {
		t.Fatalf("a charge anchored after its draw passed conservation:\n%s", verdicts(r))
	}
}

// A CHARGE WITH NO INPUT CARRIED NEVER PASSES W11.7 (the vacuous-pass sweep): an empty inputs list is not a colouring.
func TestAChargeWithNoInputsFailsW11_7(t *testing.T) {
	f := newStorage(t, honest)
	for _, x := range arr(obj(f.c.file["storage"])["charges"]) {
		obj(x)["inputs"] = []any{}
	}
	if r := f.walk(t, 0); hasLine(r, "W11.7", Pass) || !hasLine(r, "W11.7", Fail) {
		t.Fatalf("a charge with no inputs:\n%s", verdicts(r))
	}
}

// A COLOURING INPUT IS BOUND TO ITS RANGE, AND A RANGE IS COUNTED ONCE (security finding on W11.7): a member whose Wh is
// not its range's size, one range carried for two charges, and two overlapping ranges of one certificate each FAIL the
// walk before any inputs_root is accepted.
func TestAColouringInputIsBoundToItsRangeAndCountedOnce(t *testing.T) {
	rebuild := func(f *storageFixture, inputs [2][]string) {
		for i, x := range arr(obj(f.c.file["storage"])["charges"]) {
			obj(x)["inputs"] = anyOf(inputs[i])
		}
	}
	for name, mk := range map[string]func(in string) [2][]string{
		"a member's Wh is not its range's size": func(in string) [2][]string {
			return [2][]string{{in + "#1-100:101"}, {in + "#101-200:100"}}
		},
		"one range in two charges": func(in string) [2][]string {
			return [2][]string{{in + "#1-100:100"}, {in + "#1-100:100"}}
		},
		"overlapping ranges in one charge": func(in string) [2][]string {
			return [2][]string{{in + "#1-100:100", in + "#50-149:100"}, {in + "#101-200:100"}}
		},
		"overlapping ranges across charges": func(in string) [2][]string {
			return [2][]string{{in + "#1-100:100"}, {in + "#100-199:100"}}
		},
	} {
		f := newStorage(t, honest)
		rebuild(f, mk(stmt.Str(f.w.certPre, "gc_id")))
		r := f.walk(t, 0)
		if l, ok := lineOf(r, "W11.7"); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "range") {
			t.Errorf("%s: W11.7 %v\n%s", name, l, verdicts(r))
		}
	}
}

// TWO CHARGES OF ONE HOUR ARE MEASURED TOGETHER (security finding on W11.4): each within the hour's signed IMPORT leaf
// alone, together over it, FAIL — the leaf is one hour's energy, not one per record.
func TestTwoChargesOfOneHourAreMeasuredAgainstOneLeaf(t *testing.T) {
	f := newStorage(t, honest)
	ch := []charge{}
	for i := range f.scr {
		ev, _, err := f.w.open().read(context.Background(), f.w.root.Topics["B"], f.scrSeq[0])
		if err != nil {
			t.Fatal(err)
		}
		ch = append(ch, charge{scr: f.scr[i], seq: ev.msg.Seq, energyIn: 3000, ev: ev})
	}
	rec, _, err := f.w.open().read(context.Background(), f.w.root.Topics["B"], f.recSeq)
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	f.w.open().storageReadings(context.Background(), &r, f.c, rec, true, ch, true)
	if l, ok := lineOf(r, "W11.4"); !ok || l.Verdict != Fail {
		t.Fatalf("two 3,000 Wh charges in one hour over a 4,000 Wh leaf: %v\n%s", l, verdicts(r))
	}
}

// ONE PARSER, ONE KEY (security findings on the hour grouping): a charge whose charge_hour is not a whole UTC hour is
// refused, so it can never form its own group while the leaf lookup still finds the whole hour; and every record of an
// hour's group gets the full source_readings check, a second charge naming another meter's batch failing the line.
func TestW11_4GroupsByTheCanonicalHourAndChecksEveryRecord(t *testing.T) {
	read := func(f *storageFixture, seq int64) event {
		ev, _, err := f.w.open().read(context.Background(), f.w.root.Topics["B"], seq)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	f := newStorage(t, honest)
	first := read(f, f.scrSeq[0])
	half := read(f, f.scrSeq[0])
	p := map[string]any{}
	for k, v := range half.payload {
		p[k] = v
	}
	p["charge_hour"] = "2026-07-01T10:00:00.5Z"
	half.payload = p
	rec := read(f, f.recSeq)
	var r Report
	f.w.open().storageReadings(context.Background(), &r, f.c, rec, true,
		[]charge{{scr: f.scr[0], seq: first.msg.Seq, energyIn: 3000, ev: first}, {scr: f.scr[1], seq: first.msg.Seq, energyIn: 3000, ev: half}}, true)
	if l, ok := lineOf(r, "W11.4"); !ok || l.Verdict != Fail {
		t.Errorf("two charges at 10:00 and 10:00:00.5 over one 4,000 Wh leaf: %v\n%s", l, verdicts(r))
	}
	other := read(f, f.scrSeq[0])
	q := map[string]any{}
	for k, v := range other.payload {
		q[k] = v
	}
	q["source_readings"] = map[string]any{"meter_id": "EG-0001-F01-M01", "topic_a_seq": f.w.ingestSeq}
	other.payload = q
	r = Report{}
	f.w.open().storageReadings(context.Background(), &r, f.c, rec, true,
		[]charge{{scr: f.scr[0], seq: first.msg.Seq, energyIn: 100, ev: first}, {scr: f.scr[1], seq: first.msg.Seq, energyIn: 100, ev: other}}, true)
	if l, ok := lineOf(r, "W11.4"); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "source_readings") {
		t.Errorf("a second charge of the hour naming another meter's batch: %v\n%s", l, verdicts(r))
	}
}

// storageBundle is the fixture's storage certificate as a bundle carries it (A2 §11.2): its node, its input certificate
// as a storage_inputs node, the two colouring cancellations as nodes, and its one `storage` entry.
func storageBundle(t *testing.T, f *storageFixture) map[string]any {
	t.Helper()
	node := func(pre map[string]any, seq int64) map[string]any {
		return map[string]any{"pre_image": pre, "checks": map[string]any{"hash_match": true, "signature_valid": true,
			"mirror_seq": map[string]any{"topic_id": f.w.root.Topics["B"], "seq": seq}}}
	}
	sd := map[string]any{}
	for k, v := range obj(f.c.file["storage"]) {
		sd[k] = v
	}
	var charges []any
	for _, x := range arr(sd["charges"]) {
		charges = append(charges, map[string]any{"scr_coloured": obj(x)["scr_coloured"], "inputs": obj(x)["inputs"]})
	}
	sd["charges"] = charges
	return asJSON(t, map[string]any{
		"gc_batches":              []any{node(f.pre, f.issuedSeq)},
		"storage_inputs":          []any{node(f.w.certPre, f.w.issuedSeq)},
		"colouring_cancellations": []any{node(f.cancelPre[0], f.cancelSeq[0]), node(f.cancelPre[1], f.cancelSeq[1])},
		"storage": []any{map[string]any{"gc_id": f.c.gc, "storage": sd, "topic_a_leaves": f.c.file["topic_a_leaves"],
			"device_registered": pointer("D", f.w.root.Topics["D"], f.devSeq)}},
	})
}

// A BUNDLE'S STORAGE CHAIN IS COMPOSED AND WALKED (A2 §11.2, E341): the honest chain composes (B6s) and its entry walks
// W11.1–W11.7 to a pass (B7); a forged storage_inputs node, a missing colouring cancellation node and an extra one each
// FAIL the composition.
func TestABundlesStorageChainIsComposedAndWalked(t *testing.T) {
	ctx := context.Background()
	f := newStorage(t, honest)
	var r Report
	f.w.open().bundleStorage(ctx, &r, storageBundle(t, f))
	if !hasLine(r, "B6s", Pass) {
		t.Fatalf("the honest chain does not compose:\n%s", verdicts(r))
	}
	for _, step := range []string{"W11.1", "W11.2", "W11.3", "W11.4", "W11.5", "W11.6", "W11.7"} {
		if !hasLine(r, "B7["+f.c.gc+"] "+step, Pass) {
			t.Errorf("B7 %s does not pass:\n%s", step, verdicts(r))
		}
	}
	for _, l := range r.Lines {
		if l.Verdict != Pass {
			t.Errorf("a non-pass line on the honest chain: %s %s %s", l.Step, l.Verdict, l.Text)
		}
	}
	for name, mutate := range map[string]func(doc map[string]any){
		"a forged storage_inputs node": func(doc map[string]any) {
			other := map[string]any{}
			for k, v := range f.w.certPre {
				other[k] = v
			}
			other["gc_id"] = "EG-0001-F01-M01-SOLAR-20260701T09-B01"
			doc["storage_inputs"] = append(arr(doc["storage_inputs"]), map[string]any{"pre_image": other,
				"checks": map[string]any{"mirror_seq": map[string]any{"topic_id": f.w.root.Topics["B"], "seq": f.w.issuedSeq}}})
		},
		"a missing colouring cancellation": func(doc map[string]any) {
			doc["colouring_cancellations"] = arr(doc["colouring_cancellations"])[:1]
		},
		"an extra colouring cancellation": func(doc map[string]any) {
			cc := arr(doc["colouring_cancellations"])
			doc["colouring_cancellations"] = append(cc, cc[0])
		},
	} {
		doc := storageBundle(t, f)
		mutate(doc)
		var r Report
		f.w.open().bundleStorage(ctx, &r, doc)
		if !hasLine(r, "B6s", Fail) {
			t.Errorf("%s composed:\n%s", name, verdicts(r))
		}
	}
}

// EVERY LEAF OF A STORAGE CERTIFICATE'S storage DATA AND ITS LEAVES IS HELD TO THE LEDGER (the member-consumption class,
// over the verification file's `storage` and `topic_a_leaves`): each single-leaf mutation leaves some W11 line short of a
// pass. A leaf no step reads would survive.
func TestEveryLeafOfTheStorageDataIsHeldToTheLedger(t *testing.T) {
	f := newStorage(t, honest)
	valid, err := canonical.Marshal(f.c.file)
	if err != nil {
		t.Fatal(err)
	}
	passes := func(file map[string]any) bool {
		c := *f.c
		c.file = file
		var r Report
		f.w.open().walkStorage(context.Background(), &r, &c, f.cone(t), map[string]bool{c.gc: true}, 0)
		for _, l := range r.Lines {
			if l.Verdict != Pass {
				return false
			}
		}
		return len(r.Lines) > 0
	}
	v, err := canonical.Parse(valid)
	if err != nil {
		t.Fatal(err)
	}
	if !passes(obj(v)) {
		t.Fatal("the honest storage data does not pass")
	}
	var trusted []string
	n := 0
	for _, path := range leafPaths(v, "") {
		for _, mut := range mutationsOf(leafAt(v, path)) {
			m, err := canonical.Parse(valid)
			if err != nil {
				t.Fatal(err)
			}
			setLeaf(m, path, mut)
			n++
			if passes(obj(m)) {
				trusted = append(trusted, fmt.Sprintf("%s = %v", path, mut))
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d mutations", n)
	}
	for _, x := range trusted {
		t.Errorf("a mutated leaf still passes the storage walk: %s", x)
	}
}

// THE SERVER-MINTED SHAPE, WALKED (found by the demo's end-to-end leg): a discharge recorded BLOCKED issues once
// its charge colours, so W11.3 passes it — any status but RECORDED, BLOCKED or FLAGGED FAILs; a storage certificate's
// ISSUED echoes null source readings, never the pre-image's discharge batches; and its inherited attributes are held to
// each input at W11.7 — one that differs FAILs.
func TestTheServerMintedStorageShapeWalks(t *testing.T) {
	blocked := honest
	blocked.status = "BLOCKED"
	if r := newStorage(t, blocked).walk(t, 0); !hasLine(r, "W11.3", Pass) {
		t.Errorf("a discharge recorded BLOCKED, allocated once its charge coloured:\n%s", verdicts(r))
	}
	odd := honest
	odd.status = "PENDING"
	if r := newStorage(t, odd).walk(t, 0); !hasLine(r, "W11.3", Fail) {
		t.Errorf("a discharge recorded PENDING passed:\n%s", verdicts(r))
	}
	f := newStorage(t, honest)
	f.c.pre["device_name"] = "Another Array"
	if r := f.walk(t, 0); !hasLine(r, f.inputStep(honest, 0), Fail) {
		t.Errorf("an inherited attribute no input states passed:\n%s", verdicts(r))
	}
	pre := map[string]any{"is_storage_gc": true, "source_topic_a_seqs": []any{jsonInt(13)}, "serial_start": 1, "serial_end": 2, "volume_wh": 2}
	p := map[string]any{"serial_start": 1, "serial_end": 2, "volume_wh": 2, "source_readings": nil}
	if why := echoes(p, pre, gcSegments{}); strings.Contains(why, "source_readings") {
		t.Errorf("a storage ISSUED's null source readings: %s", why)
	}
	p["source_readings"] = map[string]any{"meter_id": "X", "topic_a_seq": jsonInt(13)}
	if why := echoes(p, pre, gcSegments{}); !strings.Contains(why, "its source is its discharge") {
		t.Errorf("a storage ISSUED carrying source readings: %q", why)
	}
}

// BR-STR-03 AND BR-STR-04 ON THE WALK (A2 §10.1 W11.7, A3 §5 colouring step 2): a colouring that retired less than its
// charge, an input of another hour than the charge, an input of another zone than the battery, and a same-site charge
// coloured by anything but its source's own SELF_CONSUMED certificate each FAIL, by name. The honest fixture passes.
func TestW11_7HoldsEachColouringToBRSTR03(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(o *storageOpts)
		step   func(f *storageFixture, o storageOpts) string
		want   string
	}{
		"a colouring short of its charge": {func(o *storageOpts) { o.inputShort = 1 }, func(*storageFixture, storageOpts) string { return "W11.7" },
			"retired 1999 Wh to colour a 2000 Wh charge"},
		"an input of another hour": {func(o *storageOpts) { o.chargeHour = "2026-07-01T11:00:00Z" },
			func(f *storageFixture, o storageOpts) string { return f.inputStep(o, 0) }, "of its own hour"},
		"an input of another zone": {func(o *storageOpts) { o.zone = "EG-OTHER" },
			func(f *storageFixture, o storageOpts) string { return f.inputStep(o, 0) }, "within its zone"},
		"a same-site charge coloured by a grid certificate": {func(o *storageOpts) { o.sameSite = true },
			func(f *storageFixture, o storageOpts) string { return f.inputStep(o, 0) }, "SELF_CONSUMED"},
		"a same-site charge coloured by another meter's certificate": {func(o *storageOpts) { o.sameSite, o.sourceMeter = true, "EG-0001-F01-M09" },
			func(f *storageFixture, o storageOpts) string { return f.inputStep(o, 0) }, "co-located source"},
	} {
		t.Run(name, func(t *testing.T) {
			o := honest
			c.mutate(&o)
			f := newStorage(t, o)
			r := f.walk(t, 0)
			found := false
			for _, l := range r.Lines {
				if l.Step == c.step(f, o) && l.Verdict == Fail && strings.Contains(l.Text, c.want) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no FAIL on %s naming %q:\n%s", name, c.step(f, o), c.want, verdicts(r))
			}
		})
	}
}

// THE RULE ITSELF, BOTH PROVENANCES (ColouringInputRule, ColouringFloor): a same-site charge coloured by its source's
// own SELF_CONSUMED certificate of the hour passes; each condition broken alone fails, naming it.
func TestTheColouringRuleHoldsEachCondition(t *testing.T) {
	scr := func() map[string]any {
		return map[string]any{"scr_id": "s1", "charge_hour": "2026-07-01T10:00:00Z", "source": "facility:11111111-1111-4111-8111-111111111111",
			"geographic_matching_type": "SAME_SITE", "energy_in_wh": jsonInt(100), "input_wh_total": jsonInt(100)}
	}
	bat := func() map[string]any {
		return map[string]any{"device_id": "EG-0001-F01-M04", "grid_zone_code": "EG-NATIONAL", "btm_source_device_id": "EG-0001-F01-M02"}
	}
	in := func() map[string]any {
		return map[string]any{"gc_id": "EG-0001-F01-M02-SOLAR-20260701T10-B01", "production_hour": "2026-07-01T10:00:00Z",
			"grid_zone_code": "EG-NATIONAL", "device_id": "11111111-1111-4111-8111-111111111111", "dissemination_level": "SELF_CONSUMED"}
	}
	if why := ColouringInputRule(scr(), bat(), in()); why != "" {
		t.Fatalf("the site's own certificate: %s", why)
	}
	if why := ColouringFloor(scr()); why != "" {
		t.Fatalf("an exact colouring: %s", why)
	}
	for name, c := range map[string]struct {
		s, b, i func(m map[string]any)
		want    string
	}{
		"another hour":                {i: func(m map[string]any) { m["production_hour"] = "2026-07-01T11:00:00Z" }, want: "own hour"},
		"an hour spelled otherwise":   {i: func(m map[string]any) { m["production_hour"] = "2026-07-01T12:00:00+02:00" }, want: "own hour"},
		"another zone":                {i: func(m map[string]any) { m["grid_zone_code"] = "EG-OTHER" }, want: "zone"},
		"a battery with no zone":      {b: func(m map[string]any) { delete(m, "grid_zone_code") }, want: "zone"},
		"another device":              {i: func(m map[string]any) { m["device_id"] = "22222222-2222-4222-8222-222222222222" }, want: "source's own"},
		"another meter":               {b: func(m map[string]any) { m["btm_source_device_id"] = "EG-0001-F01-M09" }, want: "co-located"},
		"not self-consumed":           {i: func(m map[string]any) { m["dissemination_level"] = "PUBLIC_GRID" }, want: "SELF_CONSUMED"},
		"a source with no device":     {s: func(m map[string]any) { m["source"] = "grid" }, want: "names its on-site device"},
		"a grid-zone facility charge": {s: func(m map[string]any) { m["geographic_matching_type"] = "GRID_ZONE" }, want: "grid charge"},
		"an unknown matching type":    {s: func(m map[string]any) { m["geographic_matching_type"] = "NEARBY" }, want: "neither"},
	} {
		s, b, i := scr(), bat(), in()
		for _, x := range []struct {
			f func(map[string]any)
			m map[string]any
		}{{c.s, s}, {c.b, b}, {c.i, i}} {
			if x.f != nil {
				x.f(x.m)
			}
		}
		if why := ColouringInputRule(s, b, i); !strings.Contains(why, c.want) {
			t.Errorf("%s: %q, want it named %q", name, why, c.want)
		}
	}
	s := scr()
	s["input_wh_total"] = jsonInt(99)
	if why := ColouringFloor(s); !strings.Contains(why, "BR-STR-03") {
		t.Errorf("a colouring 1 Wh short: %q", why)
	}
	delete(s, "input_wh_total")
	if why := ColouringFloor(s); why == "" {
		t.Error("a colouring stating no total passed the floor")
	}
}

// A COLOURING INPUT THE STATEMENT ALSO CITES IS ONE NODE (A2 §11.2): the input certificate carried
// in the cited group and not in storage_inputs composes (B6s) and the entry walks to a pass (B7); the same certificate
// carried in both groups, and an input carried in neither, each FAIL the composition by name.
func TestABundlesColouringInputMayBeACitedNode(t *testing.T) {
	ctx := context.Background()
	f := newStorage(t, honest)
	cited := func() map[string]any {
		doc := storageBundle(t, f)
		doc["gc_batches"] = append(arr(doc["gc_batches"]), arr(doc["storage_inputs"])...)
		doc["storage_inputs"] = []any{}
		return doc
	}
	var r Report
	f.w.open().bundleStorage(ctx, &r, cited())
	if !hasLine(r, "B6s", Pass) || !hasLine(r, "B7["+f.c.gc+"] W11.7", Pass) {
		t.Fatalf("an input the statement cites:\n%s", verdicts(r))
	}
	for _, l := range r.Lines {
		if l.Verdict != Pass {
			t.Errorf("a non-pass line: %s %s %s", l.Step, l.Verdict, l.Text)
		}
	}
	both := cited()
	both["storage_inputs"] = arr(storageBundle(t, f)["storage_inputs"])
	r = Report{}
	f.w.open().bundleStorage(ctx, &r, both)
	if l, _ := lineOf(r, "B6s"); l.Verdict != Fail || !strings.Contains(l.Text, "one node of the bundle") {
		t.Errorf("one certificate in both groups: %v", l)
	}
	neither := storageBundle(t, f)
	neither["storage_inputs"] = []any{}
	r = Report{}
	f.w.open().bundleStorage(ctx, &r, neither)
	if l, _ := lineOf(r, "B6s"); l.Verdict != Fail || !strings.Contains(l.Text, "is no node of the bundle") {
		t.Errorf("an input in neither group: %v", l)
	}
}

// earlierDischarge posts, before this discharge, another discharge of the battery drawing wh on charge 0 — its
// allocation carried in the stretch — and, when gc is set, its certificate's ISSUED of volume. It answers the
// allocation's sequence and the discharge's id.
func earlierDischarge(t *testing.T, f *storageFixture, n int, wh int64, gc string, volume int64) (int64, string) {
	t.Helper()
	sdr := fmt.Sprintf("5d0e0000-0000-4000-8000-0000000001%02d", n)
	ms := []string{fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0], wh)}
	seq := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": sdr, "sdr_hcs_seq": 1, "storage_device": battery,
		"allocation_count": 1, "allocated_wh_total": wh, "loss_wh": 0, "allocations_root": merkle.Root(ms)})
	f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], seq), "members": anyOf(ms)})
	if gc != "" {
		f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": gc, "volume_wh": volume, "storage": map[string]any{"sdr_id": sdr, "allocation_hcs_seq": seq}})
	}
	return seq, sdr
}

func revoke(t *testing.T, f *storageFixture, gc string, revokedWh int64) {
	t.Helper()
	op := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": gc, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0061", "order_hash": hashOf([]byte("o"))}
	oseq := f.w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", f.w.era, op, hashOf([]byte("order"))).Seq
	f.w.postStorage(t, map[string]any{"event": "REVOKED", "gc_id": gc, "revoked_wh": revokedWh, "live_range_count": 1,
		"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": oseq}})
}

func w116(t *testing.T, before func(f *storageFixture)) Line {
	t.Helper()
	o := honest
	o.before = before
	r := newStorage(t, o).walk(t, 0)
	l, _ := lineOf(r, "W11.6")
	return l
}

// W11.6 APPLIES A VOID ONLY AFTER IT (M3): an earlier certificate's draw is netted at an allocation only by a REVOKED
// anchored before that allocation. Charge 0 is over-drawn at the second earlier allocation (1,500 + 600 of 2,000), and
// the first's certificate is revoked only afterwards: the walk FAILs at that allocation, the later revocation
// notwithstanding.
func TestW11_6AppliesARevocationOnlyAfterIt(t *testing.T) {
	gc := battery + "-STORAGE-20260701T16-B01"
	l := w116(t, func(f *storageFixture) {
		earlierDischarge(t, f, 1, 1500, gc, 1350)
		a2, _ := earlierDischarge(t, f, 2, 600, "", 0)
		_ = a2
		revoke(t, f, gc, 1350)
	})
	if l.Verdict != Fail || !strings.Contains(l.Text, "over-drawn") {
		t.Fatalf("an over-draw before the revocation: %v", l)
	}
}

// W11.6 SIZES A REVOKED DRAW FROM THE LEDGER (M4): the retired part is what the certificate's own CANCELLEDs retired
// before the revocation, and a REVOKED whose revoked_wh is not the live remainder they leave FAILs — whether it hides a
// retirement (stating the whole volume revoked) or invents one (stating a remainder no cancellation left).
func TestW11_6SizesARevokedDrawFromItsCancellations(t *testing.T) {
	gc := battery + "-STORAGE-20260701T16-B01"
	for name, c := range map[string]struct {
		retire, revoked int64
		want            Verdict
	}{"honest": {270, 1080, Pass}, "a hidden retirement": {270, 1350, Fail}, "an invented retirement": {0, 1080, Fail}} {
		l := w116(t, func(f *storageFixture) {
			earlierDischarge(t, f, 1, 1500, gc, 1350)
			if c.retire > 0 {
				retire(t, f, gc, c.retire)
			}
			revoke(t, f, gc, c.revoked)
		})
		if l.Verdict != c.want {
			t.Errorf("%s: W11.6 %v, want %s", name, l, c.want)
		}
	}
}

// W11.6 CONSERVES PER DEVICE-HOUR (M5; A1 storage_charge_drawn_wh): another charge record of the battery at the same
// hour — a third, drawn by an earlier discharge with a live certificate — holds its draw against the hour, so this
// discharge's draws over the hour's other records exceed a record's charge and FAIL.
func TestW11_6ConservesPerDeviceHour(t *testing.T) {
	l := w116(t, func(f *storageFixture) {
		third := "5c0e0000-0000-4000-8000-000000000003"
		seq := f.w.postStorage(t, map[string]any{"event": "SCR_COLOURED", "scr_id": third, "storage_device": battery,
			"charge_hour": "2026-07-01T10:00:00Z", "interval_minutes": 60, "energy_in_wh": 2000, "source": "grid",
			"coloring_status": "COLORED_RENEWABLE", "geographic_matching_type": "GRID_ZONE", "input_batch_count": 1, "input_wh_total": 2000,
			"inputs_root": merkle.Root([]string{"x"}), "source_readings": map[string]any{"meter_id": battery, "topic_a_seq": 1}})
		ms := []string{fmt.Sprintf("%s:%d:%d", third, seq, 1500)}
		a := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": "5d0e0000-0000-4000-8000-000000000177", "sdr_hcs_seq": 1,
			"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1500, "loss_wh": 0, "allocations_root": merkle.Root(ms)})
		f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], a), "members": anyOf(ms)})
	})
	if l.Verdict != Fail || !strings.Contains(l.Text, "over-drawn") {
		t.Fatalf("1,500 Wh drawn on another record of the hour, then 1,200 on its other two: %v", l)
	}
}

// A REVOKED STORAGE CERTIFICATE MAY BE RE-ISSUED OVER ITS DISCHARGE (L1; A1 uq_gc_storage_tag, decision-log E264):
// re-issued after a revocation that retired nothing, the discharge's draw is live again and counts whole — 700 Wh with
// this discharge's 1,200 passes, 900 over-draws — while a re-issue after a partly retired revocation, or with no
// revocation, FAILs by name.
func TestW11_6AcceptsAReissueOverAnUnretiredRevocation(t *testing.T) {
	gc := battery + "-STORAGE-20260701T16-B01"
	reissued := func(wh, retired int64, revokeFirst bool) Line {
		return w116(t, func(f *storageFixture) {
			seq, sdr := earlierDischarge(t, f, 1, wh, gc, 1000)
			if retired > 0 {
				retire(t, f, gc, retired)
			}
			if revokeFirst {
				revoke(t, f, gc, 1000-retired)
			}
			f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": battery + "-STORAGE-20260701T16-B02", "volume_wh": 1000,
				"storage": map[string]any{"sdr_id": sdr, "allocation_hcs_seq": seq}})
		})
	}
	if l := reissued(700, 0, true); l.Verdict != Pass {
		t.Errorf("a re-issue over an unretired revocation, within the charge: %v", l)
	}
	if l := reissued(900, 0, true); l.Verdict != Fail || !strings.Contains(l.Text, "over-drawn") {
		t.Errorf("a re-issued draw counts whole again: %v", l)
	}
	if l := reissued(700, 100, true); l.Verdict != Fail || !strings.Contains(l.Text, "E264") {
		t.Errorf("a re-issue over a partly retired revocation: %v", l)
	}
	if l := reissued(700, 0, false); l.Verdict != Fail || !strings.Contains(l.Text, "two certificates") {
		t.Errorf("a second certificate over a live one: %v", l)
	}
}

// W11.6 READS ONLY THIS BATTERY'S RECORD (L2): another device's REVOKED whose order is not EgyptERA's, and two ISSUEDs
// joining one discharge of another device, decide nothing about this certificate.
func TestW11_6IgnoresAnotherDevicesMessages(t *testing.T) {
	l := w116(t, func(f *storageFixture) {
		other := "EG-0009-F01-M01-STORAGE-20260701T16-B01"
		op := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": other, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0062", "order_hash": hashOf([]byte("o"))}
		oseq := f.w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", f.w.carboniShard, op, hashOf([]byte("order"))).Seq
		f.w.postStorage(t, map[string]any{"event": "REVOKED", "gc_id": other, "revoked_wh": 1, "live_range_count": 1,
			"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": oseq}})
		for _, n := range []string{"B01", "B02"} {
			f.w.postStorage(t, map[string]any{"event": "ISSUED", "gc_id": "EG-0009-F01-M01-STORAGE-20260701T17-" + n, "volume_wh": 5,
				"storage": map[string]any{"sdr_id": "5d0e0000-0000-4000-8000-000000000999", "allocation_hcs_seq": 3}})
		}
	})
	if l.Verdict != Pass {
		t.Fatalf("another device's messages decided this certificate's conservation: %v", l)
	}
}

// A STORAGE CERTIFICATE'S DISSEMINATION LEVEL IS ITS BATTERY'S, DERIVED (EECS C3.7.1 (a)(iv)):
// W6 holds it to the level the battery's registered topology gives, as an ordinary certificate's — SELF_CONSUMED on a
// grid battery FAILs, PUBLIC_GRID passes; a battery behind the meter is SELF_CONSUMED, which W13 then holds to the
// fence's signed zero for the hour.
func TestW6DerivesAStorageCertificatesDisseminationLevel(t *testing.T) {
	const devUUID = "99999999-0000-4000-8000-0000000000b1"
	n := mustNonce(t, "D", "DEVICE_REGISTERED", devUUID)
	for name, c := range map[string]struct {
		topology, level string
		want            Verdict
	}{
		"a grid battery stating SELF_CONSUMED":           {"GRID_CONNECTED", "SELF_CONSUMED", Fail},
		"a grid battery stating PUBLIC_GRID":             {"GRID_CONNECTED", "PUBLIC_GRID", Pass},
		"a battery behind the meter, SELF_CONSUMED":      {"BEHIND_METER", "SELF_CONSUMED", Pass},
		"a battery behind the meter stating PUBLIC_GRID": {"BEHIND_METER", "PUBLIC_GRID", Fail},
	} {
		gc := battery + "-SOLAR-20260701T18-B01"
		c0 := &cert{gc: gc, ids: splitGC(gc), pre: map[string]any{"device_id": devUUID, "is_storage_gc": true, "grid_zone_code": "EG-NATIONAL",
			"location_lat": "30.0", "location_lng": "31.0", "production_gross_net": "NET", "dissemination_level": c.level}}
		dev := event{env: envelope{Nonce: n}, payload: map[string]any{"device_id": battery, "technology": "STORAGE", "grid_zone_code": "EG-NATIONAL",
			"location_lat": "30.0", "location_lng": "31.0", "connection_point_id": "0b0e0000-0000-4000-8000-000000000001",
			"meter_position": nil, "topology": c.topology}}
		var r Report
		(&World{}).deviceHolds(&r, c0, dev)
		if l, _ := lineOf(r, "W6"); l.Verdict != c.want {
			t.Errorf("%s: W6 %v, want %s", name, l, c.want)
		}
	}
}

// A DRAW IS TIED TO ITS CHARGE BY ID AND SEQUENCE TOGETHER (security finding on W11.6): an earlier allocation drawing
// 1,500 Wh on charge 0 under a sequence that is not charge 0's anchor must not escape the hour's sum, and a draw naming a
// charge id the battery never anchored is refused by name, never skipped.
func TestW11_6TiesEachDrawToItsChargeByIdAndSequence(t *testing.T) {
	for name, c := range map[string]struct {
		member func(f *storageFixture) string
		want   string
	}{
		"charge 0's id at a wrong sequence": {func(f *storageFixture) string { return fmt.Sprintf("%s:%d:%d", f.scr[0], f.scrSeq[0]+9000, 1500) },
			"is anchored at Topic B"},
		"a charge id the battery never anchored": {func(f *storageFixture) string {
			return fmt.Sprintf("%s:%d:%d", "5c0e0000-0000-4000-8000-0000000000ee", f.scrSeq[0], 1500)
		}, "no SCR_COLOURED"},
	} {
		l := w116(t, func(f *storageFixture) {
			ms := []string{c.member(f)}
			a := f.w.postStorage(t, map[string]any{"event": "SDR_ALLOCATED", "sdr_id": "5d0e0000-0000-4000-8000-000000000188", "sdr_hcs_seq": 1,
				"storage_device": battery, "allocation_count": 1, "allocated_wh_total": 1500, "loss_wh": 0, "allocations_root": merkle.Root(ms)})
			f.stretch = append(f.stretch, map[string]any{"sdr_allocated": pointer("B", f.w.root.Topics["B"], a), "members": anyOf(ms)})
		})
		if l.Verdict != Fail || !strings.Contains(l.Text, c.want) {
			t.Errorf("%s: W11.6 %v, want a FAIL naming %q", name, l, c.want)
		}
	}
}

// A CHARGE HOUR IS READ BY THE ONE STRICT PARSER AT EVERY STEP (L3): `…T12:00:00+02:00` is 10:00Z, and W11.5 refuses it by
// name as the registry's E6 does, rather than admit it under one step and refuse it under another.
func TestW11_5ReadsTheChargeHourStrictly(t *testing.T) {
	o := honest
	o.chargeHour = "2026-07-01T12:00:00+02:00"
	r := newStorage(t, o).walk(t, 0)
	if l, ok := lineOf(r, "W11.5"); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "charge_hour") {
		t.Fatalf("a charge hour spelled with an offset: %v\n%s", l, verdicts(r))
	}
}

// ONE INTEGER PARSER (L4): the composition reads an input range's serials as the walk does, base-10 strictly; a range
// spelled 0x1-0x7d0 is refused by name.
func TestTheCompositionReadsSerialsAsTheWalkDoes(t *testing.T) {
	doc := map[string]any{
		"gc_batches":     []any{map[string]any{"pre_image": map[string]any{"gc_id": "S", "is_storage_gc": true}}},
		"storage_inputs": []any{map[string]any{"pre_image": map[string]any{"gc_id": "X"}}},
		"storage": []any{map[string]any{"gc_id": "S", "device_registered": nil, "topic_a_leaves": []any{},
			"storage": map[string]any{"charges": []any{map[string]any{"inputs": []any{"X#0x1-0x7d0:2000"}}}}}},
	}
	fails, _, _ := StorageComposition(doc, func(string, int64) (map[string]any, bool) { return nil, false })
	if !strings.Contains(strings.Join(fails, "; "), "is not a range") {
		t.Fatalf("a hexadecimal range: %v", fails)
	}
}

// ONE ENTRY PER CHARGE (L5): the storage data carrying two charges entries for one SCR_COLOURED sequence is refused by
// name at W11.7, never read as whichever copy came last.
func TestW11_7RefusesTwoEntriesForOneCharge(t *testing.T) {
	f := newStorage(t, honest)
	sd := obj(f.c.file["storage"])
	cs := arr(sd["charges"])
	sd["charges"] = append(cs, cs[0])
	r := f.walk(t, 0)
	if l, ok := lineOf(r, "W11.7"); !ok || l.Verdict != Fail || !strings.Contains(l.Text, "twice") {
		t.Fatalf("a charge carried twice: %v\n%s", l, verdicts(r))
	}
}
