package open

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/stmt"
)

// THE COLOURING PROOF (A2 §10.1 W11.7, §10.2 form (C); decision-log E333, E341). A charge is coloured by retiring
// certificates the battery's owner held: each input range of its inputs_root is a Topic B CANCELLED, purpose
// STORAGE_COLOURING, naming the charge's SCR_COLOURED, signed by the issuer, anchored after that SCR_COLOURED and before
// the storage certificate's ISSUED — the mint waits for it — and the owner held every serial of it at the cancellation,
// by form (C)'s replay over the input's Topic B events from its ISSUED, the cancellation's record instant between the
// input's release and the SCR_COLOURED's consensus. An input voided later — revoked, withdrawn or corrected — keeps its
// colouring cancellation: the walk discloses the later act on the input's line and the verdict stands.

// colouringInput is one inputs_root member: `"{gc_id}#{serial_start}-{serial_end}:{wh}"`.
type colouringInput struct {
	gc         string
	start, end int64
}

// colouringStep names the W11.7 line of one input range.
func colouringStep(in colouringInput) string {
	return fmt.Sprintf("W11.7[%s#%d-%d]", in.gc, in.start, in.end)
}

// colouringCancelled holds one input range to its colouring CANCELLED and its owner's holding, and discloses any later
// void of the input. evs is Topic B read whole; f the input's data from the cone; cancels the charge's carried
// cancellation records; owner the storage device's owner (its DEVICE_REGISTERED's entity_id).
func (w *World) colouringCancelled(ctx context.Context, r *Report, c *cert, ch charge, in colouringInput, f map[string]any,
	cancels []any, owner string, evs []event) {
	step := colouringStep(in)
	var found []event
	for _, e := range evs {
		p := e.payload
		col := obj(p["colouring"])
		if stmt.Str(p, "event") != "CANCELLED" || stmt.Str(p, "gc_id") != in.gc || stmt.Str(p, "purpose") != "STORAGE_COLOURING" ||
			stmt.Str(col, "scr_id") != ch.scr {
			continue
		}
		if err := w.wanted(ctx, e, "B", TopicBSV, "CANCELLED"); err != nil {
			r.add(step, failed(err), mirrorCode(err), "%v", err)
			return
		}
		s, sok := stmt.Int(p, "serial_start")
		en, eok := stmt.Int(p, "serial_end")
		if sok && eok && s == in.start && en == in.end {
			found = append(found, e)
		}
	}
	switch {
	case len(found) == 0:
		r.add(step, Fail, "", "%s %d–%d is a colouring input of charge %s and no issuer-signed CANCELLED, purpose STORAGE_COLOURING, naming that charge and this range is on Topic B: the input was not retired for the colouring", in.gc, in.start, in.end, ch.scr)
		return
	case len(found) > 1:
		r.add(step, Fail, "", "%s %d–%d is cancelled for charge %s twice on Topic B (%d and %d): a range is retired once", in.gc, in.start, in.end, ch.scr, found[0].msg.Seq, found[1].msg.Seq)
		return
	}
	cx := found[0]
	if seq, ok := stmt.Int(obj(cx.payload["colouring"]), "topic_b_scr_seq"); !ok || seq != ch.seq {
		r.add(step, Fail, "", "the CANCELLED at Topic B %d names the colouring at Topic B %v, not charge %s's SCR_COLOURED at %d", cx.msg.Seq,
			obj(cx.payload["colouring"])["topic_b_scr_seq"], ch.scr, ch.seq)
		return
	}
	if cx.msg.Seq <= ch.seq || cx.msg.Seq >= c.issued.msg.Seq {
		r.add(step, Fail, "", "the colouring CANCELLED of %s %d–%d anchored at Topic B %d, not between charge %s's SCR_COLOURED (%d) and the storage certificate's ISSUED (%d): the mint waits for every colouring CANCELLED of the charges it draws on (A2 §3.2.1)",
			in.gc, in.start, in.end, cx.msg.Seq, ch.scr, ch.seq, c.issued.msg.Seq)
		return
	}
	if owner == "" {
		r.add(step, r.restsOn("W6"), "", "who held %s %d–%d is judged against the battery's owner, which its registration names (W6), which did not hold", in.gc, in.start, in.end)
		return
	}
	links, err := w.SchemeApprovals(ctx)
	switch {
	case pending(err):
		r.add(step, Unverifiable, "", "the input's releasing approval on Topic R: %v", err)
		return
	case err != nil:
		r.add(step, Fail, "", "the scheme's approvals on Topic R: %v", err)
		return
	}
	rec := newRecord()
	rec.certificates[in.gc] = map[string]any{"pre_image": f["pre_image"], "issued": f["issued"]}
	rec.entries[in.gc] = 1
	for _, x := range cancels {
		rec.addCancellation(obj(x))
	}
	cited := citedRange{i: 0, gc: in.gc, start: in.start, end: in.end, ev: cx}
	rp, why, v, _ := w.replayOwnership(ctx, rec, links, in.gc, []citedRange{cited}, func(cr citedRange) (ownEvent, string, Verdict) {
		pre := rec.cancellations[cr.ev.env.RecordHash]
		if pre == nil {
			return ownEvent{}, fmt.Sprintf("the holder's data does not carry the colouring cancellation record of %s %d–%d, which the CANCELLED at Topic B %d anchors (record_hash %s)",
				cr.gc, cr.start, cr.end, cr.ev.msg.Seq, cr.ev.env.RecordHash), Incomplete
		}
		ps, psok := stmt.Int(pre, "cancelled_serial_start")
		pe, peok := stmt.Int(pre, "cancelled_serial_end")
		if !psok || !peok || ps != cr.start || pe != cr.end {
			return ownEvent{}, fmt.Sprintf("the cancellation record the CANCELLED at Topic B %d anchors states serials %d–%d, not the input's %d–%d", cr.ev.msg.Seq, ps, pe, cr.start, cr.end), Fail
		}
		when, perr := time.Parse(time.RFC3339Nano, stmt.Str(pre, "cancelled_at"))
		if perr != nil {
			return ownEvent{}, fmt.Sprintf("the colouring cancellation record of %s %d–%d states cancelled_at %q, which does not parse", cr.gc, cr.start, cr.end, stmt.Str(pre, "cancelled_at")), Fail
		}
		// The colouring's upper bound is its SCR_COLOURED's consensus (A2 §10.2): the act that retired the range.
		return ownEvent{Holder: owner, CancelledAt: when, AnchoredAt: ch.ev.msg.ConsensusAt}, "", Pass
	})
	if why != "" {
		r.add(step, v, "", "%s", why)
		return
	}
	res, judged := rp.at[cx.msg.Seq]
	switch {
	case !judged:
		r.add(step, Fail, "", "%s %d–%d: its colouring CANCELLED at Topic B %d is not the issuer's signed event", in.gc, in.start, in.end, cx.msg.Seq)
		return
	case res.Verdict == ownInvalid:
		r.add(step, Fail, "", "%s %d–%d: the colouring CANCELLED at Topic B %d is invalid by A2 §10.2 — %s (%s)", in.gc, in.start, in.end, cx.msg.Seq, named(res.Why, rp.seqs), rp.stretch)
		return
	}
	verdict, basis := Pass, "after the release "+rp.release.ref+" and before charge "+ch.scr+"'s SCR_COLOURED, which precedes expiry at "+stamp(rp.expires)
	if res.Verdict == ownOnRecord {
		verdict, basis = PassOnRecord, "before expiry on the registry's record only: the SCR_COLOURED anchored at "+stamp(ch.ev.msg.ConsensusAt)+", after expiry at "+stamp(rp.expires)+", and nothing on the ledger bounds that gap (L12)"
	}
	r.add(step, verdict, "", "%s %d–%d retired for charge %s's colouring by the CANCELLED at Topic B %d (STORAGE_COLOURING), held by the battery's owner %s at it, transfers replayed from the ISSUED's holder %s (%s); retired %s",
		in.gc, in.start, in.end, ch.scr, cx.msg.Seq, owner, rp.holder, rp.stretch, basis)
	// The production attributes the certificate inherited are this input's (A3 §5, decision-log E224 (4)): a charge
	// whose inputs disagree issues nothing, so every input states the set the certificate carries.
	ipre := obj(f["pre_image"])
	for _, k := range inheritedAttributes {
		if fmt.Sprint(ipre[k]) != fmt.Sprint(c.pre[k]) {
			r.add(step, Fail, "", "%s states %s %v; the storage certificate it coloured inherits %v: an SD-GC inherits one input set (E224 (4))",
				in.gc, k, ipre[k], c.pre[k])
			return
		}
	}
	w.colouringDisclosures(ctx, r, step, in, f, cx, evs)
}

// inheritedAttributes are the production attributes a storage certificate inherits from its charge's inputs and
// carries on its own pre-image (A3 §5; the registry's storage.inheritedMembers that are pre-image columns): each a fact
// about the input's energy. The dissemination level is not among them: it is the discharge's, derived from the
// battery's topology and held at W6 (EECS C3.7.1 (a)(iv)).
var inheritedAttributes = []string{"technology", "energy_source", "device_name", "device_capacity_w", "commissioning_date",
	"conversion_tag", "government_support_scheme", "government_support_type"}

// colouringDisclosures is A3 §5's no-cascade rule on the walk (decision-log E333; the cascade cases C1–C4): an input
// revoked, withdrawn or corrected after its colouring keeps its colouring cancellation, and each later act is printed on
// the input's line as a disclosure — never a failure, and never reaching the storage certificate's verdict.
func (w *World) colouringDisclosures(ctx context.Context, r *Report, step string, in colouringInput, f map[string]any, cx event, evs []event) {
	meter := splitGC(in.gc).meter
	pre := obj(f["pre_image"])
	hour, herr := time.Parse(time.RFC3339, stmt.Str(pre, "production_hour"))
	for _, e := range evs {
		if e.msg.Seq <= cx.msg.Seq {
			continue
		}
		p := e.payload
		switch stmt.Str(p, "event") {
		case "REVOKED":
			if stmt.Str(p, "gc_id") != in.gc || w.wanted(ctx, e, "B", TopicBSV, "REVOKED") != nil {
				continue
			}
			order := obj(p["authorization"])
			r.add(step, Pass, "", "disclosure: %s was later revoked at Topic B %d (EgyptERA's order at Topic R %v); the revocation voids its live remainder only, its colouring cancellation of serials %d–%d stands, and the storage certificate's verdict is unchanged (A3 §5, decision-log E333)",
				in.gc, e.msg.Seq, order["seq"], in.start, in.end)
		case "WITHDRAWN":
			if stmt.Str(p, "device_id") == "" || stmt.Str(p, "device_id") != meter || w.wanted(ctx, e, "B", TopicBSV, "WITHDRAWN") != nil {
				continue
			}
			if herr == nil {
				if holds, _, _ := w.correctionHolds(ctx, e, in.gc, hour, hour.Add(time.Hour)); !holds {
					continue
				}
			}
			r.add(step, Pass, "", "disclosure: %s was later corrected — its meter's WITHDRAWN at Topic B %d voided its still-unused serials; its colouring cancellation of serials %d–%d stands, the debt is netted at its producer, and the storage certificate's verdict is unchanged (Carboni's no-cascade rule, A3 §5, decision-log E333; consistent with EnergyTag Annex 4 B1)",
				in.gc, e.msg.Seq, in.start, in.end)
		}
	}
	// A correction that withdrew nothing — every serial of the input already used — reaches the ledger only as its
	// Topic D METER_CORRECTION over the input's meter and hour: its error is carried and netted at the producer.
	ds, err := w.platformD(ctx, "METER_CORRECTION")
	if err != nil || herr != nil {
		return
	}
	for _, e := range ds {
		from, ferr := time.Parse(time.RFC3339, stmt.Str(e.payload, "period_start"))
		to, terr := time.Parse(time.RFC3339, stmt.Str(e.payload, "period_end"))
		if ferr != nil || terr != nil || stmt.Str(e.payload, "device_id") != meter || !hour.Before(to) || !hour.Add(time.Hour).After(from) ||
			!e.msg.ConsensusAt.After(cx.msg.ConsensusAt) {
			continue
		}
		r.add(step, Pass, "", "disclosure: %s's meter was later corrected over its hour (METER_CORRECTION %s at Topic D %d); its colouring cancellation of serials %d–%d stands, the debt is netted at its producer, and the storage certificate's verdict is unchanged (Carboni's no-cascade rule, A3 §5, decision-log E333; consistent with EnergyTag Annex 4 B1)",
			in.gc, strings.TrimSpace(stmt.Str(e.payload, "correction_id")), e.msg.Seq, in.start, in.end)
	}
}
