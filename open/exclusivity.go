package open

import (
	"context"
	"time"

	"github.com/CarboniBank/green-verifier/stmt"
)

// walkExclusivity is A2 §10.1 W17, BR-GC-04(e): the facility's exclusivity term in force at the production hour. The
// holder's data names the covering EXCLUSIVITY_ACCEPTED (`exclusivity_term`, A4 §4.1a), which must be the registry's
// Topic D act for the certificate's facility, state a start at or before the hour, and have anchored before the
// certificate's ISSUED: the issuer counts a term only once its acceptance has confirmed (A2 §3.4), so an honest
// ledger holds no ISSUED ahead of its term. No EXCLUSIVITY_ENDED naming that acceptance, anchored before the ISSUED, may
// state an end at or before the hour. An end anchored after the ISSUED that reaches back over the hour is a disclosure
// line, and the verdict stands, by the rule W12 follows for a suspension dated back. That the owner accepted
// the term is the registry's record of the owner's act (§3.4; L18).
func (w *World) walkExclusivity(ctx context.Context, r *Report, c *cert) {
	p, carried := c.file["exclusivity_term"]
	switch {
	case !carried || p == nil:
		r.add("W17", Incomplete, "", "the holder's data names no exclusivity_term (A4 §4.1a): the facility's EXCLUSIVITY_ACCEPTED in force at the hour is needed")
		return
	}
	acc, ok := w.pointed(ctx, r, pointerLine{"W17", "exclusivity_term", "D", "EXCLUSIVITY_ACCEPTED"}, obj(p))
	if !ok {
		return
	}
	hourS := c.hour.Format(time.RFC3339)
	from, fok := instant(acc.payload, "effective_from")
	switch {
	case stmt.Str(acc.payload, "facility_id") != c.ids.facility:
		r.add("W17", Fail, "", "the EXCLUSIVITY_ACCEPTED at Topic D %d is facility %s's, not the certificate's %s", acc.msg.Seq, stmt.Str(acc.payload, "facility_id"), c.ids.facility)
		return
	case !fok || from.After(c.hour):
		r.add("W17", Fail, "", "the term accepted at Topic D %d starts at %q, after the production hour %s", acc.msg.Seq, stmt.Str(acc.payload, "effective_from"), hourS)
		return
	case !acc.msg.ConsensusAt.Before(c.issued.msg.ConsensusAt):
		r.add("W17", Fail, "", "the term accepted at Topic D %d anchored at %s, not before the ISSUED at %s: the issuer counts a term only once its acceptance has confirmed, so an honest ledger holds no certificate ahead of its term",
			acc.msg.Seq, acc.msg.Consensus, c.issued.msg.Consensus)
		return
	}
	ends, err := w.platformD(ctx, "EXCLUSIVITY_ENDED")
	if scanLine(r, "W17", "Topic D", err) {
		return
	}
	var disclosed []event
	for _, e := range ends {
		a := obj(e.payload["acceptance"])
		seq, sok := stmt.Int(a, "seq")
		if !sok || stmt.Str(a, "topic") != "D" || seq != acc.msg.Seq {
			continue
		}
		until, uok := instant(e.payload, "effective_until")
		if !uok {
			r.add("W17", Fail, "", "the EXCLUSIVITY_ENDED at Topic D %d states no end instant that parses", e.msg.Seq)
			return
		}
		if until.After(c.hour) {
			continue // the term ran past the hour
		}
		if e.msg.ConsensusAt.Before(c.issued.msg.ConsensusAt) {
			r.add("W17", Fail, "", "the term accepted at Topic D %d ended at %s (%s, Topic D %d), at or before the production hour %s, and its end was anchored before the ISSUED",
				acc.msg.Seq, stmt.Str(e.payload, "effective_until"), stmt.Str(e.payload, "end_kind"), e.msg.Seq, hourS)
			return
		}
		disclosed = append(disclosed, e)
	}
	r.add("W17", Pass, "", "facility %s's exclusivity term %s, accepted at Topic D %d from %s, was in force at %s and anchored before the ISSUED; that the owner accepted it is the registry's record of the owner's act (L18)",
		c.ids.facility, stmt.Str(acc.payload, "declaration_ref"), acc.msg.Seq, stmt.Str(acc.payload, "effective_from"), hourS)
	for _, e := range disclosed {
		r.add("W17", Pass, "", "disclosure: the term's EXCLUSIVITY_ENDED at Topic D %d (anchored %s, after the ISSUED) states an end at %s (%s), back over %s; the certificate is judged by the term anchored when it was issued",
			e.msg.Seq, e.msg.Consensus, stmt.Str(e.payload, "effective_until"), stmt.Str(e.payload, "end_kind"), hourS)
	}
}
