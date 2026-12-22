package open

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/whsum"
)

// statementClaims is the statement walk's checks of what the document claims beyond its anchor and signatures (A2
// §10.1): S1 its scheme, S2 its issue instant against its consensus, S4 its figures recomputed, S6 its total, S6c each
// cited certificate's zone, technology and hour from its ISSUED, S8 a compensating statement's checks, S10 the
// consumption meter's registration, its operator-signed batches and the point's ceiling, and S11 its Claim Verifier on
// the roster.
func (w *World) statementClaims(ctx context.Context, r *Report, d map[string]any, at mirror.Message, inBundle bool) {
	if s := stmt.Str(d, "scheme_id"); s != w.Root.SchemeID {
		r.add("S1", Fail, "", "the statement is scheme %s's, not the trust root's %s", s, w.Root.SchemeID)
	} else {
		r.add("S1", Pass, "", "the statement is the trust root's scheme %s", s)
	}
	issuedAt, ok := instant(d, "issued_at")
	if !ok || issuedAt.After(at.ConsensusAt) {
		r.add("S2", Fail, "", "issued_at %s is not at or before the Topic C consensus %s", stmt.Str(d, "issued_at"), at.Consensus)
	} else {
		r.add("S2", Pass, "", "issued_at %s is at or before its Topic C consensus %s", stmt.Str(d, "issued_at"), at.Consensus)
	}
	w.figures(r, d)
	w.matchedCertificates(ctx, r, d)
	if d["compensates"] != nil {
		w.compensation(ctx, r, d, at)
	}
	w.consumptionMeter(ctx, r, d, at, inBundle)
	w.claimVerifier(ctx, r, d, issuedAt, at)
}

// figures is S4's recomputation: per_hour_match is one row per hour of [reporting_period_start, reporting_period_end) at
// the one temporal resolution, its consumption and cancelled sums are the totals, match_pct is 100 × Σ min(cancelled,
// consumption) / consumption, and S6's total_cancelled_wh is the sum of the cited ranges, each its serial count.
func (w *World) figures(r *Report, d map[string]any) {
	from, ok1 := instant(d, "reporting_period_start")
	to, ok2 := instant(d, "reporting_period_end")
	mf := obj(d["matching_framework"])
	if !ok1 || !ok2 || !from.Before(to) || stmt.Str(mf, "temporal") != stmt.Temporal {
		r.add("S4", Fail, "", "the period [%s, %s) at temporal %q is not a period at the one resolution %s", stmt.Str(d, "reporting_period_start"),
			stmt.Str(d, "reporting_period_end"), stmt.Str(mf, "temporal"), stmt.Temporal)
		return
	}
	rows := arr(d["per_hour_match"])
	var consumed, cancelled, matched int64
	next := from
	for i, x := range rows {
		row := obj(x)
		h, ok := instant(row, "hour")
		cw, ok1 := stmt.Int(row, "consumption_wh")
		xw, ok2 := stmt.Int(row, "cancelled_wh")
		if !ok || !h.Equal(next) || !ok1 || !ok2 || cw < 0 || xw < 0 {
			r.add("S4", Fail, "", "per_hour_match[%d] is not the hour %s of the period with its figures", i, next.Format(time.RFC3339))
			return
		}
		next = next.Add(time.Hour)
		var a1, a2, a3 bool
		consumed, a1 = whsum.Add(consumed, cw)
		cancelled, a2 = whsum.Add(cancelled, xw)
		matched, a3 = whsum.Add(matched, min(cw, xw))
		if !a1 || !a2 || !a3 {
			r.add("S4", Fail, "", "per_hour_match's figures overflow at [%d]", i)
			return
		}
	}
	tc, ok1 := stmt.Int(d, "total_consumption_wh")
	tx, ok2 := stmt.Int(d, "total_cancelled_wh")
	switch {
	case !ok1 || !ok2:
		r.add("S4", Fail, "", "total_consumption_wh or total_cancelled_wh is MALFORMED: not an integer")
		return
	case !next.Equal(to):
		r.add("S4", Fail, "", "per_hour_match covers [%s, %s), not the period [%s, %s)", from.Format(time.RFC3339), next.Format(time.RFC3339),
			from.Format(time.RFC3339), to.Format(time.RFC3339))
	case consumed != tc || cancelled != tx:
		r.add("S4", Fail, "", "per_hour_match sums to %d Wh consumed and %d cancelled; the statement states %d and %d", consumed, cancelled, tc, tx)
	case stmt.MatchPct(matched, tc) != stmt.Str(d, "match_pct"):
		r.add("S4", Fail, "", "match_pct %s; 100 × %d / %d is %s", stmt.Str(d, "match_pct"), matched, tc, stmt.MatchPct(matched, tc))
	default:
		r.add("S4", Pass, "", "per_hour_match is the period's %d hours, summing to the totals, and match_pct %s recomputes", len(rows), stmt.Str(d, "match_pct"))
	}
	var ranges int64
	if len(arr(d["cancelled_serials"])) == 0 {
		r.add("S6", Fail, "", "the statement cites no range: a statement is issued only over a retirement (A3 §3.7)")
		return
	}
	for i, x := range arr(d["cancelled_serials"]) {
		c := obj(x)
		s, ok1 := stmt.Int(c, "serial_start")
		e, ok2 := stmt.Int(c, "serial_end")
		wh, ok3 := stmt.Int(c, "wh")
		if n, span := whsum.Span(s, e); !ok1 || !ok2 || !ok3 || !span || wh != n {
			r.add("S6", Fail, "", "cancelled_serials[%d]'s wh %v is not its serial count over [%v, %v]", i, c["wh"], c["serial_start"], c["serial_end"])
			return
		}
		var sok bool
		if ranges, sok = whsum.Add(ranges, wh); !sok {
			r.add("S6", Fail, "", "the cited ranges' Wh overflow at cancelled_serials[%d]", i)
			return
		}
	}
	if ranges != tx {
		r.add("S6", Fail, "", "the cited ranges sum to %d Wh; total_cancelled_wh states %d", ranges, tx)
		return
	}
	r.add("S6", Pass, "", "total_cancelled_wh %d is the sum of the cited ranges", tx)
}

// matchedCertificates is S6c: each cited range lies in its certificate's serials, the certificate's ISSUED (the registry's
// signed echo, read from Topic B) is of the stated hour, in the framework's zone and of its technology; each hour's
// cancelled Wh is made of certificates of that hour; and an attribute only a certificate's pre-image states needs the
// certificate's data, which this input does not carry.
func (w *World) matchedCertificates(ctx context.Context, r *Report, d map[string]any) {
	issued, err := w.platformB(ctx, "ISSUED")
	if scanLine(r, "S6c", "Topic B", err) {
		return
	}
	byGC, twice := map[string]event{}, map[string]bool{}
	for _, e := range issued {
		gc := stmt.Str(e.payload, "gc_id")
		if _, seen := byGC[gc]; seen {
			twice[gc] = true
		}
		byGC[gc] = e
	}
	mf := obj(d["matching_framework"])
	attrs := obj(mf["attributes"])
	perHour := map[string]int64{}
	if len(arr(d["cancelled_serials"])) == 0 {
		r.add("S6c", Fail, "", "the statement cites no certificate whose attributes could satisfy its framework")
		return
	}
	for i, x := range arr(d["cancelled_serials"]) {
		c := obj(x)
		gc := stmt.Str(c, "gc_id")
		e, ok := byGC[gc]
		if twice[gc] {
			r.add("S6c", Fail, "", "%s has more than one ISSUED on Topic B: one certificate, one ISSUED (A2 §2)", gc)
			return
		}
		if !ok {
			r.add("S6c", Unverifiable, "", "no ISSUED of %s is on Topic B yet", gc)
			return
		}
		p := e.payload
		s, ok1 := stmt.Int(c, "serial_start")
		end, ok2 := stmt.Int(c, "serial_end")
		ps, ok3 := stmt.Int(p, "serial_start")
		pe, ok4 := stmt.Int(p, "serial_end")
		wh, ok5 := stmt.Int(c, "wh")
		switch {
		case !ok1 || !ok2 || !ok3 || !ok4 || !ok5:
			r.add("S6c", Fail, "", "cancelled_serials[%d] or %s's ISSUED is MALFORMED: a serial or its wh is not an integer", i, gc)
			return
		case s < ps || end > pe:
			r.add("S6c", Fail, "", "cancelled_serials[%d] %d–%d lies outside %s's serials %d–%d", i, s, end, gc, ps, pe)
			return
		case !SameHour(stmt.Str(c, "production_hour"), stmt.Str(p, "production_hour")):
			r.add("S6c", Fail, "", "cancelled_serials[%d] states hour %s; %s's ISSUED is of %s", i, stmt.Str(c, "production_hour"), gc, stmt.Str(p, "production_hour"))
			return
		case stmt.Str(p, "grid_zone") != stmt.Str(mf, "geographic"):
			r.add("S6c", Fail, "", "%s is of zone %s; the statement matches within %s", gc, stmt.Str(p, "grid_zone"), stmt.Str(mf, "geographic"))
			return
		case attrs["technology"] != nil && stmt.Str(attrs, "technology") != stmt.Str(p, "technology"):
			r.add("S6c", Fail, "", "%s is %s; the statement's framework requires %s", gc, stmt.Str(p, "technology"), stmt.Str(attrs, "technology"))
			return
		}
		_, key, why := ParseHour(stmt.Str(p, "production_hour"))
		if why != "" {
			r.add("S6c", Fail, "", "%s's ISSUED states production_hour %s", gc, why)
			return
		}
		sum, sok := whsum.Add(perHour[key], wh)
		if !sok {
			r.add("S6c", Fail, "", "the cited certificates' Wh at %s overflow", key)
			return
		}
		perHour[key] = sum
	}
	// One key for the hour on both sides (hourKey), and one row per hour: a second row of an hour would be held to the
	// same cited certificates again.
	rowOf := map[string]int{}
	for i, x := range arr(d["per_hour_match"]) {
		row := obj(x)
		h, hok := instant(row, "hour")
		xw, xok := stmt.Int(row, "cancelled_wh")
		key, whole := hourKey(h)
		if !hok || !xok || !whole {
			r.add("S6c", Fail, "", "per_hour_match[%d] is MALFORMED: its hour is not a whole UTC hour or its cancelled_wh does not parse", i)
			return
		}
		if j, twice := rowOf[key]; twice {
			r.add("S6c", Fail, "", "per_hour_match[%d] and [%d] are both %s: one row per hour", j, i, key)
			return
		}
		rowOf[key] = i
		if perHour[key] != xw {
			r.add("S6c", Fail, "", "per_hour_match[%d] states %d Wh cancelled at %s; the cited certificates of that hour carry %d", i, xw, key, perHour[key])
			return
		}
	}
	if attrs["commissioning_after"] != nil || attrs["government_support_scheme"] != nil {
		if line := w.preImageAttributes(d, attrs, byGC); line != nil {
			r.add("S6c", line.Verdict, "", "%s", line.Text)
			return
		}
	}
	r.add("S6c", Pass, "", "every cited range lies in its certificate's serials, and each certificate's ISSUED is of its stated hour, zone %s and the framework's technology; each hour's cancelled Wh is made of certificates of that hour",
		stmt.Str(mf, "geographic"))
}

// compensation is S8, a compensating statement's checks (A2 §10's statement paragraph): the original's Topic C anchor
// carries the hash `compensates` names; the METER_CORRECTION at `correction_topic_d_seq` is a consumption correction
// naming `correction_id`; a CORRECTION_COMPENSATED names both statements and this one's Topic C sequence; and
// over_claimed_wh recomputes. The hours the remedy changed, leaves under consumption_effects_root, are carried by the
// statement's verification record, which this input does not carry.
func (w *World) compensation(ctx context.Context, r *Report, d map[string]any, at mirror.Message) {
	c := obj(d["compensates"])
	cs, err := w.topic(ctx, w.Root.Topics["C"])
	if scanLine(r, "S8", "Topic C", err) {
		return
	}
	var original *event
	for i, e := range cs {
		if stmt.Str(e.payload, "statement_id") == stmt.Str(c, "statement_id") && e.msg.Seq != at.Seq {
			if err := w.wanted(ctx, e, "C", TopicCSV, "STATEMENT"); err != nil {
				r.add("S8", failed(err), mirrorCode(err), "%v", err)
				return
			}
			{
				if original != nil {
					r.add("S8", Fail, "", "%s is anchored twice on Topic C (%d and %d): one statement, one anchor", stmt.Str(c, "statement_id"), original.msg.Seq, e.msg.Seq)
					return
				}
				original = &cs[i]
			}
		}
	}
	if original == nil || stmt.Str(original.payload, "statement_hash") != stmt.Str(c, "statement_hash") {
		r.add("S8", Fail, "", "no Topic C anchor of %s carries the statement_hash %s the compensation names", stmt.Str(c, "statement_id"), stmt.Str(c, "statement_hash"))
		return
	}
	seq, sok := stmt.Int(c, "correction_topic_d_seq")
	if !sok {
		r.add("S8", Fail, "", "compensates.correction_topic_d_seq is MALFORMED: not an integer sequence")
		return
	}
	mc, ok := w.pointed(ctx, r, pointerLine{"S8", "compensates.correction_topic_d_seq", "D", "METER_CORRECTION"},
		map[string]any{"topic": "D", "topic_id": w.Root.Topics["D"], "seq": c["correction_topic_d_seq"], "network": w.Root.Network})
	if !ok {
		return
	}
	if stmt.Str(mc.payload, "side") != "CONSUMPTION" || stmt.Str(mc.payload, "correction_id") != stmt.Str(c, "correction_id") {
		r.add("S8", Fail, "", "Topic D %d is a %s correction %s, not the consumption correction %s", seq, stmt.Str(mc.payload, "side"),
			stmt.Str(mc.payload, "correction_id"), stmt.Str(c, "correction_id"))
		return
	}
	var over int64
	for _, x := range arr(d["per_hour_match"]) {
		row := obj(x)
		cw, ok1 := stmt.Int(row, "consumption_wh")
		xw, ok2 := stmt.Int(row, "cancelled_wh")
		if !ok1 || !ok2 {
			r.add("S8", Fail, "", "per_hour_match is MALFORMED: a figure is not an integer")
			return
		}
		o, ook := whsum.Over(xw, cw)
		var aok bool
		if over, aok = whsum.Add(over, o); !ook || !aok {
			r.add("S8", Fail, "", "per_hour_match's over-claim overflows or carries a negative figure")
			return
		}
	}
	if oc, ok := stmt.Int(c, "over_claimed_wh"); !ok || oc != over {
		r.add("S8", Fail, "", "over_claimed_wh %d; Σ max(cancelled − consumption, 0) over per_hour_match is %d", oc, over)
		return
	}
	comps, err := w.platformD(ctx, "CORRECTION_COMPENSATED")
	if scanLine(r, "S8", "Topic D", err) {
		return
	}
	for _, e := range comps {
		p := e.payload
		cseq, cok := stmt.Int(p, "compensating_topic_c_seq")
		if cok && stmt.Str(p, "compensating_statement_id") == stmt.Str(d, "statement_id") && stmt.Str(p, "compensating_statement_hash") == stmt.Str(d, "statement_hash") &&
			stmt.Str(p, "compensates_statement_id") == stmt.Str(c, "statement_id") && stmt.Str(p, "compensates_statement_hash") == stmt.Str(c, "statement_hash") &&
			cseq == at.Seq {
			r.add("S8", Pass, "", "compensates %s (Topic C %d) under consumption correction %s (Topic D %d), named by CORRECTION_COMPENSATED at Topic D %d; over_claimed_wh recomputes",
				stmt.Str(c, "statement_id"), original.msg.Seq, stmt.Str(c, "correction_id"), seq, e.msg.Seq)
			w.remedyHours(r, d, mc)
			return
		}
	}
	r.add("S8", Unverifiable, "", "no CORRECTION_COMPENSATED naming this statement and %s is on Topic D yet", stmt.Str(c, "statement_id"))
}

// s11 is A2 §10.1 S11's rule, the same as the reference judge the registry's harness holds the published vectors to: an appointment
// not anchored before the statement's Topic C consensus FAILs (there is no clearing state); the verifier, its basis and
// its purposes must be the statement's; the term must hold issued_at, which must not follow the Topic C consensus; a
// term ending between the two passes on the registry's record.
type s11Appointment struct {
	account, basis string
	purposes       []string
	from           time.Time
	until          *time.Time
	anchored       *time.Time
}

const passOnRecord = string(PassOnRecord)

func judgeS11(account, basis, purpose string, issuedAt, anchoredAt time.Time, a s11Appointment) string {
	// The registry admits a Claim Verifier only on an anchored appointment, so every honest statement has its
	// appointment on Topic D before its own Topic C consensus. None anchored by then is a FAIL, never a clearing state.
	if a.anchored == nil || !a.anchored.Before(anchoredAt) {
		return string(Fail)
	}
	covers := false
	for _, p := range a.purposes {
		covers = covers || p == purpose
	}
	if a.account != account || a.basis != basis || !covers || issuedAt.After(anchoredAt) {
		return string(Fail)
	}
	if issuedAt.Before(a.from) || (a.until != nil && !issuedAt.Before(*a.until)) {
		return string(Fail)
	}
	if a.until != nil && !anchoredAt.Before(*a.until) {
		return passOnRecord
	}
	return string(Pass)
}

// claimVerifier is S11 over Topic D's CLAIM_VERIFIER_APPOINTED events, each the registry's signed act. The roster holds
// one appointment in force per verifier at any instant (A1 `excl_cvr_overlap`), and a successor row closes its
// predecessor from its own valid_from, so the authoritative act is the verifier's LATEST appointment taking effect at or
// before issued_at, its term ending at its own valid_until or its successor's valid_from, whichever is earlier — never
// the most favourable of the acts. An earlier appointment a successor closed is not a candidate.
func (w *World) claimVerifier(ctx context.Context, r *Report, d map[string]any, issuedAt time.Time, at mirror.Message) {
	cv := obj(d["claim_verifier"])
	apps, err := w.platformD(ctx, "CLAIM_VERIFIER_APPOINTED")
	if scanLine(r, "S11", "Topic D", err) {
		return
	}
	account, basis, purpose := stmt.Str(cv, "account_id"), stmt.Str(cv, "basis"), stmt.Str(d, "cancellation_purpose")
	var mine []event
	for _, e := range apps {
		// Only an appointment anchored before the statement's consensus can have admitted it.
		if stmt.Str(e.payload, "verifier_account") == account && e.msg.ConsensusAt.Before(at.ConsensusAt) {
			if _, ok := instant(e.payload, "valid_from"); !ok {
				r.add("S11", Fail, "", "the appointment of %s at Topic D %d states no valid_from that parses", account, e.msg.Seq)
				return
			}
			mine = append(mine, e)
		}
	}
	if len(mine) == 0 {
		r.add("S11", Fail, "", "no CLAIM_VERIFIER_APPOINTED of %s is anchored on Topic D before the statement's consensus %s: the registry admits a verifier only on an anchored appointment", account, at.Consensus)
		return
	}
	// Every valid_from parsed above (an unparsable one FAILs the line before this); from here each is read once.
	froms := make(map[int64]time.Time, len(mine))
	for _, e := range mine {
		f, ok := instant(e.payload, "valid_from")
		if !ok {
			r.add("S11", Fail, "", "the appointment of %s at Topic D %d is MALFORMED: its valid_from does not parse", account, e.msg.Seq)
			return
		}
		froms[e.msg.Seq] = f
	}
	sort.SliceStable(mine, func(i, j int) bool { return froms[mine[i].msg.Seq].Before(froms[mine[j].msg.Seq]) })
	k := -1
	for i, e := range mine {
		if !froms[e.msg.Seq].After(issuedAt) {
			k = i
		}
	}
	if k < 0 {
		r.add("S11", Fail, "", "every appointment of %s on Topic D takes effect after issued_at %s", account, issuedAt.Format(time.RFC3339))
		return
	}
	// One appointment in force per verifier at any instant (A1 excl_cvr_overlap): two taking effect at one instant, at
	// or before the bound or as the successor that closes the one in force, leave the roster's answer undecided.
	for i := 1; i < len(mine) && i <= k+1; i++ {
		if froms[mine[i].msg.Seq].Equal(froms[mine[i-1].msg.Seq]) {
			r.add("S11", Fail, "", "two appointments of %s take effect at %s (Topic D %d and %d): the roster holds one in force at an instant", account,
				froms[mine[i].msg.Seq].Format(time.RFC3339), mine[i-1].msg.Seq, mine[i].msg.Seq)
			return
		}
	}
	e := mine[k]
	p := e.payload
	a := s11Appointment{account: account, basis: stmt.Str(p, "basis"), from: froms[e.msg.Seq], anchored: &e.msg.ConsensusAt}
	if p["valid_until"] != nil {
		u, ok := instant(p, "valid_until")
		if !ok {
			r.add("S11", Fail, "", "the appointment of %s at Topic D %d is MALFORMED: its valid_until does not parse", account, e.msg.Seq)
			return
		}
		a.until = &u
	}
	if k+1 < len(mine) {
		if next := froms[mine[k+1].msg.Seq]; a.until == nil || next.Before(*a.until) {
			a.until = &next
		}
	}
	// An anchored end of this appointment closes its term too, whenever it anchored: the term ends at the
	// earliest of its own valid_until, its successor's valid_from and an anchored end.
	ends, err := w.platformD(ctx, "CLAIM_VERIFIER_APPOINTMENT_ENDED")
	if scanLine(r, "S11", "Topic D", err) {
		return
	}
	for _, x := range ends {
		if stmt.Str(x.payload, "roster_id") != stmt.Str(p, "roster_id") {
			continue
		}
		u, ok := instant(x.payload, "valid_until")
		if !ok {
			r.add("S11", Fail, "", "the end of appointment %s at Topic D %d is MALFORMED: its valid_until does not parse", stmt.Str(p, "roster_id"), x.msg.Seq)
			return
		}
		if a.until == nil || u.Before(*a.until) {
			a.until = &u
		}
	}
	for _, x := range arr(p["purposes"]) {
		if s, ok := x.(string); ok {
			a.purposes = append(a.purposes, s)
		}
	}
	which := fmt.Sprintf("Topic D %d", e.msg.Seq)
	switch judgeS11(account, basis, purpose, issuedAt, at.ConsensusAt, a) {
	case string(Pass):
		r.add("S11", Pass, "", "Claim Verifier %s (%s) is on the roster for %s at issued_at, by the appointment in force then (%s)", account, basis, purpose, which)
	case passOnRecord:
		r.add("S11", PassOnRecord, "", "Claim Verifier %s (%s) is appointed at %s for %s; its term ends between issued_at and the Topic C consensus, so that it held at issued_at rests on the registry's record", account, basis, which, purpose)
	default:
		r.add("S11", Fail, "", "the appointment of %s in force at issued_at %s (%s) does not hold it as %s for %s", account, issuedAt.Format(time.RFC3339), which, basis, purpose)
	}
}
