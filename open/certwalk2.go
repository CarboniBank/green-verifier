package open

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/stmt"
)

// walkStatus is A2 §10.1 W10, present status over Topic B from the ISSUED on — a horizon (P5): every REVOKED or EXPIRED
// naming the certificate and every WITHDRAWN on its meter, each the registry's signed event; a REVOKED's authorization
// resolves to an EG-ERA-signed Topic R REVOCATION_ORDER for this gc_id, or the line FAILs.
func (w *World) walkStatus(ctx context.Context, r *Report, c *cert) {
	evs, err := w.topic(ctx, w.Root.Topics["B"])
	if scanLine(r, "W10", "Topic B", err) {
		return
	}
	var disclosed []string
	for _, e := range evs {
		p := e.payload
		kind := stmt.Str(p, "event")
		named := (kind == "REVOKED" || kind == "EXPIRED") && stmt.Str(p, "gc_id") == c.gc
		onMeter := kind == "WITHDRAWN" && stmt.Str(p, "device_id") == c.ids.meter
		if (!named && !onMeter) || e.msg.Seq <= c.issued.msg.Seq {
			continue
		}
		if err := w.wanted(ctx, e, "B", TopicBSV, kind); err != nil {
			r.add("W10", failed(err), mirrorCode(err), "%v", err)
			return
		}
		if kind == "REVOKED" {
			why, perr := w.revocationHolds(ctx, r, c.gc, obj(p["authorization"]))
			if perr != nil {
				r.add("W10", failed(perr), mirrorCode(perr), "the REVOKED of %s at Topic B %d: its order cannot be read yet: %v", c.gc, e.msg.Seq, perr)
				return
			}
			if why != "" {
				r.add("W10", Fail, "", "the REVOKED of %s at Topic B %d: %s", c.gc, e.msg.Seq, why)
				return
			}
		}
		disclosed = append(disclosed, fmt.Sprintf("%s at Topic B %d", kind, e.msg.Seq))
	}
	status := "none — the certificate is live"
	if len(disclosed) > 0 {
		status = fmt.Sprint(disclosed)
	}
	r.add("W10", Pass, "", "present status: %s; %s", status, w.horizon(ctx, w.Root.Topics["B"]))
}

// revocationHolds holds a REVOKED's authorization to EgyptERA's order: the pair names a Topic R epoch the root's chain
// reaches, the message there is a REVOCATION_ORDER at the current sv for this gc_id, signed by EG-ERA's registered key.
// notYet is the read's own error where the order cannot be judged yet — the chain or the order not on the mirror yet, or
// two mirrors disagreeing — for the caller to judge with failed; why is then "".
func (w *World) revocationHolds(ctx context.Context, r *Report, gc string, a map[string]any) (why string, notYet error) {
	if a == nil || stmt.Str(a, "topic") != "R" {
		return "its authorization names no Topic R order: revocation is EgyptERA's order on Topic R (A2 §8)", nil
	}
	seq, ok := stmt.Int(a, "seq")
	if !ok {
		return "its authorization is MALFORMED: it names no integer sequence", nil
	}
	onR, keys, err := w.onRoot(ctx, "R", stmt.Str(a, "topic_id"))
	if err != nil {
		return "", err
	}
	if !onR {
		return fmt.Sprintf("its authorization names %s, which Topic R's chain from %s does not reach", stmt.Str(a, "topic_id"), w.Root.TopicRGenesis), nil
	}
	ev, found, err := w.read(ctx, stmt.Str(a, "topic_id"), seq)
	switch {
	case err != nil && (pending(err) || mirrorCode(err) != ""):
		return "", err
	case err != nil || !found:
		return fmt.Sprintf("no order is readable at Topic R %s/%d", stmt.Str(a, "topic_id"), seq), nil
	case stmt.Str(ev.payload, "event_type") != "REVOCATION_ORDER" || stmt.Str(ev.payload, "gc_id") != gc:
		return fmt.Sprintf("Topic R %s/%d is not EgyptERA's REVOCATION_ORDER for %s", stmt.Str(a, "topic_id"), seq, gc), nil
	case ev.env.SV != ApprovalSV || !w.eraSigned(ctx, ev.env, ev.msg.ConsensusAt, keys):
		return fmt.Sprintf("the REVOCATION_ORDER at Topic R %s/%d is not signed by EG-ERA's registered key, a member of its epoch%s", stmt.Str(a, "topic_id"), seq, w.eraWhy(ctx, ev.msg.ConsensusAt)), nil
	}
	return "", nil
}

// accreditationLevel is the act in force for a subject at an instant (BR-DEV-03): by containment, each act's interval
// running from its effective_from to the next act's; two acts from one instant are ambiguous and decide nothing.
func accreditationLevel(acts []rAct, at time.Time) (*rAct, string) {
	var in []rAct
	for _, a := range acts {
		if f, ok := instant(a.payload, "effective_from"); ok && !f.After(at) {
			in = append(in, a)
		}
	}
	if len(in) == 0 {
		return nil, ""
	}
	// Ordered and compared as instants, never as spellings: two spellings of one instant are one instant.
	from := func(a rAct) time.Time { f, _ := instant(a.payload, "effective_from"); return f }
	sort.SliceStable(in, func(i, j int) bool { return from(in[i]).Before(from(in[j])) })
	last := in[len(in)-1]
	if len(in) > 1 && from(in[len(in)-2]).Equal(from(last)) {
		return nil, "two acts take effect at one instant"
	}
	return &last, ""
}

// walkAccreditation is A2 §10.1 W12, BR-GC-04(c): EgyptERA's Topic R acts at the facility and the device, each with its
// Topic D DEVICE_ACCREDITED mirror, the act in force for the production hour at each level, combined under the covering
// rule set's accreditation_model. The facility must grant; under BOTH the device must grant; a suspension or revocation
// at either level refuses the hour; a model that is neither value accredits nothing.
func (w *World) walkAccreditation(ctx context.Context, r *Report, c *cert) {
	carried := arr(c.file["accreditation_acts"])
	if c.file["accreditation_acts"] == nil {
		r.add("W12", Incomplete, "", "the file carries no accreditation_acts (A4 §4.1a): the facility's and the device's acts are needed")
		return
	}
	if c.params == nil {
		r.add("W12", r.restsOn("W5"), "", "the accreditation_model is read from the covering rule set (W5), which did not hold")
		return
	}
	model := stmt.Str(c.params, "accreditation_model")
	if model != "BOTH" && model != "SITE" {
		r.add("W12", Fail, "", "the covering rule set states accreditation_model %q, neither BOTH nor SITE: it accredits nothing (BR-DEV-03)", model)
		return
	}
	acts, err := w.eraActs(ctx, "ACCREDITATION_GRANTED", "ACCREDITATION_SUSPENDED", "ACCREDITATION_REVOKED")
	if scanLine(r, "W12", "Topic R", err) {
		return
	}
	var dev, fac []rAct
	for _, a := range acts {
		s := obj(a.payload["subject"])
		if stmt.Str(a.payload, "scheme_id") != w.Root.SchemeID {
			continue
		}
		switch {
		case stmt.Str(s, "type") == "DEVICE" && stmt.Str(s, "id") == c.ids.meter:
			dev = append(dev, a)
		case stmt.Str(s, "type") == "FACILITY" && stmt.Str(s, "id") == c.ids.facility:
			fac = append(fac, a)
		}
	}
	hourS := c.hour.Format(time.RFC3339)
	// The walk judges accreditation by what was anchored when the certificate was issued (A2 §10.1 W12):
	// the issuer counts only acts whose Topic R anchor it has recorded, so every honest certificate's covering acts are
	// on the ledger before its ISSUED. An act anchored after it never accredits the hour, and one that reaches back over
	// it is a disclosure, never a failure: EgyptERA's remedy for a certificate is its revocation order.
	issuedAt := c.issued.msg.ConsensusAt
	atIssue := func(acts []rAct) []rAct {
		var out []rAct
		for _, a := range acts {
			if a.msg.ConsensusAt.Before(issuedAt) {
				out = append(out, a)
			}
		}
		return out
	}
	f, why := accreditationLevel(atIssue(fac), c.hour)
	d, dwhy := accreditationLevel(atIssue(dev), c.hour)
	status := func(a *rAct) string {
		if a == nil {
			return "no act"
		}
		return stmt.Str(a.payload, "accreditation_status")
	}
	// later names a grant in force at the hour that was anchored only after the ISSUED, for the failure's words.
	later := func(acts []rAct) string {
		if a, _ := accreditationLevel(acts, c.hour); a != nil && !a.msg.ConsensusAt.Before(issuedAt) && status(a) == "ACCREDITED" {
			return fmt.Sprintf("; the grant at Topic R %d covers it but anchored at %s, after the ISSUED at %s — the issuer counts only anchored acts, so an honest ledger holds no certificate ahead of its act",
				a.msg.Seq, a.msg.Consensus, c.issued.msg.Consensus)
		}
		return ""
	}
	switch {
	case why != "" || dwhy != "":
		r.add("W12", Fail, "", "the acts in force for %s cannot be resolved: %s%s", hourS, why, dwhy)
		return
	case status(f) != "ACCREDITED":
		r.add("W12", Fail, "", "facility %s: %s in force at %s among the acts anchored before the ISSUED — no device of it is accredited for the hour (BR-DEV-03)%s", c.ids.facility, status(f), hourS, later(fac))
		return
	case model == "BOTH" && status(d) != "ACCREDITED":
		r.add("W12", Fail, "", "device %s: %s in force at %s among the acts anchored before the ISSUED, and the rule set's accreditation_model BOTH requires its own grant%s", c.ids.meter, status(d), hourS, later(dev))
		return
	case d != nil && status(d) != "ACCREDITED":
		r.add("W12", Fail, "", "device %s: %s in force at %s — a restriction at either level refuses the hour", c.ids.meter, status(d), hourS)
		return
	}
	// The file carries the acts in force at issuance, each with its Topic D mirror (A4 §4.1a), and may carry a later act of
	// either subject, which the disclosure below names: every pair is held to the act it names and its mirror.
	known := map[string]*rAct{}
	for _, list := range [][]rAct{fac, dev} {
		for i := range list {
			known[list[i].topicID+"/"+fmt.Sprint(list[i].msg.Seq)] = &list[i]
		}
	}
	want := map[string]*rAct{}
	for _, a := range []*rAct{f, d} {
		if a != nil {
			want[a.topicID+"/"+fmt.Sprint(a.msg.Seq)] = a
		}
	}
	for i, x := range carried {
		pair := obj(x)
		act := obj(pair["act"])
		seq, sok := stmt.Int(act, "seq")
		if !sok {
			r.add("W12", Fail, "", "accreditation_acts[%d].act is MALFORMED: it names no integer sequence", i)
			return
		}
		a := known[stmt.Str(act, "topic_id")+"/"+fmt.Sprint(seq)]
		if c.pooled && a == nil && w.pointerShape(act, "R") == "" {
			continue // another cited certificate's act in the statement's shared pool
		}
		if why := w.pointerShape(act, "R"); why != "" || a == nil {
			r.add("W12", Fail, "", "accreditation_acts[%d] does not name an act of %s or its facility on Topic R", i, c.ids.meter)
			return
		}
		delete(want, a.topicID+"/"+fmt.Sprint(a.msg.Seq))
		m, ok := w.pointed(ctx, r, pointerLine{"W12", fmt.Sprintf("accreditation_acts[%d].mirror", i), "D", "DEVICE_ACCREDITED"}, obj(pair["mirror"]))
		if !ok {
			return
		}
		auth := obj(m.payload["authorization"])
		aseq, aok := stmt.Int(auth, "seq")
		if !aok || stmt.Str(m.payload, "accreditation_id") != stmt.Str(a.payload, "accreditation_id") || stmt.Str(auth, "topic_id") != a.topicID || aseq != a.msg.Seq {
			r.add("W12", Fail, "", "accreditation_acts[%d].mirror at Topic D %d is not the mirror of the act at Topic R %d", i, m.msg.Seq, a.msg.Seq)
			return
		}
	}
	for _, a := range want {
		r.add("W12", Incomplete, "", "the file carries no accreditation_acts pair for the act %s at Topic R %d, in force for the hour (A4 §4.1a)",
			stmt.Str(a.payload, "accreditation_id"), a.msg.Seq)
		return
	}
	r.add("W12", Pass, "", "under accreditation_model %s, facility %s is ACCREDITED for %s (Topic R %d)%s, each act anchored before the ISSUED and mirrored on Topic D", model, c.ids.facility, hourS,
		f.msg.Seq, func() string {
			if d == nil {
				return ""
			}
			return fmt.Sprintf(" and device %s ACCREDITED (Topic R %d)", c.ids.meter, d.msg.Seq)
		}())
	// An act anchored after the ISSUED that reaches back over the hour is disclosed, and the verdict stands.
	for _, list := range [][]rAct{fac, dev} {
		for _, a := range list {
			from, ok := instant(a.payload, "effective_from")
			if !ok || a.msg.ConsensusAt.Before(issuedAt) || from.After(c.hour) {
				continue
			}
			subj := obj(a.payload["subject"])
			r.add("W12", Pass, "", "disclosure: %s %s's %s at Topic R %d (anchored %s, after the ISSUED) takes effect at %s, back over %s; the certificate is judged by the acts anchored when it was issued, and EgyptERA's remedy is its revocation order (A2 §8)",
				strings.ToLower(stmt.Str(subj, "type")), stmt.Str(subj, "id"), stmt.Str(a.payload, "accreditation_status"), a.msg.Seq, a.msg.Consensus,
				stmt.Str(a.payload, "effective_from"), hourS)
		}
	}
}

// TopicASV is the Topic A envelope sv this verifier reads (A2 §3.1): the operator-signed head's.
const TopicASV = head.SV

// walkSelfConsumed is A2 §10.1 W13, BR-GC-04(j), for a SELF_CONSUMED certificate: the connection point's own meter,
// found by the echo, anchored the hour on Topic A with zero EXPORT. Its READ heads over the hour are held to the operator
// the meter's registration names, they cover the hour, each anchored before the ISSUED, and their signed leaves for the
// hour — carried with their proofs and re-hashed to each hours_root — sum to zero; a marked interval needs its clearing
// before the ISSUED, as W7 (a)'s does. Issuance reads the fence ANCHORED for the whole hour before it mints (A2 §4.2.1),
// so an honest ledger holds every one of these and a gap fails.
func (w *World) walkSelfConsumed(ctx context.Context, r *Report, c *cert) {
	if stmt.Str(c.pre, "dissemination_level") != "SELF_CONSUMED" {
		return
	}
	if c.dev == nil {
		r.add("W13", r.restsOn("W6"), "", "(j) needs the device's registration (W6), which did not hold")
		return
	}
	devs, err := w.pointDevices(ctx, stmt.Str(c.dev, "connection_point_id"))
	if scanLine(r, "W13", "Topic D", err) {
		return
	}
	fence := map[string]string{} // the point's meter → the operator its registration names
	var meters []string
	for _, d := range devs {
		if stmt.Str(d, "meter_position") == "CONNECTION_POINT" {
			fence[stmt.Str(d, "device_id")] = stmt.Str(d, "operator_account")
			meters = append(meters, stmt.Str(d, "device_id"))
		}
	}
	if len(fence) == 0 {
		r.add("W13", Fail, "", "(j) no meter is registered at %s's connection point: nothing shows the site exported nothing", c.ids.meter)
		return
	}
	if _, ok := c.file["topic_a_leaves"]; !ok {
		r.add("W13", Incomplete, "", "(j) the holder's data carries no topic_a_leaves (A4 §4.1a): the point meter's leaves for the hour and their proofs are needed")
		return
	}
	leaves, why := w.carriedLeaves(c.file["topic_a_leaves"])
	if why != "" {
		r.add("W13", Fail, "", "(j) %s", why)
		return
	}
	sort.Strings(meters)
	hourS := c.hour.Format(time.RFC3339)
	var said []string
	for _, meter := range meters {
		m := w.measureHour(ctx, leaves, meter, "EXPORT", fence[meter], c.hour)
		switch {
		case m.verdict != "":
			r.add("W13", m.verdict, "", "(j) %s", m.why)
			return
		case !m.covered:
			r.add("W13", Fail, "", "(j) the connection point's meter %s's READ batches do not cover %s: issuance reads the fence anchored for the whole hour before it mints", meter, hourS)
			return
		case m.wh > 0:
			r.add("W13", Fail, "", "(j) the connection point's meter %s exported %d Wh inside %s (%s): a self-consumed certificate needs the fence at zero", meter, m.wh, hourS, strings.Join(m.readings, ", "))
			return
		}
		for _, b := range m.batches {
			if !b.e.msg.ConsensusAt.Before(c.issued.msg.ConsensusAt) {
				r.add("W13", Fail, "", "(j) the point meter's Topic A %d anchored at %s, not before the ISSUED at %s: the fence was not on the ledger when the certificate was minted",
					b.e.msg.Seq, b.e.msg.Consensus, c.issued.msg.Consensus)
				return
			}
		}
		cleared, err := w.marksCleared(ctx, m, c.issued.msg.ConsensusAt, "the ISSUED")
		if scanLine(r, "W13", "Topic D", err) {
			return
		}
		if cleared != "" {
			r.add("W13", Fail, "", "(j) %s", cleared)
			return
		}
		said = append(said, fmt.Sprintf("%s (%s; %s)", meter, strings.Join(m.readings, ", "), custodyClause(strings.Join(uniq(m.custody), ", "))))
	}
	r.add("W13", Pass, "", "(j) the connection point's meter anchored %s at zero export before the ISSUED: its operator-signed leaves for the hour sum to 0 Wh, each proved under its batch's hours_root — %s",
		hourS, strings.Join(said, "; "))
}

// walkFactor is A2 §10.1 W14: on the grid rung, the pre-image's figure, rung and source are an anchored Topic D factor —
// the one in force at the ISSUED's consensus, or an earlier one on the registry's record (L17); a producer's own figure
// (`ACTUAL_*`) is the producer's (L10).
func (w *World) walkFactor(ctx context.Context, r *Report, c *cert) {
	method, isStr := c.pre["emission_factor_method"].(string)
	switch {
	case !isStr && c.pre["emission_factor_method"] != nil:
		r.add("W14", Fail, "", "emission_factor_method %v is MALFORMED: not a rung name", c.pre["emission_factor_method"])
		return
	case method == "GRID_DEFAULT" || method == "ALT_DEFAULT":
	case method == "" && c.pre["emission_factor"] == nil:
		r.add("W14", Pass, "", "the certificate states no emission factor and no rung")
		return
	case strings.HasPrefix(method, "ACTUAL_") && c.pre["emission_factor"] != nil:
		r.add("W14", Pass, "", "emission factor %v under %s is the producer's own figure (L10)", c.pre["emission_factor"], method)
		return
	default:
		r.add("W14", Fail, "", "emission factor %v under rung %q: neither a grid rung, a producer's ACTUAL_* figure, nor no factor", c.pre["emission_factor"], method)
		return
	}
	fs, err := w.platformD(ctx, "EMISSION_FACTOR_UPDATED")
	if scanLine(r, "W14", "Topic D", err) {
		return
	}
	at := c.issued.msg.ConsensusAt
	same := func(f event) bool {
		p := f.payload
		return stmt.Str(p, "factor_value") == fmt.Sprint(c.pre["emission_factor"]) && stmt.Str(p, "method") == method &&
			stmt.Str(p, "source") == fmt.Sprint(c.pre["emission_factor_source"])
	}
	// The factor in force at the ISSUED's consensus PASSes; an earlier anchored factor PASSes on the registry's
	// record, printing how long before the ISSUED its successor anchored (L17); one never anchored, or anchored after the
	// ISSUED, FAILs.
	k := -1
	for i, f := range fs {
		if !f.msg.ConsensusAt.After(at) {
			k = i
		}
	}
	if k >= 0 && same(fs[k]) {
		r.add("W14", Pass, "", "the grid factor %s (%s) is the one anchored at Topic D %d, in force at the ISSUED's consensus", stmt.Str(fs[k].payload, "factor_value"), method, fs[k].msg.Seq)
		return
	}
	for i := k - 1; i >= 0; i-- {
		if same(fs[i]) {
			r.add("W14", PassOnRecord, "", "the grid factor %s (%s) is Topic D %d's, an earlier anchored factor: its successor (Topic D %d) anchored %s before the ISSUED, so that the registry minted before it held the successor rests on its record (L17)",
				stmt.Str(fs[i].payload, "factor_value"), method, fs[i].msg.Seq, fs[i+1].msg.Seq, at.Sub(fs[i+1].msg.ConsensusAt).Round(time.Second))
			return
		}
	}
	r.add("W14", Fail, "", "emission factor %v (%s, %v) is no grid factor anchored on Topic D at or before the ISSUED's consensus", c.pre["emission_factor"], method, c.pre["emission_factor_source"])
}

// judgeW15 is A2 §10.1 W15's rule. issue_date is on or before the ISSUED's consensus date and not before the
// production hour's date, or FAIL. Then: the consensus inside production_hour + days, PASS; the consensus after it with
// issue_date inside it, PASS_ON_RECORD — the anchor's lateness is the outbox's, and the mint's instant is the registry's
// record (L12); both outside, FAIL. A supplement (anchor set) is minted from its correction's anchor, so its consensus is
// after that anchor or FAIL, and nothing in A1 or A2 bounds it above. The verdict and the line's words.
func judgeW15(hour time.Time, issueDate string, consensus time.Time, days int64, anchor *time.Time, readings time.Time) (string, string) {
	day, err := time.Parse("2006-01-02", issueDate)
	cday := consensus.UTC().Truncate(24 * time.Hour)
	hday := hour.UTC().Truncate(24 * time.Hour)
	rday := readings.UTC().Truncate(24 * time.Hour)
	switch {
	case err != nil:
		return string(Fail), fmt.Sprintf("issue_date %q does not parse", issueDate)
	case day.After(cday) || day.Before(hday):
		return string(Fail), fmt.Sprintf("issue_date %s is not on or before the ISSUED's consensus date %s and on or after the production hour's date %s",
			issueDate, cday.Format("2006-01-02"), hday.Format("2006-01-02"))
	case anchor == nil && day.Before(rday):
		// The mint requires the hour's readings anchored, so an honest issue_date is never before the day of
		// the latest Topic A anchor among them — the registry's clock assumed not behind consensus across a midnight.
		return string(Fail), fmt.Sprintf("issue_date %s is before %s, the day the latest of the hour's source readings anchored on Topic A: the certificate cannot have been minted before its readings were on the ledger",
			issueDate, rday.Format("2006-01-02"))
	}
	if anchor != nil {
		if !consensus.After(*anchor) {
			return string(Fail), fmt.Sprintf("the supplement's ISSUED at %s is not after its correction's anchor at %s: it lies outside the correction's extension",
				consensus.UTC().Format(time.RFC3339), anchor.UTC().Format(time.RFC3339))
		}
		return string(Pass), fmt.Sprintf("the supplement issued at %s, after its correction anchored at %s; no bound above is stated (its use is bounded by expires_at from the original hour)",
			consensus.UTC().Format(time.RFC3339), anchor.UTC().Format(time.RFC3339))
	}
	bound := hour.Add(time.Duration(days) * 24 * time.Hour)
	switch {
	case !consensus.After(bound):
		return string(Pass), fmt.Sprintf("issued at %s (issue_date %s), inside the hour's %d-day late window", consensus.UTC().Format(time.RFC3339), issueDate, days)
	case !day.After(bound.Truncate(24 * time.Hour)):
		return passOnRecord, fmt.Sprintf("issue_date %s lies inside the hour's %d-day late window, which ended at %s; the ISSUED anchored %s after it, so that the certificate was minted inside the window rests on the registry's record (L12)",
			issueDate, days, bound.Format(time.RFC3339), consensus.Sub(bound).Round(time.Second))
	default:
		return string(Fail), fmt.Sprintf("the ISSUED at %s and issue_date %s both lie after the hour's %d-day late window, which ended at %s",
			consensus.UTC().Format(time.RFC3339), issueDate, days, bound.Format(time.RFC3339))
	}
}

// sourceAnchors is the consensus of the latest Topic A message the pre-image's source_topic_a_seqs name: the
// ledger's floor under issue_date. Each must be a READ EXPORT head of the certificate's meter; a sequence the
// root's Topic A does not hold, or one that is not such a batch, FAILs the line.
func (w *World) sourceAnchors(ctx context.Context, r *Report, c *cert) (time.Time, bool) {
	var latest time.Time
	seqs := arr(c.pre["source_topic_a_seqs"])
	if len(seqs) == 0 {
		r.add("W15", Fail, "", "the pre-image names no source_topic_a_seqs: the ledger's floor under issue_date cannot be read")
		return latest, false
	}
	for _, x := range seqs {
		seq, ok := stmt.Int(map[string]any{"s": x}, "s")
		if !ok {
			r.add("W15", Fail, "", "source_topic_a_seqs holds %v, not a sequence", x)
			return latest, false
		}
		m, found, err := w.message(ctx, w.Root.Topics["A"], seq)
		if err != nil {
			r.add("W15", failed(err), mirrorCode(err), "the source reading's Topic A %s/%d: %v", w.Root.Topics["A"], seq, err)
			return latest, false
		}
		if !found {
			r.add("W15", Fail, "", "the source reading's Topic A %s/%d is not on the ledger: a certificate is minted only from anchored readings", w.Root.Topics["A"], seq)
			return latest, false
		}
		// The floor is a first reading of the certificate's own meter: any other Topic A message — another meter's, an
		// import, a corrected re-read, or one that is not a head — anchors nothing the mint read.
		env, p, perr := parse(m.Bytes)
		h, herr := head.Parse(p)
		switch {
		case perr != nil || herr != nil || env.SV != TopicASV:
			r.add("W15", Fail, "", "the source reading's Topic A %d does not carry an operator-signed head at sv %d: it is not a batch the mint read", seq, TopicASV)
			return latest, false
		case h.MeterID != c.ids.meter || h.Direction != "EXPORT" || h.Kind != head.KindRead:
			r.add("W15", Fail, "", "the source reading's Topic A %d is a %s %s batch of %s, not a READ EXPORT batch of the certificate's meter %s",
				seq, h.Kind, h.Direction, h.MeterID, c.ids.meter)
			return latest, false
		}
		if m.ConsensusAt.After(latest) {
			latest = m.ConsensusAt
		}
	}
	return latest, true
}

// walkWindow is A2 §10.1 W15 over judgeW15.
func (w *World) walkWindow(ctx context.Context, r *Report, c *cert) {
	at := c.issued.msg.ConsensusAt.UTC()
	var anchor *time.Time
	if c.supplementOf != nil {
		anchor = &c.supplementOf.msg.ConsensusAt
	} else if _, isSupplement := c.pre["correction_id"].(string); isSupplement {
		r.add("W15", r.restsOn("W9"), "", "the supplement's window rests on its correction (W9), which did not hold")
		return
	}
	days, ok := stmt.Int(c.params, "late_issuance_window_days")
	if !ok && anchor == nil {
		r.add("W15", r.restsOn("W5"), "", "the window is the covering rule set's late_issuance_window_days (W5), which is not established")
		return
	}
	var readings time.Time
	if anchor == nil {
		var ok bool
		if readings, ok = w.sourceAnchors(ctx, r, c); !ok {
			return
		}
	}
	v, text := judgeW15(c.hour, stmt.Str(c.pre, "issue_date"), at, days, anchor, readings)
	switch v {
	case string(Pass):
		r.add("W15", Pass, "", "%s", text)
	case passOnRecord:
		r.add("W15", PassOnRecord, "", "%s", text)
	default:
		r.add("W15", Fail, "", "%s", text)
	}
}

// walkLineage is A2 §10.1 W16 for a replacement: the predecessor's revocation-order pre-image, carried, re-hashes to the
// Topic R REVOCATION_ORDER the file names, which EgyptERA signed for the predecessor's gc_id before this ISSUED, and binds
// the gc_batch_id the replacement states; and the predecessor is walked W1–W10 once.
func (w *World) walkLineage(ctx context.Context, r *Report, c *cert, visited map[string]bool) {
	from, ok := c.pre["reissued_from_gc_batch_id"].(string)
	if !ok {
		return
	}
	pd := obj(c.file["predecessor"])
	if pd == nil {
		r.add("W16", Incomplete, "", "the certificate replaces batch %s and the file carries no predecessor (A4 §4.1a)", from)
		return
	}
	ord, ok := w.pointed(ctx, r, pointerLine{"W16", "predecessor.revocation_order", "R", "REVOCATION_ORDER"}, obj(pd["revocation_order"]))
	if !ok {
		return
	}
	op := obj(pd["revocation_order_pre_image"])
	b, err := canonical.Marshal(op)
	sum := sha256.Sum256(b)
	switch {
	case op == nil:
		r.add("W16", Incomplete, "", "the predecessor carries no revocation_order_pre_image, which binds the batch the order revoked (A4 §4.1a)")
	case err != nil || "sha256:"+hex.EncodeToString(sum[:]) != ord.env.RecordHash:
		r.add("W16", Fail, "", "the carried revocation-order pre-image does not re-hash to the record_hash of the REVOCATION_ORDER at Topic R %d", ord.msg.Seq)
	case stmt.Str(op, "gc_batch_id") != from:
		r.add("W16", Fail, "", "the revocation order binds batch %s; the replacement states it replaces %s", stmt.Str(op, "gc_batch_id"), from)
	case stmt.Str(ord.payload, "gc_id") != stmt.Str(pd, "gc_id"):
		r.add("W16", Fail, "", "the REVOCATION_ORDER at Topic R %d revokes %s, not the carried predecessor %s", ord.msg.Seq, stmt.Str(ord.payload, "gc_id"), stmt.Str(pd, "gc_id"))
	case !ord.msg.ConsensusAt.Before(c.issued.msg.ConsensusAt):
		r.add("W16", Fail, "", "the REVOCATION_ORDER at %s does not precede this replacement's ISSUED at %s", ord.msg.Consensus, c.issued.msg.Consensus)
	default:
		r.add("W16", Pass, "", "replaces %s, revoked by EgyptERA's order %s (Topic R %d) before this ISSUED; the order's pre-image binds batch %s",
			stmt.Str(pd, "gc_id"), stmt.Str(ord.payload, "order_ref"), ord.msg.Seq, from)
		if visited[stmt.Str(pd, "gc_id")] {
			return
		}
		var sub Report
		w.walkFile(ctx, &sub, pd, visited, true)
		for _, l := range sub.Lines {
			r.Lines = append(r.Lines, Line{Step: "W16 " + l.Step, Verdict: l.Verdict, Code: l.Code, Text: l.Text})
		}
	}
}
