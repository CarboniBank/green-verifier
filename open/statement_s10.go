package open

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/whsum"
)

// consumptionMeter is A2 §10.1 S10. Its registration half: the consumption device's DEVICE_REGISTERED names the operator
// that reads it, which is `consumption_meter_read_by`; its echoed position is `consumption_meter_position`; and the meter
// is independent of the consumer only where its reader is not the consumer (A3 §6.1's first limb; the second is L16).
// Its measured half: every `reading_batch_refs` member is a READ IMPORT head of the device, signed by that operator,
// and for every hour of the period with consumption, the device's signed leaves for the hour — carried in the record's
// `topic_a_leaves` with their proofs — are at least the hour's `consumption_wh`. Then the point's conservation ceiling
// (BR-GC-14a, BR-MAT-11) over each hour this statement claims.
func (w *World) consumptionMeter(ctx context.Context, r *Report, d map[string]any, at mirror.Message, inBundle bool) {
	ev := obj(d["consumption_evidence"])
	if ev == nil {
		r.add("S10", Fail, "", "the statement carries no consumption_evidence (A3 §6.1)")
		return
	}
	regs, err := w.platformD(ctx, "DEVICE_REGISTERED")
	if scanLine(r, "S10", "Topic D", err) {
		return
	}
	device := stmt.Str(ev, "device_id")
	var reg map[string]any
	for _, e := range regs {
		if stmt.Str(e.payload, "device_id") == device {
			if reg != nil {
				r.add("S10", Fail, "", "%s is registered twice on Topic D: which registration names its reader is not decided", device)
				return
			}
			reg = e.payload
		}
	}
	readBy, independent := stmt.Str(ev, "consumption_meter_read_by"), ev["consumption_meter_independent_of_consumer"]
	switch {
	case reg == nil:
		r.add("S10", Fail, "", "the consumption device %s has no DEVICE_REGISTERED on Topic D", device)
		return
	case reg["operator_account"] == nil || stmt.Str(reg, "operator_account") != readBy:
		r.add("S10", Fail, "", "consumption_meter_read_by %s; %s's DEVICE_REGISTERED names operator %v", readBy, device, reg["operator_account"])
		return
	case stmt.Str(reg, "meter_position") != stmt.Str(ev, "consumption_meter_position"):
		r.add("S10", Fail, "", "consumption_meter_position %s; %s's registration echoes %v", stmt.Str(ev, "consumption_meter_position"), device, reg["meter_position"])
		return
	case independent == true && readBy == stmt.Str(d, "consumer_account_id"):
		r.add("S10", Fail, "", "the meter is stated independent of the consumer, and its reader is the consumer %s itself", readBy)
		return
	}
	registered := fmt.Sprintf("%s is read by %s, the operator its DEVICE_REGISTERED names, at the echoed position %s", device, readBy, stmt.Str(ev, "consumption_meter_position"))
	if w.Record == nil {
		where := "the holder has it attached to the statement's PDF"
		if inBundle {
			where = "a bundle's nodes carry no hourly leaves, so the record is supplied beside it (--record)"
		}
		r.add("S10", Incomplete, "", "%s; supply the statement's verification record to check consumption and the site ceiling: it carries the consumption batches' hourly leaves with their proofs (topic_a_leaves, A4 §4.1a), and %s", registered, where)
		return
	}
	rec, why := parseStatementRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash"))
	if why != "" {
		r.add("S10", Incomplete, "", "%s; %s", registered, why)
		return
	}
	if _, ok := rec.doc["topic_a_leaves"]; !ok {
		r.add("S10", Incomplete, "", "%s; the verification record carries no topic_a_leaves (A4 §4.1a): the consumption batches' hourly leaves and their proofs are needed", registered)
		return
	}
	leaves, why := w.carriedLeaves(rec.doc["topic_a_leaves"])
	if why != "" {
		r.add("S10", Fail, "", "%s", why)
		return
	}
	from, ok1 := instant(d, "reporting_period_start")
	to, ok2 := instant(d, "reporting_period_end")
	if !ok1 || !ok2 || !from.Before(to) {
		r.add("S10", Fail, "", "the reporting period does not parse (S4)")
		return
	}
	// The cited batches: each a first reading of the device, IMPORT, inside the period, signed by its reader.
	refs := arr(ev["reading_batch_refs"])
	if len(refs) == 0 {
		r.add("S10", Fail, "", "consumption_evidence.reading_batch_refs names no batch: the consumption is measured by nothing on the ledger")
		return
	}
	var custody, named []string
	for _, x := range refs {
		s, isStr := x.(string)
		digits := strings.TrimPrefix(s, "topicA:seq:")
		seq, perr := strconv.ParseInt(digits, 10, 64)
		if !isStr || !strings.HasPrefix(s, "topicA:seq:") || perr != nil || seq < 1 || strconv.FormatInt(seq, 10) != digits {
			r.add("S10", Fail, "", "reading_batch_refs holds %q, not a Topic A sequence (topicA:seq:N)", s)
			return
		}
		e, found, err := w.read(ctx, w.Root.Topics["A"], seq)
		switch {
		case err != nil && !found:
			r.add("S10", failed(err), mirrorCode(err), "the consumption batch Topic A %d: %v", seq, err)
			return
		case !found:
			r.add("S10", Fail, "", "the consumption batch Topic A %d is not on the ledger", seq)
			return
		}
		h, herr := head.Parse(e.payload)
		switch {
		case err != nil || herr != nil || e.env.SV != TopicASV:
			r.add("S10", Fail, "", "the consumption batch Topic A %d does not carry an operator-signed head at sv %d (A2 §3.1)", seq, TopicASV)
			return
		case h.MeterID != device || h.Direction != "IMPORT" || h.Kind != head.KindRead:
			r.add("S10", Fail, "", "the consumption batch Topic A %d is a %s %s batch of %s, not a READ IMPORT batch of %s", seq, h.Kind, h.Direction, h.MeterID, device)
			return
		case !h.PeriodStart.Before(to) || !h.PeriodEnd.After(from):
			r.add("S10", Fail, "", "the consumption batch Topic A %d signs [%s, %s), outside the reporting period", seq, h.PeriodStart.Format(time.RFC3339), h.PeriodEnd.Format(time.RFC3339))
			return
		}
		k, why, v := w.signedByV(ctx, aBatch{e: e, h: h}, readBy)
		if why != "" {
			r.add("S10", v, "", "the consumption batch Topic A %d %s", seq, why)
			return
		}
		custody = append(custody, k.Custody)
		named = append(named, fmt.Sprint(seq))
	}
	hours, cleared, held := 0, 0, 0
	// One hour's leaves are that hour's energy: a row per hour, or a second row would be measured against the same leaves
	// again (and the ceiling below with it).
	rowOf := map[string]int{}
	for i, x := range arr(d["per_hour_match"]) {
		row := obj(x)
		hour, hok := instant(row, "hour")
		cw, cok := stmt.Int(row, "consumption_wh")
		if !hok || !cok {
			r.add("S10", Fail, "", "per_hour_match[%d] does not parse (S4)", i)
			return
		}
		if j, twice := rowOf[hourKeyOf(hour)]; twice {
			r.add("S10", Fail, "", "per_hour_match[%d] and [%d] are both %s: an hour's signed leaves measure it once", j, i, hour.UTC().Format(time.RFC3339))
			return
		}
		rowOf[hourKeyOf(hour)] = i
		if cw == 0 {
			continue
		}
		m := w.measureHour(ctx, leaves, device, "IMPORT", readBy, hour)
		if m.verdict != "" {
			r.add("S10", m.verdict, "", "%s", m.why)
			return
		}
		if m.wh < cw {
			r.add("S10", Fail, "", "%s's signed leaves for %s sum to %d Wh (%s); the statement states consumption_wh %d", device, hour.Format(time.RFC3339), m.wh,
				strings.Join(m.readings, ", "), cw)
			return
		}
		hours++
		if len(m.marked) == 0 {
			continue
		}
		cs, dup, err := w.clearings(ctx, device, "IMPORT", readBy, at.ConsensusAt)
		if scanLine(r, "S10", "Topic D", err) {
			return
		}
		if dup != "" {
			r.add("S10", Fail, "", "%s", dup)
			return
		}
		for _, id := range m.marked {
			if _, ok := cs[id]; ok {
				cleared++
			} else {
				held++
			}
		}
	}
	marks := ""
	if cleared+held > 0 {
		marks = fmt.Sprintf("; of the period's %d marked interval(s), %d cleared before the Topic C consensus and %d not; not checked: whether a held interval was counted (a leaf carries the hour's total, not each interval's energy)", cleared+held, cleared, held)
	}
	r.add("S10", Pass, "", "%s; its batches (Topic A %s) are READ IMPORT heads it signed, %s; over the %d hour(s) with consumption, the signed leaves are at least each hour's consumption_wh%s",
		registered, strings.Join(named, ", "), custodyClause(strings.Join(uniq(custody), ", ")), hours, marks)
	w.pointCeiling(ctx, r, d, reg, leaves, at)
}

// pointCeiling is a single-statement bound under the point's conservation ceiling, over each hour the statement claims (BR-GC-14a; A1
// `trg_point_conservation`): a claim through a submeter is bounded by what crossed the fence — the point's own meter's
// IMPORT — plus the energy certified SELF_CONSUMED at the point for the hour. The walk computes an upper bound of the
// registry's figure: the fence's signed IMPORT leaves, and the volume of every ISSUED at the point's self-consuming
// devices for the hour anchored before the statement and not revoked by then, with no withdrawn serial subtracted and a
// supplement counted. A claim above that bound is above the registry's ceiling too, and FAILs; the claims of the
// point's other statements are private (L9).
func (w *World) pointCeiling(ctx context.Context, r *Report, d, reg map[string]any, leaves map[leafKey]carriedLeaf, at mirror.Message) {
	if stmt.Str(reg, "meter_position") == "CONNECTION_POINT" {
		return // the consumption meter is the point's own: its claim is bounded by its own reading (S4, above)
	}
	point := stmt.Str(reg, "connection_point_id")
	devs, err := w.pointDevices(ctx, point)
	if scanLine(r, "S10", "Topic D", err) {
		return
	}
	fence := map[string]string{}
	selfConsumed := map[string]bool{}
	for _, dv := range devs {
		if stmt.Str(dv, "meter_position") == "CONNECTION_POINT" {
			fence[stmt.Str(dv, "device_id")] = stmt.Str(dv, "operator_account")
		}
		if dissemination[stmt.Str(dv, "topology")] == "SELF_CONSUMED" {
			selfConsumed[stmt.Str(dv, "device_id")] = true
		}
	}
	if len(fence) == 0 {
		r.add("S10", Pass, "", "ceiling: no meter is registered at the fence of %s's connection point, so none binds beyond the device's own reading (A1 trg_point_conservation)", stmt.Str(reg, "device_id"))
		return
	}
	issued, err := w.platformB(ctx, "ISSUED")
	if scanLine(r, "S10", "Topic B", err) {
		return
	}
	revoked, err := w.platformB(ctx, "REVOKED")
	if scanLine(r, "S10", "Topic B", err) {
		return
	}
	gone := map[string]bool{}
	for _, e := range revoked {
		if e.msg.ConsensusAt.Before(at.ConsensusAt) {
			gone[stmt.Str(e.payload, "gc_id")] = true
		}
	}
	n := 0
	for i, x := range arr(d["per_hour_match"]) {
		row := obj(x)
		hour, _ := instant(row, "hour")
		cw, _ := stmt.Int(row, "consumption_wh")
		xw, _ := stmt.Int(row, "cancelled_wh")
		claim := min(cw, xw)
		if claim <= 0 {
			continue
		}
		var fenceWh int64
		for meter, op := range fence {
			m := w.measureHour(ctx, leaves, meter, "IMPORT", op, hour)
			if m.verdict != "" {
				r.add("S10", m.verdict, "", "ceiling: %s", m.why)
				return
			}
			var ok bool
			if fenceWh, ok = whsum.Add(fenceWh, m.wh); !ok {
				r.add("S10", Fail, "", "ceiling: the fence's signed import for %s overflows", hour.Format(time.RFC3339))
				return
			}
		}
		var btm int64
		hourS := hour.Format(time.RFC3339)
		for _, e := range issued {
			gc := stmt.Str(e.payload, "gc_id")
			if !selfConsumed[splitGC(gc).meter] || !e.msg.ConsensusAt.Before(at.ConsensusAt) || gone[gc] {
				continue
			}
			// The certificate's hour by the one parser: a SELF_CONSUMED certificate of the point whose hour cannot be
			// read is not passed over (its volume would be dropped from the supply, or counted at the wrong hour).
			_, k, why := ParseHour(stmt.Str(e.payload, "production_hour"))
			if why != "" {
				r.add("S10", Fail, "", "ceiling: %s, SELF_CONSUMED at the point, states production_hour %s", gc, why)
				return
			}
			if k != hourKeyOf(hour) {
				continue
			}
			v, _ := stmt.Int(e.payload, "volume_wh")
			var ok bool
			if btm, ok = whsum.Add(btm, v); !ok {
				r.add("S10", Fail, "", "ceiling: the SELF_CONSUMED volume issued at the point for %s overflows or is negative", hourS)
				return
			}
		}
		supply, sok := whsum.Add(fenceWh, btm)
		if !sok {
			r.add("S10", Fail, "", "ceiling: the supply for %s overflows", hourS)
			return
		}
		if claim > supply {
			r.add("S10", Fail, "", "ceiling: per_hour_match[%d] claims %d Wh at %s, more than the %d Wh the site's signed import (%d Wh) and the SELF_CONSUMED issued there for the hour (%d Wh) could supply, even with no other statement claiming it (BR-GC-14a)",
				i, claim, hourS, supply, fenceWh, btm)
			return
		}
		n++
	}
	r.add("S10", Pass, "", "ceiling, this statement only: in each of the %d hour(s) it claims, this statement's claim is at most the site's signed import plus the SELF_CONSUMED issued there for the hour (no withdrawal subtracted); other statements at the site are not visible, so the site's ceiling over all of them is not checked here (L9)", n)
}
