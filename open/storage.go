package open

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/whsum"
)

// THE STORAGE WALK (A2 §10.1 W11.1–W11.8). A storage certificate's ISSUED carries `storage: {sdr_id,
// allocation_hcs_seq}` (A2 §3.2.1): the discharge's SDR_ALLOCATED, which commits to the charge records it drew on; its
// SDR_RECORDED states what was measured; each charge's SCR_COLOURED commits to the certificates retired to colour it.
// The holder's data carries the lists the roots commit to — this discharge's members, every allocation of the device
// over the stretch (P9), each charge's colouring inputs — and the flat, de-duplicated cone of input certificates, each
// walked once. What the data does not carry is INCOMPLETE, named; nothing is taken as stated.

// MaxStorageDepth is A3 §5's cap: a storage certificate's depth is 1 + the largest depth among its charges' inputs, an
// ordinary certificate's 0, and a colouring that would exceed 3 is refused at colouring (COLOURING_DEPTH_EXCEEDED). It is
// Carboni's own bound, so a walker's work is bounded.
const MaxStorageDepth = 3

// coneSource answers an input certificate's data in the verification file's shape, with W8's line when its release
// could not be proved from the data, or false when the holder's data does not carry it.
type coneSource func(gc string) (map[string]any, *Line, bool)

// allocation is one `"{scr_id}:{scr_hcs_seq}:{allocated_wh}"` member of an allocations_root (A2 §3.2.1).
type allocation struct {
	scr       string
	scrSeq    int64
	allocated int64
}

func parseAllocations(xs []any) ([]allocation, []string, bool) {
	var out []allocation
	var raw []string
	for _, x := range xs {
		s, ok := x.(string)
		parts := strings.Split(s, ":")
		if !ok || len(parts) != 3 {
			return nil, nil, false
		}
		seq, e1 := strconv.ParseInt(parts[1], 10, 64)
		wh, e2 := strconv.ParseInt(parts[2], 10, 64)
		if e1 != nil || e2 != nil || parts[0] == "" || seq < 1 || wh < 1 {
			return nil, nil, false
		}
		out = append(out, allocation{parts[0], seq, wh})
		raw = append(raw, s)
	}
	return out, raw, true
}

// walkStorage is W11 for a storage certificate (in place of W3 and W7). depth is the certificate's own depth from the
// statement's cited certificate: an input walked at W11.7 is one deeper.
func (w *World) walkStorage(ctx context.Context, r *Report, c *cert, cone coneSource, visited map[string]bool, depth int) {
	sd := obj(c.file["storage"])
	if sd == nil {
		r.add("W11", Incomplete, "", "a storage certificate and the holder's data carries no storage data (A4 §4.1a): its discharge, allocations and charges are walked from it")
		return
	}
	join := obj(c.issued.payload["storage"])
	sdr := stmt.Str(join, "sdr_id")
	allocSeq, aok := stmt.Int(join, "allocation_hcs_seq")
	switch {
	case join == nil || sdr == "" || !aok:
		r.add("W11.1", Fail, "", "the storage certificate's ISSUED carries no storage join {sdr_id, allocation_hcs_seq} (A2 §3.2.1)")
		return
	case stmt.Str(c.pre, "storage_tag_ref") != sdr:
		r.add("W11.1", Fail, "", "the pre-image's storage_tag_ref %v is not the discharge %s its ISSUED names", c.pre["storage_tag_ref"], sdr)
		return
	}
	// Every Topic B pointer the storage data carries is held to A4 §4.5's one shape on the trust root's Topic B before its
	// sequence is read: a pointer naming another topic or network is not this ledger's, whatever its sequence.
	if why := w.storagePointers(sd); why != "" {
		r.add("W11.1", Fail, "", "%s", why)
		return
	}
	// W11.1 — the SDR_ALLOCATED the ISSUED names, the one the data points at, platform-signed.
	ptr := obj(sd["sdr_allocated"])
	if ps, ok := stmt.Int(ptr, "seq"); ptr != nil && (!ok || ps != allocSeq) {
		r.add("W11.1", Fail, "", "the data's sdr_allocated pointer names Topic B %v; the ISSUED names %d", ptr["seq"], allocSeq)
		return
	}
	alloc, ok := w.pointed(ctx, r, pointerLine{"W11.1", "storage.sdr_allocated", "B", "SDR_ALLOCATED"},
		map[string]any{"topic": "B", "topic_id": w.Root.Topics["B"], "seq": join["allocation_hcs_seq"], "network": w.Root.Network})
	if !ok {
		return
	}
	ap := alloc.payload
	if stmt.Str(ap, "sdr_id") != sdr || stmt.Str(ap, "storage_device") != c.ids.meter {
		r.add("W11.1", Fail, "", "the SDR_ALLOCATED at Topic B %d is discharge %s of %s, not %s of %s", alloc.msg.Seq, stmt.Str(ap, "sdr_id"),
			stmt.Str(ap, "storage_device"), sdr, c.ids.meter)
		return
	}
	r.add("W11.1", Pass, "", "the ISSUED's discharge %s is the SDR_ALLOCATED at Topic B %d of %s, signed under the issuer key; storage_tag_ref names it", sdr, alloc.msg.Seq, c.ids.meter)
	// W11.2 — the carried member list recomputes the root, the count and the total.
	members, raw, ok := parseAllocations(arr(sd["allocation_members"]))
	count, cok := stmt.Int(ap, "allocation_count")
	total, tok := stmt.Int(ap, "allocated_wh_total")
	var sum int64
	summed := true
	for _, m := range members {
		sum, summed = addWh(sum, m.allocated)
		if !summed {
			break
		}
	}
	switch {
	case sd["allocation_members"] == nil:
		r.add("W11.2", Incomplete, "", "the holder's data carries no allocation_members for discharge %s: the charges it drew on are its leaves (A4 §4.1a)", sdr)
		return
	case !ok || len(members) == 0 || !summed:
		r.add("W11.2", Fail, "", "the carried allocation_members are not \"{scr_id}:{scr_hcs_seq}:{allocated_wh}\" members")
		return
	case merkle.Root(raw) != stmt.Str(ap, "allocations_root") || !cok || !tok || count != int64(len(members)) || total != sum:
		r.add("W11.2", Fail, "", "the %d carried members (%d Wh) root to %s; the SDR_ALLOCATED commits to %v members, %v Wh, root %s",
			len(members), sum, short(merkle.Root(raw)), ap["allocation_count"], ap["allocated_wh_total"], short(stmt.Str(ap, "allocations_root")))
		return
	}
	r.add("W11.2", Pass, "", "%d charge draws totalling %d Wh recompute the allocations_root %s", len(members), sum, short(merkle.Root(raw)))
	// W11.3 — the SDR_RECORDED: the device, the hour, the volume, BR-STR-05's cap and the loss.
	rec, rok := w.storageRecorded(ctx, r, c, ap, sd, sum)
	// W11.5 — each member's SCR_COLOURED.
	charges, ok := w.storageCharges(ctx, r, c, members, rec, rok)
	// W11.4 — the discharge and each charge measured by the battery's operator-signed leaves.
	w.storageReadings(ctx, r, c, rec, rok, charges, ok)
	if !ok {
		return
	}
	// W11.6 — conservation over P9.
	w.storageConservation(ctx, r, c, charges, alloc.msg.Seq, sd)
	// W11.7 — each charge's colouring inputs, each input walked once within the depth cap.
	w.storageInputs(ctx, r, c, charges, sd, cone, visited, depth)
}

// storageRecorded is W11.3.
func (w *World) storageRecorded(ctx context.Context, r *Report, c *cert, ap, sd map[string]any, drawn int64) (event, bool) {
	seq, ok := stmt.Int(ap, "sdr_hcs_seq")
	if !ok {
		r.add("W11.3", Fail, "", "the SDR_ALLOCATED states no integer sdr_hcs_seq")
		return event{}, false
	}
	if p := obj(sd["sdr_recorded"]); p != nil {
		if ps, pok := stmt.Int(p, "seq"); !pok || ps != seq {
			r.add("W11.3", Fail, "", "the data's sdr_recorded pointer names Topic B %v; the SDR_ALLOCATED names %d", p["seq"], seq)
			return event{}, false
		}
	}
	ev, ok := w.pointed(ctx, r, pointerLine{"W11.3", "SDR_ALLOCATED.sdr_hcs_seq", "B", "SDR_RECORDED"},
		map[string]any{"topic": "B", "topic_id": w.Root.Topics["B"], "seq": ap["sdr_hcs_seq"], "network": w.Root.Network})
	if !ok {
		return event{}, false
	}
	p := ev.payload
	out, ook := stmt.Int(p, "energy_out_wh")
	vol, vok := stmt.Int(c.pre, "volume_wh")
	loss, lok := stmt.Int(ap, "loss_wh")
	cap, capOK := derate(drawn, stmt.Str(p, "efficiency_pct"))
	switch {
	case stmt.Str(p, "sdr_id") != stmt.Str(ap, "sdr_id") || stmt.Str(p, "storage_device") != c.ids.meter:
		r.add("W11.3", Fail, "", "the SDR_RECORDED at Topic B %d is discharge %s of %s, not the allocation's %s of %s", ev.msg.Seq,
			stmt.Str(p, "sdr_id"), stmt.Str(p, "storage_device"), stmt.Str(ap, "sdr_id"), c.ids.meter)
	case !SameHour(stmt.Str(p, "discharge_hour"), stmt.Str(c.pre, "production_hour")):
		r.add("W11.3", Fail, "", "the discharge is of %s; the certificate is of %s", stmt.Str(p, "discharge_hour"), stmt.Str(c.pre, "production_hour"))
	case !ook || !vok || out != vol:
		r.add("W11.3", Fail, "", "the discharge's energy_out_wh %v is not the certificate's volume_wh %v", p["energy_out_wh"], c.pre["volume_wh"])
	case stmt.Str(p, "status") != "RECORDED" && stmt.Str(p, "status") != "BLOCKED" && stmt.Str(p, "status") != "FLAGGED":
		// The status is the verdict at recording (A2 §3.2.1): a BLOCKED discharge gains its allocation when its charge
		// colours, and a FLAGGED one when its owner resolves the flag, so each may issue; the caps below decide.
		r.add("W11.3", Fail, "", "the discharge was recorded %q, none of RECORDED, BLOCKED, FLAGGED (A2 §3.2.1)", stmt.Str(p, "status"))
	case !capOK || out > cap:
		r.add("W11.3", Fail, "", "BR-STR-05: energy_out_wh %d exceeds floor(%d × %s / 100) = %d", out, drawn, stmt.Str(p, "efficiency_pct"), cap)
	case !lok || loss != drawn-out:
		r.add("W11.3", Fail, "", "BR-STR-06: loss_wh %v is not the draws %d less the output %d", ap["loss_wh"], drawn, out)
	default:
		r.add("W11.3", Pass, "", "SDR_RECORDED at Topic B %d: %s's discharge of %s, %d Wh out of %d drawn at %s%%, within BR-STR-05's cap, loss %d Wh",
			ev.msg.Seq, c.ids.meter, stmt.Str(p, "discharge_hour"), out, drawn, stmt.Str(p, "efficiency_pct"), loss)
		return ev, true
	}
	return ev, false
}

// derate is BR-STR-05's floor(drawn × efficiency_pct / 100) in exact decimal arithmetic (A2 §3.2.1: never binary
// floating point); false on an efficiency that is not a decimal in (0, 100].
func derate(drawn int64, pct string) (int64, bool) {
	e, ok := new(big.Rat).SetString(pct)
	if !ok || e.Sign() <= 0 || e.Cmp(big.NewRat(100, 1)) > 0 || strings.ContainsAny(pct, "eE/") {
		return 0, false
	}
	x := new(big.Rat).Mul(new(big.Rat).SetInt64(drawn), e)
	x.Quo(x, big.NewRat(100, 1))
	q := new(big.Int).Quo(x.Num(), x.Denom())
	return q.Int64(), true
}

// storageReadings is W11.4 (A2 §3.2.1, §10.1): the discharge and each charge it drew on, measured by the storage
// device's own meter on Topic A — every READ batch in the record's direction (EXPORT for the discharge, IMPORT for a
// charge) whose period overlaps the record's hour, each signed by the operator the device's DEVICE_REGISTERED names
// (W3's rule), together covering the hour, their leaves for it carried with their proofs and summing to at least the
// recorded quantity. The record's `source_readings` names the battery's meter and the least of those batches. Every
// marked interval among them needs its operator's clearing anchored before the record's own anchor — the storage pass
// counts a cleared reading only once its clearing has confirmed (decision-log E341).
func (w *World) storageReadings(ctx context.Context, r *Report, c *cert, rec event, recOK bool, charges []charge, chargesOK bool) {
	if !recOK {
		return
	}
	if c.dev == nil {
		r.add("W11.4", r.restsOn("W6"), "", "the battery's batches are held to the operator its registration names (W6), which did not hold")
		return
	}
	if _, carried := c.file["topic_a_leaves"]; !carried {
		r.add("W11.4", Incomplete, "", "the holder's data carries no topic_a_leaves (A4 §4.1a): the battery's leaves for the discharge and charge hours, with their proofs, are needed")
		return
	}
	leaves, why := w.carriedLeaves(c.file["topic_a_leaves"])
	if why != "" {
		r.add("W11.4", Fail, "", "%s", why)
		return
	}
	operator := stmt.Str(c.dev, "operator_account")
	// The sides measured: the discharge (EXPORT) and each hour's charges (IMPORT). One hour's leaf is that hour's
	// energy, not one per record, so the charges of one hour form one side, keyed by hourKey — the key measureHour looks
	// the leaf up by — their energy_in_wh summed; a record whose hour is not a whole UTC hour is refused here.
	type side struct {
		what, direction string
		evs             []event
		hour            time.Time
		wh              int64
	}
	out, _ := stmt.Int(rec.payload, "energy_out_wh")
	if _, whole := hourKey(c.hour); !whole {
		r.add("W11.4", Fail, "", "the discharge's hour %s is not a whole UTC hour", c.hour.UTC().Format(time.RFC3339Nano))
		return
	}
	sides := []side{{"the discharge", "EXPORT", []event{rec}, c.hour, out}}
	if !chargesOK {
		charges = nil
	}
	byHour := map[string]int{}
	for _, ch := range charges {
		h, key, why := ParseHour(stmt.Str(ch.ev.payload, "charge_hour"))
		if why != "" {
			r.add("W11.4", Fail, "", "charge %s's charge_hour: %s", ch.scr, why)
			return
		}
		if i, twice := byHour[key]; twice {
			sum, ok := addWh(sides[i].wh, ch.energyIn)
			if !ok {
				r.add("W11.4", Fail, "", "the charges of %s overflow", key)
				return
			}
			sides[i].what += " and charge " + ch.scr
			sides[i].wh = sum
			sides[i].evs = append(sides[i].evs, ch.ev)
			continue
		}
		byHour[key] = len(sides)
		sides = append(sides, side{"charge " + ch.scr, "IMPORT", []event{ch.ev}, h.UTC(), ch.energyIn})
	}
	var said []string
	var custody []string
	for _, sd := range sides {
		hourS, _ := hourKey(sd.hour)
		m := w.measureHour(ctx, leaves, c.ids.meter, sd.direction, operator, sd.hour)
		if m.verdict != "" {
			r.add("W11.4", m.verdict, "", "%s: %s", sd.what, m.why)
			return
		}
		switch {
		case len(m.batches) == 0:
			r.add("W11.4", Fail, "", "%s of %s: no READ %s batch of %s on Topic A spans the hour, so the recorded %d Wh is measured by nothing on the ledger",
				sd.what, hourS, sd.direction, c.ids.meter, sd.wh)
			return
		case !m.covered:
			r.add("W11.4", Fail, "", "%s of %s: %s's signed %s batches (%s) do not cover the hour", sd.what, hourS, c.ids.meter, sd.direction, strings.Join(m.readings, ", "))
			return
		case m.wh < sd.wh:
			r.add("W11.4", Fail, "", "%s of %s: %s's signed %s leaves sum to %d Wh (%s), short of the %d Wh recorded by %d Wh",
				sd.what, hourS, c.ids.meter, sd.direction, m.wh, strings.Join(m.readings, ", "), sd.wh, sd.wh-m.wh)
			return
		}
		// Every record of the side, the same full check: its source_readings names the battery's meter and the least of
		// the hour's batches, and each marked interval's clearing anchored before that record's own anchor.
		for _, ev := range sd.evs {
			sr := obj(ev.payload["source_readings"])
			primary, pok := stmt.Int(sr, "topic_a_seq")
			if sr == nil || stmt.Str(sr, "meter_id") != c.ids.meter || !pok || primary != leastSeq(m.batches) {
				r.add("W11.4", Fail, "", "%s of %s: the record at Topic B %d names source_readings %v, not the battery %s's least %s batch over the hour, Topic A %d",
					sd.what, hourS, ev.msg.Seq, ev.payload["source_readings"], c.ids.meter, sd.direction, leastSeq(m.batches))
				return
			}
			cleared, err := w.marksCleared(ctx, m, ev.msg.ConsensusAt, sd.what+"'s anchor")
			if scanLine(r, "W11.4", "Topic D", err) {
				return
			}
			if cleared != "" {
				r.add("W11.4", Fail, "", "%s", cleared)
				return
			}
		}
		said = append(said, fmt.Sprintf("%s of %s, %d Wh, under %d Wh of signed %s leaves (%s)", sd.what, hourS, sd.wh, m.wh, sd.direction, strings.Join(m.readings, ", ")))
		custody = append(custody, m.custody...)
	}
	r.add("W11.4", Pass, "", "measured by %s's operator-signed leaves, each proved under its batch's hours_root and covering its hour: %s; %s",
		c.ids.meter, strings.Join(said, "; "), custodyClause(strings.Join(uniq(custody), ", ")))
}

// leastSeq is the least Topic A sequence among the batches: a record's `source_readings` primary (A2 §3.2.1).
func leastSeq(bs []aBatch) int64 {
	least := int64(0)
	for i, b := range bs {
		if i == 0 || b.e.msg.Seq < least {
			least = b.e.msg.Seq
		}
	}
	return least
}

// charge is one SCR_COLOURED a discharge drew on.
type charge struct {
	scr      string
	seq      int64
	energyIn int64
	ev       event
}

// storageCharges is W11.5: each member's SCR_COLOURED, at the sequence the member names.
func (w *World) storageCharges(ctx context.Context, r *Report, c *cert, members []allocation, rec event, recOK bool) ([]charge, bool) {
	var out []charge
	seen := map[string]bool{}
	for _, m := range members {
		if seen[m.scr] {
			r.add("W11.5", Fail, "", "the discharge draws on charge %s twice: one allocation per charge (A2 §3.2.1)", m.scr)
			return nil, false
		}
		seen[m.scr] = true
		ev, ok := w.pointed(ctx, r, pointerLine{"W11.5", "allocation " + m.scr, "B", "SCR_COLOURED"},
			map[string]any{"topic": "B", "topic_id": w.Root.Topics["B"], "seq": jsonInt(m.scrSeq), "network": w.Root.Network})
		if !ok {
			return nil, false
		}
		p := ev.payload
		in, iok := stmt.Int(p, "energy_in_wh")
		ch, _, chWhy := ParseHour(stmt.Str(p, "charge_hour"))
		switch {
		case stmt.Str(p, "scr_id") != m.scr || stmt.Str(p, "storage_device") != c.ids.meter:
			r.add("W11.5", Fail, "", "the SCR_COLOURED at Topic B %d is charge %s of %s, not %s of %s", ev.msg.Seq, stmt.Str(p, "scr_id"),
				stmt.Str(p, "storage_device"), m.scr, c.ids.meter)
		case chWhy != "":
			r.add("W11.5", Fail, "", "charge %s's charge_hour: %s", m.scr, chWhy)
		case ch.After(c.hour):
			r.add("W11.5", Fail, "", "charge %s is of %s, after the discharge's hour %s", m.scr, stmt.Str(p, "charge_hour"), c.hour.Format("2006-01-02T15:04:05Z"))
		case stmt.Str(p, "coloring_status") != "COLORED_RENEWABLE":
			r.add("W11.5", Fail, "", "charge %s is %s, not coloured", m.scr, stmt.Str(p, "coloring_status"))
		case recOK && stmt.Str(p, "geographic_matching_type") != stmt.Str(rec.payload, "geographic_matching_type"):
			r.add("W11.5", Fail, "", "charge %s matched %s; the discharge %s", m.scr, stmt.Str(p, "geographic_matching_type"), stmt.Str(rec.payload, "geographic_matching_type"))
		case !iok || in < 1:
			r.add("W11.5", Fail, "", "charge %s states no positive energy_in_wh", m.scr)
		default:
			out = append(out, charge{scr: m.scr, seq: ev.msg.Seq, energyIn: in, ev: ev})
			continue
		}
		return nil, false
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	r.add("W11.5", Pass, "", "each of the %d charges drawn on is a coloured SCR_COLOURED of %s, charged at or before the discharge's hour, matched as the discharge was", len(out), c.ids.meter)
	return out, true
}

// storageConservation is W11.6 over P9, per device-hour (A1 storage_charge_drawn_wh: a charge's drawn total is its
// device-hour's). For each hour this discharge draws on, the group is every SCR_COLOURED of the battery at that hour
// anchored before this allocation — the charges drawn on and any other record of the hour, a superseded one included —
// and the stretch runs from the group's earliest anchor to this allocation: every SDR_ALLOCATED of the battery in it,
// its member list carried and re-hashed (a list missing is INCOMPLETE, named). At each allocation in ledger order that
// draws on the group, every draw on the group so far is held as it stood at that allocation — whole while its
// discharge's certificate is live or not minted, a REVOKED one anchored before that allocation only for its retired
// part (heldAt) — and the total, with each draw alone, must not exceed the energy_in_wh of each record that allocation
// draws on. The first allocation at which it does FAILs. A WITHDRAWN certificate counts whole and, where that alone
// over-draws, the line is INCOMPLETE: the registry has no act that withdraws a storage certificate.
func (w *World) storageConservation(ctx context.Context, r *Report, c *cert, charges []charge, allocSeq int64, sd map[string]any) {
	evs, err := w.topic(ctx, w.Root.Topics["B"])
	if scanLine(r, "W11.6", "Topic B", err) {
		return
	}
	carried := map[int64][]any{}
	for _, x := range arr(sd["stretch"]) {
		e := obj(x)
		if seq, ok := stmt.Int(obj(e["sdr_allocated"]), "seq"); ok {
			if _, twice := carried[seq]; twice {
				r.add("W11.6", Fail, "", "the holder's data carries the stretch's allocation at Topic B %d twice", seq)
				return
			}
			carried[seq] = arr(e["members"])
		}
	}
	for _, ch := range charges {
		if ch.seq >= allocSeq {
			r.add("W11.6", Fail, "", "charge %s anchored at Topic B %d, not before the allocation at Topic B %d that draws on it: a draw rests only on an anchored charge (A2 §3.2.1)",
				ch.scr, ch.seq, allocSeq)
			return
		}
	}
	// The device-hour groups this discharge draws on, keyed by the one hour key.
	type record struct {
		scr      string
		energyIn int64
	}
	groups := map[string]map[int64]record{} // hour key → SCR_COLOURED seq → record
	ownOf := map[string][]charge{}
	for _, ch := range charges {
		_, k, why := ParseHour(stmt.Str(ch.ev.payload, "charge_hour"))
		if why != "" {
			r.add("W11.6", Fail, "", "charge %s's charge_hour: %s", ch.scr, why)
			return
		}
		if groups[k] == nil {
			groups[k] = map[int64]record{}
		}
		groups[k][ch.seq] = record{ch.scr, ch.energyIn}
		ownOf[k] = append(ownOf[k], ch)
	}
	// Every charge record the battery anchored before this allocation, by its id: a draw is tied to its charge by id and
	// sequence together, never by either alone, and one the battery never anchored is refused by name.
	anchored := map[string]int64{}
	for _, e := range evs {
		p := e.payload
		if e.msg.Seq >= allocSeq || stmt.Str(p, "event") != "SCR_COLOURED" || stmt.Str(p, "storage_device") != c.ids.meter {
			continue
		}
		if prev, twice := anchored[stmt.Str(p, "scr_id")]; twice {
			r.add("W11.6", Fail, "", "charge %s is anchored twice by the battery (Topic B %d and %d)", stmt.Str(p, "scr_id"), prev, e.msg.Seq)
			return
		}
		anchored[stmt.Str(p, "scr_id")] = e.msg.Seq
		if err := w.wanted(ctx, e, "B", TopicBSV, "SCR_COLOURED"); err != nil {
			r.add("W11.6", failed(err), mirrorCode(err), "%v", err)
			return
		}
		_, k, why := ParseHour(stmt.Str(p, "charge_hour"))
		if why != "" {
			r.add("W11.6", Fail, "", "the battery's SCR_COLOURED at Topic B %d cannot be placed at an hour: %s", e.msg.Seq, why)
			return
		}
		in, iok := stmt.Int(p, "energy_in_wh")
		if g := groups[k]; g != nil {
			if !iok || in < 1 {
				r.add("W11.6", Fail, "", "the battery's SCR_COLOURED at Topic B %d states no positive energy_in_wh", e.msg.Seq)
				return
			}
			g[e.msg.Seq] = record{stmt.Str(p, "scr_id"), in}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := groups[k]
		start := allocSeq
		for seq := range g {
			start = min(start, seq)
		}
		// The allocations of the stretch, each list carried and re-hashed, their draws on the group's records.
		type drawAt struct {
			alloc event
			m     allocation
			rec   record
		}
		var allocs []event
		var draws []drawAt
		for _, e := range evs {
			if e.msg.Seq < start || e.msg.Seq > allocSeq || stmt.Str(e.payload, "event") != "SDR_ALLOCATED" ||
				stmt.Str(e.payload, "storage_device") != c.ids.meter {
				continue
			}
			if err := w.wanted(ctx, e, "B", TopicBSV, "SDR_ALLOCATED"); err != nil {
				r.add("W11.6", failed(err), mirrorCode(err), "%v", err)
				return
			}
			list, ok := carried[e.msg.Seq]
			if !ok {
				r.add("W11.6", Incomplete, "", "the holder's data carries no member list for %s's allocation at Topic B %d, inside the stretch of %s's charges from Topic B %d: conservation is summed over every allocation of the device (A4 §4.1a)",
					c.ids.meter, e.msg.Seq, k, start)
				return
			}
			members, raw, ok := parseAllocations(list)
			if !ok || merkle.Root(raw) != stmt.Str(e.payload, "allocations_root") {
				r.add("W11.6", Fail, "", "the carried member list of the allocation at Topic B %d does not recompute its allocations_root", e.msg.Seq)
				return
			}
			allocs = append(allocs, e)
			for _, m := range members {
				seq, known := anchored[m.scr]
				switch {
				case !known || seq >= e.msg.Seq:
					r.add("W11.6", Fail, "", "the allocation at Topic B %d draws on charge %s, for which no SCR_COLOURED of %s is anchored before it", e.msg.Seq, m.scr, c.ids.meter)
					return
				case seq != m.scrSeq:
					r.add("W11.6", Fail, "", "the allocation at Topic B %d names charge %s at Topic B %d; it is anchored at Topic B %d", e.msg.Seq, m.scr, m.scrSeq, seq)
					return
				}
				rc, in := g[m.scrSeq]
				if !in {
					continue // a charge of another hour: its own group's sum holds it
				}
				draws = append(draws, drawAt{e, m, rc})
			}
		}
		certs, why, v := w.dischargeCertificates(ctx, r, evs, allocs)
		if why != "" {
			r.add("W11.6", v, "", "%s", why)
			return
		}
		var total int64
		for i, d := range draws {
			if i+1 < len(draws) && draws[i+1].alloc.msg.Seq == d.alloc.msg.Seq {
				continue // an allocation is tested once, with every draw it makes
			}
			e := d.alloc
			total = 0
			whole := false
			for _, o := range draws[:i+1] {
				held, withdrawn, why := heldAt(o.m, stmt.Str(o.alloc.payload, "sdr_id"), certs, e.msg.Seq)
				if why != "" {
					r.add("W11.6", Incomplete, "", "%s", why)
					return
				}
				sum, ok := addWh(total, held)
				if !ok {
					r.add("W11.6", Fail, "", "the draws on %s's charges of %s overflow at the allocation at Topic B %d", c.ids.meter, k, e.msg.Seq)
					return
				}
				total, whole = sum, whole || withdrawn
			}
			for _, o := range draws[:i+1] {
				if o.alloc.msg.Seq != e.msg.Seq {
					continue
				}
				switch {
				case o.m.allocated > o.rec.energyIn:
					r.add("W11.6", Fail, "", "BR-STR-07: the allocation at Topic B %d draws %d Wh on charge %s, more than its %d Wh", e.msg.Seq, o.m.allocated, o.rec.scr, o.rec.energyIn)
					return
				case total > o.rec.energyIn && whole:
					r.add("W11.6", Incomplete, "", "charge %s (energy_in_wh %d) is drawn to %d Wh with its hour's records at the allocation at Topic B %d counting a WITHDRAWN certificate's draw whole: the registry has no act that withdraws a storage certificate, so nothing on the ledger nets it and conservation is not decided",
						o.rec.scr, o.rec.energyIn, total, e.msg.Seq)
					return
				case total > o.rec.energyIn:
					r.add("W11.6", Fail, "", "BR-STR-07: charge %s (energy_in_wh %d) is over-drawn at the allocation at Topic B %d: %d Wh held by the draws on %s's records of %s in ledger order",
						o.rec.scr, o.rec.energyIn, e.msg.Seq, total, c.ids.meter, k)
					return
				}
			}
		}
		var names []string
		for _, ch := range ownOf[k] {
			own := false
			for _, d := range draws {
				own = own || (d.alloc.msg.Seq == allocSeq && d.m.scrSeq == ch.seq)
			}
			if !own {
				r.add("W11.6", Fail, "", "the stretch of %s's charges of %s (Topic B %d to %d) sums no draw on charge %s by the allocation at Topic B %d: the ledger's allocation is not the one the certificate names",
					c.ids.meter, k, start, allocSeq, ch.scr, allocSeq)
				return
			}
			names = append(names, ch.scr)
		}
		r.add("W11.6", Pass, "", "%s's records of %s (%d, Topic B %d to %d): the draws held at its allocation total %d Wh, within each drawn charge's energy_in_wh, every allocation's list carried and re-hashed (charges %s)",
			c.ids.meter, k, len(g), start, allocSeq, total, strings.Join(names, ", "))
	}
}

// dischargeCert is one certificate over a discharge: its ISSUED, and the voids and retirements of it the ledger holds.
type dischargeCert struct {
	issued   event
	gc       string
	volume   int64
	voided   *event // its REVOKED or WITHDRAWN, if any
	withdraw bool
	retired  int64 // the Wh its CANCELLEDs anchored before the void retired
}

// dischargeCertificates reads, for the discharges the allocations name only, each certificate over the discharge in
// ledger order, with its void and its retired part — never another device's events (a message that is not this battery's
// decides nothing here). A certificate re-issued over a discharge follows a REVOKED of its predecessor that retired
// nothing (A1 uq_gc_storage_tag; decision-log E264: a partly retired discharge is not re-certified); any other second
// ISSUED FAILs. A REVOKED's stated revoked_wh must be the live remainder its certificate's cancellations leave.
func (w *World) dischargeCertificates(ctx context.Context, r *Report, evs []event, allocs []event) (map[string][]*dischargeCert, string, Verdict) {
	sdrs := map[string]bool{}
	for _, a := range allocs {
		sdrs[stmt.Str(a.payload, "sdr_id")] = true
	}
	out := map[string][]*dischargeCert{}
	byGC := map[string]*dischargeCert{}
	for _, e := range evs {
		p := e.payload
		switch kind := stmt.Str(p, "event"); kind {
		case "ISSUED":
			sdr := stmt.Str(obj(p["storage"]), "sdr_id")
			if !sdrs[sdr] {
				continue
			}
			if err := w.wanted(ctx, e, "B", TopicBSV, kind); err != nil {
				return nil, err.Error(), failed(err)
			}
			vol, ok := stmt.Int(p, "volume_wh")
			if !ok || vol < 1 {
				return nil, fmt.Sprintf("the ISSUED at Topic B %d states no positive volume_wh", e.msg.Seq), Fail
			}
			if prev := out[sdr]; len(prev) > 0 {
				last := prev[len(prev)-1]
				if last.voided == nil || last.voided.msg.Seq > e.msg.Seq || last.retired > 0 {
					return nil, fmt.Sprintf("two certificates (Topic B %d and %d) join discharge %s and the first was not voided with nothing retired before the second: one discharge, one live storage certificate, and a partly retired one is never re-certified (decision-log E264)",
						last.issued.msg.Seq, e.msg.Seq, sdr), Fail
				}
			}
			dc := &dischargeCert{issued: e, gc: stmt.Str(p, "gc_id"), volume: vol}
			out[sdr] = append(out[sdr], dc)
			byGC[dc.gc] = dc
		case "CANCELLED", "REVOKED", "WITHDRAWN":
			dc := byGC[stmt.Str(p, "gc_id")]
			if dc == nil {
				continue
			}
			if err := w.wanted(ctx, e, "B", TopicBSV, kind); err != nil {
				return nil, err.Error(), failed(err)
			}
			if dc.voided != nil {
				return nil, fmt.Sprintf("%s is voided twice on Topic B (%d and %d): which remainder voided the draw is not decided", dc.gc, dc.voided.msg.Seq, e.msg.Seq), Incomplete
			}
			switch kind {
			case "CANCELLED":
				s, sok := stmt.Int(p, "serial_start")
				en, eok := stmt.Int(p, "serial_end")
				n, nok := whsum.Span(s, en)
				sum, ok := addWh(dc.retired, n)
				if !sok || !eok || !nok || !ok {
					return nil, fmt.Sprintf("the CANCELLED of %s at Topic B %d states no serial range", dc.gc, e.msg.Seq), Fail
				}
				dc.retired = sum
			case "REVOKED":
				why, perr := w.revocationHolds(ctx, r, dc.gc, obj(p["authorization"]))
				if perr != nil {
					return nil, fmt.Sprintf("the REVOKED of %s at Topic B %d: its order cannot be read yet: %v", dc.gc, e.msg.Seq, perr), failed(perr)
				}
				if why != "" {
					return nil, fmt.Sprintf("the REVOKED of %s at Topic B %d nets no draw: %s", dc.gc, e.msg.Seq, why), Fail
				}
				rem, ok := stmt.Int(p, "revoked_wh")
				if !ok || rem != dc.volume-dc.retired {
					return nil, fmt.Sprintf("the REVOKED of %s at Topic B %d states revoked_wh %v; its %d Wh less the %d Wh its cancellations retired leave %d Wh live (A2 §8)",
						dc.gc, e.msg.Seq, p["revoked_wh"], dc.volume, dc.retired, dc.volume-dc.retired), Fail
				}
				ev := e
				dc.voided = &ev
			case "WITHDRAWN":
				ev := e
				dc.voided, dc.withdraw = &ev, true
			}
		}
	}
	return out, "", Pass
}

// heldAt is what one draw on a charge holds as the ledger stood at the allocation at Topic B `at` (A1
// storage_draw_held_wh): whole while its discharge has no certificate anchored before `at`, or its latest one is live
// there; a certificate REVOKED before `at` holds min(allocated, ceil(allocated × retired / volume)), retired being what its
// cancellations retired before the revocation; a WITHDRAWN one counts whole, withdrawn reporting it.
func heldAt(m allocation, sdr string, certs map[string][]*dischargeCert, at int64) (int64, bool, string) {
	var cur *dischargeCert
	for _, dc := range certs[sdr] {
		if dc.issued.msg.Seq < at {
			cur = dc
		}
	}
	if cur == nil || cur.voided == nil || cur.voided.msg.Seq >= at {
		return m.allocated, false, ""
	}
	if cur.withdraw {
		return m.allocated, true, ""
	}
	n := new(big.Int).Mul(big.NewInt(m.allocated), big.NewInt(cur.retired))
	q, rm := new(big.Int).QuoRem(n, big.NewInt(cur.volume), new(big.Int))
	if rm.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return min(m.allocated, q.Int64()), false, ""
}

// storageInputs is W11.7: each charge's colouring inputs, carried and re-hashed to its inputs_root, and each input
// certificate walked once — W1–W16, or W11 for a storage certificate — within A3 §5's depth cap.
func (w *World) storageInputs(ctx context.Context, r *Report, c *cert, charges []charge, sd map[string]any, cone coneSource,
	visited map[string]bool, depth int) {
	carried := map[int64][]any{}
	cancels := map[int64][]any{}
	for _, x := range arr(sd["charges"]) {
		e := obj(x)
		if seq, ok := stmt.Int(obj(e["scr_coloured"]), "seq"); ok {
			if _, twice := carried[seq]; twice {
				r.add("W11.7", Fail, "", "the holder's data carries the charge at Topic B %d twice: which entry is the charge's is not decided", seq)
				return
			}
			carried[seq] = arr(e["inputs"])
			cancels[seq] = arr(e["cancellations"])
		}
	}
	evs, err := w.topic(ctx, w.Root.Topics["B"])
	if scanLine(r, "W11.7", "Topic B", err) {
		return
	}
	owner := ""
	if c.dev != nil {
		owner = stmt.Str(c.dev, "entity_id")
	}
	// Every range is bound to its Wh and counted once, across every charge this certificate draws on, before any
	// inputs_root is accepted: a serial is one Wh (A1 gc_batches), and a range retired once colours one charge once.
	if why := inputRangesOnce(charges, carried); why != "" {
		r.add("W11.7", Fail, "", "%s", why)
		return
	}
	for _, ch := range charges {
		list, ok := carried[ch.seq]
		if !ok {
			r.add("W11.7", Incomplete, "", "the holder's data carries no colouring inputs for charge %s (Topic B %d): they are its inputs_root's leaves (A4 §4.1a)", ch.scr, ch.seq)
			return
		}
		var raw []string
		var sum int64
		var gcs []string
		var ins []colouringInput
		for _, x := range list {
			s, sok := x.(string)
			gc, rest, cut := strings.Cut(s, "#")
			span, whs, cut2 := strings.Cut(rest, ":")
			wh, werr := strconv.ParseInt(whs, 10, 64)
			if !sok || !cut || !cut2 || werr != nil || wh < 1 || !strings.Contains(span, "-") {
				r.add("W11.7", Fail, "", "a colouring input of charge %s is not \"{gc_id}#{serial_start}-{serial_end}:{wh}\"", ch.scr)
				return
			}
			next, added := addWh(sum, wh)
			if !added {
				r.add("W11.7", Fail, "", "charge %s's colouring inputs overflow", ch.scr)
				return
			}
			lo, e1 := strconv.ParseInt(strings.SplitN(span, "-", 2)[0], 10, 64)
			hi, e2 := strconv.ParseInt(strings.SplitN(span, "-", 2)[1], 10, 64)
			if e1 != nil || e2 != nil || lo < 1 || hi < lo {
				r.add("W11.7", Fail, "", "a colouring input of charge %s names serials %q, not a range", ch.scr, span)
				return
			}
			raw, sum, gcs = append(raw, s), next, append(gcs, gc)
			ins = append(ins, colouringInput{gc: gc, start: lo, end: hi})
		}
		if len(raw) == 0 {
			r.add("W11.7", Fail, "", "charge %s is coloured with no input retired: input_batch_count 0 is not a valid colouring (A2 §3.2.1)", ch.scr)
			return
		}
		p := ch.ev.payload
		n, nok := stmt.Int(p, "input_batch_count")
		t, tok := stmt.Int(p, "input_wh_total")
		if merkle.Root(raw) != stmt.Str(p, "inputs_root") || !nok || !tok || n != int64(len(raw)) || t != sum {
			r.add("W11.7", Fail, "", "charge %s's %d carried inputs (%d Wh) root to %s; its SCR_COLOURED commits to %v inputs, %v Wh, root %s",
				ch.scr, len(raw), sum, short(merkle.Root(raw)), p["input_batch_count"], p["input_wh_total"], short(stmt.Str(p, "inputs_root")))
			return
		}
		// BR-STR-03's floor (A2 §3.2.1): the retired volume covers the charge, the excess forfeited.
		if why := ColouringFloor(p); why != "" {
			r.add("W11.7", Fail, "", "%s", why)
			return
		}
		r.add("W11.7", Pass, "", "charge %s's %d colouring inputs recompute its inputs_root, retiring %d Wh for its %v Wh (BR-STR-03)", ch.scr, len(raw), sum, p["energy_in_wh"])
		// Each input range retired for this colouring, held by the battery's owner (form (C)), and any later void
		// disclosed — whether or not the input's own walk below runs (a shared input is walked once).
		for _, in := range ins {
			f, release, ok := cone(in.gc)
			switch {
			case !ok:
				r.add(colouringStep(in), Incomplete, "", "the holder's data carries no certificate data for %s, an input of charge %s: its pre-image and ISSUED decide who held it at the colouring", in.gc, ch.scr)
				continue
			case release != nil && release.Verdict == Fail && f == nil:
				r.add(colouringStep(in), Fail, "", "%s", release.Text)
				continue
			case c.dev == nil:
				r.add(colouringStep(in), r.restsOn("W6"), "", "whether %s may colour charge %s is judged against the battery's zone and source, which its registration names (W6), which did not hold", in.gc, ch.scr)
				continue
			}
			// BR-STR-03's hour and zone and BR-STR-04's own-site pin (A3 §5 colouring step 2): the input's own pre-image.
			if why := ColouringInputRule(p, c.dev, obj(f["pre_image"])); why != "" {
				r.add(colouringStep(in), Fail, "", "%s", why)
				continue
			}
			w.colouringCancelled(ctx, r, c, ch, in, f, cancels[ch.seq], owner, evs)
		}
		for _, gc := range gcs {
			if visited[gc] || c.bundled {
				continue // walked once (the visited set); in a bundle each input is a node, each storage input an entry
			}
			if depth+1 > MaxStorageDepth {
				r.add("W11.7", Fail, "", "input %s lies %d storage levels below the cited certificate, past A3 §5's depth cap of %d", gc, depth+1, MaxStorageDepth)
				return
			}
			f, release, ok := cone(gc)
			if !ok {
				r.add("W11.7", Incomplete, "", "the holder's data carries no certificate data for %s, an input of charge %s: the storage cone is carried flat (A4 §4.1a)", gc, ch.scr)
				continue
			}
			var sub Report
			w.walkFileWith(ctx, &sub, f, visited, fileOpts{fromRecord: c.pooled, release: release, cone: cone, depth: depth + 1})
			for _, l := range sub.Lines {
				r.Lines = append(r.Lines, Line{Step: "W11.7[" + gc + "] " + l.Step, Verdict: l.Verdict, Code: l.Code, Text: l.Text})
			}
		}
	}
}

// inputRangesOnce holds every carried colouring input of the charges to its range: its Wh is the range's size
// (serial_end − serial_start + 1, one serial per Wh), and no two members — within a charge or across the charges one
// certificate draws on — name overlapping serials of one certificate. It answers "" or why not.
func inputRangesOnce(charges []charge, carried map[int64][]any) string {
	type rng struct {
		lo, hi int64
		scr    string
	}
	seen := map[string][]rng{}
	for _, ch := range charges {
		for _, x := range carried[ch.seq] {
			s, isStr := x.(string)
			if !isStr {
				return fmt.Sprintf("a colouring input of charge %s is not a string", ch.scr)
			}
			gc, rest, cut := strings.Cut(s, "#")
			span, whs, cut2 := strings.Cut(rest, ":")
			los, his, cut3 := strings.Cut(span, "-")
			lo, e1 := strconv.ParseInt(los, 10, 64)
			hi, e2 := strconv.ParseInt(his, 10, 64)
			wh, e3 := strconv.ParseInt(whs, 10, 64)
			if !cut || !cut2 || !cut3 || e1 != nil || e2 != nil || e3 != nil || gc == "" || lo < 1 || hi < lo {
				return fmt.Sprintf("a colouring input of charge %s, %q, is not \"{gc_id}#{serial_start}-{serial_end}:{wh}\" over a serial range", ch.scr, s)
			}
			if n, ok := whsum.Span(lo, hi); !ok || wh != n {
				return fmt.Sprintf("the colouring input %s of charge %s states %d Wh for the range %d–%d: a serial is one Wh", s, ch.scr, wh, lo, hi)
			}
			for _, o := range seen[gc] {
				if lo <= o.hi && o.lo <= hi {
					return fmt.Sprintf("the colouring inputs name serials %d–%d of %s for charge %s and %d–%d for charge %s: overlapping ranges, so a retired range would be counted twice",
						o.lo, o.hi, gc, o.scr, lo, hi, ch.scr)
				}
			}
			seen[gc] = append(seen[gc], rng{lo, hi, ch.scr})
		}
	}
	return ""
}

// storagePointers holds the storage data's Topic B pointers — sdr_allocated, sdr_recorded, each stretch allocation's and
// each charge's — to A4 §4.5's shape on the trust root's Topic B. "" when every present one holds.
func (w *World) storagePointers(sd map[string]any) string {
	ps := map[string]map[string]any{"sdr_allocated": obj(sd["sdr_allocated"]), "sdr_recorded": obj(sd["sdr_recorded"])}
	for i, x := range arr(sd["stretch"]) {
		ps[fmt.Sprintf("stretch[%d].sdr_allocated", i)] = obj(obj(x)["sdr_allocated"])
	}
	for i, x := range arr(sd["charges"]) {
		ps[fmt.Sprintf("charges[%d].scr_coloured", i)] = obj(obj(x)["scr_coloured"])
	}
	names := make([]string, 0, len(ps))
	for k := range ps {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		p := ps[k]
		if p == nil {
			continue
		}
		if why := w.pointerShape(p, "B"); why != "" || stmt.Str(p, "topic_id") != w.Root.Topics["B"] {
			return fmt.Sprintf("the storage data's %s pointer is not on the trust root's Topic B %s: %s", k, w.Root.Topics["B"], why)
		}
	}
	return ""
}

func jsonInt(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

// fileCone is a verification file's own cone (A4 §4.1a `storage`): each input certificate's data, carried flat in the
// file's shape under storage.cone, its release proved by its own inclusion proof.
func fileCone(sd map[string]any) coneSource {
	return func(gc string) (map[string]any, *Line, bool) {
		var found map[string]any
		n := 0
		for _, x := range arr(sd["cone"]) {
			if f := obj(x); stmt.Str(f, "gc_id") == gc {
				found, n = f, n+1
			}
		}
		if n > 1 {
			return nil, &Line{Verdict: Fail, Text: "the file's storage cone carries " + gc + " more than once"}, true
		}
		return found, nil, n == 1
	}
}

// addWh is a + b for Wh figures, false on overflow or a negative operand: a sum that wraps is never compared.
func addWh(a, b int64) (int64, bool) { return whsum.Add(a, b) }

// Draw is one `"{scr_id}:{scr_hcs_seq}:{allocated_wh}"` member of an allocations_root, as both walks read it.
type Draw struct {
	SCR    string
	SCRSeq int64
	Wh     int64
}

// ParseDraws reads a carried allocation member list by the storage walk's own parser; false when a member is not of
// that form (a positive sequence and Wh, a non-empty charge id). raw is the members, in order, as the root commits to them.
func ParseDraws(xs []any) (draws []Draw, raw []string, ok bool) {
	as, raw, ok := parseAllocations(xs)
	for _, a := range as {
		draws = append(draws, Draw{a.scr, a.scrSeq, a.allocated})
	}
	return draws, raw, ok
}
