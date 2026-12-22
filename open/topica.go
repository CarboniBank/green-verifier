package open

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/whsum"
)

// THE OPERATOR-SIGNED HEAD, READ BY THE WALK (A2 §3.1, §10.1 W3, W7 (a), W13, S10). Topic A carries one head per batch:
// the operator signs its meter, direction, kind, span, total and the root over one leaf per hour. The holder's data
// carries, for each batch the walk sums, the hour's leaf and its inclusion proof (`topic_a_leaves`, A4 §4.1a); the walk
// finds the batches from the ledger, never from the file, and re-hashes each carried leaf to its batch's signed root.

// aBatch is a Topic A message read as a head: the envelope, where it sits, and the head it carries.
type aBatch struct {
	e event
	h head.Head
}

// topicAHeads is every Topic A message naming the meter in the direction whose period overlaps [from, to), each read as
// a head. A message that names the meter and does not parse as a head is returned in bad: a head no reader can parse is
// one no signature check can clear, and the line resting on it fails rather than passing over it.
func (w *World) topicAHeads(ctx context.Context, meter, direction string, from, to time.Time) (out []aBatch, bad []event, err error) {
	evs, err := w.topic(ctx, w.Root.Topics["A"])
	if err != nil {
		return nil, nil, err
	}
	for _, e := range evs {
		if stmt.Str(e.payload, "meter_id") != meter {
			continue
		}
		h, herr := head.Parse(e.payload)
		if herr != nil || e.env.Topic != "A" || e.env.SV != TopicASV {
			bad = append(bad, e)
			continue
		}
		if h.Direction != direction || !h.PeriodStart.Before(to) || !h.PeriodEnd.After(from) {
			continue
		}
		out = append(out, aBatch{e: e, h: h})
	}
	return out, bad, nil
}

// hourKey is the one canonical form of an hour that the walk groups by and looks leaves up by: the whole UTC hour in
// RFC 3339. whole is false for an instant that is not a whole UTC hour, which no hourly leaf names and no grouping may
// admit — a key computed one way and looked up another would let two records of one hour fall in two groups.
func hourKey(t time.Time) (key string, whole bool) {
	u := t.UTC()
	return u.Format(time.RFC3339), u.Equal(u.Truncate(time.Hour))
}

// leafKey names one carried leaf: its batch and its hour.
type leafKey struct {
	topicID string
	seq     int64
	hour    string
}

// carriedLeaf is one `topic_a_leaves` entry, parsed: the leaf's hour, energy and marks, and its proof.
type carriedLeaf struct {
	leaf  string
	wh    int64
	marks []int
	proof merkle.Proof
}

// HourKey is hourKey, exported for step E6 of the registry's own check of a bundle, so both walks key an hour alike.
func HourKey(t time.Time) (key string, whole bool) { return hourKey(t) }

// CarriedLeaf is one `topic_a_leaves` entry (A4 §4.1a) as the one parser both walks share reads it: its batch pointer
// and sequence, the leaf's whole hour under hourKey, its energy and marks, and its inclusion proof.
type CarriedLeaf struct {
	Batch map[string]any
	Seq   int64
	Hour  string
	Leaf  string
	Wh    int64
	Marks []int
	Proof merkle.Proof
}

// ParseCarriedLeaves reads a `topic_a_leaves` member, entry by entry: its batch pointer held first by batchOK (which
// answers why not, or ""), the leaf in the head package's one parser, a whole UTC hour, an integer leaf_index and digest
// siblings, and never two entries for one batch's hour — a leaf carried twice would be measured twice. An entry it
// cannot read makes the whole member unusable; the second return names why. Shared by the open walk (carriedLeaves) and
// the registry's bundle walk (E6), so the two read a leaf alike.
func ParseCarriedLeaves(v any, batchOK func(i int, b map[string]any) string) ([]CarriedLeaf, string) {
	if v == nil {
		return nil, ""
	}
	list, ok := v.([]any)
	if !ok {
		return nil, "topic_a_leaves is not a list"
	}
	var out []CarriedLeaf
	seen := map[string]bool{}
	for i, x := range list {
		e := obj(x)
		b := obj(e["batch"])
		if why := batchOK(i, b); why != "" {
			return nil, why
		}
		seq, sok := stmt.Int(b, "seq")
		if !sok {
			return nil, fmt.Sprintf("topic_a_leaves[%d].batch names no integer sequence", i)
		}
		// The leaf ends in its hour's salt (A2 §3.1, decision-log E339): read here, in the head package's one parser, and
		// never quoted into a line.
		hour, wh, marks, _, err := head.ParseLeaf(stmt.Str(e, "leaf"))
		if err != nil {
			return nil, fmt.Sprintf("topic_a_leaves[%d]: %v", i, err)
		}
		p := obj(e["inclusion_proof"])
		idx, iok := stmt.Int(p, "leaf_index")
		if !iok || idx < 0 {
			return nil, fmt.Sprintf("topic_a_leaves[%d].inclusion_proof states no integer leaf_index", i)
		}
		var sibs []string
		for _, s := range arr(p["siblings"]) {
			str, isStr := s.(string)
			if !isStr {
				return nil, fmt.Sprintf("topic_a_leaves[%d].inclusion_proof holds a sibling that is not a digest", i)
			}
			sibs = append(sibs, str)
		}
		hk, whole := hourKey(hour)
		if !whole {
			return nil, fmt.Sprintf("topic_a_leaves[%d] names %s, not a whole UTC hour", i, hour.UTC().Format(time.RFC3339Nano))
		}
		k := fmt.Sprintf("%d|%s", seq, hk)
		if seen[k] {
			return nil, fmt.Sprintf("topic_a_leaves carries two leaves for Topic A %d's hour %s", seq, hk)
		}
		seen[k] = true
		out = append(out, CarriedLeaf{Batch: b, Seq: seq, Hour: hk, Leaf: stmt.Str(e, "leaf"), Wh: wh, Marks: marks,
			Proof: merkle.Proof{LeafIndex: int(idx), Siblings: sibs}})
	}
	return out, ""
}

// carriedLeaves indexes the holder's `topic_a_leaves` (A4 §4.1a) by batch and hour, each entry's batch a pointer to the
// trust root's Topic A. The second return names why the member is unusable; every line resting on a leaf then fails
// naming it.
func (w *World) carriedLeaves(v any) (map[leafKey]carriedLeaf, string) {
	list, why := ParseCarriedLeaves(v, func(i int, b map[string]any) string {
		_, sok := stmt.Int(b, "seq")
		if why := w.pointerShape(b, "A"); why != "" || !sok || stmt.Str(b, "topic_id") != w.Root.Topics["A"] {
			return fmt.Sprintf("topic_a_leaves[%d].batch is not a pointer to the trust root's Topic A %s", i, w.Root.Topics["A"])
		}
		return ""
	})
	if why != "" {
		return nil, why
	}
	out := map[leafKey]carriedLeaf{}
	for _, l := range list {
		out[leafKey{w.Root.Topics["A"], l.Seq, l.Hour}] = carriedLeaf{leaf: l.Leaf, wh: l.Wh, marks: l.Marks, proof: l.Proof}
	}
	return out, ""
}

// signedByOnly holds a Topic A batch to its signer (A2 §3.1, §10 step 3): its envelope actor and the head's operator_id are
// the operator the meter's DEVICE_REGISTERED names, and its actor_sig verifies over the signed document under that
// operator's key interval in force at the batch's consensus. It answers the interval (for its custody) or why not.
// signedByV is signedByOnly with the verdict its refusal carries: UNVERIFIABLE where the operator's key interval cannot be
// read yet (a stretch pending behind its witness), FAIL otherwise.
func (w *World) signedByV(ctx context.Context, b aBatch, operator string) (AccountKey, string, Verdict) {
	k, why := w.signedByOnly(ctx, b, operator)
	if why == "" {
		return k, "", ""
	}
	if _, err := w.AccountKeyIntervalAt(ctx, operator, b.e.msg.ConsensusAt); err != nil && pending(err) {
		return k, why, Unverifiable
	}
	return k, why, Fail
}

func (w *World) signedByOnly(ctx context.Context, b aBatch, operator string) (AccountKey, string) {
	if operator == "" {
		return AccountKey{}, "names a meter whose DEVICE_REGISTERED names no operator: no batch of the device can be the door's"
	}
	if b.h.Network != w.Root.Network {
		return AccountKey{}, fmt.Sprintf("is a head signed for network %q, not the trust root's %s: a head signed for one network never anchors on another (A2 §3.1)", b.h.Network, w.Root.Network)
	}
	if b.e.env.Actor != operator || b.h.OperatorID != operator {
		return AccountKey{}, fmt.Sprintf("is submitted as %q with head operator %q, not the operator %q the meter's registration names",
			b.e.env.Actor, b.h.OperatorID, operator)
	}
	k, err := w.AccountKeyIntervalAt(ctx, operator, b.e.msg.ConsensusAt)
	if err != nil {
		return AccountKey{}, err.Error()
	}
	if !envelopeSigned(k.Key, b.e.env) {
		return AccountKey{}, fmt.Sprintf("does not verify under %s's key in force at its consensus", operator)
	}
	return k, ""
}

// custodyClause says what an operator's signature proves under the custody its key interval records (A2 §3.1;
// A6 §1.4).
func custodyClause(custody string) string {
	if custody == "OPERATOR" {
		return "the operator holds its own key (OPERATOR custody): the head is the metering party's own statement, independent evidence"
	}
	return fmt.Sprintf("Carboni holds the operator's key (%s custody): the signature shows the registry's own records agree with each other, and nothing more", custody)
}

// readingIDAt is the reading id of an interval (A1 `meter_readings.reading_id`): `{meter}@{YYYY-MM-DDTHH:MMZ}/{EXP|IMP}`.
func readingIDAt(meter, direction string, t time.Time) string {
	d := "EXP"
	if direction == "IMPORT" {
		d = "IMP"
	}
	return meter + "@" + t.UTC().Format("2006-01-02T15:04Z") + "/" + d
}

// clearing is an operator-signed ANOMALY_RESOLVED with verdict CLEARED (A2 §3.4): the operator's own word that a held
// reading counts, anchored on Topic D.
type clearing struct {
	e event
}

// clearings is the meter's operator's clearings of the meter's readings in the direction, anchored before `before`:
// every ANOMALY_RESOLVED CLEARED on Topic D naming such a reading, accepted only where it is at Topic D's sv, its actor is
// the operator the meter's registration names, and it verifies under that operator's key interval at its consensus: the
// operator-signed clearing that names that reading. A message that does not authenticate clears nothing and
// decides nothing, so it cannot turn an honest verdict. Two authenticated clearings naming one reading answer why: the
// nonce keys on the reading (A2 §2), so a second is not a state an honest ledger holds, and the line fails rather than
// choose.
func (w *World) clearings(ctx context.Context, meter, direction, operator string, before time.Time) (map[string]clearing, string, error) {
	evs, err := w.TopicD(ctx)
	if err != nil {
		return nil, "", err
	}
	suffix := "/EXP"
	if direction == "IMPORT" {
		suffix = "/IMP"
	}
	out := map[string]clearing{}
	for _, e := range evs {
		id := stmt.Str(e.payload, "reading_id")
		if stmt.Str(e.payload, "event_type") != "ANOMALY_RESOLVED" || stmt.Str(e.payload, "verdict") != "CLEARED" ||
			!strings.HasPrefix(id, meter+"@") || !strings.HasSuffix(id, suffix) || !e.msg.ConsensusAt.Before(before) {
			continue
		}
		if e.env.SV != TopicDSV || operator == "" || e.env.Actor != operator {
			continue
		}
		k, kerr := w.AccountKeyIntervalAt(ctx, operator, e.msg.ConsensusAt)
		if kerr != nil || !envelopeSigned(k.Key, e.env) {
			continue
		}
		if first, dup := out[id]; dup {
			return nil, fmt.Sprintf("Topic D %d and %d both clear the reading %s under its operator's key: a reading is resolved once (A2 §2), and the walk does not choose between them", first.e.msg.Seq, e.msg.Seq, id), nil
		}
		out[id] = clearing{e: e}
	}
	return out, "", nil
}

// hourMeasure is one meter-hour as the operator signed it: the READ batches whose period overlaps the hour, each held to
// its signer and its carried leaf, and what they establish.
type hourMeasure struct {
	meter, direction, operator string
	wh                         int64
	covered                    bool     // the READ batches together cover the whole hour
	batches                    []aBatch // the READ batches summed, in consensus order
	custody                    []string // each summed batch's key custody, as Topic D records it
	marked                     []string // the reading ids of the marked intervals, in order
	verdict                    Verdict  // "" when it holds; else the line's verdict, and why says it
	why                        string
	rereads                    int // REREAD heads over the hour, never summed
	readings                   []string
}

// measureHour reads one meter-hour from the ledger (A2 §3.1, W7 (a)): the meter's READ heads in the direction whose
// period overlaps the hour, each signed by the operator the meter's registration names; no two overlapping; each with
// its leaf for the hour carried and proved under its hours_root; the leaves' energy summed and their marked intervals
// named. A REREAD head is never summed: a correction's figure reaches the walk through W9.
func (w *World) measureHour(ctx context.Context, leaves map[leafKey]carriedLeaf, meter, direction, operator string, hour time.Time) hourMeasure {
	m := hourMeasure{meter: meter, direction: direction, operator: operator}
	hourS, whole := hourKey(hour)
	if !whole {
		m.verdict, m.why = Fail, fmt.Sprintf("%s is not a whole UTC hour: a meter is measured by its hourly leaves, each of one whole hour", hour.UTC().Format(time.RFC3339Nano))
		return m
	}
	end := hour.Add(time.Hour)
	all, bad, err := w.topicAHeads(ctx, meter, direction, hour, end)
	if err != nil {
		m.verdict, m.why = failed(err), err.Error()
		return m
	}
	if len(bad) > 0 {
		m.verdict, m.why = Fail, fmt.Sprintf("Topic A %d names %s and does not carry an operator-signed head at sv %d (A2 §3.1)", bad[0].msg.Seq, meter, TopicASV)
		return m
	}
	for _, b := range all {
		if b.h.Kind == head.KindReread {
			m.rereads++
			continue
		}
		k, why, v := w.signedByV(ctx, b, operator)
		if why != "" {
			m.verdict, m.why = v, fmt.Sprintf("Topic A %d names %s over %s and %s", b.e.msg.Seq, meter, hourS, why)
			return m
		}
		for _, o := range m.batches {
			if b.h.PeriodStart.Before(o.h.PeriodEnd) && o.h.PeriodStart.Before(b.h.PeriodEnd) {
				m.verdict, m.why = Fail, fmt.Sprintf("Topic A %d and %d are two READ batches of %s over one span: a first reading is anchored once (BR-DEV-04)", o.e.msg.Seq, b.e.msg.Seq, meter)
				return m
			}
		}
		l, carried := leaves[leafKey{b.e.msg.TopicID, b.e.msg.Seq, hourS}]
		if !carried {
			m.verdict, m.why = Incomplete, fmt.Sprintf("Topic A %d (%s, %s) spans %s and the holder's data carries no leaf for it with its proof (topic_a_leaves, A4 §4.1a)", b.e.msg.Seq, meter, direction, hourS)
			return m
		}
		if !merkle.VerifyProof(l.leaf, b.h.HourCount, l.proof, b.h.HoursRoot) {
			m.verdict, m.why = Fail, fmt.Sprintf("the leaf carried for Topic A %d's hour %s does not reach the hours_root its operator signed over %d hours", b.e.msg.Seq, hourS, b.h.HourCount)
			return m
		}
		step := time.Duration(b.h.IntervalMinutes) * time.Minute
		for _, pos := range l.marks {
			at := hour.Add(time.Duration(pos) * step)
			if b.h.IntervalMinutes <= 0 || at.Before(b.h.PeriodStart) || !at.Before(b.h.PeriodEnd) || !at.Before(end) {
				m.verdict, m.why = Fail, fmt.Sprintf("the leaf of Topic A %d for %s marks position %d, outside the batch's period", b.e.msg.Seq, hourS, pos)
				return m
			}
			m.marked = append(m.marked, readingIDAt(meter, direction, at))
		}
		sum, ok := whsum.Add(m.wh, l.wh)
		if !ok {
			m.verdict, m.why = Fail, fmt.Sprintf("the leaves of %s for %s overflow or carry a negative figure", meter, hourS)
			return m
		}
		m.wh = sum
		m.batches = append(m.batches, b)
		m.custody = append(m.custody, k.Custody)
		m.readings = append(m.readings, fmt.Sprintf("Topic A %d (%d Wh)", b.e.msg.Seq, l.wh))
	}
	spans := append([]aBatch(nil), m.batches...)
	sort.Slice(spans, func(i, j int) bool { return spans[i].h.PeriodStart.Before(spans[j].h.PeriodStart) })
	at := hour
	for _, s := range spans {
		if s.h.PeriodStart.After(at) {
			break
		}
		if s.h.PeriodEnd.After(at) {
			at = s.h.PeriodEnd
		}
	}
	m.covered = !at.Before(end)
	return m
}

// marksCleared holds each marked interval of a measured hour to its clearing (A2 §3.1 *The marks*): the meter's
// operator's ANOMALY_RESOLVED CLEARED naming that reading, anchored before `by`. It answers "" or why not. In this build
// no declared flag can be cleared into an issued hour (ESTIMATED is terminal, a TAMPER_EVENT clear waits on open
// question #49), so a marked interval in an issued hour fails.
func (w *World) marksCleared(ctx context.Context, m hourMeasure, by time.Time, what string) (string, error) {
	if len(m.marked) == 0 {
		return "", nil
	}
	cs, dup, err := w.clearings(ctx, m.meter, m.direction, m.operator, by)
	if err != nil || dup != "" {
		return dup, err
	}
	for _, id := range m.marked {
		if _, ok := cs[id]; !ok {
			return fmt.Sprintf("the interval %s carries a flag BR-DEV-06 turns into a hold, and no clearing by its operator %s naming it is anchored on Topic D before %s at %s: an interval that cannot be cleared fails %s",
				id, m.operator, what, by.UTC().Format(time.RFC3339), what), nil
		}
	}
	return "", nil
}

// walkSources is A2 §10.1 W3: each `source_topic_a_seqs` member is a Topic A batch of the certificate's meter, its head
// signed by the operator the meter's DEVICE_REGISTERED names under the key interval in force at the batch's consensus,
// and the line prints that interval's custody and what it proves. The batches are kept for W4.
func (w *World) walkSources(ctx context.Context, r *Report, c *cert) {
	seqs := arr(c.pre["source_topic_a_seqs"])
	c.sourcesWalked = true
	switch {
	case c.dev == nil:
		r.add("W3", r.restsOn("W6"), "", "the source batches are held to the operator the device's registration names (W6), which did not hold")
		return
	case len(seqs) == 0:
		r.add("W3", Fail, "", "the pre-image names no source_topic_a_seqs: no operator-signed batch is cited for the hour")
		return
	}
	operator := stmt.Str(c.dev, "operator_account")
	var custody []string
	var named []string
	for _, x := range seqs {
		seq, ok := stmt.Int(map[string]any{"s": x}, "s")
		if !ok {
			r.add("W3", Fail, "", "source_topic_a_seqs holds %v, not a sequence", x)
			return
		}
		ev, found, err := w.read(ctx, w.Root.Topics["A"], seq)
		switch {
		case err != nil && !found:
			r.add("W3", failed(err), mirrorCode(err), "the source batch Topic A %s/%d: %v", w.Root.Topics["A"], seq, err)
			return
		case !found:
			r.add("W3", Fail, "", "the source batch Topic A %s/%d is not on the ledger: a certificate is minted only from anchored readings", w.Root.Topics["A"], seq)
			return
		}
		h, herr := head.Parse(ev.payload)
		if err != nil || herr != nil || ev.env.SV != TopicASV || ev.env.Topic != "A" {
			r.add("W3", Fail, "", "Topic A %d does not carry an operator-signed head at sv %d (A2 §3.1)%s", seq, TopicASV, func() string {
				if herr != nil {
					return ": " + herr.Error()
				}
				return ""
			}())
			return
		}
		if h.MeterID != c.ids.meter {
			r.add("W3", Fail, "", "Topic A %d is a batch of %s, not of the certificate's meter %s", seq, h.MeterID, c.ids.meter)
			return
		}
		k, why, v := w.signedByV(ctx, aBatch{e: ev, h: h}, operator)
		if why != "" {
			r.add("W3", v, "", "Topic A %d %s", seq, why)
			return
		}
		c.sources = append(c.sources, aBatch{e: ev, h: h})
		custody = append(custody, k.Custody)
		named = append(named, fmt.Sprint(seq))
	}
	r.add("W3", Pass, "", "the source batches (Topic A %s) are %s's heads, each signed by %s under its key in force at the batch's consensus; %s",
		strings.Join(named, ", "), c.ids.meter, operator, custodyClause(strings.Join(uniq(custody), ", ")))
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// walkMeasured is A2 §10.1 W7 (a): the hour's READ heads of the certificate's meter, EXPORT, their leaves for the hour
// carried and proved, sum to at least the issued volume; every marked interval in them has its clearing anchored before
// the ISSUED (A2 §3.1 *The marks*).
func (w *World) walkMeasured(ctx context.Context, r *Report, c *cert) {
	if c.dev == nil {
		r.add("W7", r.restsOn("W6"), "", "(a) needs the device's registration (W6), which did not hold")
		return
	}
	if _, ok := c.file["topic_a_leaves"]; !ok {
		r.add("W7", Incomplete, "", "(a) the holder's data carries no topic_a_leaves (A4 §4.1a): the hour's leaves and their proofs are needed")
		return
	}
	leaves, why := w.carriedLeaves(c.file["topic_a_leaves"])
	if why != "" {
		r.add("W7", Fail, "", "(a) %s", why)
		return
	}
	m := w.measureHour(ctx, leaves, c.ids.meter, "EXPORT", stmt.Str(c.dev, "operator_account"), c.hour)
	hourS := c.hour.Format(time.RFC3339)
	if m.verdict != "" {
		r.add("W7", m.verdict, "", "(a) %s", m.why)
		return
	}
	vol, _ := stmt.Int(c.pre, "volume_wh")
	_, supplement := c.pre["correction_id"].(string)
	switch {
	case supplement:
		// A supplement's volume is its upward correction's figure, evidenced by the corrected re-read or the evidence the
		// correction anchors (W9), never by the first reading the correction overturned: the leaves are held to their
		// signer and root, and their sum is not its measure.
		cleared, err := w.marksCleared(ctx, m, c.issued.msg.ConsensusAt, "the ISSUED")
		if scanLine(r, "W7", "Topic D", err) {
			return
		}
		if cleared != "" {
			r.add("W7", Fail, "", "(a) %s", cleared)
			return
		}
		r.add("W7", Pass, "", "(a) %s's operator-signed leaves for %s (%s) are proved under their batches' hours_root; the supplement's %d Wh is its correction's figure, which W9 walks, not the first reading's sum",
			c.ids.meter, hourS, strings.Join(m.readings, ", "), vol)
		return
	case len(m.batches) == 0:
		r.add("W7", Fail, "", "(a) no READ batch of %s on Topic A spans %s: the hour certified is measured by nothing on the ledger", c.ids.meter, hourS)
		return
	case m.wh < vol:
		r.add("W7", Fail, "", "(a) %s's signed leaves for %s sum to %d Wh (%s); the certificate issues %d Wh: over-issued by %d Wh",
			c.ids.meter, hourS, m.wh, strings.Join(m.readings, ", "), vol, vol-m.wh)
		return
	}
	cleared, err := w.marksCleared(ctx, m, c.issued.msg.ConsensusAt, "the ISSUED")
	if scanLine(r, "W7", "Topic D", err) {
		return
	}
	if cleared != "" {
		r.add("W7", Fail, "", "(a) %s", cleared)
		return
	}
	reread := ""
	if m.rereads > 0 {
		reread = fmt.Sprintf("; %d REREAD head(s) over the hour are not summed (a correction reaches the walk through W9)", m.rereads)
	}
	r.add("W7", Pass, "", "(a) %s's operator-signed leaves for %s sum to %d Wh (%s), at least the %d Wh issued, each proved under its batch's hours_root; %d marked interval(s), each cleared before the ISSUED%s",
		c.ids.meter, hourS, m.wh, strings.Join(m.readings, ", "), vol, len(m.marked), reread)
}

// hourKeyOf is hourKey's key alone, for a map whose lookups measureHour then refuses when the hour is not whole.
func hourKeyOf(t time.Time) string {
	k, _ := hourKey(t)
	return k
}

// ParseHour reads an hour member strictly (A2 §2): non-empty, an RFC 3339 instant spelled exactly as hourKey re-formats
// it — UTC, `Z`, no zone offset, no fractional second — and a whole UTC hour. It answers the hour, its key, and "" or
// why not. The one way a verifier reads an hour it keys, groups or compares by: two spellings of one hour compared as
// strings fall apart, and a record of the hour then escapes the set it is summed or checked in.
func ParseHour(s string) (time.Time, string, string) {
	if s == "" {
		return time.Time{}, "", "the hour is empty"
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, "", fmt.Sprintf("%q is not an RFC 3339 instant", s)
	}
	k, whole := hourKey(t)
	if !whole {
		return time.Time{}, "", fmt.Sprintf("%q is not a whole UTC hour", s)
	}
	if k != s {
		return time.Time{}, "", fmt.Sprintf("%q is not the hour's canonical spelling %s", s, k)
	}
	return t.UTC(), k, ""
}

// SameHour is whether two hour members name one hour, each read by ParseHour: false when either is not a canonical whole
// hour, so a comparison resting on it fails rather than passing over a spelling it cannot read.
func SameHour(a, b string) bool {
	_, ka, wa := ParseHour(a)
	_, kb, wb := ParseHour(b)
	return wa == "" && wb == "" && ka == kb
}
