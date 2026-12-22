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
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
)

// citedRange is one `cancelled_serials` member whose Topic B CANCELLED S6 accepted: the event, read from the mirror.
type citedRange struct {
	i          int
	gc         string
	start, end int64
	ev         event
}

// verificationRecord is what S6b reads beyond the ledger: each cited range's cancellation record and each cited
// certificate's pre-image with its ISSUED pointer — from the statement's verification record (A4 §4.1a, A3 §6.4), or from
// an evidence bundle's `cancellations` and `gc_batches` nodes (A2 §11.2). Each item is proved against the message it
// names before it is used.
type verificationRecord struct {
	cancellations map[string]map[string]any // by SHA-256(JCS(pre-image)), the record_hash a CANCELLED anchors
	certificates  map[string]map[string]any // by gc_id: {pre_image, issued}
	// entries counts the certificate entries per gc_id: more than one is a contradiction, refused, never resolved by
	// choosing the entry that holds.
	entries map[string]int
}

func newRecord() verificationRecord {
	return verificationRecord{cancellations: map[string]map[string]any{}, certificates: map[string]map[string]any{}, entries: map[string]int{}}
}

func (rec verificationRecord) addCancellation(pre map[string]any) {
	if b, err := canonical.Marshal(pre); err == nil && pre != nil {
		sum := sha256.Sum256(b)
		rec.cancellations["sha256:"+hex.EncodeToString(sum[:])] = pre
	}
}

// RecordSV is the statement verification record's format version this verifier reads: the verification file's (A4
// §4.1a, sv 2), whose data the record carries for every cited certificate. A record at another sv is not read as one
// with members missing.
const RecordSV = 2

// readRecord parses the record the holder supplied. why is "" when it is this statement's record.
func readRecord(raw []byte, statementID, statementHash string) (verificationRecord, string) {
	rec := newRecord()
	v, err := canonical.Parse(raw)
	doc, ok := v.(map[string]any)
	switch {
	case err != nil || !ok:
		return rec, "the verification record supplied is not a JSON object"
	case func() bool { sv, ok := stmt.Int(doc, "sv"); return !ok || sv != RecordSV }():
		return rec, fmt.Sprintf("the verification record supplied is at sv %v; this verifier reads sv %d only", doc["sv"], RecordSV)
	case stmt.Str(doc, "statement_hash") != statementHash || stmt.Str(doc, "statement_id") != statementID:
		return rec, fmt.Sprintf("the verification record supplied is for %s (statement_hash %s), not this statement's %s (%s)",
			stmt.Str(doc, "statement_id"), stmt.Str(doc, "statement_hash"), statementID, statementHash)
	}
	for _, x := range arr(doc["cancellations"]) {
		rec.addCancellation(obj(x))
	}
	for _, x := range arr(doc["certificates"]) {
		if c := obj(x); c != nil {
			rec.certificates[stmt.Str(c, "gc_id")] = c
			rec.entries[stmt.Str(c, "gc_id")]++
		}
	}
	return rec, ""
}

// recordOfBundle is the same data from an evidence bundle: a `gc_batches` node's `mirror_seq` is its ISSUED.
func (w *World) recordOfBundle(bundle map[string]any) verificationRecord {
	rec := newRecord()
	for _, x := range arr(bundle["cancellations"]) {
		rec.addCancellation(obj(obj(x)["pre_image"]))
	}
	for _, x := range arr(bundle["gc_batches"]) {
		pre := obj(obj(x)["pre_image"])
		ms := obj(obj(obj(x)["checks"])["mirror_seq"])
		rec.entries[stmt.Str(pre, "gc_id")]++
		rec.certificates[stmt.Str(pre, "gc_id")] = map[string]any{"pre_image": pre,
			"issued": map[string]any{"topic": "B", "topic_id": ms["topic_id"], "seq": ms["seq"], "network": w.Root.Network}}
	}
	return rec
}

// ownership is S6b (A2 §10.1, §10.2): for every cited range S6 accepted, the consumer held it at its CANCELLED, by
// §10.2's rule over the batch's Topic B events from its ISSUED to that CANCELLED (stretch P8, finished). What the rule
// needs beyond the ledger — the cancellation records with their `cancelled_at` and the certificate's pre-image with its
// `expires_at` — comes from the holder's data (bundle non-nil: the bundle's nodes; else the verification record), each
// item proved against its anchor; an item it does not carry is INCOMPLETE, named, and never passes. The releasing
// approval is the ledger's: the one Topic R's chain assigns the batch.
func (w *World) ownership(ctx context.Context, r *Report, d map[string]any, statementAt mirror.Message, cited []citedRange, bundle map[string]any) {
	if len(cited) == 0 {
		return
	}
	var rec verificationRecord
	switch {
	case bundle != nil:
		rec = w.recordOfBundle(bundle)
	case w.Record == nil:
		r.add("S6b", Incomplete, "", "the statement's verification record was not supplied: ownership needs each range's cancellation record and its certificate's data (A4 §4.1a); the holder has it attached to the statement's PDF")
		return
	default:
		var why string
		if rec, why = readRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash")); why != "" {
			r.add("S6b", Incomplete, "", "%s", why)
			return
		}
	}
	links, err := w.SchemeApprovals(ctx)
	switch {
	case pending(err):
		each(r, cited, Unverifiable, "the releasing approval on Topic R: %v", err)
		return
	case err != nil:
		each(r, cited, Fail, "the scheme's approvals on Topic R: %v", err)
		return
	}
	byBatch := map[string][]citedRange{}
	var order []string
	for _, c := range cited {
		if _, seen := byBatch[c.gc]; !seen {
			order = append(order, c.gc)
		}
		byBatch[c.gc] = append(byBatch[c.gc], c)
	}
	for _, gc := range order {
		w.batchOwnership(ctx, r, d, statementAt, rec, links, gc, byBatch[gc])
	}
}

// releaseOf is the approval that released a batch, by A2 §3.6's late-set rule over the scheme's signed approvals,
// failing closed. The chain must hold first: sorted by snapshot_cutoff — the order of signing, never of period — the first
// late_after is the Unix epoch and each later one its predecessor's cutoff, each window (A_X, K_X] non-empty. The batch's
// home is the one approval whose period holds the hour; with none, nothing ever releases it. When its ISSUED confirmed by
// the home's cutoff the home releases it; otherwise it is late, and the approval whose window holds the ISSUED's
// consensus carries it — whatever that approval's period, since an out-of-sequence approval carries every late batch of
// its window, and never the home itself (the home's window ends at its cutoff, before the ISSUED). why is "" when the
// release is found. Whether the batch is a leaf of that approval's root is step W8's.
func releaseOf(links []approval, hour, issued time.Time) (approval, string) {
	chain := append([]approval(nil), links...)
	sort.SliceStable(chain, func(i, j int) bool { return chain[i].cutoff.Before(chain[j].cutoff) })
	prev := lateAfterEpoch
	for _, l := range chain {
		if !l.lateAfter.Equal(prev) || !l.cutoff.After(l.lateAfter) {
			return approval{}, fmt.Sprintf("the scheme's approvals do not chain at %s: its window (%s, %s] does not follow %s without gap or overlap",
				l.ref, stamp(l.lateAfter), stamp(l.cutoff), stamp(prev))
		}
		prev = l.cutoff
	}
	var homes []approval
	for _, l := range chain {
		if l.holds(hour) {
			homes = append(homes, l)
		}
	}
	switch {
	case len(homes) == 0:
		return approval{}, "no approved period holds its hour, so it has no home and nothing releases it"
	case len(homes) > 1:
		return approval{}, fmt.Sprintf("%d approved periods hold its hour; a batch has one home", len(homes))
	}
	home := homes[0]
	if !issued.After(home.cutoff) {
		return home, ""
	}
	for _, l := range chain {
		if issued.After(l.lateAfter) && !issued.After(l.cutoff) {
			if l.ref == home.ref || !home.cutoff.Before(l.cutoff) {
				return approval{}, fmt.Sprintf("the window holding its ISSUED is %s's, which cannot carry a batch late against its home %s", l.ref, home.ref)
			}
			return l, ""
		}
	}
	return approval{}, fmt.Sprintf("it is late against its home %s and no approval's window holds its ISSUED yet", home.ref)
}

// ownStep names S6b's line for one cited range.
func ownStep(c citedRange) string { return fmt.Sprintf("S6b[%d]", c.i) }

// each writes one line per cited range of the batch.
func each(r *Report, cs []citedRange, v Verdict, format string, a ...any) {
	for _, c := range cs {
		r.add(ownStep(c), v, "", format, a...)
	}
}

// replayed is a batch's ownership replay over stretch P8 (A2 §10.2, form (C)): each event's verdict by its Topic B
// sequence, the events as the rule read them, the batch's ISSUED holder and expiry, the release, and the stretch's
// description for the lines.
type replayed struct {
	at      map[int64]ownResult
	own     []ownEvent
	seqs    []int64
	holder  string
	expires time.Time
	release approval
	stretch string
}

// judgeFn judges one of the replay's own CANCELLEDs: its holder and record instants, or why not with its verdict.
type judgeFn func(c citedRange) (ownEvent, string, Verdict)

// replayOwnership is form (C) over one batch for the cited CANCELLEDs cs (A2 §10.2): the batch's ISSUED from the
// holder's data, the release Topic R's chain assigns it, every Topic B event of the batch from the ISSUED to the last
// cited CANCELLED, each signed by the issuer, and the rule's verdict on each. judge supplies what judges each cited
// CANCELLED — a statement's retirement or a colouring. A step that cannot be held answers why, with its verdict, and
// failedAt the cited range it rests on (-1: every one).
func (w *World) replayOwnership(ctx context.Context, rec verificationRecord, links []approval, gc string, cs []citedRange,
	judge judgeFn) (out replayed, why string, v Verdict, failedAt int) {
	topicB := w.Root.Topics["B"]
	cert := rec.certificates[gc]
	if n := rec.entries[gc]; n > 1 {
		return replayed{}, fmt.Sprintf("the holder's data carries %d entries for %s: a contradiction, not resolved by choosing one", n, gc), Fail, -1
	}
	if cert == nil {
		return replayed{}, fmt.Sprintf("the holder's data carries no certificate data for %s: its pre-image and ISSUED", gc), Incomplete, -1
	}
	pre := obj(cert["pre_image"])
	ip := obj(cert["issued"])
	if pre == nil || ip == nil {
		return replayed{}, fmt.Sprintf("the holder's data carries %s without its pre-image or its ISSUED pointer", gc), Incomplete, -1
	}
	// The ISSUED: the batch's range and holder are its payload; expires_at is the pre-image's, which it anchors.
	if why := w.pointerShape(ip, "B"); why != "" || stmt.Str(ip, "topic_id") != topicB {
		return replayed{}, fmt.Sprintf("%s's ISSUED pointer is not on the trust root's Topic B %s", gc, topicB), Fail, -1
	}
	iseq, iok := stmt.Int(ip, "seq")
	if !iok {
		return replayed{}, fmt.Sprintf("%s's ISSUED pointer states no integer seq", gc), Fail, -1
	}
	iss, found, err := w.read(ctx, topicB, iseq)
	switch {
	case err != nil && !found:
		return replayed{}, fmt.Sprintf("reading Topic B %s/%d: %v", topicB, iseq, err), Fail, -1
	case !found:
		return replayed{}, fmt.Sprintf("the mirror holds no message at Topic B %s/%d yet", topicB, iseq), Unverifiable, -1
	case err != nil || stmt.Str(iss.payload, "event") != "ISSUED" || stmt.Str(iss.payload, "gc_id") != gc:
		return replayed{}, fmt.Sprintf("Topic B %s/%d is not %s's ISSUED", topicB, iseq, gc), Fail, -1
	}
	b, merr := canonical.Marshal(pre)
	sum := sha256.Sum256(b)
	if key, kerr := w.IssuerKeyAt(ctx, iss.msg.ConsensusAt); merr != nil || kerr != nil || !envelopeSigned(key, iss.env) ||
		iss.env.RecordHash != "sha256:"+hex.EncodeToString(sum[:]) {
		return replayed{}, fmt.Sprintf("%s's ISSUED at Topic B %d is not signed by the issuer at its consensus, or its record_hash is not the carried pre-image's", gc, iseq), Fail, -1
	}
	lo, lok := stmt.Int(iss.payload, "serial_start")
	hi, hok := stmt.Int(iss.payload, "serial_end")
	ps, psok := stmt.Int(pre, "serial_start")
	pe, peok := stmt.Int(pre, "serial_end")
	holder := stmt.Str(iss.payload, "entity_id")
	expires, xerr := time.Parse(time.RFC3339, stmt.Str(pre, "expires_at"))
	if !lok || !hok || !psok || !peok || lo != ps || hi != pe || holder == "" || xerr != nil {
		return replayed{}, fmt.Sprintf("%s's ISSUED does not state the pre-image's serial range and a holder, or its expires_at does not parse", gc), Fail, -1
	}
	// The release: the approval Topic R's chain assigns the batch, its consensus the lower bound on a retirement.
	hour, herr := time.Parse(time.RFC3339, stmt.Str(pre, "production_hour"))
	if herr != nil {
		return replayed{}, fmt.Sprintf("%s's pre-image states production_hour %q, which does not parse", gc, stmt.Str(pre, "production_hour")), Fail, -1
	}
	// The hour's interval: to the pre-image's production_interval_end, the resolution it states (W2 holds it to one step).
	hourEnd, eerr := time.Parse(time.RFC3339, stmt.Str(pre, "production_interval_end"))
	if eerr != nil || !hourEnd.After(hour) {
		hourEnd = hour.Add(time.Hour)
	}
	release, rwhy := releaseOf(links, hour, iss.msg.ConsensusAt)
	if rwhy != "" {
		return replayed{}, fmt.Sprintf("no SCHEME_APPROVAL of %s on Topic R releases %s (hour %s, ISSUED at %s): %s; a retirement needs a released batch",
			w.Root.SchemeID, gc, stamp(hour), iss.msg.Consensus, rwhy), Fail, -1
	}
	// Stretch P8: every Topic B message from the ISSUED to the last cited CANCELLED of the batch, read whole.
	last := int64(0)
	for _, c := range cs {
		last = max(last, c.ev.msg.Seq)
	}
	var evs []event
	var unread []string // messages of the stretch the replay cannot read: never skipped, each fails the line
	serr := w.scan(ctx, topicB, iss.msg.Consensus, func(m mirror.Message) bool {
		if m.Seq > last {
			return false
		}
		if m.Seq <= iss.msg.Seq {
			return true
		}
		env, p, perr := parse(m.Bytes)
		if perr != nil || p == nil {
			why := "it carries no payload"
			if perr != nil {
				why = perr.Error()
			}
			unread = append(unread, fmt.Sprintf("Topic B %d MALFORMED (%s)", m.Seq, why))
			return true
		}
		ev := event{msg: m, env: env, payload: p}
		switch stmt.Str(p, "event") {
		case "TRANSFERRED", "CANCELLED", "REVOKED", "EXPIRED":
			if stmt.Str(p, "gc_id") == gc {
				evs = append(evs, ev)
			}
		case "WITHDRAWN":
			if dev := stmt.Str(p, "device_id"); dev != "" && strings.HasPrefix(gc, dev+"-") {
				evs = append(evs, ev)
			}
		}
		return true
	})
	switch {
	case pending(serr):
		return replayed{}, fmt.Sprintf("Topic B from %s's ISSUED: %v", gc, serr), Unverifiable, -1
	case serr != nil:
		return replayed{}, fmt.Sprintf("reading Topic B from %s's ISSUED: %v", gc, serr), Fail, -1
	}
	// The events, as the rule reads them. An event of the batch the issuer key in force at its consensus did not sign is
	// UNSIGNED: it is not read as the registry's, and not skipped either — the stretch decides ownership, so a message in
	// it the replay cannot hold to the ledger fails the line, named, with every MALFORMED one.
	for _, ev := range evs {
		if ev.env.SV != TopicBSV || ev.env.Topic != "B" {
			unread = append(unread, fmt.Sprintf("Topic B %d at envelope sv %d (a %s of %s; this verifier reads Topic B sv %d only)",
				ev.msg.Seq, ev.env.SV, stmt.Str(ev.payload, "event"), gc, TopicBSV))
			continue
		}
		key, kerr := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
		if kerr != nil || !envelopeSigned(key, ev.env) {
			unread = append(unread, fmt.Sprintf("Topic B %d UNSIGNED (a %s of %s not signed by the issuer key in force at its consensus)",
				ev.msg.Seq, stmt.Str(ev.payload, "event"), gc))
		}
	}
	if len(unread) > 0 {
		return replayed{}, fmt.Sprintf("the stretch from %s's ISSUED (Topic B %d) to its CANCELLED holds messages the replay cannot read, so ownership is not decided: %s",
			gc, iss.msg.Seq, strings.Join(unread, "; ")), Fail, -1
	}
	mine := map[int64]citedRange{}
	for _, c := range cs {
		mine[c.ev.msg.Seq] = c
	}
	var own []ownEvent
	var seqs []int64
	for _, ev := range evs {
		p := ev.payload
		oe := ownEvent{Kind: stmt.Str(p, "event")}
		ranged := func() {
			var sok, eok bool
			oe.Start, sok = stmt.Int(p, "serial_start")
			oe.End, eok = stmt.Int(p, "serial_end")
			oe.Ranged = true
			if !sok || !eok {
				oe.Malformed = fmt.Sprintf("the %s at Topic B %d states no integer serial range", oe.Kind, ev.msg.Seq)
			}
		}
		sized := func(member string) {
			var ok bool
			if oe.WH, ok = stmt.Int(p, member); !ok || oe.WH < 0 {
				oe.Malformed = fmt.Sprintf("the %s at Topic B %d states no valid size: its %s is missing, negative or not an integer", oe.Kind, ev.msg.Seq, member)
			}
		}
		switch oe.Kind {
		case "TRANSFERRED":
			ranged()
			oe.From, oe.To = stmt.Str(p, "from_account"), stmt.Str(p, "to_account")
		case "CANCELLED":
			ranged()
			if c, isMine := mine[ev.msg.Seq]; isMine {
				judged, why, v := judge(c)
				if why != "" {
					return replayed{}, why, v, c.i
				}
				oe.Judged, oe.Holder, oe.CancelledAt, oe.AnchoredAt = true, judged.Holder, judged.CancelledAt, judged.AnchoredAt
			}
		case "REVOKED":
			sized("revoked_wh")
		case "EXPIRED":
			sized("expired_wh")
		case "WITHDRAWN":
			// A WITHDRAWN names a meter, not a batch: its correction's Topic D METER_CORRECTION states the period it
			// corrected, and one whose period does not hold the batch's hour voided nothing of it. One that does voided
			// the serials its effects_root leaf for this batch names, carried in the certificate's correction_effects and
			// proved by step W9; S6b weighs the WITHDRAWN by that leaf, and without it the range is not passed.
			holds, why, v := w.correctionHolds(ctx, ev, gc, hour, hourEnd)
			if why != "" {
				return replayed{}, why, v, -1
			}
			if !holds {
				continue
			}
			return replayed{}, fmt.Sprintf("the WITHDRAWN at Topic B %d corrected %s's meter over its hour: the serials it voided are its effects_root leaf for this batch, carried in the record's correction_effects and proved by step W9, which this verifier does not read yet", ev.msg.Seq, gc), Incomplete, -1
		}
		own = append(own, oe)
		seqs = append(seqs, ev.msg.Seq)
	}
	verdicts := judgeOwnership(ownBatch{Start: lo, End: hi, Holder: holder, ReleasedAt: release.ev.msg.ConsensusAt, ExpiresAt: expires}, own)
	at := map[int64]ownResult{}
	for i, res := range verdicts {
		at[seqs[i]] = res
	}
	stretch := fmt.Sprintf("P8 read whole, Topic B %d–%d, finished by form (C)", iss.msg.Seq, last)
	// Events the rule found invalid that are not this statement's are named on every line: they count for nothing, and
	// the reader sees that the ledger holds them.
	var void []string
	for i, res := range verdicts {
		if _, isMine := mine[seqs[i]]; !isMine && res.Verdict == ownInvalid {
			void = append(void, fmt.Sprintf("Topic B %d: %s", seqs[i], named(res.Why, seqs)))
		}
	}
	if len(void) > 0 {
		stretch += "; invalid in the stretch and not counted — " + strings.Join(void, "; ")
	}
	return replayed{at: at, own: own, seqs: seqs, holder: holder, expires: expires, release: release, stretch: stretch}, "", "", -1
}

func (w *World) batchOwnership(ctx context.Context, r *Report, d map[string]any, statementAt mirror.Message, rec verificationRecord,
	links []approval, gc string, cs []citedRange) {
	rp, why, v, failedAt := w.replayOwnership(ctx, rec, links, gc, cs, func(c citedRange) (ownEvent, string, Verdict) {
		return w.judgedCancellation(ctx, d, statementAt, rec, c)
	})
	if why != "" {
		for _, o := range cs {
			switch {
			case failedAt < 0 || o.i == failedAt:
				r.add(ownStep(o), v, "", "%s", why)
			default:
				r.add(ownStep(o), v, "", "%s %d–%d is not judged: the batch's replay needs %s's record", gc, o.start, o.end, fmt.Sprintf("S6b[%d]", failedAt))
			}
		}
		return
	}
	at, own, seqs, holder, expires, release, stretch := rp.at, rp.own, rp.seqs, rp.holder, rp.expires, rp.release, rp.stretch
	sort.Slice(cs, func(i, j int) bool { return cs[i].i < cs[j].i })
	for _, c := range cs {
		v, judged := at[c.ev.msg.Seq]
		holderNow := stmt.Str(d, "consumer_account_id")
		switch {
		case !judged:
			r.add(ownStep(c), Fail, "", "%s %d–%d: its CANCELLED at Topic B %d is not the issuer's signed event", gc, c.start, c.end, c.ev.msg.Seq)
		case v.Verdict == ownInvalid:
			r.add(ownStep(c), Fail, "", "%s %d–%d: the CANCELLED at Topic B %d is invalid by A2 §10.2 — %s (%s)", gc, c.start, c.end, c.ev.msg.Seq, named(v.Why, seqs), stretch)
		case v.Verdict == ownOnRecord:
			r.add(ownStep(c), PassOnRecord, "", "%s %d–%d held by %s at its CANCELLED (Topic B %d), transfers replayed from the ISSUED's holder %s (%s). Retired before expiry on the registry's record (cancelled_at %s). The ledger shows the statement anchored at %s, after expiry at %s, and nothing on the ledger bounds that gap (L12)",
				gc, c.start, c.end, holderNow, c.ev.msg.Seq, holder, stretch, stamp(own[seqIndex(seqs, c.ev.msg.Seq)].CancelledAt),
				stamp(own[seqIndex(seqs, c.ev.msg.Seq)].AnchoredAt), stamp(expires))
		default:
			r.add(ownStep(c), Pass, "", "%s %d–%d held by %s at its CANCELLED (Topic B %d), transfers replayed from the ISSUED's holder %s (%s); retired at %s on its record, after the release %s (%s) and before its statement's anchor, which precedes expiry at %s",
				gc, c.start, c.end, holderNow, c.ev.msg.Seq, holder, stretch, stamp(own[seqIndex(seqs, c.ev.msg.Seq)].CancelledAt),
				release.ref, release.ev.msg.Consensus, stamp(expires))
		}
	}
}

// judgedCancellation is what judges this statement's CANCELLED: its holder, the statement's consumer; its record's
// `cancelled_at`, from the cancellation record the CANCELLED's record_hash anchors, which must state the event's range;
// and the consensus of the Topic C message its `topic_c_seq` names, the statement whose retirement it is. why is "" when
// every item is held, else the line and its verdict.
func (w *World) judgedCancellation(ctx context.Context, d map[string]any, statementAt mirror.Message, rec verificationRecord,
	c citedRange) (ownEvent, string, Verdict) {
	pre := rec.cancellations[c.ev.env.RecordHash]
	if pre == nil {
		return ownEvent{}, fmt.Sprintf("the verification record does not carry the cancellation record of %s %d–%d, which the CANCELLED at Topic B %d anchors (record_hash %s)",
			c.gc, c.start, c.end, c.ev.msg.Seq, c.ev.env.RecordHash), Incomplete
	}
	ps, psok := stmt.Int(pre, "cancelled_serial_start")
	pe, peok := stmt.Int(pre, "cancelled_serial_end")
	if !psok || !peok || ps != c.start || pe != c.end {
		return ownEvent{}, fmt.Sprintf("the cancellation record the CANCELLED at Topic B %d anchors states serials %d–%d, not the cited %d–%d",
			c.ev.msg.Seq, ps, pe, c.start, c.end), Fail
	}
	when, err := time.Parse(time.RFC3339Nano, stmt.Str(pre, "cancelled_at"))
	if err != nil {
		return ownEvent{}, fmt.Sprintf("the cancellation record of %s %d–%d states cancelled_at %q, which does not parse", c.gc, c.start, c.end, stmt.Str(pre, "cancelled_at")), Fail
	}
	anchored := statementAt
	cseq, cok := stmt.Int(c.ev.payload, "topic_c_seq")
	if !cok {
		return ownEvent{}, fmt.Sprintf("the CANCELLED at Topic B %d states no integer topic_c_seq", c.ev.msg.Seq), Fail
	}
	if cseq != statementAt.Seq {
		ev, found, rerr := w.read(ctx, w.Root.Topics["C"], cseq)
		switch {
		case rerr != nil && !found:
			return ownEvent{}, fmt.Sprintf("reading Topic C %s/%d: %v", w.Root.Topics["C"], cseq, rerr), Fail
		case !found:
			return ownEvent{}, fmt.Sprintf("the mirror holds no Topic C %s/%d yet, the statement whose retirement the CANCELLED at Topic B %d is", w.Root.Topics["C"], cseq, c.ev.msg.Seq), Unverifiable
		}
		anchored = ev.msg
	}
	return ownEvent{Holder: stmt.Str(d, "consumer_account_id"), CancelledAt: when, AnchoredAt: anchored.ConsensusAt}, "", Pass
}

// named turns the rule's "event N" into the Topic B sequence the line can be checked against.
func named(why string, seqs []int64) string {
	for i := len(seqs) - 1; i >= 0; i-- {
		why = strings.ReplaceAll(why, fmt.Sprintf("event %d", i), fmt.Sprintf("the event at Topic B %d", seqs[i]))
	}
	return why
}

func seqIndex(seqs []int64, seq int64) int {
	for i, s := range seqs {
		if s == seq {
			return i
		}
	}
	return 0
}

// correctionHolds binds a WITHDRAWN to the METER_CORRECTION it references and answers whether the correction's period
// overlaps the batch's hour [hour, hourEnd). It fails closed: the WITHDRAWN is skipped (holds false, why "") only when the
// pointer names the root's Topic D, the message there is the issuer's signed METER_CORRECTION of the same correction_id
// and the same meter — the WITHDRAWN's and the batch's — and its period parses and lies wholly outside the hour. Any
// doubt about the binding is a line and its verdict, never a skip.
func (w *World) correctionHolds(ctx context.Context, wd event, gc string, hour, hourEnd time.Time) (bool, string, Verdict) {
	topicD := w.Root.Topics["D"]
	ptr := obj(wd.payload["correction"])
	seq, sok := stmt.Int(ptr, "seq")
	if tid, named := ptr["topic_id"]; stmt.Str(ptr, "topic") != "D" || !sok || (named && tid != topicD) {
		return false, fmt.Sprintf("the WITHDRAWN at Topic B %d references its correction as %v, not a sequence on the trust root's Topic D %s", wd.msg.Seq, ptr, topicD), Fail
	}
	ev, found, err := w.read(ctx, topicD, seq)
	switch {
	case err != nil && !found:
		return false, fmt.Sprintf("reading Topic D %s/%d, the correction the WITHDRAWN at Topic B %d references: %v", topicD, seq, wd.msg.Seq, err), Fail
	case !found:
		return false, fmt.Sprintf("the mirror holds no Topic D %s/%d yet, the correction the WITHDRAWN at Topic B %d references", topicD, seq, wd.msg.Seq), Unverifiable
	}
	from, ferr := time.Parse(time.RFC3339, stmt.Str(ev.payload, "period_start"))
	to, terr := time.Parse(time.RFC3339, stmt.Str(ev.payload, "period_end"))
	key, kerr := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
	dev := stmt.Str(wd.payload, "device_id")
	if err != nil || stmt.Str(ev.payload, "event_type") != "METER_CORRECTION" || stmt.Str(ev.payload, "correction_id") == "" ||
		stmt.Str(ev.payload, "correction_id") != stmt.Str(wd.payload, "correction_id") ||
		dev == "" || stmt.Str(ev.payload, "device_id") != dev || !strings.HasPrefix(gc, dev+"-") ||
		ferr != nil || terr != nil || kerr != nil || !envelopeSigned(key, ev.env) {
		return false, fmt.Sprintf("Topic D %s/%d is not the issuer's signed METER_CORRECTION of the WITHDRAWN at Topic B %d — the same correction and %s's meter, with a period that parses",
			topicD, seq, wd.msg.Seq, gc), Fail
	}
	return hour.Before(to) && hourEnd.After(from), "", Pass
}
