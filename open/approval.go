package open

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
)

// ApprovalSV is the Topic R SCHEME_APPROVAL envelope sv this verifier reads (A2 §3.6). An approval at any other sv is
// refused by name, never read as an approval with members missing.
const ApprovalSV = 2

// The standings a released certificate's file can state (A4 §4.1a `root_membership`); the verifier reads the one it
// needs to choose a root when the file names none, and judges every one by the proof.
const (
	RootInRoot     = "IN_ROOT"
	RootInLateRoot = "IN_LATE_ROOT"
)

// lateAfterEpoch is where a scheme's chain of late windows starts: its first approval's late_after (A2 §3.6).
var lateAfterEpoch = time.Unix(0, 0).UTC()

// approval is one SCHEME_APPROVAL read from Topic R: the event, the epoch it is on, and its signed instants.
type approval struct {
	ev                                        event
	topicID                                   string
	ref                                       string
	periodStart, periodEnd, cutoff, lateAfter time.Time
}

func (a approval) holds(hour time.Time) bool {
	return !hour.Before(a.periodStart) && hour.Before(a.periodEnd)
}

// parseApproval holds a SCHEME_APPROVAL event to what every reading of one needs: the envelope sv this verifier reads,
// the trust root's scheme, and its signed instants. The reason is "" when it reads.
func (w *World) parseApproval(ev event, topicID string) (approval, string) {
	ref := stmt.Str(ev.payload, "approval_ref")
	if ev.env.SV != ApprovalSV {
		return approval{}, fmt.Sprintf("the SCHEME_APPROVAL %s at %s/%d is at envelope sv %d; this verifier reads sv %d only, and refuses an approval at another sv rather than read it as one with members missing",
			ref, topicID, ev.msg.Seq, ev.env.SV, ApprovalSV)
	}
	if s := stmt.Str(ev.payload, "scheme_id"); s != w.Root.SchemeID {
		return approval{}, fmt.Sprintf("the SCHEME_APPROVAL %s at %s/%d signs scheme %s, not the trust root's %s", ref, topicID, ev.msg.Seq, s, w.Root.SchemeID)
	}
	a := approval{ev: ev, topicID: topicID, ref: ref}
	for _, m := range []struct {
		name string
		dst  *time.Time
	}{{"period_start", &a.periodStart}, {"period_end", &a.periodEnd}, {"snapshot_cutoff", &a.cutoff}, {"late_after", &a.lateAfter}} {
		t, err := time.Parse(time.RFC3339, stmt.Str(ev.payload, m.name))
		if err != nil {
			return approval{}, fmt.Sprintf("the SCHEME_APPROVAL %s's signed %s %q does not parse", ref, m.name, stmt.Str(ev.payload, m.name))
		}
		*m.dst = t.UTC()
	}
	return a, ""
}

// approvalAt reads the SCHEME_APPROVAL a file's pointer names: on an epoch the root's Topic R chain reaches, carrying
// the reference the file gives, signed by EG-ERA's registered key and that key a member of the epoch (eraSigned), and
// parsing (parseApproval). ok is false with a line written under step.
func (w *World) approvalAt(ctx context.Context, r *Report, step, what, topicID string, seq int64, ref string) (approval, bool) {
	onR, keys, err := w.onRoot(ctx, "R", topicID)
	if err != nil {
		r.add(step, failed(err), mirrorCode(err), "reading Topic R's chain from %s for %s: %v", w.Root.TopicRGenesis, what, err)
		return approval{}, false
	}
	if !onR {
		r.add(step, Fail, CodeAnchorOffRoot, "%s is anchored on %s, which Topic R's chain from %s does not reach", what, topicID, w.Root.TopicRGenesis)
		return approval{}, false
	}
	ev, found, err := w.read(ctx, topicID, seq)
	switch {
	case err != nil && !found:
		r.add(step, failed(err), mirrorCode(err), "reading Topic R %s/%d: %v", topicID, seq, err)
		return approval{}, false
	case !found:
		r.add(step, Unverifiable, "", "the mirror holds no message at Topic R %s/%d yet", topicID, seq)
		return approval{}, false
	case err != nil || stmt.Str(ev.payload, "event_type") != "SCHEME_APPROVAL" || stmt.Str(ev.payload, "approval_ref") != ref:
		r.add(step, Fail, "", "Topic R %s/%d is not the SCHEME_APPROVAL %s", topicID, seq, ref)
		return approval{}, false
	}
	a, why := w.parseApproval(ev, topicID)
	if why != "" {
		r.add(step, Fail, "", "%s: %s", what, why)
		return approval{}, false
	}
	if !w.eraSigned(ctx, ev.env, ev.msg.ConsensusAt, keys) {
		r.add(step, Fail, "", "the SCHEME_APPROVAL at %s/%d is not signed by EG-ERA's registered key, a member of its epoch%s", topicID, seq, w.eraWhy(ctx, ev.msg.ConsensusAt))
		return approval{}, false
	}
	return a, true
}

// SchemeApprovals reads every SCHEME_APPROVAL of the trust root's scheme on every Topic R epoch the root's chain
// reaches, each held as approvalAt holds a cited one (A2 §10.1), every epoch read as a witnessed stretch.
func (w *World) SchemeApprovals(ctx context.Context) ([]approval, error) {
	eps, err := w.Epochs(ctx)
	if err != nil {
		return nil, err
	}
	var out []approval
	var bad error
	for _, ep := range eps {
		keys := ep.Keys
		err := w.scan(ctx, ep.TopicID, "", func(m mirror.Message) bool {
			env, p, perr := parse(m.Bytes)
			if perr != nil {
				bad = w.malformed(ctx, m, env, perr, false)
				return false
			}
			if stmt.Str(p, "event_type") != "SCHEME_APPROVAL" || stmt.Str(p, "scheme_id") != w.Root.SchemeID {
				return true
			}
			ev := event{msg: m, env: env, payload: p}
			a, why := w.parseApproval(ev, ep.TopicID)
			if why == "" && !w.eraSigned(ctx, env, m.ConsensusAt, keys) {
				why = fmt.Sprintf("the SCHEME_APPROVAL %s at %s/%d is not signed by EG-ERA's registered key, a member of its epoch%s", a.ref, ep.TopicID, m.Seq, w.eraWhy(ctx, m.ConsensusAt))
			}
			if why != "" {
				bad = errors.New(why)
				return false
			}
			out = append(out, a)
			return true
		})
		if err != nil {
			return nil, err
		}
		if bad != nil {
			return nil, bad
		}
	}
	return out, nil
}

// chain is A2 §10 step 8c over Topic R (W8c): the scheme's SCHEME_APPROVALs on every epoch, sorted by snapshot_cutoff,
// the first late_after the Unix epoch and each later one its predecessor's cutoff — a gap or an overlap FAILs. The
// releasing approval is among them, and so is a late certificate's home, the only one whose period holds its hour.
func (w *World) chain(ctx context.Context, r *Report, carrier approval, home *approval, hour time.Time) {
	links, err := w.SchemeApprovals(ctx)
	switch {
	case pending(err):
		r.add("W8c", Unverifiable, "", "the scheme's chain of late windows on Topic R: %v", err)
		return
	case err != nil:
		r.add("W8c", failed(err), mirrorCode(err), "the scheme's approvals on Topic R: %v", err)
		return
	}
	same := func(a, b approval) bool { return a.topicID == b.topicID && a.ev.msg.Seq == b.ev.msg.Seq }
	var hasCarrier bool
	var holders []approval
	for _, l := range links {
		hasCarrier = hasCarrier || same(l, carrier)
		if l.holds(hour) {
			holders = append(holders, l)
		}
	}
	if !hasCarrier {
		r.add("W8c", Fail, "", "the releasing SCHEME_APPROVAL %s is not among the scheme's %d approvals on Topic R", carrier.ref, len(links))
		return
	}
	if home != nil && (len(holders) != 1 || !same(holders[0], *home)) {
		r.add("W8c", Fail, "", "the home approval %s is not the one approval of the scheme on Topic R whose period holds the hour (%d do)", home.ref, len(holders))
		return
	}
	sort.SliceStable(links, func(i, j int) bool { return links[i].cutoff.Before(links[j].cutoff) })
	prev := lateAfterEpoch
	for i, l := range links {
		if !l.lateAfter.Equal(prev) {
			what := "the Unix epoch, where the chain starts"
			if i > 0 {
				what = "its predecessor " + links[i-1].ref + "'s snapshot_cutoff"
			}
			r.add("W8c", Fail, "", "the SCHEME_APPROVAL %s states late_after %s, not %s %s: the late windows have a gap or an overlap",
				l.ref, l.lateAfter.Format(time.RFC3339), what, prev.Format(time.RFC3339))
			return
		}
		if !l.cutoff.After(l.lateAfter) {
			r.add("W8c", Fail, "", "the SCHEME_APPROVAL %s's late window (%s, %s] is empty", l.ref, l.lateAfter.Format(time.RFC3339), l.cutoff.Format(time.RFC3339))
			return
		}
		prev = l.cutoff
	}
	r.add("W8c", Pass, "", "the scheme %s's %d SCHEME_APPROVALs on Topic R, every epoch from the genesis, chain by snapshot_cutoff from the Unix epoch: each late_after is its predecessor's cutoff, so their late windows tile consensus time without gap or overlap",
		w.Root.SchemeID, len(links))
}
