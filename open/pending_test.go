package open

import (
	"context"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
)

// A PENDING INPUT READS UNVERIFIABLE, NEVER FAIL (A2 §10.1): when the mirror is behind the witness on
// Topic D, Topic R's succession chain cannot be read yet, so whether an anchor is on the chain is not known — the lines
// resting on it are UNVERIFIABLE and the run exits 2, never a FAIL ANCHOR_OFF_ROOT or a failed revocation.
func TestAMirrorBehindTheWitnessIsPendingNotOffRoot(t *testing.T) {
	w, file, _ := lateFile(t, "SCOPE2")
	points := mirror.Points{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			points[id] = mirror.Point{Seq: ms[len(ms)-1].Seq, RunningHash: ms[len(ms)-1].RunningHash}
		}
	}
	topicD := w.root.Topics["D"]
	p := points[topicD]
	p.Seq++ // the witness has seen one more Topic D message than the mirror holds yet
	points[topicD] = p
	ow := w.open()
	ow.Witness = points
	r := ow.Certificate(context.Background(), file)
	if r.Exit() != 2 || hasVerdict(r, Fail) || hasCode(r, CodeAnchorOffRoot) {
		t.Errorf("a mirror behind on Topic D: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// W10 — A REVOKED WHOSE ORDER IS NOT ON THE MIRROR YET IS PENDING (A2 §10.1): with the witness one
// message ahead on Topic R the order cannot be judged, so W10 is UNVERIFIABLE, never a FAIL on an honest order.
func TestARevocationOrderNotReadableYetIsPendingNotFail(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	gc := stmt.Str(w.certPre, "gc_id")
	order := map[string]any{"event_type": "REVOCATION_ORDER", "gc_id": gc, "reason": "REGULATORY_ORDER", "order_ref": "ERA-2026-0042", "order_hash": hashOf([]byte("o"))}
	seq := w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", w.era, order, hashOf([]byte("order pre-image"))).Seq
	w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, map[string]any{"event": "REVOKED", "gc_id": gc, "revoked_wh": 1, "live_range_count": 1,
		"reason": "REGULATORY_ORDER", "authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": seq}}, hashOf(jcs(t, w.certPre)))
	points := mirror.Points{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			points[id] = mirror.Point{Seq: ms[len(ms)-1].Seq, RunningHash: ms[len(ms)-1].RunningHash}
		}
	}
	// Topic R's mirror copy lags: the witness has its order, the mirror's stretch ends one message short.
	honest := w.m.topics["0.0.20"]
	w.m.topics["0.0.20"] = honest[:len(honest)-1]
	ow := w.open()
	ow.Witness = points
	r := ow.Certificate(context.Background(), inRootFile(t, w))
	if hasLine(r, "W10", Fail) || !hasLine(r, "W10", Unverifiable) || r.Exit() != 2 {
		t.Errorf("an order the mirror does not hold yet: exit %d %s\n%s", r.Exit(), stepLine(r, "W10"), verdicts(r))
	}
}
