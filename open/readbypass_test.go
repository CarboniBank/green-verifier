package open

import (
	"context"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
)

// liar serves the stretch honestly in pages and a different message for a single read: the substitution a fetch that
// bypassed the witnessed stretch would accept.
type liar struct {
	*fakeMirror
	topic string
	seq   int64
}

func (l liar) Message(ctx context.Context, topic string, seq int64) (mirror.Message, bool, error) {
	m, ok, err := l.fakeMirror.Message(ctx, topic, seq)
	if ok && topic == l.topic && seq == l.seq {
		m.Bytes = append([]byte(nil), m.Bytes...)
		m.Bytes[len(m.Bytes)-2] ^= 1
	}
	return m, ok, err
}

// A SINGLE READ IS THE STRETCH'S MESSAGE: a mirror that serves one message differently when fetched alone than in its
// pages is caught, by name, before any line rests on the fetched copy.
func TestASingleReadThatDiffersFromTheStretchIsRefused(t *testing.T) {
	ctx := context.Background()
	w, file, _ := lateFile(t, "SCOPE2")
	issued := w.m.topics[w.root.Topics["B"]][0]
	ow := w.open()
	ow.Source = liar{fakeMirror: w.m, topic: w.root.Topics["B"], seq: issued.Seq}
	if r := ow.Certificate(ctx, file); r.Exit() != 1 || !hasCode(r, CodeMirrorDisagrees) || hasLine(r, "W1", Pass) {
		t.Errorf("a substituted single read of the ISSUED: exit %d %s", r.Exit(), verdicts(r))
	}
	// Topic A's read (W15's floor) goes through the same door.
	ow = w.open()
	ow.Source = liar{fakeMirror: w.m, topic: w.root.Topics["A"], seq: w.ingestSeq}
	if r := ow.Certificate(ctx, file); r.Exit() != 1 || !hasCode(r, CodeMirrorDisagrees) {
		t.Errorf("a substituted single read on Topic A: exit %d %s", r.Exit(), verdicts(r))
	}
}

// A CITATION PAST THE WITNESSED END IS NEVER JUDGED: with the reader's TopicInfoQuery point one message before the
// ISSUED, the ISSUED lies past the stretch's end, and W1 is UNVERIFIABLE — it clears once the witness reaches it.
func TestACitationPastTheWitnessedEndIsUnverifiable(t *testing.T) {
	ctx := context.Background()
	w, file, _ := lateFile(t, "SCOPE2")
	points := mirror.Points{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			points[id] = mirror.Point{Seq: ms[len(ms)-1].Seq, RunningHash: ms[len(ms)-1].RunningHash}
		}
	}
	ow := w.open()
	ow.Witness = points
	if r := ow.Certificate(ctx, file); r.Exit() != 0 {
		t.Fatalf("the honest run under the reader's points: exit %d %s", r.Exit(), verdicts(r))
	}
	topicB := w.root.Topics["B"]
	issued := w.m.topics[topicB][0]
	points[topicB] = mirror.Point{Seq: 0, RunningHash: make([]byte, mirror.RunningHashSize)}
	ow = w.open()
	ow.Witness = points
	if r := ow.Certificate(ctx, file); r.Exit() != 2 || !hasLine(r, "W1", Unverifiable) || hasLine(r, "W1", Pass) {
		t.Errorf("an ISSUED at %d past the witnessed end 0: exit %d %s", issued.Seq, r.Exit(), verdicts(r))
	}
}
