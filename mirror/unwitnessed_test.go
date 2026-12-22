package mirror

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A STRETCH ON ONE MIRROR WITH NO WITNESS ENDS AT ITS LAST MESSAGE (A2 §10.1, decision-log E337): continuity and every
// running hash are still held; only the end is unwitnessed, and the stretch says by what it was read.
func TestAnUnwitnessedStretchEndsAtTheMirrorsLastMessage(t *testing.T) {
	honest := ledger(t, "0.0.5", 7)
	for _, compiled := range []bool{true, false} {
		s, err := read(t, listed(honest), Unwitnessed{Base: "https://testnet.mirrornode.hedera.com", Compiled: compiled})
		if err != nil || s.End != 7 || len(s.Messages) != 7 || s.NullHashFrom != 0 ||
			!strings.Contains(s.Witness, "no second source witnessed it") {
			t.Fatalf("compiled %v: %+v %v", compiled, s, err)
		}
		// The recomputation still binds: an altered message breaks the stretch.
		altered := append([]Message(nil), honest...)
		altered[3].Bytes = []byte(`{"n":"forged"}`)
		if _, err := read(t, listed(altered), Unwitnessed{Base: "x", Compiled: compiled}); !errors.Is(err, ErrBroken) {
			t.Errorf("compiled %v: an altered message answered %v", compiled, err)
		}
		gap := append(append([]Message(nil), honest[:2]...), honest[3:]...)
		if _, err := read(t, listed(gap), Unwitnessed{Base: "x", Compiled: compiled}); !errors.Is(err, ErrBroken) {
			t.Errorf("compiled %v: a gap answered %v", compiled, err)
		}
	}
}

// nulled is the ledger with no running hash served from message `from` on: what the mirror's block-stream importer
// stores when the block stream lacks the value (reference library, Block streams and running hashes).
func nulled(t *testing.T, n, from int) []Message {
	out := ledger(t, "0.0.5", n)
	for i := from - 1; i < n; i++ {
		out[i].RunningHash, out[i].RunningHashVersion = nil, 0
	}
	return out
}

// A COMPILED-IN HEDERA MIRROR THAT SERVES NO RUNNING HASH (decision-log E337 point 4): the stretch passes on continuity
// from the first such message and records where; any other mirror breaks on it; against a witness, an end served with no
// running hash disagrees with the witness.
func TestAStretchServedWithoutRunningHashes(t *testing.T) {
	s, err := read(t, listed(nulled(t, 6, 4)), Unwitnessed{Base: "https://testnet.mirrornode.hedera.com", Compiled: true})
	if err != nil || s.End != 6 || s.NullHashFrom != 4 {
		t.Fatalf("a compiled mirror's null-hash stretch: %+v %v", s, err)
	}
	// Continuity still binds past the first null hash.
	gap := nulled(t, 6, 2)
	gap = append(gap[:3], gap[4:]...)
	if _, err := read(t, listed(gap), Unwitnessed{Base: "x", Compiled: true}); !errors.Is(err, ErrBroken) {
		t.Errorf("a gap after a null hash answered %v", err)
	}
	// Before the first null hash every hash is still recomputed.
	early := nulled(t, 6, 5)
	early[2].Bytes = []byte(`{"n":"forged"}`)
	if _, err := read(t, listed(early), Unwitnessed{Base: "x", Compiled: true}); !errors.Is(err, ErrBroken) {
		t.Errorf("an altered message before the null hash answered %v", err)
	}
	if _, err := read(t, listed(nulled(t, 6, 4)), Unwitnessed{Base: "https://mirror.example.org", Compiled: false}); !errors.Is(err, ErrBroken) ||
		!strings.Contains(err.Error(), "no running hash") {
		t.Errorf("a non-compiled mirror's null-hash stretch answered %v", err)
	}
	honest := ledger(t, "0.0.5", 6)
	// A witness file over a compiled host: a null hash mid-stretch rests on continuity and the end binds; an end served
	// with no running hash disagrees with the witness that states one.
	witness := Points{"0.0.5": {Seq: 6, RunningHash: honest[5].RunningHash}}
	mid := nulled(t, 6, 3)
	mid[5].RunningHash = honest[5].RunningHash
	if s, err := ReadTopicOn(context.Background(), listed(mid), witness, "0.0.5", true); err != nil || s.NullHashFrom != 3 {
		t.Errorf("a witnessed null-hash stretch: %+v %v", s, err)
	}
	if _, err := ReadTopicOn(context.Background(), listed(nulled(t, 6, 6)), witness, "0.0.5", true); !errors.Is(err, ErrDisagree) {
		t.Errorf("a null end against a witness answered %v", err)
	}
	if _, err := ReadTopicOn(context.Background(), listed(mid), witness, "0.0.5", false); !errors.Is(err, ErrBroken) {
		t.Errorf("a witnessed null-hash stretch on a non-compiled mirror answered %v", err)
	}
}
