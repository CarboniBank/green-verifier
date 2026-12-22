package mirror

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// ledger is an honest topic: n messages with real version-3 running hashes.
func ledger(t *testing.T, topic string, n int) []Message {
	t.Helper()
	out := make([]Message, n)
	prev := make([]byte, RunningHashSize)
	for i := range out {
		m := Message{TopicID: topic, Seq: int64(i + 1), Consensus: fmt.Sprintf("17830728%02d.000000001", i), Bytes: []byte(fmt.Sprintf(`{"n":%d}`, i+1)),
			PayerAccountID: "0.0.1234", RunningHashVersion: RunningHashVersion}
		at, err := ParseConsensus(m.Consensus)
		if err != nil {
			t.Fatal(err)
		}
		m.ConsensusAt = at
		h, err := RunningHash(prev, m)
		if err != nil {
			t.Fatal(err)
		}
		m.RunningHash, prev = h, h
		out[i] = m
	}
	return out
}

// listed serves a fixed list of messages as a mirror, in pages.
type listed []Message

func (l listed) Message(_ context.Context, _ string, seq int64) (Message, bool, error) {
	for _, m := range l {
		if m.Seq == seq {
			return m, true, nil
		}
	}
	return Message{}, false, nil
}

func (l listed) Page(_ context.Context, _ string, after int64, from string, limit int) ([]Message, error) {
	if from != "" {
		return nil, errors.New("a stretch is read from the topic's start")
	}
	var out []Message
	for _, m := range l {
		if m.Seq > after && len(out) < limit {
			out = append(out, m)
		}
	}
	return out, nil
}

func (l listed) Topic(context.Context, string) (TopicInfo, bool, error) {
	return TopicInfo{}, true, nil
}

func (l listed) Account(context.Context, string, string) (AccountInfo, bool, error) {
	return AccountInfo{}, false, nil
}

func read(t *testing.T, primary Source, w Witness) (Stretch, error) {
	t.Helper()
	return ReadTopic(context.Background(), primary, w, "0.0.5")
}

func TestAnHonestTopicIsReadWholeAndWitnessed(t *testing.T) {
	honest := ledger(t, "0.0.5", 250)
	for name, w := range map[string]Witness{
		"a second mirror": MirrorWitness{Source: listed(honest), Base: "second"},
		"a fixed point":   Points{"0.0.5": {Seq: 250, RunningHash: honest[249].RunningHash}},
	} {
		s, err := read(t, listed(honest), w)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(s.Messages) != 250 || s.End != 250 || s.Witness == "" {
			t.Fatalf("%s: %d messages, end %d, witness %q", name, len(s.Messages), s.End, s.Witness)
		}
	}
	// A fixed point earlier than the mirror's end bounds the stretch there: what follows is not witnessed.
	s, err := read(t, listed(honest), Points{"0.0.5": {Seq: 120, RunningHash: honest[119].RunningHash}})
	if err != nil || s.End != 120 || len(s.Messages) != 120 {
		t.Fatalf("bounded at 120: end %d, %d messages, %v", s.End, len(s.Messages), err)
	}
}

// Three planted faults (A2 §10.1), each caught by its own check.
func TestOmissionAlterationAndRenumberingAreEachCaught(t *testing.T) {
	honest := ledger(t, "0.0.5", 30)
	second := MirrorWitness{Source: listed(honest), Base: "second"}

	omitted := append(append([]Message(nil), honest[:11]...), honest[12:]...)
	if _, err := read(t, listed(omitted), second); !errors.Is(err, ErrBroken) || !strings.Contains(err.Error(), "continuity") {
		t.Errorf("an omitted message answered %v", err)
	}

	altered := append([]Message(nil), honest...)
	altered[7].Bytes = []byte(`{"n":"forged"}`)
	if _, err := read(t, listed(altered), second); !errors.Is(err, ErrBroken) || !strings.Contains(err.Error(), "running hash") {
		t.Errorf("an altered message answered %v", err)
	}

	// Dropped, renumbered and re-hashed: self-consistent, caught only by the end witness.
	renumbered := ledger(t, "0.0.5", 29)
	for i := 11; i < 29; i++ {
		renumbered[i].Bytes = honest[i+1].Bytes
	}
	prev := renumbered[10].RunningHash
	for i := 11; i < 29; i++ {
		h, err := RunningHash(prev, renumbered[i])
		if err != nil {
			t.Fatal(err)
		}
		renumbered[i].RunningHash, prev = h, h
	}
	if _, err := read(t, listed(renumbered), MirrorWitness{Source: listed(honest), Base: "second"}); !errors.Is(err, ErrDisagree) {
		t.Errorf("a renumbered stretch against a second mirror answered %v", err)
	}
	if _, err := read(t, listed(renumbered), Points{"0.0.5": {Seq: 30, RunningHash: honest[29].RunningHash}}); err == nil {
		t.Error("a renumbered stretch passed a node's running hash")
	} else if !errors.Is(err, ErrPending) && !errors.Is(err, ErrDisagree) {
		t.Errorf("a renumbered stretch against a node's running hash answered %v", err)
	}
	if _, err := read(t, listed(renumbered), Points{"0.0.5": {Seq: 29, RunningHash: honest[28].RunningHash}}); !errors.Is(err, ErrDisagree) {
		t.Errorf("a renumbered stretch at the node's point answered %v", err)
	}
}

func TestAStretchNobodyWitnessesNeverPasses(t *testing.T) {
	honest := ledger(t, "0.0.5", 3)
	for name, w := range map[string]Witness{
		"no witness":                    nil,
		"no point for the topic":        Points{"0.0.9": {Seq: 1, RunningHash: honest[0].RunningHash}},
		"a second mirror behind":        MirrorWitness{Source: listed(honest[:2]), Base: "second"},
		"a second mirror further along": MirrorWitness{Source: listed(ledger(t, "0.0.5", 4)), Base: "second"},
		"a point past the mirror":       Points{"0.0.5": {Seq: 4, RunningHash: honest[2].RunningHash}},
	} {
		if _, err := read(t, listed(honest), w); !errors.Is(err, ErrPending) {
			t.Errorf("%s: answered %v", name, err)
		}
	}
	// A truncated first mirror: it ends at 2 while the topic holds 3.
	if _, err := read(t, listed(honest[:2]), MirrorWitness{Source: listed(honest), Base: "second"}); !errors.Is(err, ErrPending) {
		t.Errorf("a truncated stretch answered %v", err)
	}
}

func TestAStretchStartsAtTheTopicsFirstMessage(t *testing.T) {
	honest := ledger(t, "0.0.5", 5)
	if _, err := read(t, listed(honest[1:]), MirrorWitness{Source: listed(honest), Base: "second"}); !errors.Is(err, ErrBroken) {
		t.Errorf("a stretch starting at message 2 answered %v", err)
	}
	empty, err := read(t, listed(nil), MirrorWitness{Source: listed(nil), Base: "second"})
	if err != nil || len(empty.Messages) != 0 {
		t.Errorf("an empty topic, witnessed empty: %v", err)
	}
	if _, err := read(t, listed(nil), MirrorWitness{Source: listed(honest), Base: "second"}); !errors.Is(err, ErrPending) {
		t.Errorf("an empty first mirror over a non-empty topic answered %v", err)
	}
	if _, err := read(t, listed(nil), Points{"0.0.5": {Seq: 0, RunningHash: make([]byte, RunningHashSize)}}); err != nil {
		t.Errorf("an empty topic at a node's sequence 0: %v", err)
	}
}

func TestAWitnessFileIsReadAndHeldToItsShape(t *testing.T) {
	p, err := ParsePoints([]byte(`{"0.0.5":{"sequence_number":3,"running_hash":"` + strings.Repeat("A", 64) + `"}}`))
	if err != nil || p["0.0.5"].Seq != 3 || len(p["0.0.5"].RunningHash) != RunningHashSize {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{`{}`, `{"0.0.5":{"sequence_number":3,"running_hash":"AAAA"}}`, `{"x":{"sequence_number":3,"running_hash":"` + strings.Repeat("A", 64) + `"}}`,
		`{"0.0.5":{"sequence_number":-1,"running_hash":"` + strings.Repeat("A", 64) + `"}}`, `{"0.0.5":{"sequence_number":3,"running_hash":"` + strings.Repeat("A", 64) + `","x":1}}`} {
		if _, err := ParsePoints([]byte(bad)); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}
