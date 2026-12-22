package mirror

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// The vectors are real mirror answers: the Hedera docs' own tutorial topic from its first message (a 48-byte zero seed)
// and three consecutive testnet messages read 2026-11-22. Each message's running hash recomputes from its predecessor's
// (reference library, "Hiero Consensus Node source").
func TestTheRunningHashRecomputesFromTheMirrorsOwnFields(t *testing.T) {
	b, err := os.ReadFile("testdata/running_hash_v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var sets map[string][]wire
	if err := json.Unmarshal(b, &sets); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, ws := range sets {
		var prev []byte
		for i, w := range ws {
			m, err := w.message(w.TopicID)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				if m.Seq != 1 {
					prev = m.RunningHash
					continue
				}
				prev = make([]byte, 48)
			}
			got, err := RunningHash(prev, m)
			if err != nil {
				t.Fatalf("%s/%d: %v", name, m.Seq, err)
			}
			if string(got) != string(m.RunningHash) {
				t.Fatalf("%s/%d: recomputed %s, the mirror states %s", name, m.Seq, base64.StdEncoding.EncodeToString(got),
					base64.StdEncoding.EncodeToString(m.RunningHash))
			}
			// Each input is bound: one altered byte of the message, the payer, the sequence or the instant changes it.
			for what, alter := range map[string]func(*Message){
				"message":   func(m *Message) { m.Bytes = append([]byte{'x'}, m.Bytes...) },
				"payer":     func(m *Message) { m.PayerAccountID = "0.0.1" },
				"sequence":  func(m *Message) { m.Seq++ },
				"consensus": func(m *Message) { m.Consensus = "1.000000001" },
				"topic":     func(m *Message) { m.TopicID = "0.0.2" },
			} {
				c := m
				alter(&c)
				if h, err := RunningHash(prev, c); err == nil && string(h) == string(m.RunningHash) {
					t.Errorf("%s/%d: an altered %s recomputes the same running hash", name, m.Seq, what)
				}
			}
			prev = m.RunningHash
			n++
		}
	}
	if n != 5 {
		t.Fatalf("%d messages recomputed, want the five vectors", n)
	}
}

func TestOnlyVersionThreeIsComputed(t *testing.T) {
	m := Message{TopicID: "0.0.5", Seq: 1, Consensus: "1.000000001", PayerAccountID: "0.0.2", RunningHashVersion: 2}
	if _, err := RunningHash(make([]byte, 48), m); err == nil {
		t.Fatal("a version-2 message was computed as version 3")
	}
	m.RunningHashVersion = 3
	if _, err := RunningHash(make([]byte, 47), m); err == nil {
		t.Fatal("a 47-byte previous running hash was accepted")
	}
}
