package canonical

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The signed document of A2 §2's ANOMALY_RESOLVED example (§3.4) at Topic D sv 4: the vector A2 §2 publishes, which the
// registry's console pins in a test of its own too.
const anomalySignedDigest = "e502030d034fc2c30cec5575d0cb2f21a96167d68ac6e85bf764544cca5fba84"

func anomalyPayload(t *testing.T) any {
	t.Helper()
	v, err := Parse([]byte(`{"event_type":"ANOMALY_RESOLVED","reading_id":"EG-0001-F01-M01@2026-07-01T10:15Z/EXP","reason":"CT ratio wired wrong on site","verdict":"REJECTED"}`))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSignedDigestIsTheVector(t *testing.T) {
	d, err := SignedDigest(4, "D", anomalyPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(d); got != anomalySignedDigest {
		t.Fatalf("SHA-256(JCS({sv, topic, payload})) = %s, A2 §2 publishes %s", got, anomalySignedDigest)
	}
}

// Every member of the signed document moves the digest — the version and the topic as much as the payload — and it is
// not the payload's own digest, the construction it replaces.
func TestSignedDigestBindsSvAndTopic(t *testing.T) {
	base, err := SignedDigest(4, "D", anomalyPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	other := map[string][]byte{}
	for name, c := range map[string]struct {
		sv    int64
		topic string
	}{"another sv": {3, "D"}, "another topic": {4, "B"}} {
		d, err := SignedDigest(c.sv, c.topic, anomalyPayload(t))
		if err != nil {
			t.Fatal(err)
		}
		other[name] = d
	}
	b, err := Marshal(anomalyPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	other["the payload's own digest"] = sum[:]
	for name, d := range other {
		if hex.EncodeToString(d) == hex.EncodeToString(base) {
			t.Errorf("%s: the digest is the same", name)
		}
	}
}

func TestSignedDigestRefusesWhatIsNotADocument(t *testing.T) {
	for name, f := range map[string]func() ([]byte, error){
		"sv 0":        func() ([]byte, error) { return SignedDigest(0, "D", anomalyPayload(t)) },
		"no topic":    func() ([]byte, error) { return SignedDigest(4, "", anomalyPayload(t)) },
		"array":       func() ([]byte, error) { return SignedDigest(4, "D", []any{}) },
		"nil payload": func() ([]byte, error) { return SignedDigest(4, "D", nil) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
