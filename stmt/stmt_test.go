package stmt

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/CarboniBank/green-verifier/canonical"
)

// A3 §6.1's published statement and A2 §3.3's published Topic C envelope, held byte for byte on this side of the
// module boundary. testdata/ holds the spec's bytes; the registry's tree checks they are still the spec's.
const statementHash = "sha256:c221627ace31a20152a76953ddd557b7d89ecef99f4d1d47daeb1fd62fabc595"

func TestTheStatementVectorHashesToItsPublishedHash(t *testing.T) {
	b, err := os.ReadFile("../testdata/statement-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	hashed, err := HashedOf(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(hashed) != string(b) {
		t.Fatal("the published statement is not already its own canonical hashed form")
	}
	if h := Hash(hashed); h != statementHash {
		t.Fatalf("statement_hash %s, A3 §6.1 publishes %s", h, statementHash)
	}
	// The served form's three excluded members drop out.
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	doc["statement_hash"], doc["issuer_sig"], doc["hcs_anchor"] = statementHash, "ed25519:x", nil
	served, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	back, err := HashedOf(served)
	if err != nil || string(back) != string(b) {
		t.Fatalf("the served form does not reduce to the hashed bytes: %v", err)
	}
}

func TestTheEchoRebuiltFromTheStatementIsThePublishedTopicCPayload(t *testing.T) {
	b, err := os.ReadFile("../testdata/statement-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	env, err := os.ReadFile("../testdata/topic-c-envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	a, ok := AnchorOf(doc, statementHash)
	if !ok {
		t.Fatal("the published statement carries no cancelled_serials array")
	}
	got, err := canonical.Marshal(PayloadOf(a))
	if err != nil {
		t.Fatal(err)
	}
	var e struct {
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	v, err := canonical.Parse(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	want, err := canonical.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("the echo is not A2 §3.3's payload\n got %s\nwant %s", got, want)
	}
}
