package mirror

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeMirror(t *testing.T, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		defer func() {
			if err != nil {
				t.Errorf("writing the fake answer: %v", err)
			}
		}()
		switch {
		case r.URL.Path == "/api/v1/topics/0.0.5/messages/7":
			_, err = fmt.Fprintf(w, `{"topic_id":"0.0.5","sequence_number":7,"consensus_timestamp":"1783072814.200941005","message":%q}`,
				base64.StdEncoding.EncodeToString([]byte(body)))
		case r.URL.Path == "/api/v1/topics/0.0.5/messages" && r.URL.Query().Get("sequencenumber") == "gt:0":
			// The public mirror refuses a sequence bound below 1 ("Invalid parameter: sequencenumber"), as testnet's
			// did on 2026-11-18; a reader that starts from the first message must ask for gte:1.
			w.WriteHeader(http.StatusBadRequest)
			_, err = fmt.Fprint(w, `{"_status":{"messages":[{"message":"Invalid parameter: sequencenumber"}]}}`)
		case r.URL.Path == "/api/v1/topics/0.0.5/messages" && r.URL.Query().Get("sequencenumber") == "gte:1":
			_, err = fmt.Fprintf(w, `{"messages":[{"sequence_number":1,"consensus_timestamp":"1783072800.000000001","message":%q}]}`,
				base64.StdEncoding.EncodeToString([]byte(body)))
		case r.URL.Path == "/api/v1/topics/0.0.5":
			_, err = fmt.Fprint(w, `{"memo":"carboni:testnet:topic-C","submit_key":{"_type":"ED25519","key":"ab"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestTheMirrorReadsAMessageAPageAndATopic(t *testing.T) {
	c := Client{Base: fakeMirror(t, `{"sv":1}`).URL}
	ctx := context.Background()
	m, ok, err := c.Message(ctx, "0.0.5", 7)
	if err != nil || !ok || string(m.Bytes) != `{"sv":1}` || m.ConsensusAt.Nanosecond() != 200941005 {
		t.Fatalf("%+v %v %v", m, ok, err)
	}
	if _, ok, err := c.Message(ctx, "0.0.5", 8); ok || err != nil {
		t.Fatalf("an absent message: %v %v", ok, err)
	}
	p, err := c.Page(ctx, "0.0.5", 0, "", 100)
	if err != nil || len(p) != 1 || p[0].Seq != 1 {
		t.Fatalf("page %+v %v", p, err)
	}
	ti, ok, err := c.Topic(ctx, "0.0.5")
	if err != nil || !ok || ti.SubmitKey != "ab" || !strings.Contains(ti.Memo, "topic-C") {
		t.Fatalf("topic %+v %v %v", ti, ok, err)
	}
}

// TWO MIRRORS MUST AGREE BYTE FOR BYTE (A2 §10.1): a different body at the same address is MIRROR_DISAGREES.
func TestTwoMirrorsThatDisagreeAreRefusedByName(t *testing.T) {
	ctx := context.Background()
	a, b := Client{Base: fakeMirror(t, `{"sv":1}`).URL}, Client{Base: fakeMirror(t, `{"sv":2}`).URL}
	if _, _, err := (Agreeing{a, a}).Message(ctx, "0.0.5", 7); err != nil {
		t.Fatalf("agreeing mirrors: %v", err)
	}
	if _, _, err := (Agreeing{a, b}).Message(ctx, "0.0.5", 7); !errors.Is(err, ErrDisagree) {
		t.Fatalf("a disagreement answered %v", err)
	}
	if _, err := (Agreeing{a, b}).Page(ctx, "0.0.5", 0, "", 100); !errors.Is(err, ErrDisagree) {
		t.Fatalf("a disagreeing page answered %v", err)
	}
}
