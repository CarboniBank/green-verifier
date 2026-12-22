package mirror

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// topicR is testnet's Topic R 0.0.11770937 as the public mirror answered every read of it on 2026-12-07: five messages,
// each submitted by a HIP-423 schedule executed by an EgyptERA ScheduleSign, and the transaction and schedule records
// the reader consulted. Recorded through Client, so each key is the request URI the reader sends.
const topicR = "0.0.11770937"

const topicRFixture = "testdata/testnet_topic_r_0.0.11770937.json"

func recorded(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(topicRFixture)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// serve answers each recorded request URI with its recorded body, and anything else 404.
func serve(t *testing.T, answers map[string]json.RawMessage) Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := answers[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(b); err != nil {
			t.Errorf("serving %s: %v", r.URL, err)
		}
	}))
	t.Cleanup(srv.Close)
	return Client{Base: srv.URL}
}

const topicRPage = "/api/v1/topics/0.0.11770937/messages?limit=100&order=asc&sequencenumber=gte%3A1"

// edit rewrites one recorded answer as decoded JSON.
func edit(t *testing.T, answers map[string]json.RawMessage, uri string, f func(map[string]any)) {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(answers[uri], &v); err != nil {
		t.Fatalf("%s: %v", uri, err)
	}
	f(v)
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	answers[uri] = b
}

// member is v[key][i] as an object, failing the test where the recorded shape is not that.
func member(t *testing.T, v map[string]any, key string, i int) map[string]any {
	t.Helper()
	list, ok := v[key].([]any)
	if !ok || i >= len(list) {
		t.Fatalf("the recorded answer has no %s[%d]", key, i)
	}
	o, ok := list[i].(map[string]any)
	if !ok {
		t.Fatalf("the recorded %s[%d] is not an object", key, i)
	}
	return o
}

func lastHash(t *testing.T, answers map[string]json.RawMessage) Points {
	t.Helper()
	var page struct {
		Messages []wire `json:"messages"`
	}
	if err := json.Unmarshal(answers[topicRPage], &page); err != nil {
		t.Fatal(err)
	}
	last := page.Messages[len(page.Messages)-1]
	h, err := base64.StdEncoding.DecodeString(last.RunningHash)
	if err != nil {
		t.Fatal(err)
	}
	return Points{topicR: {Seq: last.SequenceNumber, RunningHash: h}}
}

// Every scheduled message's running hash commits to the consensus instant of the ScheduleSign that executed it, which the
// ledger records one nanosecond before the instant the mirror serves for the message; the reader finds that act on the
// ledger and recomputes there (A2 §10.1, decision-log E346).
func TestAScheduledTopicRecomputesAtItsTriggeringScheduleSign(t *testing.T) {
	answers := recorded(t)
	s, err := ReadTopic(context.Background(), serve(t, answers), lastHash(t, answers), topicR)
	if err != nil {
		t.Fatal(err)
	}
	want := []ScheduledMessage{{1, "1796611505.604357104"}, {2, "1796611713.204270069"}, {3, "1796611923.324147051"},
		{4, "1796612074.825141372"}, {5, "1796612404.584208104"}}
	if s.End != 5 || len(s.Scheduled) != len(want) {
		t.Fatalf("end %d, scheduled %+v", s.End, s.Scheduled)
	}
	for i, w := range want {
		if s.Scheduled[i] != w {
			t.Errorf("message %d: %+v, want %+v", i+1, s.Scheduled[i], w)
		}
	}
	// None of them recomputes at the instant the mirror serves.
	prev := make([]byte, RunningHashSize)
	for _, m := range s.Messages {
		h, err := RunningHash(prev, m)
		if err != nil {
			t.Fatal(err)
		}
		if string(h) == string(m.RunningHash) {
			t.Errorf("message %d recomputes at its served instant; the fixture no longer shows the defect", m.Seq)
		}
		prev = m.RunningHash
	}
}

func TestAScheduledStretchThatDoesNotRecomputeStillBreaks(t *testing.T) {
	broken := func(name string, answers map[string]json.RawMessage, wantText string) {
		t.Helper()
		_, err := ReadTopic(context.Background(), serve(t, answers), lastHash(t, recorded(t)), topicR)
		if !errors.Is(err, ErrBroken) || !strings.Contains(err.Error(), wantText) {
			t.Errorf("%s: answered %v", name, err)
		}
	}

	// A message's bytes altered: it recomputes at neither instant.
	a := recorded(t)
	edit(t, a, topicRPage, func(v map[string]any) {
		member(t, v, "messages", 2)["message"] = base64.StdEncoding.EncodeToString([]byte(`{"forged":true}`))
	})
	broken("an altered scheduled message", a, "message 3, executed by schedule 0.0.11771074, recomputes neither")

	// The ledger's record of the message's transaction says it was not scheduled: the trigger's instant is not its own.
	a = recorded(t)
	edit(t, a, "/api/v1/transactions?timestamp=1796611713.204270070", func(v map[string]any) {
		member(t, v, "transactions", 0)["scheduled"] = false
	})
	broken("a message whose transaction is not scheduled", a, "message 2 does not recompute from message 1's")

	// The nearest ScheduleSign's schedule executed at another instant: it is not this message's trigger.
	a = recorded(t)
	edit(t, a, "/api/v1/schedules/0.0.11771087", func(v map[string]any) { v["executed_timestamp"] = "1796612074.825141374" })
	broken("a trigger whose schedule executed elsewhere", a, "not at the message's instant")

	// A schedule that waits for expiry is not placed.
	a = recorded(t)
	edit(t, a, "/api/v1/schedules/0.0.11771012", func(v map[string]any) { v["wait_for_expiry"] = true })
	broken("a schedule waiting for expiry", a, "waits for expiry")

	// The mirror cannot answer how the message executed: not placed, never passed.
	a = recorded(t)
	delete(a, "/api/v1/transactions?timestamp=1796611923.324147052")
	broken("no transaction record", a, "lists no transaction at 1796611923.324147052")

	// A source that cannot say how a message executed fails the stretch as before.
	answers := recorded(t)
	msgs, err := serve(t, answers).Page(context.Background(), topicR, 0, "", PageSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTopic(context.Background(), listed(msgs), lastHash(t, answers), topicR); !errors.Is(err, ErrBroken) ||
		!strings.Contains(err.Error(), "message 1 does not recompute from message 0's") {
		t.Errorf("a source with no transaction records answered %v", err)
	}
}

func TestAgreeingMirrorsPlaceAScheduledMessageOnlyTogether(t *testing.T) {
	answers := recorded(t)
	both := Agreeing{serve(t, answers), serve(t, answers)}
	if _, err := ReadTopic(context.Background(), both, lastHash(t, answers), topicR); err != nil {
		t.Fatalf("two agreeing mirrors: %v", err)
	}
	other := recorded(t)
	// The second mirror names another trigger for message 4: the two disagree.
	edit(t, other, "/api/v1/transactions?limit=10&order=desc&timestamp=lt%3A1796612074.825141373", func(v map[string]any) {
		member(t, v, "transactions", 0)["result"] = "INVALID_SIGNATURE"
	})
	if _, err := ReadTopic(context.Background(), Agreeing{serve(t, answers), serve(t, other)}, lastHash(t, answers), topicR); !errors.Is(err, ErrBroken) {
		t.Errorf("a second mirror that places message 4 differently answered %v", err)
	}
}

// A mirror that moves a scheduled message's served instant cannot keep it passing by naming the real trigger: the
// trigger is held to exactly TriggerOffset before the served instant, so the running hash authenticates the served one.
func TestAMirrorCannotMoveAScheduledMessagesInstant(t *testing.T) {
	a := recorded(t)
	const real, moved = "1796611923.324147052", "1796611923.324147057"
	edit(t, a, topicRPage, func(v map[string]any) { member(t, v, "messages", 2)["consensus_timestamp"] = moved })
	a["/api/v1/transactions?timestamp="+moved] = a["/api/v1/transactions?timestamp="+real]
	edit(t, a, "/api/v1/transactions?timestamp="+moved, func(v map[string]any) { member(t, v, "transactions", 0)["consensus_timestamp"] = moved })
	a["/api/v1/transactions?limit=10&order=desc&timestamp=lt%3A"+moved] = a["/api/v1/transactions?limit=10&order=desc&timestamp=lt%3A"+real]
	edit(t, a, "/api/v1/schedules/0.0.11771074", func(v map[string]any) { v["executed_timestamp"] = moved })
	_, err := ReadTopic(context.Background(), serve(t, a), lastHash(t, a), topicR)
	if !errors.Is(err, ErrBroken) || !strings.Contains(err.Error(), "so its trigger is at 1796611923.324147056; the mirror names 1796611923.324147051") {
		t.Errorf("a moved instant answered %v", err)
	}
}

// executions is a listed ledger whose messages a test declares scheduled, each with the trigger its mirror names.
type executions struct {
	listed
	triggers map[int64]string
}

func (e executions) Execution(_ context.Context, _ string, consensus string) (Execution, error) {
	for _, m := range e.listed {
		if m.Consensus == consensus {
			if tr, ok := e.triggers[m.Seq]; ok {
				return Execution{Scheduled: true, Trigger: tr, Schedule: "0.0.77"}, nil
			}
			return Execution{}, nil
		}
	}
	return Execution{}, errors.New("no such message")
}

// scheduledLedger is n messages one second apart; message k's running hash is computed at hashedAt[k] where given (its
// served instant otherwise).
func scheduledLedger(t *testing.T, hashedAt map[int64]string) listed {
	t.Helper()
	out := make(listed, 3)
	prev := make([]byte, RunningHashSize)
	for i := range out {
		m := Message{TopicID: "0.0.5", Seq: int64(i + 1), Consensus: fmt.Sprintf("17830728%02d.000000005", i),
			Bytes: []byte(fmt.Sprintf(`{"n":%d}`, i+1)), PayerAccountID: "0.0.1234", RunningHashVersion: RunningHashVersion}
		hashed := m
		if h, ok := hashedAt[m.Seq]; ok {
			hashed.Consensus = h
		}
		h, err := RunningHash(prev, hashed)
		if err != nil {
			t.Fatal(err)
		}
		m.RunningHash, prev = h, h
		out[i] = m
	}
	return out
}

func TestATriggerIsExactlyOneNanosecondBeforeItsMessageAndAfterThePrevious(t *testing.T) {
	end := func(l listed) Points { return Points{"0.0.5": {Seq: 3, RunningHash: l[2].RunningHash}} }

	// The honest case: hashed one nanosecond before the served instant.
	honest := scheduledLedger(t, map[int64]string{2: "1783072801.000000004"})
	if s, err := read(t, executions{honest, map[int64]string{2: "1783072801.000000004"}}, end(honest)); err != nil || len(s.Scheduled) != 1 {
		t.Fatalf("an honest scheduled message: %+v %v", s.Scheduled, err)
	}

	// Hashed, and named, two nanoseconds before: the hash recomputes there, but no node stamps a scheduled child so.
	two := scheduledLedger(t, map[int64]string{2: "1783072801.000000003"})
	if _, err := read(t, executions{two, map[int64]string{2: "1783072801.000000003"}}, end(two)); !errors.Is(err, ErrBroken) ||
		!strings.Contains(err.Error(), "so its trigger is at 1783072801.000000004; the mirror names 1783072801.000000003") {
		t.Errorf("a trigger two nanoseconds before answered %v", err)
	}

	// Served one nanosecond after the previous message, hashed at the previous message's own instant.
	l := scheduledLedger(t, map[int64]string{2: "1783072800.000000005"})
	l[1].Consensus = "1783072800.000000006"
	prev := l[0].RunningHash
	for i := 1; i < 3; i++ {
		at := l[i]
		if i == 1 {
			at.Consensus = "1783072800.000000005"
		}
		h, err := RunningHash(prev, at)
		if err != nil {
			t.Fatal(err)
		}
		l[i].RunningHash, prev = h, h
	}
	if _, err := read(t, executions{l, map[int64]string{2: "1783072800.000000005"}}, end(l)); !errors.Is(err, ErrBroken) ||
		!strings.Contains(err.Error(), "is not after the previous message's instant") {
		t.Errorf("a trigger at the previous message's instant answered %v", err)
	}
}
