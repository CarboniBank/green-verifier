package mirror

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// A stretch's failures (A2 §10.1 mirror completeness). ErrBroken is continuity or the running hash failing on the
// mirror's own answer; ErrDisagree (above) is the end witness disagreeing with it; ErrPending is a stretch whose end no
// independent source witnesses yet — a state that clears, never a pass.
var (
	ErrBroken  = errors.New("the mirror's stretch is broken")
	ErrPending = errors.New("the stretch's end is not witnessed")
)

// PageSize is the mirror's page: its largest `limit`.
const PageSize = 100

// Witness is an independent source of a topic's running hash (A2 §10.1 end witness): a second mirror the trust root
// names, or a running hash the reader obtained from a consensus node's TopicInfoQuery.
type Witness interface {
	// Bound is the sequence a stretch on the topic is read to and compared at, where the witness is a fixed point; -1
	// where the witness answers at whatever message a stretch ends on.
	Bound(topicID string) int64
	// RunningHashAt is the topic's running hash after message seq; ok is false where the witness does not hold it.
	RunningHashAt(ctx context.Context, topicID string, seq int64) (hash []byte, ok bool, err error)
	// Name says what the witness is, for the report.
	Name() string
}

// MirrorWitness is a second mirror read for one message at a stretch's end, and the one after it.
type MirrorWitness struct {
	Source Source
	Base   string
}

func (m MirrorWitness) Bound(string) int64 { return -1 }

func (m MirrorWitness) RunningHashAt(ctx context.Context, topicID string, seq int64) ([]byte, bool, error) {
	if seq == 0 {
		return make([]byte, RunningHashSize), true, nil
	}
	msg, ok, err := m.Source.Message(ctx, topicID, seq)
	if err != nil || !ok {
		return nil, false, err
	}
	return msg.RunningHash, true, nil
}

func (m MirrorWitness) Name() string { return "the second mirror " + m.Base }

// Point is a topic's sequence number and running hash as a consensus node's TopicInfoQuery answered them.
type Point struct {
	Seq         int64
	RunningHash []byte
}

// Points are the reader's own TopicInfoQuery answers, by topic id: the command line's end witness (A2 §10.1).
type Points map[string]Point

func (p Points) Bound(topicID string) int64 {
	if pt, ok := p[topicID]; ok {
		return pt.Seq
	}
	return -1
}

func (p Points) RunningHashAt(_ context.Context, topicID string, seq int64) ([]byte, bool, error) {
	pt, ok := p[topicID]
	if !ok || pt.Seq != seq {
		return nil, false, nil
	}
	return pt.RunningHash, true, nil
}

func (p Points) Name() string { return "the reader's TopicInfoQuery" }

var topicIDForm = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ParsePoints reads a witness file: `{"<topic id>": {"sequence_number": N, "running_hash": "<base64 of 48 bytes>"}}`,
// every member required and no other.
func ParsePoints(b []byte) (Points, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("the witness file is not a JSON object: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("the witness file names no topic")
	}
	out := Points{}
	for id, v := range raw {
		if !topicIDForm.MatchString(id) {
			return nil, fmt.Errorf("the witness file's %q is not a topic id", id)
		}
		var p struct {
			Seq  *int64 `json:"sequence_number"`
			Hash string `json:"running_hash"`
		}
		d := json.NewDecoder(bytes.NewReader(v))
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil {
			return nil, fmt.Errorf("the witness for %s: %w", id, err)
		}
		h, err := base64.StdEncoding.DecodeString(p.Hash)
		if p.Seq == nil || *p.Seq < 0 || err != nil || len(h) != RunningHashSize {
			return nil, fmt.Errorf("the witness for %s needs a sequence_number ≥ 0 and a 48-byte base64 running_hash", id)
		}
		out[id] = Point{Seq: *p.Seq, RunningHash: h}
	}
	return out, nil
}

// Unwitnessed is the end of a stretch read on one mirror with no second source and no witness file (A2 §10.1, decision-log
// E337): the stretch ends at the mirror's last message, its continuity and running hashes still held. Compiled says the
// mirror is one this verifier carries as Hedera's own (trustroot.Compiled), not one only the registry's trust root names.
type Unwitnessed struct {
	Base     string
	Compiled bool
}

func (u Unwitnessed) Bound(string) int64 { return -1 }

func (u Unwitnessed) RunningHashAt(context.Context, string, int64) ([]byte, bool, error) {
	return nil, false, nil
}

func (u Unwitnessed) Name() string {
	if u.Compiled {
		return "no second source witnessed it — read from " + u.Base + ", a mirror compiled into this verifier"
	}
	return "no second source witnessed it — read from " + u.Base + ", a mirror only the registry's trust root names, not one compiled into this verifier as Hedera's"
}

// Stretch is one topic read from its first message to its witnessed end.
type Stretch struct {
	TopicID  string
	Messages []Message
	End      int64  // the last message's sequence, 0 for an empty topic
	Witness  string // what witnessed the end
	// NullHashFrom is the first message a compiled-in Hedera mirror served with no running hash, 0 when every message
	// carried one: from there the stretch rests on continuity and the compiled host (A2 §10.1, decision-log E337 point 4).
	NullHashFrom int64
	// Scheduled are the messages whose running hash recomputed at their triggering schedule act's instant, not at the
	// instant the mirror serves (A2 §10.1, decision-log E346).
	Scheduled []ScheduledMessage
}

// ScheduledMessage is a HIP-423 scheduled message in a stretch: its sequence and the consensus instant of the
// SCHEDULESIGN or SCHEDULECREATE whose handling executed it, the instant its running hash commits to.
type ScheduledMessage struct {
	Seq     int64
	Trigger string
}

// TriggerOffset is how far a scheduled message's own consensus instant follows its trigger's: a node stamps each record
// of a stack at the top-level transaction's instant plus its place after it, and the scheduled submit is the first record
// the ScheduleSign or ScheduleCreate dispatches (A2 §10.1, decision-log E346). The running hash authenticates the
// trigger's instant, so this rule is what authenticates the message's: its instant is the hashed one plus this, exactly.
const TriggerOffset = time.Nanosecond

// formatConsensus writes an instant in the mirror's `seconds.nanoseconds`.
func formatConsensus(t time.Time) string { return fmt.Sprintf("%d.%09d", t.Unix(), t.Nanosecond()) }

// scheduledInstant is the trigger's instant where m is a scheduled message whose running hash recomputes there, and ""
// where m is not a scheduled message or the mirror cannot say how it executed — a running hash that does not recompute
// at its served instant then breaks the stretch as before. The trigger the mirror names must be exactly TriggerOffset
// before m's served instant and after the previous message's (prevAt; zero for the first): any other instant breaks the
// stretch, so the mirror chooses nothing. A scheduled message that does not recompute at its trigger's instant breaks it
// too, by name (decision-log E346).
func scheduledInstant(ctx context.Context, src Source, prev []byte, prevAt time.Time, m Message) (string, error) {
	r, ok := src.(ScheduleReader)
	if !ok {
		return "", nil
	}
	ex, err := r.Execution(ctx, m.TopicID, m.Consensus)
	if err != nil {
		return "", fmt.Errorf("%w: running hash — topic %s's message %d does not recompute at its instant, and how it executed is not placed: %v",
			ErrBroken, m.TopicID, m.Seq, err)
	}
	if !ex.Scheduled {
		return "", nil
	}
	served, err := ParseConsensus(m.Consensus)
	if err != nil {
		return "", fmt.Errorf("%w: running hash — %v", ErrBroken, err)
	}
	if want := formatConsensus(served.Add(-TriggerOffset)); ex.Trigger != want {
		return "", fmt.Errorf("%w: running hash — topic %s's scheduled message %d is served at %s, so its trigger is at %s; the mirror names %s",
			ErrBroken, m.TopicID, m.Seq, m.Consensus, want, ex.Trigger)
	}
	if !served.Add(-TriggerOffset).After(prevAt) {
		return "", fmt.Errorf("%w: running hash — topic %s's scheduled message %d's trigger %s is not after the previous message's instant",
			ErrBroken, m.TopicID, m.Seq, ex.Trigger)
	}
	at := m
	at.Consensus = ex.Trigger
	h, err := RunningHash(prev, at)
	if err != nil {
		return "", fmt.Errorf("%w: running hash — %v", ErrBroken, err)
	}
	if !bytes.Equal(h, m.RunningHash) {
		return "", fmt.Errorf("%w: running hash — topic %s's message %d, executed by schedule %s, recomputes neither at its instant %s nor at its trigger's %s (its bytes, payer, instant or number are not the ones consensus ordered)",
			ErrBroken, m.TopicID, m.Seq, ex.Schedule, m.Consensus, ex.Trigger)
	}
	return ex.Trigger, nil
}

// Compiled reports whether a witness is the unwitnessed end of a mirror compiled into the verifier as Hedera's.
func Compiled(w Witness) bool {
	u, ok := w.(Unwitnessed)
	return ok && u.Compiled
}

// ReadTopic reads a topic from its first message in pages and holds it to A2 §10.1's four checks: every message read
// (none skipped here: the caller parses each), the sequence contiguous from 1, each running hash recomputed from its
// predecessor's (version 3), and the end's running hash equal to the witness's. With a fixed point the stretch ends at
// the point's sequence; with a second mirror it ends at the first mirror's last message, and the second must hold that
// message with the same running hash and nothing after it. There is no cap: a topic is read whole.
func ReadTopic(ctx context.Context, src Source, w Witness, topicID string) (Stretch, error) {
	return ReadTopicOn(ctx, src, w, topicID, Compiled(w))
}

// ReadTopicOn is ReadTopic with whether the mirror read is one compiled into the verifier as Hedera's stated, where the
// witness alone does not say it (a witness file over a compiled host). Only on such a mirror may a message lack its
// running hash (decision-log E337 point 4): the stretch then rests on continuity from that message on, NullHashFrom names
// it, and an end compared with a witness is compared with the hash the mirror served, so a missing one disagrees.
func ReadTopicOn(ctx context.Context, src Source, w Witness, topicID string, hederaHost bool) (Stretch, error) {
	s := Stretch{TopicID: topicID}
	if w == nil {
		return s, fmt.Errorf("%w: topic %s — no independent running hash was given (the trust root names one mirror, and no TopicInfoQuery witness file)", ErrPending, topicID)
	}
	bound := w.Bound(topicID)
	prev := make([]byte, RunningHashSize)
	var after int64
	var prevAt time.Time // the previous message's consensus instant: a scheduled message's trigger must follow it
	for done := bound == 0; !done; {
		page, err := src.Page(ctx, topicID, after, "", PageSize)
		if err != nil {
			return s, err
		}
		for _, m := range page {
			if bound >= 0 && m.Seq > bound {
				done = true
				break
			}
			if m.Seq != after+1 {
				return s, fmt.Errorf("%w: continuity — topic %s's message %d follows message %d", ErrBroken, topicID, m.Seq, after)
			}
			if m.TopicID != topicID {
				return s, fmt.Errorf("%w: message %d was served as topic %s's but names %s", ErrBroken, m.Seq, topicID, m.TopicID)
			}
			at, err := ParseConsensus(m.Consensus)
			if err != nil {
				return s, fmt.Errorf("%w: %v", ErrBroken, err)
			}
			if len(m.RunningHash) == 0 && s.NullHashFrom == 0 {
				if !hederaHost {
					return s, fmt.Errorf("%w: running hash — topic %s's message %d was served with no running hash, by a mirror not compiled into this verifier as Hedera's",
						ErrBroken, topicID, m.Seq)
				}
				s.NullHashFrom = m.Seq
			}
			h := m.RunningHash
			if s.NullHashFrom == 0 {
				var err error
				if h, err = RunningHash(prev, m); err != nil {
					return s, fmt.Errorf("%w: running hash — %v", ErrBroken, err)
				}
				if !bytes.Equal(h, m.RunningHash) {
					trigger, err := scheduledInstant(ctx, src, prev, prevAt, m)
					if err != nil {
						return s, err
					}
					if trigger == "" {
						return s, fmt.Errorf("%w: running hash — topic %s's message %d does not recompute from message %d's (its bytes, payer, instant or number are not the ones consensus ordered)",
							ErrBroken, topicID, m.Seq, after)
					}
					h = m.RunningHash
					s.Scheduled = append(s.Scheduled, ScheduledMessage{Seq: m.Seq, Trigger: trigger})
				}
			}
			s.Messages = append(s.Messages, m)
			prev, after, prevAt = h, m.Seq, at
			if after == bound {
				done = true
				break
			}
		}
		if len(page) < PageSize {
			done = true
		}
	}
	s.End = after
	if bound > after {
		return s, fmt.Errorf("%w: %s states topic %s at message %d; the mirror holds it only to message %d — re-run once the mirror has it",
			ErrPending, w.Name(), topicID, bound, after)
	}
	if _, ok := w.(Unwitnessed); ok {
		s.Witness = w.Name()
		return s, nil
	}
	want, ok, err := w.RunningHashAt(ctx, topicID, after)
	if err != nil {
		return s, err
	}
	if !ok {
		return s, fmt.Errorf("%w: %s does not hold topic %s's message %d yet — re-run once it does", ErrPending, w.Name(), topicID, after)
	}
	if len(prev) == 0 || !bytes.Equal(want, prev) {
		return s, fmt.Errorf("%w: topic %s's running hash after message %d is not the one %s states: the stretch is not the ledger's",
			ErrDisagree, topicID, after, w.Name())
	}
	if bound < 0 {
		if _, more, err := w.RunningHashAt(ctx, topicID, after+1); err != nil {
			return s, err
		} else if more {
			return s, fmt.Errorf("%w: %s holds topic %s's message %d, past the first mirror's end — re-run once both hold it",
				ErrPending, w.Name(), topicID, after+1)
		}
	}
	s.Witness = w.Name()
	return s, nil
}
