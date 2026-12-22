package open

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
)

// topicScan is one whole topic read once, every message parsed, in consensus order.
type topicScan struct {
	evs []event
	err error
}

// topic reads a topic whole, once per run: every message the mirror holds, parsed. A message that does not parse makes
// the read an error naming it (MalformedError): the stretch decides nothing over it. The certificate walk's horizons (A2 §10.1 P5–P7) and Topic R's acts read it.
func (w *World) topic(ctx context.Context, topicID string) ([]event, error) {
	if w.scans == nil {
		w.scans = map[string]*topicScan{}
	}
	if s, ok := w.scans[topicID]; ok {
		return s.evs, s.err
	}
	s := &topicScan{}
	var bad *MalformedError
	s.err = w.scan(ctx, topicID, "", func(m mirror.Message) bool {
		env, p, err := parse(m.Bytes)
		if err != nil {
			bad = w.malformed(ctx, m, env, err, topicID != w.Root.Topics["A"])
			return false
		}
		s.evs = append(s.evs, event{msg: m, env: env, payload: p})
		return true
	})
	if s.err == nil && bad != nil {
		s.err, s.evs = bad, nil
	}
	w.scans[topicID] = s
	return s.evs, s.err
}

// platformD is every Topic D event of a type that the registry recorded: at the sv this verifier reads and signed under
// the issuer key in force at its own consensus (A2 §3.4). An event that is neither is not the registry's act.
func (w *World) platformD(ctx context.Context, eventType string) ([]event, error) {
	evs, err := w.TopicD(ctx)
	if err != nil {
		return nil, err
	}
	var out []event
	for _, e := range evs {
		if stmt.Str(e.payload, "event_type") != eventType {
			continue
		}
		if err := w.wanted(ctx, e, "D", TopicDSV, eventType); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// platformB is every Topic B event of a kind, signed under the issuer key at its consensus.
func (w *World) platformB(ctx context.Context, kind string) ([]event, error) {
	evs, err := w.topic(ctx, w.Root.Topics["B"])
	if err != nil {
		return nil, err
	}
	var out []event
	for _, e := range evs {
		if stmt.Str(e.payload, "event") != kind {
			continue
		}
		if err := w.wanted(ctx, e, "B", TopicBSV, kind); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// TopicBSV and TopicCSV are the Topic B and Topic C envelope sv this verifier reads (A2 §3.2, §3.3), the registry's
// `outbox.TopicBSV` and `outbox.TopicCSV`. Each is the version whose actor_sig signs the document {sv, topic, payload}
// (A2 §2); a message at another is refused by name.
const (
	TopicBSV = 3
	TopicCSV = 2
)

// WrongSVError is a message of a kind a scan wants that is not at its topic's current sv (A2 §2: refused by name, never
// read by an earlier shape and never passed over). A scan holding one decides nothing, so every line resting on it FAILs.
type WrongSVError struct {
	TopicID, Kind, Topic, Letter string
	Seq, SV                      int64
	Want                         int
}

func (e *WrongSVError) Error() string {
	return fmt.Sprintf("message %d of topic %s is a %s at Topic %s envelope sv %d; this verifier reads Topic %s sv %d only and refuses it by name: the scan through it decides nothing",
		e.Seq, e.TopicID, e.Kind, e.Topic, e.SV, e.Letter, e.Want)
}

// wanted holds a message of a kind a scan wants on a registry topic to that topic's letter, its current sv and the issuer
// key in force at its consensus. A message that fails any of them is not skipped: the scan answers its error.
func (w *World) wanted(ctx context.Context, e event, letter string, sv int, kind string) error {
	if e.env.SV != int64(sv) || e.env.Topic != letter {
		return &WrongSVError{TopicID: e.msg.TopicID, Seq: e.msg.Seq, Kind: kind, Topic: e.env.Topic, SV: e.env.SV, Want: sv, Letter: letter}
	}
	if k, kerr := w.IssuerKeyAt(ctx, e.msg.ConsensusAt); kerr != nil || !envelopeSigned(k, e.env) {
		return fmt.Errorf("message %d of topic %s is a %s not signed under the issuer key in force at its consensus: the registry's topic carries no other, and the scan through it decides nothing", e.msg.Seq, e.msg.TopicID, kind)
	}
	return nil
}

// rAct is a Topic R act read from an epoch of the root's chain, signed by EG-ERA's registered key, a member of its epoch.
type rAct struct {
	event
	topicID string
}

// eraActs is every Topic R act of the given types on every epoch the root's chain reaches, at the sv this verifier reads
// and signed by EG-ERA's registered key (A2 §3.6): an act signed by the epoch's other shard is not EgyptERA's.
func (w *World) eraActs(ctx context.Context, types ...string) ([]rAct, error) {
	eps, err := w.Epochs(ctx)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, t := range types {
		want[t] = true
	}
	var out []rAct
	for _, ep := range eps {
		evs, err := w.topic(ctx, ep.TopicID)
		if err != nil {
			return nil, err
		}
		for _, e := range evs {
			if !want[stmt.Str(e.payload, "event_type")] {
				continue
			}
			if e.env.SV != ApprovalSV || e.env.Topic != "R" {
				return nil, &WrongSVError{TopicID: ep.TopicID, Seq: e.msg.Seq, Kind: stmt.Str(e.payload, "event_type"), Topic: e.env.Topic, SV: e.env.SV, Want: ApprovalSV, Letter: "R"}
			}
			// An act its epoch's Carboni-held shard signed is not EgyptERA's act, grant or restriction alike: it is not one.
			if !w.eraSigned(ctx, e.env, e.msg.ConsensusAt, ep.Keys) {
				// A key EgyptERA shares with another account credits no act at all: the scan decides nothing.
				var shared *SharedKeyError
				if _, _, kerr := w.AccountKeyAt(ctx, "EG-ERA", e.msg.ConsensusAt); errors.As(kerr, &shared) {
					return nil, shared
				}
				continue
			}
			out = append(out, rAct{event: e, topicID: ep.TopicID})
		}
	}
	return out, nil
}

// horizon is a stretch's status line (A2 §10.1): none up to the last message read on a topic, which closes nothing.
func (w *World) horizon(ctx context.Context, topicID string) string {
	evs, err := w.topic(ctx, topicID)
	if err != nil || len(evs) == 0 {
		return fmt.Sprintf("topic %s holds no message yet — a horizon", topicID)
	}
	last := evs[len(evs)-1].msg
	return fmt.Sprintf("up to consensus %s (message %d of topic %s) — a horizon: a later message can still change it", last.Consensus, last.Seq, topicID)
}

// pointerLine is what a file's pointer to one anchored message must resolve to.
type pointerLine struct {
	step, member, letter, want string
}

// pointed reads the message a file's pointer names (A4 §4.5's one shape) and holds it to what the walk expects: the
// topic and network the trust root names, a message there, the event type, the sv this verifier reads, and the
// signature the topic's rule names — the issuer key for B and D, EG-ERA's registered key for an act on a Topic R epoch.
// A pointer the file does not carry is INCOMPLETE, named. ok is false with a line written.
func (w *World) pointed(ctx context.Context, r *Report, pl pointerLine, p map[string]any) (event, bool) {
	if p == nil {
		r.add(pl.step, Incomplete, "", "the file carries no %s, which this step needs: the holder's verification file (GET /v1/gc-batches/{id}/verification-file, A4 §4.1a) carries it", pl.member)
		return event{}, false
	}
	if why := w.pointerShape(p, pl.letter); why != "" {
		r.add(pl.step, Fail, "", "the %s pointer %s", pl.member, why)
		return event{}, false
	}
	topicID := stmt.Str(p, "topic_id")
	seq, ok := stmt.Int(p, "seq")
	onRoot, keys, rerr := w.onRoot(ctx, pl.letter, topicID)
	if rerr != nil {
		r.add(pl.step, failed(rerr), mirrorCode(rerr), "reading Topic R's chain from %s for the %s pointer: %v", w.Root.TopicRGenesis, pl.member, rerr)
		return event{}, false
	}
	if !onRoot || !ok {
		r.add(pl.step, Fail, CodeAnchorOffRoot, "the %s pointer names %s/%v, not a message on the trust root's Topic %s", pl.member, topicID, p["seq"], pl.letter)
		return event{}, false
	}
	ev, found, err := w.read(ctx, topicID, seq)
	switch {
	case err != nil && !found:
		r.add(pl.step, failed(err), mirrorCode(err), "reading the %s at %s/%d: %v", pl.member, topicID, seq, err)
		return event{}, false
	case !found:
		r.add(pl.step, Unverifiable, "", "the mirror holds no message at %s/%d (the %s) yet", topicID, seq, pl.member)
		return event{}, false
	case err != nil:
		r.add(pl.step, Fail, "", "the %s at %s/%d: %v", pl.member, topicID, seq, err)
		return event{}, false
	}
	kind := stmt.Str(ev.payload, "event_type")
	if pl.letter == "B" {
		kind = stmt.Str(ev.payload, "event")
	}
	if kind != pl.want || ev.env.Topic != pl.letter {
		r.add(pl.step, Fail, "", "the %s at %s/%d is a %s, not a %s", pl.member, topicID, seq, kind, pl.want)
		return event{}, false
	}
	switch pl.letter {
	case "R":
		if ev.env.SV != ApprovalSV || !w.eraSigned(ctx, ev.env, ev.msg.ConsensusAt, keys) {
			r.add(pl.step, Fail, "", "the %s at %s/%d is not a Topic R sv %d act signed by EG-ERA's registered key, a member of its epoch%s", pl.member, topicID, seq, ApprovalSV, w.eraWhy(ctx, ev.msg.ConsensusAt))
			return event{}, false
		}
	default:
		if pl.letter == "B" && ev.env.SV != TopicBSV {
			r.add(pl.step, Fail, "", "the %s at %s/%d is at Topic B sv %d; this verifier reads sv %d only", pl.member, topicID, seq, ev.env.SV, TopicBSV)
			return event{}, false
		}
		if pl.letter == "D" && ev.env.SV != TopicDSV {
			r.add(pl.step, Fail, "", "the %s at %s/%d is at Topic D sv %d; this verifier reads sv %d only", pl.member, topicID, seq, ev.env.SV, TopicDSV)
			return event{}, false
		}
		k, kerr := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
		if kerr != nil || !envelopeSigned(k, ev.env) {
			r.add(pl.step, failed(kerr), mirrorCode(kerr), "the %s at %s/%d is not signed under the issuer key in force at its consensus", pl.member, topicID, seq)
			return event{}, false
		}
	}
	return ev, true
}

// scanLine writes a whole-topic read's failure under step and answers true when there was one.
func scanLine(r *Report, step, what string, err error) bool {
	switch {
	case err == nil:
		return false
	case pending(err):
		r.add(step, Unverifiable, "", "%s: %v", what, err)
	default:
		r.add(step, failed(err), mirrorCode(err), "reading %s: %v", what, err)
	}
	return true
}

// instant parses an RFC 3339 member.
func instant(m map[string]any, k string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, stmt.Str(m, k))
	return t.UTC(), err == nil
}
