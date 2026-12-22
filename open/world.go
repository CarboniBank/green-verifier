package open

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/didres"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/multibase"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/trustroot"
)

// World is what every walk reads: the pinned trust root and the mirror, with the topic scans each walk shares read
// once.
type World struct {
	Root trustroot.Root
	// Source answers single fetches (A2 §10.1 P3, P4), from every mirror the root names, byte for byte alike.
	Source mirror.Source
	// Pages is the mirror a stretch is read from, in pages (the root's first); nil reads Source.
	Pages mirror.Source
	// Witness is the stretches' end witness: the root's second mirror, the reader's TopicInfoQuery answers, or
	// mirror.Unwitnessed for a run on one mirror with neither (A2 §10.1, decision-log E337). With nil, no stretch is
	// witnessed and every line resting on one is UNVERIFIABLE: Run never leaves it nil.
	Witness mirror.Witness
	// HederaHost says the mirror the stretches are read from is one compiled into this verifier as Hedera's
	// (trustroot.Compiled): only there may a message lack its running hash (decision-log E337 point 4).
	HederaHost bool
	// Record is a statement's verification record (A4 §4.1a; A3 §6.4, the PDF's second attachment), supplied by the
	// holder beside the statement: S6b reads its cancellation records and its certificates' data. nil when none was.
	Record []byte

	didVersions []didres.Version
	didErr      error
	didRead     bool

	topicD     []event
	topicDRead bool
	topicDErr  error

	// stretches are the topics read whole and held to the four checks, each once per run.
	stretches map[string]*stretchRead

	// The certificate walk's whole-topic reads (A2 §10.1 stretches P5–P7 and Topic R's acts), each read once.
	scans map[string]*topicScan
}

// event is one parsed envelope and where it was read.
type event struct {
	msg     mirror.Message
	env     envelope
	payload map[string]any
}

type envelope struct {
	SV         int64
	Nonce      string
	Topic      string
	Actor      string
	ActorSig   string
	RecordHash string
	Payload    any
}

type stretchRead struct {
	s   mirror.Stretch
	err error
}

// parse reads an envelope (A2 §2) from a message's bytes: what it can, and the shape error when the message is not one
// — not canonical JSON, not an object, or a member §2 requires missing or of the wrong type (an integer sv, the topic,
// nonce, actor_sig and record_hash as strings, the payload an object). A message that fails here is never skipped by a
// stretch: it is MALFORMED (malformed), which is invalid and named.
func parse(b []byte) (envelope, map[string]any, error) {
	v, err := canonical.Parse(b)
	if err != nil {
		return envelope{}, nil, fmt.Errorf("the message is not canonical JSON: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return envelope{}, nil, errors.New("the message is not an envelope")
	}
	sv, svOK := stmt.Int(m, "sv")
	env := envelope{SV: sv, Nonce: stmt.Str(m, "nonce"), Topic: stmt.Str(m, "topic"), Actor: stmt.Str(m, "actor"), ActorSig: stmt.Str(m, "actor_sig"),
		RecordHash: stmt.Str(m, "record_hash"), Payload: m["payload"]}
	p := stmt.Obj(m, "payload")
	var missing []string
	if !svOK {
		missing = append(missing, "an integer sv")
	}
	for _, k := range []string{"topic", "nonce", "actor_sig", "record_hash"} {
		if _, isStr := m[k].(string); !isStr {
			missing = append(missing, k)
		}
	}
	if p == nil {
		missing = append(missing, "a payload object")
	}
	if len(missing) > 0 {
		return env, p, fmt.Errorf("the envelope lacks %s", strings.Join(missing, ", "))
	}
	return env, p, nil
}

// MalformedError is a message inside a stretch that is not an envelope of A2 §2's shape. A stretch that holds one
// decides nothing — an absence, an order or a replay over it would rest on a message the walk could not read — so every
// line resting on the stretch FAILs, naming it.
type MalformedError struct {
	TopicID string
	Seq     int64
	Why     string
	Signed  string // whether its actor_sig verifies under the issuer key at its consensus, where that can be told
}

func (e *MalformedError) Error() string {
	return fmt.Sprintf("message %d of topic %s is MALFORMED, so INVALID: %s (%s); the stretch through it decides nothing", e.Seq, e.TopicID, e.Why, e.Signed)
}

// malformed names a message that failed parse, checking its signature where the envelope says enough to.
func (w *World) malformed(ctx context.Context, m mirror.Message, env envelope, perr error, checkSig bool) *MalformedError {
	e := &MalformedError{TopicID: m.TopicID, Seq: m.Seq, Why: perr.Error(), Signed: "its signature cannot be checked"}
	if checkSig && env.Payload != nil && env.ActorSig != "" {
		if k, err := w.IssuerKeyAt(ctx, m.ConsensusAt); err == nil {
			e.Signed = "not signed under the issuer key"
			if envelopeSigned(k, env) {
				e.Signed = "signed under the issuer key"
			}
		}
	}
	return e
}

// signedDigest is the message an anchor's `actor_sig` signs on Topics B, C, D and DID (A2 §2): SHA-256(JCS({sv, topic,
// payload})) as the message states them, so a message restated at another version or on another topic after it was
// signed verifies under no key.
func signedDigest(env envelope) ([]byte, error) {
	return canonical.SignedDigest(env.SV, env.Topic, env.Payload)
}

// eraDigest is the message EgyptERA's `actor_sig` on a Topic R act signs: SHA-256(JCS(payload)), the digest its
// `era_signature` is over (A2 §3.6).
func eraDigest(env envelope) ([]byte, error) {
	b, err := canonical.Marshal(env.Payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// sigValid checks an `ed25519:<base64>` signature over digest under key.
func sigValid(key ed25519.PublicKey, digest []byte, sig string) bool {
	raw, err := canonical.ParseSig(sig)
	return err == nil && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, digest, raw)
}

// envelopeSigned is the anchor's `actor_sig` over its signed document under key (Topics B, C, D and DID).
func envelopeSigned(key ed25519.PublicKey, env envelope) bool {
	d, err := signedDigest(env)
	return err == nil && sigValid(key, d, env.ActorSig)
}

// stretch is a topic read whole from its first message and held to A2 §10.1's mirror completeness — continuity, every
// running hash recomputed, the end witnessed, no cap — once per run.
func (w *World) stretch(ctx context.Context, topicID string) (mirror.Stretch, error) {
	if w.stretches == nil {
		w.stretches = map[string]*stretchRead{}
	}
	if r, ok := w.stretches[topicID]; ok {
		return r.s, r.err
	}
	src := w.Pages
	if src == nil {
		src = w.Source
	}
	s, err := mirror.ReadTopicOn(ctx, src, w.Witness, topicID, w.HederaHost || mirror.Compiled(w.Witness))
	w.stretches[topicID] = &stretchRead{s: s, err: err}
	return s, err
}

// read reports whether the run read any stretch from a mirror.
func (w *World) readAny() bool { return len(w.stretches) > 0 }

// nullHashStretches are the topics whose stretch a compiled-in Hedera mirror served without running hashes, each with the
// first such message, in topic order (decision-log E337 point 4).
func (w *World) nullHashStretches() []mirror.Stretch {
	var out []mirror.Stretch
	for _, r := range w.stretches {
		if r.err == nil && r.s.NullHashFrom > 0 {
			out = append(out, r.s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TopicID < out[j].TopicID })
	return out
}

// scan hands fn every message of a topic's witnessed stretch from an instant (the mirror's `seconds.nanoseconds`, "" for
// the topic's start), in sequence order, until fn returns false. A stretch that fails a check is the error, and nothing
// is handed on: no line rests on a read the ledger does not bear out.
func (w *World) scan(ctx context.Context, topicID, from string, fn func(mirror.Message) bool) error {
	s, err := w.stretch(ctx, topicID)
	if err != nil {
		return err
	}
	var at time.Time
	if from != "" {
		if at, err = mirror.ParseConsensus(from); err != nil {
			return err
		}
	}
	for _, m := range s.Messages {
		if from != "" && m.ConsensusAt.Before(at) {
			continue
		}
		if !fn(m) {
			return nil
		}
	}
	return nil
}

// failed is the verdict for an error a line rests on: UNVERIFIABLE where it is a stretch not witnessed yet, else FAIL.
func failed(err error) Verdict {
	if pending(err) {
		return Unverifiable
	}
	return Fail
}

// pending is a stretch whose end no independent source witnesses yet: UNVERIFIABLE, never a pass (A2 §10.1).
func pending(err error) bool { return errors.Is(err, mirror.ErrPending) }

// IssuerVersions are the issuer DID's versions read from the DID topic alone (A2 §10.1): each interval from its
// message's consensus timestamp, each version's envelope self-signed under its own assertion key, its document the
// root's DID.
func (w *World) IssuerVersions(ctx context.Context) ([]didres.Version, error) {
	if w.didRead {
		return w.didVersions, w.didErr
	}
	w.didRead = true
	if err := w.didTopicHeld(ctx); err != nil {
		w.didErr = err
		return nil, err
	}
	var bad *MalformedError
	err := w.scan(ctx, w.Root.Topics["DID"], "", func(m mirror.Message) bool {
		env, doc, perr := parse(m.Bytes)
		if perr != nil {
			bad = w.malformed(ctx, m, env, perr, false)
			return false
		}
		if stmt.Str(doc, "id") != w.Root.IssuerDID {
			return true
		}
		if env.SV != TopicDIDSV || env.Topic != "DID" {
			bad = &MalformedError{TopicID: m.TopicID, Seq: m.Seq, Signed: "its signature is not checked",
				Why: fmt.Sprintf("a version of %s is anchored as Topic %s sv %d; this verifier reads Topic DID sv %d only", w.Root.IssuerDID, env.Topic, env.SV, TopicDIDSV)}
			return false
		}
		key, kerr := didres.AssertionKey(doc)
		if kerr != nil || !envelopeSigned(key, env) {
			return true
		}
		w.didVersions = append(w.didVersions, didres.Version{ValidFrom: m.ConsensusAt, Document: doc})
		return true
	})
	if err == nil && bad != nil {
		err, w.didVersions = bad, nil
	}
	w.didErr = err
	return w.didVersions, err
}

// didTopicHeld checks who can write the DID topic before any version on it is believed (A2 §1, §10.1). A DID
// version is self-signed under its own key, so anyone able to submit to the topic could publish a version naming a key
// of their own and it would verify. The topic's submit key must therefore be the platform admin key, the one A2 §1 gives
// Topic DID: exactly one Ed25519 key, and the same key the mirror serves as Topic A's admin key, which A2 §1 makes the
// platform admin key too and which the root fixes by naming Topic A. The DID topic's own admin key, which could rotate
// its submit key, must be that key as well. Both read as the mirror serves them now: a rotation and back between two
// versions is not visible here, and is what A2 §1's mirror monitor alerts on.
func (w *World) didTopicHeld(ctx context.Context) error {
	did, okD, err := w.Source.Topic(ctx, w.Root.Topics["DID"])
	if err != nil {
		return fmt.Errorf("reading Topic DID's keys: %w", err)
	}
	a, okA, err := w.Source.Topic(ctx, w.Root.Topics["A"])
	if err != nil {
		return fmt.Errorf("reading Topic A's keys: %w", err)
	}
	if !okD || !okA {
		return errors.New("the mirror knows no Topic DID or no Topic A among the root's topics")
	}
	platform, pt, err := keyOf(a.AdminKeyType, a.AdminKey)
	if err != nil || pt != 1 || len(platform) != 1 {
		return fmt.Errorf("Topic A's admin key is not one Ed25519 key, so it names no platform admin key to hold Topic DID to (A2 §1)")
	}
	for _, k := range []struct{ what, typ, hex string }{{"submit", did.SubmitKeyType, did.SubmitKey}, {"admin", did.AdminKeyType, did.AdminKey}} {
		got, t, err := keyOf(k.typ, k.hex)
		if err != nil || t != 1 || len(got) != 1 || !got[0].Equal(platform[0]) {
			return fmt.Errorf("Topic DID's %s key is not the platform admin key (Topic A's admin key, A2 §1): a party able to write the DID topic could publish an issuer key of its own", k.what)
		}
	}
	return nil
}

// IssuerKeyAt is the issuer's assertion key in force at `at`, by consensus intervals.
func (w *World) IssuerKeyAt(ctx context.Context, at time.Time) (ed25519.PublicKey, error) {
	vs, err := w.IssuerVersions(ctx)
	if err != nil {
		return nil, err
	}
	return didres.KeyAt(vs, at)
}

// TopicD is every Topic D message, parsed, read once.
func (w *World) TopicD(ctx context.Context) ([]event, error) {
	if w.topicDRead {
		return w.topicD, w.topicDErr
	}
	w.topicDRead = true
	var bad *MalformedError
	err := w.scan(ctx, w.Root.Topics["D"], "", func(m mirror.Message) bool {
		env, p, perr := parse(m.Bytes)
		if perr != nil {
			bad = w.malformed(ctx, m, env, perr, true)
			return false
		}
		w.topicD = append(w.topicD, event{msg: m, env: env, payload: p})
		return true
	})
	if err == nil && bad != nil {
		err, w.topicD = bad, nil
	}
	w.topicDErr = err
	return w.topicD, err
}

// TopicDIDSV is the Topic DID envelope sv this verifier reads (A2 §1, §3.5), the registry's `outbox.TopicDIDSV`. An issuer
// DID version at any other sv, or anchored under another topic, is refused by name: a skipped version would hide a key
// rotation and every signature it puts in force.
const TopicDIDSV = 2

// TopicDSV is the Topic D envelope sv this verifier reads (A2 §1, §3.4), the registry's `outbox.TopicDSV`. A message at
// any other sv is never judged by the shape or the signed form an earlier version had: the registry chooses the sv, and an earlier one
// states less — an ACCOUNT_REGISTERED without its key custody among it (decision-log E303, refined 2026-11-21).
const TopicDSV = 4

// AccountKey is an account's key interval as Topic D records it: the key, the anchor that put it in force, and the
// key's custody — `key_custody` (OPERATOR | CARBONI | EGYPTERA), which every ACCOUNT_REGISTERED and ACCOUNT_KEY_ROTATED
// states (A2 §3.4).
type AccountKey struct {
	Key     ed25519.PublicKey
	Anchor  mirror.Message
	Custody string
}

// AccountKeyAt resolves an account's key in force at `at` from Topic D's ACCOUNT_REGISTERED and ACCOUNT_KEY_ROTATED
// events naming it, each verified under the issuer key in force at its own consensus (A2 §10.1, §3.4). The anchor that
// put it in force is returned for the report.
func (w *World) AccountKeyAt(ctx context.Context, entity string, at time.Time) (ed25519.PublicKey, mirror.Message, error) {
	k, err := w.AccountKeyIntervalAt(ctx, entity, at)
	return k.Key, k.Anchor, err
}

// AccountKeyIntervalAt is AccountKeyAt with the interval's recorded custody.
func (w *World) AccountKeyIntervalAt(ctx context.Context, entity string, at time.Time) (AccountKey, error) {
	evs, err := w.TopicD(ctx)
	if err != nil {
		return AccountKey{}, err
	}
	type interval struct {
		from    time.Time
		key     ed25519.PublicKey
		msg     mirror.Message
		custody string
		refused string // why the interval cannot be the one in force: an earlier envelope sv, or no custody
	}
	var ivs []interval
	for _, e := range evs {
		et := stmt.Str(e.payload, "event_type")
		if (et != "ACCOUNT_REGISTERED" && et != "ACCOUNT_KEY_ROTATED") || stmt.Str(e.payload, "entity_id") != entity {
			continue
		}
		ik, err := w.IssuerKeyAt(ctx, e.msg.ConsensusAt)
		if err != nil || !envelopeSigned(ik, e.env) {
			continue
		}
		k, kerr := multibase.ParseEd25519(stmt.Str(e.payload, "public_key"))
		from, ferr := time.Parse(time.RFC3339, stmt.Str(e.payload, "key_valid_from"))
		if kerr != nil || ferr != nil {
			continue
		}
		custody := stmt.Str(e.payload, "key_custody")
		// The three custodies an interval may state (A1 `chk_acct_key_custody`): an operator's OPERATOR or CARBONI, and
		// EGYPTERA for the ERA-custodied shard EG-ERA's Topic R acts verify under.
		if custody != "" && custody != "OPERATOR" && custody != "CARBONI" && custody != "EGYPTERA" {
			continue // a custody outside the enumeration is not a registration this walk accepts
		}
		// An interval at another envelope sv, or one stating no custody, still ends its predecessor — so a rotation the
		// registry anchored in a form this verifier refuses never leaves the earlier key in force — but it is never the
		// key a signature resolves to: it fails by name.
		refused := ""
		switch {
		case e.env.SV != TopicDSV:
			refused = fmt.Sprintf("is anchored at Topic D sv %d; this verifier reads sv %d only", e.env.SV, TopicDSV)
		case custody == "":
			refused = "states no key_custody, which every key interval states (A2 §3.4)"
		}
		ivs = append(ivs, interval{from: from, key: k, msg: e.msg, custody: custody, refused: refused})
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].from.Before(ivs[j].from) })
	for i := len(ivs) - 1; i >= 0; i-- {
		if !ivs[i].from.After(at) {
			if ivs[i].refused != "" {
				return AccountKey{}, fmt.Errorf("the key interval of %s in force at %s (Topic D %s/%d) %s", entity,
					at.UTC().Format(time.RFC3339), ivs[i].msg.TopicID, ivs[i].msg.Seq, ivs[i].refused)
			}
			if other, m := w.keyAlsoRegistered(ctx, evs, entity, ivs[i].key); other != "" {
				return AccountKey{}, &SharedKeyError{Entity: entity, At: at, Other: other, Anchor: m}
			}
			return AccountKey{Key: ivs[i].key, Anchor: ivs[i].msg, Custody: ivs[i].custody}, nil
		}
	}
	return AccountKey{}, fmt.Errorf("no anchored ACCOUNT_REGISTERED of %s is in force at %s", entity, at.UTC().Format(time.RFC3339))
}

// SharedKeyError is a key credited to a third party that another account's registration on Topic D also carries: a key
// verifies for one account only, so a signature under it names no account (A2 §2). Every line resting on that
// key fails, naming the other account.
type SharedKeyError struct {
	Entity, Other string
	At            time.Time
	Anchor        mirror.Message
}

func (e *SharedKeyError) Error() string {
	return fmt.Sprintf("the key of %s in force at %s is also registered to %s (Topic D %s/%d): a key verifies for one account "+
		"only, so a signature under it names no account (A2 §2)", e.Entity, e.At.UTC().Format(time.RFC3339), e.Other, e.Anchor.TopicID, e.Anchor.Seq)
}

// eraWhy is why EG-ERA's key cannot be credited at `at` when another account's registration carries it, as a clause to
// append to a line that refuses an act; "" otherwise.
func (w *World) eraWhy(ctx context.Context, at time.Time) string {
	var shared *SharedKeyError
	if _, _, err := w.AccountKeyAt(ctx, "EG-ERA", at); errors.As(err, &shared) {
		return "; " + shared.Error()
	}
	return ""
}

// keyAlsoRegistered names another account whose issuer-signed ACCOUNT_REGISTERED or ACCOUNT_KEY_ROTATED on Topic D
// carries key, at any time, and the message that does; "" when none does. A2 §2 leaves `actor` outside the signed
// document because a key verifies for one account only; this is the check that makes that true.
func (w *World) keyAlsoRegistered(ctx context.Context, evs []event, entity string, key ed25519.PublicKey) (string, mirror.Message) {
	for _, e := range evs {
		et := stmt.Str(e.payload, "event_type")
		other := stmt.Str(e.payload, "entity_id")
		if (et != "ACCOUNT_REGISTERED" && et != "ACCOUNT_KEY_ROTATED") || other == entity {
			continue
		}
		k, err := multibase.ParseEd25519(stmt.Str(e.payload, "public_key"))
		if err != nil || !k.Equal(key) {
			continue
		}
		if ik, err := w.IssuerKeyAt(ctx, e.msg.ConsensusAt); err == nil && envelopeSigned(ik, e.env) {
			return other, e.msg
		}
	}
	return "", mirror.Message{}
}

// Epoch is one Topic R epoch reached from the root's genesis by TOPIC_R_SUCCESSION (A2 §3.6), with the ERA keys it names.
type Epoch struct {
	TopicID string
	Keys    []ed25519.PublicKey
}

// successionReasons is A2 §3.6's bounded enum for TOPIC_R_SUCCESSION's reason.
var successionReasons = map[string]bool{"SHARD_LOST": true, "SHARD_COMPROMISED": true, "CEREMONY_RENEWAL": true, "GENESIS": true}

// Epochs walks Topic R's chain from the root's genesis on Topic D, each succession verified under the issuer key, and
// holds every epoch to EgyptERA's own Hedera account, never to the registry's word for it (A2 §3.6, §10.1):
//   - the epoch's submit key, as the mirror serves it, is the KeyList its succession registers, every member required;
//   - that KeyList is the key of the trust root's `era_account` as the mirror serves the account at the succession's
//     consensus instant, so a succession naming keys EgyptERA's account does not carry FAILs;
//   - the epoch has no admin key, which could rotate its submit key (A6 §1.2);
//   - the succession carries a regulator-side limb, and an `era_continuity_sig` verifies under EG-ERA's registered key in
//     force at the succession, a member of the predecessor epoch's KeyList.
//
// Any one failing decides the chain: every line resting on Topic R then fails, by name.
func (w *World) Epochs(ctx context.Context) ([]Epoch, error) {
	evs, err := w.TopicD(ctx)
	if err != nil {
		return nil, err
	}
	var out []Epoch
	current := ""
	for _, e := range evs {
		if stmt.Str(e.payload, "event_type") != "TOPIC_R_SUCCESSION" {
			continue
		}
		// A succession at another sv, or not the issuer's, is never passed over: a skipped link would hide every epoch
		// after it, and every act on them (A2 §2). The chain then decides nothing.
		if err := w.wanted(ctx, e, "D", TopicDSV, "TOPIC_R_SUCCESSION"); err != nil {
			return nil, err
		}
		next := stmt.Str(e.payload, "new_topic_id")
		old := stmt.Str(e.payload, "old_topic_id")
		if (current == "" && next != w.Root.TopicRGenesis) || (current != "" && old != current) {
			continue
		}
		reason := stmt.Str(e.payload, "reason")
		if !successionReasons[reason] || (reason == "GENESIS") != (e.payload["old_topic_id"] == nil) {
			return nil, fmt.Errorf("the succession to %s states reason %q with old_topic_id %v, which A2 §3.6 refuses", next, reason, e.payload["old_topic_id"])
		}
		ep := Epoch{TopicID: next}
		for _, k := range arr(e.payload["new_era_public_keys"]) {
			if s, ok := k.(string); ok {
				if pk, err := multibase.ParseEd25519(s); err == nil {
					ep.Keys = append(ep.Keys, pk)
				}
			}
		}
		if why := w.successionLimb(ctx, e, reason, out); why != "" {
			return nil, fmt.Errorf("the succession to %s: %s", next, why)
		}
		// Who can write the epoch is checked, not assumed: its submit key is the KeyList the succession
		// registers, every member required. An epoch the registry could post to alone credits EgyptERA with nothing.
		info, _, terr := w.Source.Topic(ctx, next)
		if terr != nil {
			return nil, fmt.Errorf("reading Topic R epoch %s's keys: %w", next, terr)
		}
		if info.AdminKey != "" {
			return nil, fmt.Errorf("Topic R epoch %s has an admin key, which could rotate its submit key: Topic R is created with none (A6 §1.2)", next)
		}
		if why := eraSubmitKeyHolds(info.SubmitKey, ep.Keys); why != "" {
			return nil, fmt.Errorf("Topic R epoch %s's submit key is not EgyptERA's registered KeyList: %s", next, why)
		}
		// ...and that KeyList is EgyptERA's own account's, as the ledger states it, not as the registry states it.
		if why := w.eraAccountHolds(ctx, e.msg.Consensus, info); why != "" {
			return nil, fmt.Errorf("Topic R epoch %s's submit key is not EgyptERA's account %s's key at its succession: %s", next, w.Root.ERAAccount, why)
		}
		out = append(out, ep)
		current = next
	}
	return out, nil
}

// rootTopic reports whether a topic id is the root's topic for a platform letter (A, B, C, D or DID).
func (w *World) rootTopic(letter, topicID string) bool {
	return w.Root.Topics[letter] == topicID && topicID != ""
}

// eraAccountHolds holds an epoch's submit key to the key of the trust root's `era_account` as the mirror serves the
// account at the instant (A2 §10.1): the same Ed25519 members and the same threshold. "" when it holds.
func (w *World) eraAccountHolds(ctx context.Context, at string, info mirror.TopicInfo) string {
	if w.Root.ERAAccount == "" {
		return "the trust root names no era_account"
	}
	acct, found, err := w.Source.Account(ctx, w.Root.ERAAccount, at)
	switch {
	case err != nil:
		return "reading the account: " + err.Error()
	case !found:
		return "the mirror knows no such account at that instant"
	}
	ak, at2, err := keyOf(acct.KeyType, acct.Key)
	if err != nil {
		return "the account's key: " + err.Error()
	}
	sk, st, err := keyOf(info.SubmitKeyType, info.SubmitKey)
	if err != nil {
		return "the submit key: " + err.Error()
	}
	if !sameKeyList(ak, at2, sk, st) {
		return fmt.Sprintf("the account requires %d of %d key(s), the epoch's submit key %d of %d, or they name different keys", at2, len(ak), st, len(sk))
	}
	return ""
}

// successionLimb is A2 §3.6's authority rule for one succession: at least one regulator-side limb, every limb present
// verifying. The instrument limb is a hash of an instrument this verifier does not hold, so it is checked only for
// presence (where the reason requires it); the continuity limb is verified here — under EG-ERA's registered key in force
// at the succession's consensus, which must be a member of the predecessor epoch's KeyList, so the signature comes from
// a shard of the epoch EgyptERA's account already carried. "" when the rule holds.
func (w *World) successionLimb(ctx context.Context, e event, reason string, before []Epoch) string {
	sig := stmt.Str(e.payload, "era_continuity_sig")
	order := stmt.Str(e.payload, "order_hash")
	if (reason == "GENESIS" || reason == "SHARD_COMPROMISED") && order == "" {
		return reason + " requires the instrument limb (order_ref, order_hash), and it carries none"
	}
	if sig == "" {
		if order == "" {
			return "it carries no regulator-side limb, so the registry alone named the new keys"
		}
		return ""
	}
	key, _, err := w.AccountKeyAt(ctx, "EG-ERA", e.msg.ConsensusAt)
	if err != nil {
		return "its era_continuity_sig cannot be checked: " + err.Error()
	}
	if len(before) > 0 {
		member := false
		for _, k := range before[len(before)-1].Keys {
			member = member || k.Equal(key)
		}
		if !member {
			return "its era_continuity_sig is under EG-ERA's registered key, which is no member of the predecessor epoch's KeyList"
		}
	}
	unsigned := map[string]any{}
	for k, v := range e.payload {
		if k != "era_continuity_sig" {
			unsigned[k] = v
		}
	}
	b, err := canonical.Marshal(unsigned)
	if err != nil {
		return "its payload does not canonicalise"
	}
	d := sha256.Sum256(b)
	if !sigValid(key, d[:], sig) {
		return "its era_continuity_sig does not verify under EG-ERA's registered key in force at its instant"
	}
	return ""
}

// onRoot reports whether a topic id is one the root names, or a Topic R epoch its chain reaches (A2 §10.1). err is the
// chain's read failing: a caller judges it with failed, so a chain not readable yet (a stretch pending) is UNVERIFIABLE,
// never an anchor off the root.
func (w *World) onRoot(ctx context.Context, letter, topicID string) (bool, []ed25519.PublicKey, error) {
	if letter != "R" {
		return w.rootTopic(letter, topicID), nil, nil
	}
	eps, err := w.Epochs(ctx)
	if err != nil {
		return false, nil, err
	}
	for _, e := range eps {
		if e.TopicID == topicID {
			return true, e.Keys, nil
		}
	}
	return false, nil, nil
}

// eraSigned is a Topic R act's signature rule (A2 §10.1, §3.6, A6 §1.3): EG-ERA's registered attribution key in force
// at the act's consensus — the ERA-custodied shard — and that key a member of the epoch's KeyList. A signature by the
// epoch's other shard, the Carboni-held one, does not hold.
func (w *World) eraSigned(ctx context.Context, env envelope, at time.Time, epochKeys []ed25519.PublicKey) bool {
	key, _, err := w.AccountKeyAt(ctx, "EG-ERA", at)
	if err != nil {
		return false
	}
	member := false
	for _, k := range epochKeys {
		member = member || k.Equal(key)
	}
	d, err := eraDigest(env)
	return member && err == nil && sigValid(key, d, env.ActorSig)
}

// message is one anchored message, never judged off its witnessed stretch (A2 §10.1): the topic's stretch is read and
// held to its four checks first, a message past the stretch's witnessed end is pending — UNVERIFIABLE, it clears once the
// witness reaches it — and the single fetch must equal the stretch's copy in its bytes, consensus, payer and running hash,
// or it is MIRROR_DISAGREES. What is returned is the stretch's copy. The bool is false where the topic holds no message
// there.
func (w *World) message(ctx context.Context, topicID string, seq int64) (mirror.Message, bool, error) {
	s, err := w.stretch(ctx, topicID)
	if err != nil {
		return mirror.Message{}, false, err
	}
	if seq < 1 {
		return mirror.Message{}, false, nil
	}
	if seq > s.End {
		return mirror.Message{}, false, fmt.Errorf("%w: topic %s's message %d lies past the stretch's witnessed end, message %d — re-run once %s reaches it",
			mirror.ErrPending, topicID, seq, s.End, s.Witness)
	}
	want := s.Messages[seq-1]
	m, ok, err := w.Source.Message(ctx, topicID, seq)
	if err != nil {
		return mirror.Message{}, false, err
	}
	if !ok || m.Seq != want.Seq || m.Consensus != want.Consensus || !bytes.Equal(m.Bytes, want.Bytes) ||
		m.PayerAccountID != want.PayerAccountID || !bytes.Equal(m.RunningHash, want.RunningHash) {
		return mirror.Message{}, false, fmt.Errorf("%w: topic %s's message %d fetched alone is not the message its witnessed stretch holds",
			mirror.ErrDisagree, topicID, seq)
	}
	return want, true, nil
}

// read fetches one anchored message through message, its envelope parsed.
func (w *World) read(ctx context.Context, topicID string, seq int64) (event, bool, error) {
	m, ok, err := w.message(ctx, topicID, seq)
	if err != nil || !ok {
		return event{}, false, err
	}
	env, p, perr := parse(m.Bytes)
	if perr != nil {
		return event{msg: m}, true, perr
	}
	return event{msg: m, env: env, payload: p}, true, nil
}

func arr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func obj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// mirrorCode names a mirror disagreement's code, "" for any other error.
func mirrorCode(err error) string {
	if errors.Is(err, mirror.ErrDisagree) {
		return CodeMirrorDisagrees
	}
	return ""
}

func short(s string) string {
	if len(s) > 23 {
		return s[:23] + "…"
	}
	return s
}
