package open

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/multibase"
)

// EGYPTERA'S KEY COMES FROM HEDERA, NOT FROM THE REGISTRY (A2 §10.1; plan R4, review D3). The registry registers EG-ERA's
// key and every epoch's KeyList on Topic D, signed by its own issuer key. Where EgyptERA's own account, the one the trust
// root pins, carries other keys, the registry's registration is its word against the ledger's, and every line resting on
// Topic R fails, naming the account.
func TestARegistrationEgyptERAsAccountDoesNotCarryFailsEveryTopicRLine(t *testing.T) {
	w := newWorld(t, "CBAM")
	w.m.accounts["0.0.30"] = []accountState{{key: mirror.AccountInfo{Key: protoKey(2, mustPub(key(t)), mustPub(w.carboniShard)), KeyType: "ProtobufEncoded"}}}
	r := w.open().Certificate(context.Background(), inRootFile(t, w))
	if r.Passed() || !strings.Contains(verdicts(r), "EgyptERA's account 0.0.30") {
		t.Fatalf("an EG-ERA key EgyptERA's account does not carry: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// Topic R is created with no admin key (A6 §1.2): an admin key could rotate the submit key, so an epoch the mirror serves
// with one fails every line resting on Topic R.
func TestATopicREpochWithAnAdminKeyFails(t *testing.T) {
	w := newWorld(t, "CBAM")
	w.m.info["0.0.20"] = mirror.TopicInfo{SubmitKey: w.m.submitKeys["0.0.20"], SubmitKeyType: "ProtobufEncoded",
		AdminKey: rawKey(mustPub(w.admin)), AdminKeyType: "ED25519"}
	r := w.open().Certificate(context.Background(), inRootFile(t, w))
	if r.Passed() || !strings.Contains(verdicts(r), "has an admin key") {
		t.Fatalf("an admin key on Topic R: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// succeed anchors a TOPIC_R_SUCCESSION from the genesis epoch to 0.0.21 over the KeyList {era, next}, signed for
// continuity by signer (nil for no continuity limb), the new epoch's submit key that KeyList, and — when rekey is set —
// EgyptERA's account carrying that KeyList from one second before the succession.
func (w *world) succeed(t *testing.T, reason string, next []byte, signer []byte, order bool, rekey bool) {
	t.Helper()
	nk := mustPub(w.carboniShard)
	if next != nil {
		nk = next
	}
	p := map[string]any{"event_type": "TOPIC_R_SUCCESSION", "old_topic_id": "0.0.20", "new_topic_id": "0.0.21",
		"last_valid_seq": int64(len(w.m.topics["0.0.20"])), "reason": reason,
		"new_era_public_keys": []any{multibase.Encode(mustPub(w.era)), multibase.Encode(nk)},
		"era_continuity_sig":  nil, "order_ref": nil, "order_hash": nil}
	if order {
		p["order_ref"], p["order_hash"] = "ERA-SUCC-1", hashOf([]byte("succession instrument"))
	}
	if signer != nil {
		d := sha256.Sum256(jcs(t, p))
		p["era_continuity_sig"] = sign(signer, d[:])
		// The signed bytes are the payload with era_continuity_sig omitted entirely (A2 §3.6).
		delete(p, "era_continuity_sig")
		d = sha256.Sum256(jcs(t, p))
		p["era_continuity_sig"] = sign(signer, d[:])
	}
	list := protoKey(2, mustPub(w.era), nk)
	w.m.submitKeys["0.0.21"] = list
	if rekey {
		w.m.accounts["0.0.30"] = append(w.m.accounts["0.0.30"], accountState{from: w.m.clock.Add(500_000_000),
			key: mirror.AccountInfo{Key: list, KeyType: "ProtobufEncoded"}})
	}
	w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf(jcs(t, p)))
}

// A SUCCESSION IS EGYPTERA'S ONLY WITH A LIMB THAT VERIFIES (A2 §3.6; plan R4). A continuity signature under any key but
// EG-ERA's registered one, a member of the predecessor epoch, and a succession carrying no limb at all, each fail every
// line resting on Topic R. A ceremony renewal signed by EgyptERA's surviving shard, over a KeyList EgyptERA's account
// carries from then on, passes.
func TestASuccessionWithoutAValidContinuitySignatureFails(t *testing.T) {
	ctx := context.Background()
	newShard := mustPub(key(t))
	for name, c := range map[string]struct {
		signer       func(w *world) []byte
		order, rekey bool
		pass         bool
		want         string
	}{
		"signed by the Carboni-held shard": {func(w *world) []byte { return w.carboniShard }, false, true, false, "era_continuity_sig does not verify"},
		"signed by a stranger":             {func(*world) []byte { return key(t) }, false, true, false, "era_continuity_sig does not verify"},
		"no limb at all":                   {func(*world) []byte { return nil }, false, true, false, "no regulator-side limb"},
		"EgyptERA's renewal, re-keyed":     {func(w *world) []byte { return w.era }, false, true, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "CBAM")
			reason := "CEREMONY_RENEWAL"
			w.succeed(t, reason, newShard, c.signer(w), c.order, c.rekey)
			r := w.open().Certificate(ctx, inRootFile(t, w))
			if c.pass {
				if !r.Passed() {
					t.Fatalf("an honest renewal failed:\n%s", verdicts(r))
				}
				return
			}
			if r.Passed() || !strings.Contains(verdicts(r), c.want) {
				t.Fatalf("want a FAIL naming %q, exit %d\n%s", c.want, r.Exit(), verdicts(r))
			}
		})
	}
}

// AN HONEST SHARD_LOST SUCCESSION FAILS UNLESS EGYPTERA'S ACCOUNT CARRIES THE NEW KEYLIST (A2 §10.1, the consequence of
// holding every epoch to EgyptERA's account). With a shard lost the 2-of-2 account cannot sign its own key update, so the
// walk fails the successor epoch and every line on it until the account names the new KeyList — which here, with the
// account re-keyed, passes — or a successor trust root pins an account that does.
func TestAnHonestShardLostSuccessionFailsUnlessTheAccountWasRekeyed(t *testing.T) {
	ctx := context.Background()
	for _, rekey := range []bool{false, true} {
		w := newWorld(t, "CBAM")
		w.succeed(t, "SHARD_LOST", mustPub(key(t)), w.era, false, rekey)
		r := w.open().Certificate(ctx, inRootFile(t, w))
		switch {
		case !rekey && (r.Passed() || !strings.Contains(verdicts(r), "EgyptERA's account 0.0.30")):
			t.Fatalf("SHARD_LOST, the account not re-keyed: want FAIL naming the account, exit %d\n%s", r.Exit(), verdicts(r))
		case rekey && !r.Passed():
			t.Fatalf("SHARD_LOST, the account re-keyed: want PASS\n%s", verdicts(r))
		}
	}
}

// WHO CAN WRITE THE DID TOPIC IS CHECKED (A2 §1, §10.1). A DID version signs itself, so a party able to submit
// to the topic could publish an issuer key of its own. The topic's submit key and admin key must be the platform admin
// key, the one Topic A's admin key is; another key, no key, or a Topic A naming none fails every line resting on the
// issuer key.
func TestADIDVersionOnATopicWhoseSubmitKeyIsNotThePlatformsFails(t *testing.T) {
	ctx := context.Background()
	for name, edit := range map[string]func(w *world){
		"another submit key": func(w *world) {
			i := w.m.info[w.root.Topics["DID"]]
			i.SubmitKey = rawKey(mustPub(key(t)))
			w.m.info[w.root.Topics["DID"]] = i
		},
		"no submit key": func(w *world) {
			i := w.m.info[w.root.Topics["DID"]]
			i.SubmitKey, i.SubmitKeyType = "", ""
			w.m.info[w.root.Topics["DID"]] = i
		},
		"another admin key": func(w *world) {
			i := w.m.info[w.root.Topics["DID"]]
			i.AdminKey = rawKey(mustPub(key(t)))
			w.m.info[w.root.Topics["DID"]] = i
		},
		"a threshold submit key the platform could not sign alone": func(w *world) {
			i := w.m.info[w.root.Topics["DID"]]
			i.SubmitKey, i.SubmitKeyType = protoKey(1, mustPub(w.admin), mustPub(key(t))), "ProtobufEncoded"
			w.m.info[w.root.Topics["DID"]] = i
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "SCOPE2")
			edit(w)
			r := w.open().Statement(ctx, w.statementBytes)
			if r.Passed() || !strings.Contains(verdicts(r), "Topic DID's") {
				t.Fatalf("want FAIL naming Topic DID's key, exit %d\n%s", r.Exit(), verdicts(r))
			}
		})
	}
}
