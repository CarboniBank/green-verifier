package open

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/multibase"
	"github.com/CarboniBank/green-verifier/nonce"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/trustroot"
)

// fakeMirror is a public mirror held in memory: per topic, messages numbered from 1 at increasing consensus instants,
// each with its real version-3 running hash (A2 §10.1), paid by one account.
type fakeMirror struct {
	topics map[string][]mirror.Message
	clock  time.Time
	// submitKeys is each topic's submit_key as the mirror serves it (hex of the protobuf Key).
	submitKeys map[string]string
	// info, where set for a topic, is its keys entire as the mirror serves them, in place of submitKeys.
	info map[string]mirror.TopicInfo
	// accounts is each account's key history: the key in force from each instant on, oldest first.
	accounts map[string][]accountState
}

// accountState is an account's key from an instant on, as the mirror's history serves it.
type accountState struct {
	from time.Time
	key  mirror.AccountInfo
}

func (f *fakeMirror) post(topic string, b []byte) mirror.Message {
	f.clock = f.clock.Add(time.Second)
	m := mirror.Message{TopicID: topic, Seq: int64(len(f.topics[topic]) + 1), ConsensusAt: f.clock,
		Consensus: fmt.Sprintf("%d.%09d", f.clock.Unix(), f.clock.Nanosecond()), Bytes: b,
		PayerAccountID: "0.0.1234", RunningHashVersion: mirror.RunningHashVersion}
	f.topics[topic] = append(f.topics[topic], m)
	f.rehash(topic)
	return f.topics[topic][m.Seq-1]
}

// rehash recomputes a topic's running hashes from its first message: what a dishonest mirror does after renumbering.
func (f *fakeMirror) rehash(topic string) {
	prev := make([]byte, mirror.RunningHashSize)
	for i, m := range f.topics[topic] {
		h, err := mirror.RunningHash(prev, m)
		if err != nil {
			panic(err)
		}
		f.topics[topic][i].RunningHash, prev = h, h
	}
}

// copyOf is an independent copy of the mirror's ledger: the second mirror a planted fault on the first is held to.
func (f *fakeMirror) copyOf() *fakeMirror {
	c := &fakeMirror{topics: map[string][]mirror.Message{}, clock: f.clock, submitKeys: f.submitKeys, info: f.info, accounts: f.accounts}
	for k, v := range f.topics {
		c.topics[k] = append([]mirror.Message(nil), v...)
	}
	return c
}

func (f *fakeMirror) Message(_ context.Context, topic string, seq int64) (mirror.Message, bool, error) {
	ms := f.topics[topic]
	if seq < 1 || int(seq) > len(ms) {
		return mirror.Message{}, false, nil
	}
	return ms[seq-1], true, nil
}

func (f *fakeMirror) Page(_ context.Context, topic string, after int64, from string, limit int) ([]mirror.Message, error) {
	var out []mirror.Message
	var fromAt time.Time
	if from != "" {
		t, err := mirror.ParseConsensus(from)
		if err != nil {
			return nil, err
		}
		fromAt = t
	}
	for _, m := range f.topics[topic] {
		if m.Seq > after && !m.ConsensusAt.Before(fromAt) && len(out) < limit {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeMirror) Topic(_ context.Context, id string) (mirror.TopicInfo, bool, error) {
	if i, ok := f.info[id]; ok {
		return i, true, nil
	}
	if k, ok := f.submitKeys[id]; ok {
		return mirror.TopicInfo{SubmitKey: k, SubmitKeyType: "ProtobufEncoded"}, true, nil
	}
	return mirror.TopicInfo{}, true, nil
}

func (f *fakeMirror) Account(_ context.Context, id, at string) (mirror.AccountInfo, bool, error) {
	when := f.clock
	if at != "" {
		t, err := mirror.ParseConsensus(at)
		if err != nil {
			return mirror.AccountInfo{}, false, err
		}
		when = t
	}
	var got *mirror.AccountInfo
	for _, st := range f.accounts[id] {
		if !st.from.After(when) {
			k := st.key
			got = &k
		}
	}
	if got == nil {
		return mirror.AccountInfo{}, false, nil
	}
	return *got, true, nil
}

// rawKey renders an Ed25519 key as the mirror serves an `ED25519` key: the raw 32 bytes, hex.
func rawKey(k ed25519.PublicKey) string { return hex.EncodeToString(k) }

// protoKey renders a HAPI `Key` (basic_types.proto) holding a ThresholdKey over Ed25519 keys, hex-encoded as the mirror
// serves a ProtobufEncoded submit_key: Key.thresholdKey = 5 { threshold = 1, keys = 2 KeyList { keys = 1 Key { ed25519 = 2 } } }.
func protoKey(threshold int, keys ...ed25519.PublicKey) string {
	field := func(n int, b []byte) []byte {
		out := []byte{byte(n<<3 | 2)}
		out = binary.AppendUvarint(out, uint64(len(b)))
		return append(out, b...)
	}
	var list []byte
	for _, k := range keys {
		list = append(list, field(1, field(2, k))...)
	}
	tk := append([]byte{1 << 3}, binary.AppendUvarint(nil, uint64(threshold))...)
	tk = append(tk, field(2, list)...)
	return hex.EncodeToString(field(5, tk))
}

// world is a deployment on the fake mirror: an issuer DID, the consumer's, the operator's and EgyptERA's keys on Topic D,
// Topic R's genesis, and a statement anchored on Topic C with its range cancelled on Topic B.
type world struct {
	m                               *fakeMirror
	root                            trustroot.Root
	issuer, consumer, operator, era ed25519.PrivateKey
	admin                           ed25519.PrivateKey // the platform admin key: Topic A's admin key, Topic DID's keys
	carboniShard                    ed25519.PrivateKey // the epoch KeyList's Carboni-held shard
	statement                       map[string]any     // the served document
	statementBytes                  []byte
	cancellationPre, certPre        map[string]any
	ingestPre, actPre, policyPre    map[string]any
	factorPre                       map[string]any
	issuedSeq, cancelSeq, ingestSeq int64
	consSeq                         int64
	// extraLeaves are further topic_a_leaves the record carries (a fence's, for the point's ceiling).
	extraLeaves []any
	// heads is each posted Topic A head's hourly leaves by sequence (A2 §3.1), for the leaves the holder's data carries.
	heads                        map[int64][]string
	actSeq, policySeq, factorSeq int64
	approvalSeq                  int64
	// issuedAt is the ISSUED's consensus instant on the fake mirror.
	issuedAt time.Time
	// base is the verification file's members beyond the certificate's own (A4 §4.1a): the pointers to the device's and
	// facility's registrations, EG-ERA's account, the rule set and its parts, the accreditation acts, and the empty lists.
	base map[string]any
	// device is the certificate device's DEVICE_REGISTERED payload as anchored; point its connection point.
	device map[string]any
	// record is the statement's verification record (A4 §4.1a), the holder's data S6b reads; open() supplies it.
	record      map[string]any
	recordBytes []byte
	// restate, when set, names the (sv, topic) the registry's signer signed for a message it publishes at (sv, letter):
	// the census adversary that restates an envelope's version or topic after signing.
	restate func(letter string, sv int) (int, string)
}

// members is a verification file of the world's certificate: the base members, then the ones given, at the file's sv.
func (w *world) members(m map[string]any) map[string]any {
	out := map[string]any{"sv": VerificationFileSV}
	for k, v := range w.base {
		out[k] = v
	}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// envelopeNonce is envelope with the nonce A2 §2 derives for the event, so a walk that names a row by its key finds it.
func (w *world) envelopeNonce(t testing.TB, sv int, topicID, letter, n string, k ed25519.PrivateKey, payload any, recordHash string) mirror.Message {
	t.Helper()
	d := w.digest(t, sv, letter, payload)
	env := map[string]any{"sv": sv, "topic": letter, "nonce": n, "ts": "2026-07-01T00:00:00Z", "payload": payload,
		"actor": "0.0.1234", "actor_sig": sign(k, d), "record_hash": recordHash}
	return w.m.post(topicID, jcs(t, env))
}

// digest is the message the fixture's signer signs for an envelope it posts at (sv, letter): Topic R's acts are EgyptERA's,
// over the payload (A2 §3.6); every other topic's is the production signed document (A2 §2), at the sv and topic the
// signer states — the published ones, unless restate says the registry published other values than it signed.
func (w *world) digest(t testing.TB, sv int, letter string, payload any) []byte {
	t.Helper()
	p, err := canonical.Parse(jcs(t, payload))
	if err != nil {
		t.Fatal(err)
	}
	if letter == "R" {
		d, err := eraDigest(envelope{Payload: p})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if w.restate != nil {
		sv, letter = w.restate(letter, sv)
	}
	d, err := signedDigest(envelope{SV: int64(sv), Topic: letter, Payload: p})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// pointer is A4 §4.5's one pointer shape on the world's network.
func pointer(letter, topicID string, seq int64) map[string]any {
	return map[string]any{"topic": letter, "topic_id": topicID, "seq": seq, "network": "testnet"}
}

func mustNonce(t testing.TB, topic, event string, key ...string) string {
	t.Helper()
	n, err := nonce.Of(topic, event, key...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func key(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jcs(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := canonical.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := canonical.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func sign(k ed25519.PrivateKey, digest []byte) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(ed25519.Sign(k, digest))
}

// headPayload is a Topic A head (A2 §3.1) for a meter's EXPORT batch over [start, end) at fifteen minutes, with the
// total and readings_hash given; its hours_root is a stand-in, which no step of this build recomputes.
func headPayload(t testing.TB, meter, start, end string, total any, readingsHash string) map[string]any {
	t.Helper()
	from, err1 := time.Parse(time.RFC3339, start)
	to, err2 := time.Parse(time.RFC3339, end)
	if err1 != nil || err2 != nil || !to.After(from) {
		t.Fatalf("head period %s..%s", start, end)
	}
	hours := 0
	for h := from.Truncate(time.Hour); h.Before(to); h = h.Add(time.Hour) {
		hours++
	}
	return map[string]any{"operator_id": "OP-EG-0007", "meter_id": meter, "direction": "EXPORT", "kind": "READ",
		"network": "testnet", "interval_minutes": 15, "period_start": start, "period_end": end,
		"record_count": int(to.Sub(from) / (15 * time.Minute)), "total_wh": total, "readings_hash": readingsHash,
		"hour_count": hours, "hours_root": hashOf([]byte("hours " + meter + start))}
}

// envelope signs payload's JCS digest with k and posts it with the record hash given, at envelope sv 1.
func (w *world) envelope(t testing.TB, topicID, letter, actor string, k ed25519.PrivateKey, payload any, recordHash string) mirror.Message {
	t.Helper()
	sv := 1
	switch letter {
	case "D":
		sv = TopicDSV // the one Topic D version the verifier reads
	case "B":
		sv = TopicBSV
	case "C":
		sv = TopicCSV
	case "DID":
		sv = TopicDIDSV
	}
	return w.envelopeSV(t, sv, topicID, letter, actor, k, payload, recordHash)
}

// envelopeSV is envelope at the envelope sv given.
func (w *world) envelopeSV(t testing.TB, sv int, topicID, letter, actor string, k ed25519.PrivateKey, payload any, recordHash string) mirror.Message {
	t.Helper()
	d := w.digest(t, sv, letter, payload)
	env := map[string]any{"sv": sv, "topic": letter, "nonce": "n", "ts": "2026-07-01T00:00:00Z", "payload": payload,
		"actor": actor, "actor_sig": sign(k, d), "record_hash": recordHash}
	return w.m.post(topicID, jcs(t, env))
}

func mustPub(k ed25519.PrivateKey) ed25519.PublicKey {
	p, ok := k.Public().(ed25519.PublicKey)
	if !ok {
		panic("not an ed25519 key")
	}
	return p
}

func newWorld(t testing.TB, purpose string) *world {
	t.Helper()
	return buildWorld(t, purpose, true)
}

// buildWorld is newWorld; with approve false, Topic R carries no SCHEME_APPROVAL, for a test that posts its own chain.
func buildWorld(t testing.TB, purpose string, approve bool) *world {
	t.Helper()
	return buildWorldStated(t, purpose, approve, nil, nil)
}

// buildWorldStated is buildWorld on a ledger where the registry stated something else at issuance: certStated rewrites
// the certificate's pre-image before its ISSUED is signed and anchored, and stmtStated the statement after the consumer's
// attestation and before the registry hashes, signs and anchors it, with its CANCELLED events. The registry signs
// everything it signs to agree; the operator, EgyptERA and the consumer sign nothing new (A2 §10.3).
func buildWorldStated(t testing.TB, purpose string, approve bool, certStated, stmtStated func(map[string]any)) *world {
	t.Helper()
	return buildWorldWith(t, purpose, approve, worldOpts{certStated: certStated, stmtStated: stmtStated})
}

// worldOpts shapes a world beyond the registry's statements: the device as registered, what the ledger holds before
// the certificate's ISSUED, and its Topic B history between the release and the statement (A2 §10.2).
type worldOpts struct {
	certStated, stmtStated func(map[string]any)
	device                 func(map[string]any) // rewrites the DEVICE_REGISTERED payload before it is anchored
	beforeIssue            func(*world)         // posts on the ledger just before the ISSUED
	// between posts Topic B events after the consumer's transfer and before the statement is anchored.
	between func(w *world)
	// noTransfer leaves the batch with its ISSUED holder, so the consumer never held it.
	noTransfer bool
	// restate is the world's restate (above).
	restate func(letter string, sv int) (int, string)
	// eraSubmitKey, when set, is Topic R's genesis submit key as the mirror serves it.
	eraSubmitKey func(w *world) string
	// actRecord, when set, restates the device act's record (its pre-image) after EgyptERA signed the act's payload.
	actRecord func(pre map[string]any)
	// term rewrites the facility's EXCLUSIVITY_ACCEPTED before it is anchored; termLate anchors it only after the ISSUED.
	term     func(map[string]any)
	termLate bool
	// deviceGrantLate anchors EgyptERA's device grant only after the certificate's ISSUED.
	deviceGrantLate bool
	// operatorCustody is the operator's key custody on its ACCOUNT_REGISTERED; CARBONI when empty.
	operatorCustody string
	// sourceReadings, when set, rewrites the source batch's 24 hourly readings before the operator signs its head.
	sourceReadings func([]head.Interval) []head.Interval
	// consumerDevice, when set, rewrites the consumer meter's DEVICE_REGISTERED before it is anchored, and may post what
	// else the point holds (its fence meter, the fence's batches) and add their leaves to w.extraLeaves.
	consumerDevice func(cons map[string]any, w *world)
	// consumption, when set, rewrites the consumer meter's readings for the statement's hour before its head is signed.
	consumption func([]head.Interval) []head.Interval
}

// buildWorldOpts is buildWorldStated with the Topic B history o states.
func buildWorldOpts(t testing.TB, purpose string, approve bool, certStated, stmtStated func(map[string]any), o worldOpts) *world {
	t.Helper()
	o.certStated, o.stmtStated = certStated, stmtStated
	return buildWorldWith(t, purpose, approve, o)
}

func buildWorldWith(t testing.TB, purpose string, approve bool, o worldOpts) *world {
	t.Helper()
	certStated, stmtStated := o.certStated, o.stmtStated
	w := &world{m: &fakeMirror{topics: map[string][]mirror.Message{}, clock: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
		issuer: key(t), consumer: key(t), operator: key(t), era: key(t), carboniShard: key(t), admin: key(t), restate: o.restate}
	topics := map[string]string{"A": "0.0.11", "B": "0.0.12", "C": "0.0.13", "D": "0.0.14", "DID": "0.0.15"}
	did := "did:hedera:testnet:z6MkTest_0.0.15"
	w.root = trustroot.Root{SV: 1, SchemeID: "CARBONI-EG-C1", Network: "testnet", IssuerDID: did, Topics: topics,
		TopicRGenesis: "0.0.20", ERAAccount: "0.0.30", ERACustody: trustroot.CustodyPlaceholder,
		Mirrors: []string{"https://testnet.mirrornode.hedera.com"}}
	enc, err := multibase.EncodeMulticodecEd25519(mustPub(w.issuer))
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"id": did, "verificationMethod": []any{map[string]any{"id": did + "#key-1", "type": "Multikey",
		"controller": did, "publicKeyMultibase": enc}}, "assertionMethod": []any{did + "#key-1"}}
	w.envelope(t, topics["DID"], "DID", "0.0.1234", w.issuer, doc, hashOf(jcs(t, doc)))
	var eraAccountSeq int64
	for _, a := range []struct {
		entity, custody, account string
		k                        ed25519.PrivateKey
	}{{"EG-0002", "CARBONI", "x", w.consumer}, {"OP-EG-0007", firstOf(o.operatorCustody, "CARBONI"), "x", w.operator},
		{"EG-ERA", "EGYPTERA", "44444444-4444-4444-8444-444444444444", w.era}} {
		p := map[string]any{"event_type": "ACCOUNT_REGISTERED", "entity_id": a.entity, "public_key": multibase.Encode(mustPub(a.k)),
			"key_valid_from": "2026-06-01T00:00:00Z", "kyc_status": "VERIFIED", "roles": []any{"CONSUMER"}, "account_id": a.account,
			"key_custody": a.custody}
		eraAccountSeq = w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, p, hashOf(jcs(t, p))).Seq
	}
	// Topic R's genesis epoch: its submit key is the 2-of-2 KeyList its succession registers (A2 §3.6, A6 §1.2), which is
	// EgyptERA's account's key from the start; Topic A's admin key and both of Topic DID's keys are the platform admin key
	// (A2 §1).
	eraList := protoKey(2, mustPub(w.era), mustPub(w.carboniShard))
	w.m.submitKeys = map[string]string{"0.0.20": eraList}
	if o.eraSubmitKey != nil {
		w.m.submitKeys["0.0.20"] = o.eraSubmitKey(w)
	}
	w.m.accounts = map[string][]accountState{"0.0.30": {{key: mirror.AccountInfo{Key: eraList, KeyType: "ProtobufEncoded"}}}}
	admin := rawKey(mustPub(w.admin))
	w.m.info = map[string]mirror.TopicInfo{
		topics["A"]:   {SubmitKey: rawKey(mustPub(key(t))), SubmitKeyType: "ED25519", AdminKey: admin, AdminKeyType: "ED25519"},
		topics["DID"]: {SubmitKey: admin, SubmitKeyType: "ED25519", AdminKey: admin, AdminKeyType: "ED25519"},
	}
	succ := map[string]any{"event_type": "TOPIC_R_SUCCESSION", "old_topic_id": nil, "new_topic_id": "0.0.20", "last_valid_seq": nil,
		"new_era_public_keys": []any{multibase.Encode(mustPub(w.era)), multibase.Encode(mustPub(w.carboniShard))}, "reason": "GENESIS", "era_continuity_sig": nil,
		"order_ref": "ERA-GEN", "order_hash": hashOf([]byte("g"))}
	w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, succ, hashOf(jcs(t, succ)))

	// The bundle's anchored rows, posted before the statement (A2 §11.1: a bundle cites only confirmed anchors).
	b, err := os.ReadFile("../testdata/bundle-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec map[string]any
	if err := json.Unmarshal(b, &vec); err != nil {
		t.Fatal(err)
	}
	pre := func(g string) map[string]any { return obj(obj(arr(vec[g])[0])["pre_image"]) }
	w.policyPre, w.factorPre, w.actPre, w.ingestPre = pre("policy_versions"), pre("grid_emission_factors"), pre("accreditation_acts"), pre("ingest_batches")
	w.certPre, w.cancellationPre = pre("gc_batches"), pre("cancellations")
	// The rule set states every family's keys, accreditation_model among them (A1 §1), so W12 can judge the hour.
	params := obj(w.policyPre["params"])
	params["accreditation_model"] = "BOTH"
	families := map[string]string{"accreditation_model": "accreditation", "capacity_tolerance_pct": "measurement", "rolling_baseline_days": "measurement",
		"rolling_deviation_pct": "measurement", "efficiency_band_pct": "storage", "efficiency_min_discharges": "storage", "efficiency_window_days": "storage"}
	partParams := map[string]map[string]any{}
	for k, v := range params {
		f := families[k]
		if f == "" {
			f = "issuance"
		}
		if partParams[f] == nil {
			partParams[f] = map[string]any{}
		}
		partParams[f][k] = v
	}
	paramsHash := hashOf(jcs(t, params))
	pv := map[string]any{"event_type": "POLICY_VERSION", "scheme_id": "CARBONI-EG-C1", "version": w.policyPre["version"],
		"effective_from": w.policyPre["effective_from"], "schema_versions": w.policyPre["schema_versions"],
		"parts": []any{"accreditation", "issuance", "measurement", "storage"}, "params_hash": paramsHash}
	w.policySeq = w.envelopeNonce(t, TopicDSV, topics["D"], "D", mustNonce(t, "D", "POLICY_VERSION", stmt.Str(w.certPre, "policy_version_id")),
		w.issuer, pv, hashOf(jcs(t, w.policyPre))).Seq
	var parts []any
	for _, f := range []string{"accreditation", "issuance", "measurement", "storage"} {
		part := map[string]any{"event_type": "POLICY_VERSION_PART", "scheme_id": "CARBONI-EG-C1", "version": w.policyPre["version"], "family": f,
			"params": partParams[f], "params_hash": paramsHash}
		parts = append(parts, pointer("D", topics["D"], w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, part, hashOf(jcs(t, w.policyPre))).Seq))
	}
	w.factorSeq = w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, map[string]any{"event_type": "EMISSION_FACTOR_UPDATED"}, hashOf(jcs(t, w.factorPre))).Seq

	// The facility and the device, registered with the attributes the certificate freezes and the echo of its connection
	// point, position and topology (A2 §3.4).
	gc0 := splitGC(stmt.Str(w.certPre, "gc_id"))
	fac := map[string]any{"event_type": "FACILITY_REGISTERED", "facility_id": gc0.facility, "entity_id": gc0.entity, "era_registration_ref": nil,
		"total_capacity_w": nil, "grid_zone_code": w.certPre["grid_zone_code"], "country_code": w.certPre["country_code"]}
	facSeq := w.envelopeNonce(t, TopicDSV, topics["D"], "D", mustNonce(t, "D", "FACILITY_REGISTERED", stmt.Str(w.certPre, "facility_id")),
		w.issuer, fac, hashOf([]byte("facility audit entry"))).Seq
	// The facility's exclusivity term, accepted and anchored before any certificate (A2 §3.4, W17).
	term := map[string]any{"event_type": "EXCLUSIVITY_ACCEPTED", "facility_id": gc0.facility, "declaration_ref": "EXCL-2026.1",
		"effective_from": "2026-06-01T00:00:00Z", "accepted_at": "2026-06-01T00:00:00Z", "accepted_by": gc0.entity}
	if o.term != nil {
		o.term(term)
	}
	termSeq := int64(0)
	if !o.termLate {
		termSeq = w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, term, hashOf([]byte("exclusivity term"))).Seq
	}
	w.device = map[string]any{"event_type": "DEVICE_REGISTERED", "device_id": gc0.meter, "facility_id": gc0.facility, "entity_id": gc0.entity,
		"technology": w.certPre["technology"], "direction": "EXPORT", "capacity_w": w.certPre["device_capacity_w"],
		"commissioned_at": stmt.Str(w.certPre, "commissioning_date") + "T00:00:00Z", "grid_zone_code": w.certPre["grid_zone_code"],
		"location_lat": w.certPre["location_lat"], "location_lng": w.certPre["location_lng"], "enrollment_path": "INSTALLER",
		"measurement_body_id": "66666666-6666-4666-8666-666666666666", "operator_account": "OP-EG-0007", "btm_source_device_id": nil,
		"connection_point_id": "77777777-7777-4777-8777-777777777777", "meter_position": "CONNECTION_POINT", "topology": "GRID_CONNECTED"}
	if o.device != nil {
		o.device(w.device)
	}
	devSeq := w.envelopeNonce(t, TopicDSV, topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", stmt.Str(w.certPre, "device_id")),
		w.issuer, w.device, hashOf([]byte("device pre-image"))).Seq

	// EgyptERA's grants to the facility and the device, each on Topic R with its Topic D mirror (A2 §3.6, §3.4).
	var acts []any
	var lateGrant func() any
	for _, a := range []struct {
		kind, id, accID string
		pre             map[string]any
	}{{"FACILITY", gc0.facility, "13131313-1313-4131-8131-131313131313", map[string]any{"facility act": true}},
		{"DEVICE", gc0.meter, stmt.Str(w.actPre, "accreditation_id"), w.actPre}} {
		ap := map[string]any{"event_type": "ACCREDITATION_GRANTED", "accreditation_id": a.accID,
			"subject": map[string]any{"type": a.kind, "id": a.id, "facility_id": gc0.facility}, "scheme_id": "CARBONI-EG-C1",
			"accreditation_status": "ACCREDITED", "effective_from": "2026-06-01T00:00:00Z", "evidence_hash": w.actPre["evidence_hash"],
			"order_ref": w.actPre["order_ref"], "supersedes": nil}
		if a.kind == "DEVICE" {
			// The act's record carries EgyptERA's signature over its payload, the envelope's actor_sig (A2 §3.6).
			w.actPre["era_signature"] = sign(w.era, w.digest(t, ApprovalSV, "R", ap))
			if o.actRecord != nil {
				o.actRecord(w.actPre)
			}
		}
		post := func() any {
			seq := w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", w.era, ap, hashOf(jcs(t, a.pre))).Seq
			if a.kind == "DEVICE" {
				w.actSeq = seq
			}
			var dev any
			if a.kind == "DEVICE" {
				dev = a.id
			}
			mirrorP := map[string]any{"event_type": "DEVICE_ACCREDITED", "accreditation_id": a.accID, "device_id": dev, "facility_id": gc0.facility,
				"accreditation_status": "ACCREDITED", "effective_from": "2026-06-01T00:00:00Z", "accreditation_evidence_hash": w.actPre["evidence_hash"],
				"authorization": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": seq}}
			mseq := w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, mirrorP, hashOf(jcs(t, a.pre))).Seq
			return map[string]any{"act": pointer("R", "0.0.20", seq), "mirror": pointer("D", topics["D"], mseq)}
		}
		if a.kind == "DEVICE" && o.deviceGrantLate {
			lateGrant = post // anchored only after the ISSUED
			continue
		}
		acts = append(acts, post())
	}
	w.base = map[string]any{"device_registered": pointer("D", topics["D"], devSeq), "facility_registered": pointer("D", topics["D"], facSeq),
		"issuing_body":       pointer("D", topics["D"], eraAccountSeq),
		"rule_set":           map[string]any{"policy_version": pointer("D", topics["D"], w.policySeq), "parts": parts},
		"accreditation_acts": acts, "correction_effects": []any{}, "predecessor": nil, "storage": nil,
		"exclusivity_term": pointer("D", topics["D"], termSeq)}

	// The source batch's head (A2 §3.1) over the day's 24 hourly readings, its readings_hash the bundle's ingest
	// pre-image's, signed by the operator; the certificate's hour holds 8,600 Wh, and its leaf is carried with its proof.
	day, err := time.Parse(time.RFC3339, stmt.Str(w.ingestPre, "period_start"))
	if err != nil {
		t.Fatal(err)
	}
	total := num(t, w.ingestPre["total_wh"])
	var ivs []head.Interval
	rest := total - 8600
	for i := 0; i < 24; i++ {
		wh := rest / 23
		switch i {
		case 10:
			wh = 8600
		case 0:
			wh += rest % 23
		}
		ivs = append(ivs, head.Interval{T: day.Add(time.Duration(i) * time.Hour), Wh: wh, Flags: []string{}})
	}
	if o.sourceReadings != nil {
		ivs = o.sourceReadings(ivs)
	}
	w.ingestSeq = w.postHead(t, w.operator, gc0.meter, "EXPORT", head.KindRead, 60, ivs, stmt.Str(w.ingestPre, "readings_hash"), hashOf(jcs(t, w.ingestPre)))
	w.base["topic_a_leaves"] = []any{w.leafEntry(t, w.ingestSeq, day.Add(10*time.Hour))}
	w.certPre["source_topic_a_seqs"] = []any{w.ingestSeq}
	rh, err := bundlefmt.RulesHash(jcs(t, w.policyPre["params"]), stmt.Str(w.certPre, "rules_engine_build"))
	if err != nil {
		t.Fatal(err)
	}
	w.certPre["rules_hash"] = rh
	// The certificate issues an hour after its production hour: its ISSUED's consensus date is its issue_date.
	w.m.clock = time.Date(2026, 7, 1, 11, 0, 0, 0, time.UTC)
	if certStated != nil {
		certStated(w.certPre)
	}
	if o.beforeIssue != nil {
		o.beforeIssue(w)
	}
	gc := stmt.Str(w.certPre, "gc_id")
	issued := w.envelope(t, topics["B"], "B", "0.0.1234", w.issuer, issuedPayload(w.certPre, did), hashOf(jcs(t, w.certPre)))
	w.issuedSeq, w.issuedAt = issued.Seq, issued.ConsensusAt
	if o.termLate {
		w.base["exclusivity_term"] = pointer("D", topics["D"], w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, term, hashOf([]byte("exclusivity term"))).Seq)
	}
	if lateGrant != nil {
		w.base["accreditation_acts"] = append(arr(w.base["accreditation_acts"]), lateGrant())
	}
	if approve {
		// The scheme's first approval: its late window starts at the Unix epoch and its late set is empty (A2 §3.6).
		approval := approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, "2026-08-01T09:00:00Z",
			[]string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"}, nil)
		w.approvalSeq = w.approve(t, w.era, approval)
	}
	// The producer transfers the batch to the consumer (A2 §3.2 TRANSFERRED), and the consumer retires it at the
	// transfer's instant on the registry's record: after the release, before the statement's anchor (A2 §10.2).
	retiredAt := w.m.clock.Add(time.Second)
	if !o.noTransfer {
		retiredAt = w.envelope(t, topics["B"], "B", "0.0.1234", w.issuer, map[string]any{"event": "TRANSFERRED", "gc_id": gc,
			"serial_start": w.certPre["serial_start"], "serial_end": w.certPre["serial_end"], "from_account": "EG-0001", "to_account": "EG-0002",
			"transfer_id": "5b0e2f7a-3c41-4d8e-9a26-0f7c1e8d4b92"}, hashOf([]byte("transfer"))).ConsensusAt
	}
	if o.between != nil {
		o.between(w)
	}
	w.cancellationPre["cancelled_at"] = at(retiredAt)

	// The consumer's meter, read by the operator, and the roster's appointment of the registry as Claim Verifier.
	cons := map[string]any{}
	for k, v := range w.device {
		cons[k] = v
	}
	cons["device_id"], cons["facility_id"], cons["entity_id"], cons["technology"], cons["direction"] = "EG-0002-F01-M01", "EG-0002-F01", "EG-0002", "NONE", "IMPORT"
	cons["connection_point_id"] = "88888888-8888-4888-8888-888888888888"
	if o.consumerDevice != nil {
		o.consumerDevice(cons, w)
	}
	w.envelopeNonce(t, TopicDSV, topics["D"], "D", mustNonce(t, "D", "DEVICE_REGISTERED", "99999999-0000-4000-8000-000000000002"), w.issuer, cons, hashOf([]byte("consumer device")))
	cv := map[string]any{"event_type": "CLAIM_VERIFIER_APPOINTED", "roster_id": "aaaaaaaa-0000-4000-8000-000000000001", "verifier_account": "EG-PLATFORM",
		"basis": "SCHEME_APPOINTED", "basis_ref": "SCHEME-RULE-1", "public_key": nil, "valid_from": "2026-06-01T00:00:00Z", "valid_until": nil,
		"purposes": []any{"CBAM", "CFE_24_7", "INTERNAL_ESG", "P2P_DELIVERY", "RFNBO", "SCOPE2", "VOLUNTARY"}, "independence_declaration_hash": hashOf([]byte("declaration"))}
	w.envelope(t, topics["D"], "D", "0.0.1234", w.issuer, cv, hashOf(jcs(t, cv)))
	// The statement, retired the next morning.
	w.m.clock = time.Date(2026, 7, 2, 9, 0, 0, 0, time.UTC)
	sb, err := os.ReadFile("../testdata/statement-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(sb, &d); err != nil {
		t.Fatal(err)
	}
	d["issuer"] = map[string]any{"did": did, "issuing_body": "EgyptERA", "operator": "Carboni"}
	d["cancellation_purpose"] = purpose
	ev := obj(d["consumption_evidence"])
	// The consumer's meter's batch for the statement's hour, read by the operator (A2 §10.1 S10): a READ IMPORT head whose
	// hour leaf, carried in the record, holds the hour's 8,600 Wh.
	cons10 := []head.Interval{{T: time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC), Wh: 8600, Flags: []string{}}}
	if o.consumption != nil {
		cons10 = o.consumption(cons10)
	}
	w.consSeq = w.postHead(t, w.operator, "EG-0002-F01-M01", "IMPORT", head.KindRead, 60, cons10, hashOf([]byte("consumption readings")))
	ev["reading_batch_refs"] = []any{fmt.Sprintf("topicA:seq:%d", w.consSeq)}
	ev["consumption_meter_position"] = cons["meter_position"]
	delete(ev, "consumer_attestation_sig")
	ad := sha256.Sum256(jcs(t, ev))
	ev["consumer_attestation_sig"] = sign(w.consumer, ad[:])
	if stmtStated != nil {
		stmtStated(d)
	}
	hashed := jcs(t, d)
	h := hashOf(hashed)
	raw, err := hex.DecodeString(h[len("sha256:"):])
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(hashed, &parsed); err != nil {
		t.Fatal(err)
	}
	anchor, _ := stmt.AnchorOf(parsed, h)
	cmsg := w.envelope(t, topics["C"], "C", "0.0.1234", w.issuer, stmt.PayloadOf(anchor), h)
	d["statement_hash"], d["issuer_sig"] = h, sign(w.issuer, raw)
	d["hcs_anchor"] = map[string]any{"topic": "C", "topic_id": topics["C"], "seq": cmsg.Seq, "consensus_timestamp": cmsg.Consensus, "network": "testnet"}
	w.statement = d
	w.statementBytes = jcs(t, d)
	r := obj(arr(d["cancelled_serials"])[0])
	w.cancelSeq = w.envelope(t, topics["B"], "B", "0.0.1234", w.issuer, map[string]any{"event": "CANCELLED", "gc_id": r["gc_id"],
		"serial_start": r["serial_start"], "serial_end": r["serial_end"], "statement_id": d["statement_id"], "topic_c_seq": cmsg.Seq,
		"purpose": "STATEMENT"},
		hashOf(jcs(t, w.cancellationPre))).Seq
	// The holder's verification record (A4 §4.1a), the members S6b reads: the cancellation record and the certificate's
	// pre-image with its ISSUED. The release's proof members are step W8's.
	w.record = w.recordOf(t, d, h, approve)
	w.recordBytes = jcs(t, w.record)
	return w
}

// recordOf is the statement's verification record (A4 §4.1a) the registry attaches to its PDF: the cancellation record,
// the certificate's data with its position in the approval's period root, and what every cited certificate shares —
// the approval's multiproof, the meter's registrations, the rule set by policy_version_id, the accreditation acts and
// EG-ERA's account — each carried once.
func (w *world) recordOf(t testing.TB, d map[string]any, h string, approved bool) map[string]any {
	t.Helper()
	gc := stmt.Str(w.certPre, "gc_id")
	cert := map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued":             map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"approval_ref":       nil,
		"correction_effects": w.base["correction_effects"], "predecessor": nil, "storage": nil,
		"exclusivity_term": w.base["exclusivity_term"]}
	approvals := []any{}
	if approved {
		members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"}
		idx, digests, ok := merkle.MultiproofFor(members, []string{gc})
		if !ok {
			t.Fatal("no multiproof for the world's certificate")
		}
		cert["approval_ref"], cert["root"], cert["leaf_index"] = "ERA-APR-2026-07", "PERIOD", idx[0]
		mp := make([]any, len(digests))
		for i, x := range digests {
			mp[i] = x
		}
		approvals = append(approvals, map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": w.approvalSeq, "network": "testnet",
			"approval_ref": "ERA-APR-2026-07", "root": "PERIOD", "multiproof": mp})
	}
	return map[string]any{"sv": RecordSV, "statement_id": d["statement_id"], "statement_hash": h,
		"cancellations": []any{w.cancellationPre}, "certificates": []any{cert}, "approvals": approvals,
		"registrations": map[string]any{splitGC(gc).meter: map[string]any{"device_registered": w.base["device_registered"],
			"facility_registered": w.base["facility_registered"]}},
		"operator_keys": map[string]any{},
		"topic_a_leaves": append(append([]any{}, arr(w.base["topic_a_leaves"])...),
			append([]any{w.leafEntry(t, w.consSeq, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))}, w.extraLeaves...)...),
		"rule_sets":          map[string]any{stmt.Str(w.certPre, "policy_version_id"): w.base["rule_set"]},
		"accreditation_acts": w.base["accreditation_acts"], "issuing_body": w.base["issuing_body"],
		"consumption_effects": nil, "storage_cone": []any{}}
}

// issuedPayload is the ISSUED a registry anchors for a pre-image (A2 §3.2): its echo of the pre-image, member for member.
func issuedPayload(pre map[string]any, did string) map[string]any {
	gc := stmt.Str(pre, "gc_id")
	ids := splitGC(gc)
	var first any
	if a := arr(pre["source_topic_a_seqs"]); len(a) > 0 {
		first = a[0]
	}
	return map[string]any{"event": "ISSUED", "gc_id": gc, "scheme_id": "CARBONI-EG-C1", "serial_start": pre["serial_start"],
		"serial_end": pre["serial_end"], "volume_wh": pre["volume_wh"], "technology": pre["technology"], "energy_source": pre["energy_source"],
		"grid_zone": pre["grid_zone_code"], "country_code": pre["country_code"], "production_hour": pre["production_hour"],
		"source_readings": map[string]any{"meter_id": ids.meter, "topic_a_seq": first},
		"facility_id":     ids.facility, "entity_id": ids.entity, "issuer_did": did}
}

func (w *world) open() *World {
	return &World{Root: w.root, Source: w.m, Witness: mirror.MirrorWitness{Source: w.m, Base: "the fake's second read"}, Record: w.recordBytes}
}

func verdicts(r Report) string {
	var out []string
	for _, l := range r.Lines {
		out = append(out, string(l.Verdict)+" "+l.Step+" "+l.Code+" "+l.Text)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// inRootFile is the world's certificate as its holder's verification file (A4 §4.1a): the pre-image, the ISSUED pointer
// and the inclusion proof against the fixture approval's signed root — a file every check passes.
func inRootFile(t testing.TB, w *world) []byte {
	t.Helper()
	gc := stmt.Str(w.certPre, "gc_id")
	members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"}
	p, ok := merkle.ProofFor(members, gc)
	if !ok {
		t.Fatal("no proof for the world's certificate")
	}
	return jcs(t, w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": w.approvalSeq, "approval_ref": "ERA-APR-2026-07", "root_membership": "IN_ROOT", "root": "PERIOD",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}}))
}

// epoch is a scheme's first late_after (A2 §3.6).
const epoch = "1970-01-01T00:00:00Z"

// approvalPayload is a SCHEME_APPROVAL of CARBONI-EG-C1 over [start, end) with the late window (lateAfter, cutoff], each
// set as the leaves given.
func approvalPayload(ref, start, end, lateAfter, cutoff string, period, late []string) map[string]any {
	return map[string]any{"event_type": "SCHEME_APPROVAL", "approval_ref": ref, "scheme_id": "CARBONI-EG-C1",
		"period_start": start, "period_end": end, "snapshot_cutoff": cutoff, "late_after": lateAfter,
		"released_count": len(period), "released_total_wh": 1000 * len(period), "released_root": merkle.Root(period),
		"late_count": len(late), "late_total_wh": 1000 * len(late), "late_root": merkle.Root(late)}
}

// approve posts a SCHEME_APPROVAL on Topic R's genesis epoch at the envelope sv this verifier reads, signed by k.
func (w *world) approve(t testing.TB, k ed25519.PrivateKey, payload map[string]any) int64 {
	t.Helper()
	return w.envelopeSV(t, ApprovalSV, "0.0.20", "R", "EG-ERA", k, payload, hashOf(jcs(t, payload))).Seq
}

// at renders an instant as a SCHEME_APPROVAL member.
func at(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// lateFile is a world whose certificate was issued after its own period's cutoff and released by the next approval, a
// leaf of its late set — and that certificate's verification file (A4 §4.1a IN_LATE_ROOT). Topic R carries the chain:
// the July approval, the certificate's home, cut off just before its ISSUED; the August approval, late window (July's
// cutoff, a day after the ISSUED], carrying it. The fixture's instants are the fake mirror's clock.
func lateFile(t testing.TB, purpose string) (*world, []byte, map[string]any) {
	t.Helper()
	w := buildWorld(t, purpose, false)
	gc := stmt.Str(w.certPre, "gc_id")
	homeCutoff, carrierCutoff := w.issuedAt.Add(-time.Second), w.issuedAt.Add(24*time.Hour)
	home := approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, at(homeCutoff),
		[]string{"EG-0001-F01-M01-SOLAR-20260701T11-B01"}, nil)
	homeSeq := w.approve(t, w.era, home)
	late := []string{gc, "EG-0001-F01-M01-SOLAR-20260702T09-B01"}
	carrier := approvalPayload("ERA-APR-2026-08", "2026-08-01T00:00:00Z", "2026-09-01T00:00:00Z", at(homeCutoff), at(carrierCutoff),
		[]string{"EG-0001-F01-M01-SOLAR-20260801T10-B01"}, late)
	w.approvalSeq = w.approve(t, w.era, carrier)
	p, ok := merkle.ProofFor(late, gc)
	if !ok {
		t.Fatal("no late proof for the world's certificate")
	}
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": w.approvalSeq, "network": "testnet",
			"approval_ref": "ERA-APR-2026-08", "root_membership": "IN_LATE_ROOT", "root": "LATE",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings},
			"home_approval": map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": homeSeq, "network": "testnet",
				"approval_ref": "ERA-APR-2026-07", "period_start": "2026-07-01T00:00:00Z", "period_end": "2026-08-01T00:00:00Z",
				"snapshot_cutoff": at(homeCutoff)}}})
	return w, jcs(t, file), file
}

// postHead posts a Topic A head (A2 §3.1) of the meter in the direction over the readings given, at the interval length
// given, its leaves and root computed by the one rule the door and the archive use, signed by k as OP-EG-0007. It answers
// the message's sequence; the leaves are kept for leafEntry.
func (w *world) postHead(t testing.TB, k ed25519.PrivateKey, meter, direction, kind string, minutes int, ivs []head.Interval, readingsHash string, recordHash ...string) int64 {
	t.Helper()
	end := ivs[len(ivs)-1].T.Add(time.Duration(minutes) * time.Minute)
	leaves, err := head.Leaves(head.Batch{MeterID: meter, Direction: direction, Kind: kind, IntervalMinutes: minutes,
		PeriodStart: ivs[0].T, PeriodEnd: end}, ivs, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, iv := range ivs {
		total += iv.Wh
	}
	h := head.Head{OperatorID: "OP-EG-0007", MeterID: meter, Direction: direction, Kind: kind, Network: w.root.Network,
		IntervalMinutes: minutes, PeriodStart: ivs[0].T, PeriodEnd: ivs[len(ivs)-1].T.Add(time.Duration(minutes) * time.Minute),
		RecordCount: len(ivs), TotalWh: total, ReadingsHash: readingsHash, HourCount: len(leaves), HoursRoot: head.Root(leaves)}
	p, err := h.Payload()
	if err != nil {
		t.Fatal(err)
	}
	d, err := h.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rh := hashOf([]byte(meter + direction + readingsHash))
	if len(recordHash) > 0 {
		rh = recordHash[0]
	}
	seq := w.m.post(w.root.Topics["A"], jcs(t, map[string]any{"sv": TopicASV, "topic": "A", "nonce": "n", "ts": "t", "payload": p,
		"actor": "OP-EG-0007", "actor_sig": sign(k, d), "record_hash": rh})).Seq
	if w.heads == nil {
		w.heads = map[int64][]string{}
	}
	w.heads[seq] = leaves
	return seq
}

// leafEntry is one `topic_a_leaves` entry (A4 §4.1a): the batch's pointer, its leaf for the hour, and the leaf's proof
// under the head's hours_root.
func (w *world) leafEntry(t testing.TB, seq int64, hour time.Time) map[string]any {
	t.Helper()
	prefix := hour.UTC().Format(time.RFC3339) + "|"
	for _, l := range w.heads[seq] {
		if strings.HasPrefix(l, prefix) {
			p, ok := merkle.ProofFor(w.heads[seq], l)
			if !ok {
				t.Fatal("no proof for a posted leaf")
			}
			sibs := make([]any, len(p.Siblings))
			for i, x := range p.Siblings {
				sibs[i] = x
			}
			return map[string]any{"batch": map[string]any{"topic": "A", "topic_id": w.root.Topics["A"], "seq": seq, "network": w.root.Network},
				"leaf": l, "inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": sibs}}
		}
	}
	t.Fatalf("Topic A %d has no leaf for %s", seq, hour.Format(time.RFC3339))
	return nil
}
