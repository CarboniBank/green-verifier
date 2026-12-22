package open

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/multibase"
)

// THE CENSUS'S STEPS ARE BACKED BY FAILING WALKS, NOT BY SENTENCES (A2 §10.3). testdata/claims_census.json
// maps every pre-image and statement member to a walk step or a limit. For each member this sweep builds a ledger on
// which the registry stated that member falsely at issuance — the member's `mutation` — and signed and anchored all it
// signs to agree; nothing the operator, EgyptERA or the consumer signs changes. A member marked a step must make the
// walk fail; a member marked a limit must not, or the census understates what the walk proves; a step a later batch
// builds names that batch (`pending`) and must not fail yet, so the row is cleared in the batch that builds it.
func TestTheCensusIsTheWalk(t *testing.T) {
	raw, err := os.ReadFile("../testdata/claims_census.json")
	if err != nil {
		t.Fatal(err)
	}
	var census struct {
		Cert map[string]censusRow `json:"certificate_members"`
		Stmt map[string]censusRow `json:"statement_members"`
	}
	if err := json.Unmarshal(raw, &census); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The population is the fixture's: every member of the certificate pre-image the world anchors has a row, and every
	// row a member — the census.py derivation reads ADR-009, this one the bytes a verifier is handed.
	base := newWorld(t, "CBAM")
	if r := base.open().Certificate(ctx, inRootFile(t, base)); r.Exit() != 0 {
		t.Fatalf("the honest certificate itself: exit %d %s", r.Exit(), verdicts(r))
	}
	if r := base.open().Statement(ctx, base.statementBytes); r.Exit() != 0 {
		t.Fatalf("the honest statement itself: exit %d %s", r.Exit(), verdicts(r))
	}
	var bad []string
	bad = append(bad, samePopulation("certificate pre-image", keysOf(base.certPre), census.Cert)...)

	n := 0
	for _, m := range sortedKeys(census.Cert) {
		row := census.Cert[m]
		if row.Kind == "object" {
			continue
		}
		if len(row.Mutation) == 0 {
			bad = append(bad, fmt.Sprintf("certificate %s: the census states no mutation, so nothing tests the row", m))
			continue
		}
		w := buildWorldStated(t, "CBAM", true, func(pre map[string]any) { applyStated(t, pre, row.Mutation, base) }, nil)
		r := w.open().Certificate(ctx, inRootFile(t, w))
		n++
		bad = append(bad, judgeRow("certificate", m, row, r)...)
	}
	for _, m := range sortedKeys(census.Stmt) {
		row := census.Stmt[m]
		if row.Kind == "object" {
			continue
		}
		if len(row.Mutation) == 0 {
			bad = append(bad, fmt.Sprintf("statement %s: the census states no mutation, so nothing tests the row", m))
			continue
		}
		var r Report
		if row.Mode == "file" {
			v, err := canonical.Parse(base.statementBytes)
			if err != nil {
				t.Fatal(err)
			}
			doc, ok := v.(map[string]any)
			if !ok {
				t.Fatal("the statement is not a JSON object")
			}
			applyStated(t, doc, row.Mutation, base)
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			r = base.open().Statement(ctx, b)
		} else {
			w := buildWorldStated(t, "CBAM", true, nil, func(d map[string]any) { applyStated(t, d, row.Mutation, base) })
			r = w.open().Statement(ctx, w.statementBytes)
		}
		n++
		bad = append(bad, judgeRow("statement", m, row, r)...)
	}
	if n < 60 {
		t.Fatalf("only %d members swept — the census map measured nothing", n)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Errorf("%d of %d census rows disagree with the walk:\n  %s", len(bad), n, strings.Join(bad, "\n  "))
	}
}

type censusRow struct {
	Kind     string         `json:"kind"`
	By       string         `json:"by"`
	Limit    string         `json:"limit"`
	Pending  string         `json:"pending"`
	Mode     string         `json:"mode"`
	Mutation map[string]any `json:"mutation"`
}

func judgeRow(what, m string, row censusRow, r Report) []string {
	failed := !r.Passed()
	switch {
	case row.Kind == "limit" && failed:
		return []string{fmt.Sprintf("%s %s: the census calls it limit %s, but the walk fails it (%s) — it is a step", what, m, row.Limit, firstFail(r))}
	case row.Kind == "step" && row.Pending == "" && !failed:
		return []string{fmt.Sprintf("%s %s: the census calls it a step (%s), but a false statement of it passes", what, m, row.By)}
	case row.Kind == "step" && row.Pending != "" && failed:
		return []string{fmt.Sprintf("%s %s: pending %s, but the walk already fails it (%s) — clear the row's pending", what, m, row.Pending, firstFail(r))}
	}
	return nil
}

func firstFail(r Report) string {
	for _, l := range r.Lines {
		if l.Verdict != Pass {
			return string(l.Verdict) + " " + l.Step + " " + l.Code
		}
	}
	return "exit " + fmt.Sprint(r.Exit())
}

// applyStated sets each dotted path the mutation names. Two relative forms: "+1" adds one to the value it replaces (a
// sequence, or the first member of a sequence list), and "measured+1" states one Wh more than the fixture's source batch
// measured, moving serial_end with it so the pre-image's own identity still holds.
func applyStated(t testing.TB, doc map[string]any, mut map[string]any, w *world) {
	t.Helper()
	for path, v := range mut {
		p := "." + path
		switch v {
		case "+1":
			switch cur := leafAt(doc, p).(type) {
			case []any:
				setLeaf(doc, p, []any{plusOne(t, cur[0])})
			default:
				setLeaf(doc, p, plusOne(t, cur))
			}
			continue
		case "measured+1":
			measured := num(t, w.ingestPre["total_wh"])
			doc["volume_wh"] = measured + 1
			doc["serial_end"] = num(t, doc["serial_start"]) + measured
			continue
		}
		setLeaf(doc, p, v)
	}
}

func plusOne(t testing.TB, v any) any {
	t.Helper()
	switch x := v.(type) {
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			t.Fatal(err)
		}
		return json.Number(fmt.Sprint(i + 1))
	default:
		return num(t, v) + 1
	}
}

func num(t testing.TB, v any) int64 {
	t.Helper()
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	t.Fatalf("not a number: %T %v", v, v)
	return 0
}

func samePopulation(what string, have []string, rows map[string]censusRow) []string {
	var out []string
	in := map[string]bool{}
	for _, k := range have {
		in[k] = true
		if _, ok := rows[k]; !ok {
			out = append(out, fmt.Sprintf("%s member %s has no census row", what, k))
		}
	}
	for k := range rows {
		if !in[k] {
			out = append(out, fmt.Sprintf("census row %s names no %s member", k, what))
		}
	}
	return out
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sortedKeys(m map[string]censusRow) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// THE CENSUS ADVERSARY RESTATES AN ENVELOPE'S `sv` AND `topic` ON EVERY TOPIC THE REGISTRY SIGNS (A2 §2). For
// each of Topics B, C, D and DID, the registry's signer signs one version or one topic and the registry publishes the
// message under another — the current version, the topic it sits on — so every member a reader parses by is one the
// signature never covered. The signed document {sv, topic, payload} makes each such message verify under no key, so
// every walk that reads the topic fails. Topic A's signed form is the operator's head (E329), swept by
// TestTheCensusHoldsASignatureOverTheBareReadingsHashAsAFailure, and Topic R's is
// EgyptERA's, held for the owner: neither is swept here.
func TestTheCensusAdversaryRestatesSvAndTopic(t *testing.T) {
	ctx := context.Background()
	other := map[string]string{"B": "C", "C": "B", "D": "B", "DID": "D"}
	reads := map[string][]string{"B": {"certificate", "statement"}, "C": {"statement"}, "D": {"certificate", "statement"},
		"DID": {"certificate", "statement"}}
	for _, letter := range []string{"B", "C", "D", "DID"} {
		for member, restate := range map[string]func(string, int) (int, string){
			"sv": func(l string, sv int) (int, string) {
				if l == letter {
					return sv + 1, l
				}
				return sv, l
			},
			"topic": func(l string, sv int) (int, string) {
				if l == letter {
					return sv, other[l]
				}
				return sv, l
			},
		} {
			w := buildWorldWith(t, "CBAM", true, worldOpts{restate: restate})
			got := map[string]Report{"certificate": w.open().Certificate(ctx, inRootFile(t, w)), "statement": w.open().Statement(ctx, w.statementBytes)}
			for _, walk := range reads[letter] {
				if r := got[walk]; r.Passed() {
					t.Errorf("Topic %s signed at another %s than published: the %s walk passes (exit %d)", letter, member, walk, r.Exit())
				}
			}
		}
	}
}

// AN ISSUER DID VERSION AT ANOTHER sv IS REFUSED BY NAME, NEVER SKIPPED (A2 §2): a second version of the
// issuer's DID, correctly signed under the retired Topic DID sv, makes both walks fail naming the version — the scan does
// not pass over it as a message of no interest, which would hide a rotation.
func TestAnIssuerDIDVersionAtTheRetiredSvFailsByName(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "CBAM")
	doc := map[string]any{"id": w.root.IssuerDID, "verificationMethod": []any{}, "assertionMethod": []any{}}
	w.envelopeSV(t, TopicDIDSV-1, w.root.Topics["DID"], "DID", "0.0.1234", w.issuer, doc, hashOf(jcs(t, doc)))
	for what, r := range map[string]Report{"certificate": w.open().Certificate(ctx, inRootFile(t, w)), "statement": w.open().Statement(ctx, w.statementBytes)} {
		if r.Passed() || !strings.Contains(verdicts(r), fmt.Sprintf("this verifier reads Topic DID sv %d only", TopicDIDSV)) {
			t.Errorf("a DID version at the retired sv, the %s: exit %d\n%s", what, r.Exit(), verdicts(r))
		}
	}
}

// A KEY CREDITED TO A THIRD PARTY VERIFIES FOR ONE ACCOUNT ONLY (A2 §2). `actor` is outside the signed document
// because a key names its account; that holds only if no other account's registration on Topic D carries the same key.
// So a second account registered with the consumer's key fails the statement's attestation, and one registered with
// EG-ERA's key fails every act the certificate credits to EgyptERA.
func TestAKeyCreditedToAThirdPartyIsRegisteredToOneAccountOnly(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		key  func(w *world) ed25519.PrivateKey
		walk string
	}{
		"the consumer's key": {func(w *world) ed25519.PrivateKey { return w.consumer }, "statement"},
		"EG-ERA's key":       {func(w *world) ed25519.PrivateKey { return w.era }, "certificate"},
	} {
		w := buildWorldWith(t, "CBAM", true, worldOpts{beforeIssue: func(w *world) {
			p := map[string]any{"event_type": "ACCOUNT_REGISTERED", "entity_id": "EG-0999", "public_key": multibase.Encode(mustPub(c.key(w))),
				"key_valid_from": "2026-06-01T00:00:00Z", "kyc_status": "VERIFIED", "roles": []any{"CONSUMER"}, "account_id": "y",
				"key_custody": "CARBONI"}
			w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf(jcs(t, p)))
		}})
		r := map[string]Report{"certificate": w.open().Certificate(ctx, inRootFile(t, w)), "statement": w.open().Statement(ctx, w.statementBytes)}[c.walk]
		if r.Passed() || !strings.Contains(verdicts(r), "also registered to EG-0999") {
			t.Errorf("%s registered to a second account: the %s walk exit %d\n%s", name, c.walk, r.Exit(), verdicts(r))
		}
	}
}

// WHO CAN WRITE TO TOPIC R IS CHECKED: each epoch's submit key, as the mirror serves it, must be the KeyList
// its succession registers for EgyptERA, every member required. A 1-of-2 key — under which the registry's own shard
// could post alone — and a list naming another key both fail every line resting on Topic R, by name.
func TestEachTopicREpochsSubmitKeyIsTheRegisteredERAKeyList(t *testing.T) {
	ctx := context.Background()
	for name, key := range map[string]func(w *world) string{
		"a 1-of-2 threshold": func(w *world) string { return protoKey(1, mustPub(w.era), mustPub(w.carboniShard)) },
		"another key listed": func(w *world) string { return protoKey(2, mustPub(w.era), mustPub(w.issuer)) },
		"no submit key":      func(*world) string { return "" },
	} {
		w := buildWorldWith(t, "CBAM", true, worldOpts{eraSubmitKey: key})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if r.Passed() || !strings.Contains(verdicts(r), "submit key") {
			t.Errorf("%s: the certificate walk exit %d\n%s", name, r.Exit(), verdicts(r))
		}
	}
}

// EGYPTERA IS CREDITED WITH WHAT ITS SIGNATURE COVERS, AND NO MORE. An accreditation act's record (the bundle
// node's pre-image) restating a member EgyptERA signed — the effective date, the status, the order — or carrying a
// signature other than the one anchored, fails B5 by name; the device and facility the record names (registry UUIDs,
// which EgyptERA's payload names by code) are credited to the registry, and B6 says so.
func TestAnActRecordIsHeldToWhatEgyptERASigned(t *testing.T) {
	ctx := context.Background()
	for name, restate := range map[string]func(map[string]any){
		"effective_from":       func(p map[string]any) { p["effective_from"] = "2026-05-01T00:00:00Z" },
		"accreditation_status": func(p map[string]any) { p["accreditation_status"] = "SUSPENDED" },
		"order_ref":            func(p map[string]any) { p["order_ref"] = "ERA-ACC-OTHER" },
		"era_signature":        func(p map[string]any) { p["era_signature"] = "ed25519:" + strings.Repeat("A", 86) + "==" },
	} {
		w := buildWorldWith(t, "CBAM", true, worldOpts{actRecord: restate})
		r := w.open().Bundle(ctx, bundleOf(t, w))
		if !hasLine(r, "B5 accreditation_acts[0]", Fail) || !strings.Contains(verdicts(r), name) {
			t.Errorf("an act record restating %s: exit %d\n%s", name, r.Exit(), verdicts(r))
		}
	}
	w := newWorld(t, "CBAM")
	if r := w.open().Bundle(ctx, bundleOf(t, w)); r.Exit() != 0 || !strings.Contains(verdicts(r), "the registry's record") {
		t.Errorf("the honest bundle: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// noDIDWitness witnesses every stretch but the DID topic's, whose end no second source then answers for.
type noDIDWitness struct {
	mirror.Witness
	did string
}

func (n noDIDWitness) RunningHashAt(ctx context.Context, topicID string, seq int64) ([]byte, bool, error) {
	if topicID == n.did {
		return nil, false, nil
	}
	return n.Witness.RunningHashAt(ctx, topicID, seq)
}

// AN ISSUER KEY THAT CANNOT BE READ YET IS UNVERIFIABLE AT W1, NEVER FAIL (A2 §10.1; whole-design review pass 2): a DID
// topic whose stretch no witness answers for yet is pending, and a line resting on it is UNVERIFIABLE, as every other
// line resting on a pending stretch is — failed(err), not a verdict on the certificate.
func TestW1IsUnverifiableWhileTheIssuerKeyIsPending(t *testing.T) {
	w := newWorld(t, "CBAM")
	o := w.open()
	o.Witness = noDIDWitness{Witness: o.Witness, did: w.root.Topics["DID"]}
	r := o.Certificate(context.Background(), inRootFile(t, w))
	if !hasLine(r, "W1", Unverifiable) || hasLine(r, "W1", Fail) {
		t.Errorf("W1 with the DID topic pending:\n%s", verdicts(r))
	}
}

// THE VERIFICATION FILE HAS ITS MEMBERS AND NO OTHERS (A4 §4.1a; found by FuzzCertificate on the merged tree): a member
// the walk reads that is absent — read as null — and a member A4 does not define are each a FAIL naming it, never a
// pass: an absent `predecessor` would otherwise read as "no replacement" with nothing stated.
func TestTheVerificationFileHasItsMembersAndNoOthers(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "CBAM")
	honest := inRootFile(t, w)
	for name, mutate := range map[string]func(map[string]any){
		"predecessor absent": func(f map[string]any) { delete(f, "predecessor") },
		"storage absent":     func(f map[string]any) { delete(f, "storage") },
		"an unknown member":  func(f map[string]any) { f["predecessetworkor"] = nil },
	} {
		v, err := canonical.Parse(honest)
		if err != nil {
			t.Fatal(err)
		}
		f, ok := v.(map[string]any)
		if !ok {
			t.Fatal("the file is not an object")
		}
		mutate(f)
		b, err := canonical.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if r := w.open().Certificate(ctx, b); r.Passed() || !hasLine(r, "W1", Fail) {
			t.Errorf("%s: exit %d\n%s", name, r.Exit(), verdicts(r))
		}
	}
}

// THE CENSUS HOLDS THE EARLIER TOPIC A CONSTRUCTION AS A FAILURE. The registry, as the adversary,
// anchors the point meter's zero-export batch two ways the operator-signed head refuses (A2 §3.1): a head whose
// actor_sig is the operator's Ed25519 over the bare readings hash — the signature the earlier payload carried — and the
// earlier payload itself, `canonical_payload_hash` beside the registry's members, signed over that hash. Both credit the
// operator with a quantity its signature never covered, and each must FAIL the line that reads it, never pass.
func TestTheCensusHoldsASignatureOverTheBareReadingsHashAsAFailure(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		payload func(t *testing.T) map[string]any
		says    string
	}{
		{"a head signed over the bare readings hash", func(t *testing.T) map[string]any {
			return headPayload(t, "EG-0001-F01-M02", "2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z", 0, hashOf([]byte("readings")))
		}, "does not verify"},
		{"the earlier payload, canonical_payload_hash beside the registry's members", func(t *testing.T) map[string]any {
			return map[string]any{"meter_id": "EG-0001-F01-M02", "direction": "EXPORT", "period_start": "2026-07-01T00:00:00Z",
				"period_end": "2026-07-02T00:00:00Z", "total_wh": 0, "canonical_payload_hash": hashOf([]byte("readings"))}
		}, "operator-signed head"},
	} {
		w := buildWorldWith(t, "SCOPE2", true, worldOpts{
			certStated: func(pre map[string]any) { pre["dissemination_level"] = "SELF_CONSUMED" },
			device:     func(d map[string]any) { d["meter_position"], d["topology"] = "SUBMETER_NET", "BEHIND_METER" },
			beforeIssue: func(w *world) {
				w.register(t, "EG-0001-F01-M02", "CONNECTION_POINT")
				bare := sha256.Sum256([]byte("readings"))
				w.m.post(w.root.Topics["A"], jcs(t, map[string]any{"sv": TopicASV, "topic": "A", "nonce": "n", "payload": c.payload(t),
					"actor": "OP-EG-0007", "actor_sig": sign(w.operator, bare[:]), "record_hash": hashOf([]byte("a"))}))
			}})
		r := w.open().Certificate(ctx, inRootFile(t, w))
		if !hasLine(r, "W13", Fail) || hasLine(r, "W13", Pass) || !strings.Contains(stepLine(r, "W13"), c.says) {
			t.Errorf("%s: want W13 FAIL naming %q: %s", c.name, c.says, stepLine(r, "W13"))
		}
	}
}
