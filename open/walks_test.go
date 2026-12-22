package open

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/multibase"
	"github.com/CarboniBank/green-verifier/stmt"
)

// THE STATEMENT WALK FROM THE FILE AND THE MIRROR ALONE (A2 §10.1): every check passes on an honest world, and the
// disclosures say none.
func TestAnHonestStatementPassesFromTheMirrorAlone(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	r := w.open().Statement(context.Background(), w.statementBytes)
	if r.Exit() != 0 {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
	for _, step := range []string{"S1", "S2", "S3", "S4", "S5", "S6[0]", "S6", "S6c", "S7", "S10", "S11"} {
		if !hasLine(r, step, Pass) {
			t.Errorf("no PASS %s:\n%s", step, verdicts(r))
		}
	}
}

func hasLine(r Report, step string, v Verdict) bool {
	for _, l := range r.Lines {
		if l.Step == step && l.Verdict == v {
			return true
		}
	}
	return false
}

func hasCode(r Report, code string) bool {
	for _, l := range r.Lines {
		if l.Code == code {
			return true
		}
	}
	return false
}

// A changed figure, a forged issuer signature and a forged attestation each fail by name.
func TestATamperedStatementFailsAtTheCheckItBreaks(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	for name, c := range map[string]struct {
		mutate func(d map[string]any)
		step   string
	}{
		"figure":     {func(d map[string]any) { d["total_consumption_wh"] = 1 }, "S1"},
		"issuer_sig": {func(d map[string]any) { d["issuer_sig"] = sign(w.consumer, make([]byte, 32)) }, "S3"},
		"consensus":  {func(d map[string]any) { obj(d["hcs_anchor"])["consensus_timestamp"] = "1.000000000" }, "S2"},
	} {
		var d map[string]any
		if err := json.Unmarshal(w.statementBytes, &d); err != nil {
			t.Fatal(err)
		}
		c.mutate(d)
		r := w.open().Statement(context.Background(), jcs(t, d))
		if !hasLine(r, c.step, Fail) || r.Exit() != 1 {
			t.Errorf("%s: want FAIL %s:\n%s", name, c.step, verdicts(r))
		}
	}
}

// THE REFUSALS BEFORE ANY CHECK (A2 §10.1, d.10), each by its code: a mock root, a file whose DID is not the root's, an
// anchor on a topic the root does not name. Each is the only line, and the exit is 1.
func TestTheVerifierRefusesWhatTheRootDoesNotName(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	mock := w.open()
	mock.Root.Network = "mock"
	if r := mock.Statement(ctx, w.statementBytes); !r.Refused || !hasCode(r, CodeTrustRootMock) || r.Exit() != 1 {
		t.Errorf("mock: %s", verdicts(r))
	}
	other := w.open()
	other.Root.IssuerDID = "did:hedera:testnet:z6MkOther_0.0.15"
	if r := other.Statement(ctx, w.statementBytes); !r.Refused || !hasCode(r, CodeTrustRootMismatch) {
		t.Errorf("another DID: %s", verdicts(r))
	}
	var d map[string]any
	if err := json.Unmarshal(w.statementBytes, &d); err != nil {
		t.Fatal(err)
	}
	obj(d["hcs_anchor"])["topic_id"] = "0.0.99"
	if r := w.open().Statement(ctx, jcs(t, d)); !r.Refused || !hasCode(r, CodeAnchorOffRoot) {
		t.Errorf("off-root anchor: %s", verdicts(r))
	}
}

// TWO MIRRORS THAT DISAGREE FAIL BY NAME.
func TestMirrorDisagreementIsNamed(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	other := newWorld(t, "SCOPE2")
	two := w.open()
	two.Source = mirror.Agreeing{w.m, other.m}
	if r := two.Statement(ctx, w.statementBytes); !hasCode(r, CodeMirrorDisagrees) || r.Exit() != 1 {
		t.Errorf("disagreeing mirrors: %s", verdicts(r))
	}
}

// Three planted faults (A2 §10.1), each on the topic every walk reads (Topic D) and each caught by its own check, through
// the statement, the bundle and the certificate walks alike: an omitted message (continuity), an altered one (the running
// hash), and one dropped with every later one renumbered and re-hashed (the end witness, MIRROR_DISAGREES). None passes.
func TestAPlantedMirrorFaultIsCaughtByItsCheckInEveryWalk(t *testing.T) {
	ctx := context.Background()
	plant := map[string]func(f *fakeMirror, topic string){
		"omission": func(f *fakeMirror, topic string) {
			ms := f.topics[topic]
			f.topics[topic] = append(append([]mirror.Message(nil), ms[:2]...), ms[3:]...)
		},
		"alteration": func(f *fakeMirror, topic string) {
			f.topics[topic][2].Bytes = append([]byte(nil), f.topics[topic][3].Bytes...)
		},
		"renumbering": func(f *fakeMirror, topic string) {
			ms := f.topics[topic]
			kept := append(append([]mirror.Message(nil), ms[:2]...), ms[3:]...)
			for i := range kept {
				kept[i].Seq = int64(i + 1)
			}
			f.topics[topic] = kept
			f.rehash(topic)
		},
	}
	want := map[string]string{"omission": "continuity", "alteration": "running hash", "renumbering": CodeMirrorDisagrees}
	planted := func(w *world, fault func(*fakeMirror, string)) *World {
		second := w.m.copyOf()
		fault(w.m, w.root.Topics["D"])
		ow := w.open()
		ow.Witness = mirror.MirrorWitness{Source: second, Base: "an independent second mirror"}
		return ow
	}
	for name, fault := range plant {
		cw, file, _ := lateFile(t, "SCOPE2")
		bw := newWorld(t, "CBAM")
		bundle := bundleOf(t, bw)
		ob := planted(bw, fault)
		for walk, r := range map[string]Report{
			"statement":   ob.Statement(ctx, bw.statementBytes),
			"bundle":      ob.Bundle(ctx, bundle),
			"certificate": planted(cw, fault).Certificate(ctx, file),
		} {
			if r.Exit() != 1 || !caught(r, want[name]) {
				t.Errorf("%s through the %s walk: exit %d, no line names %q: %s", name, walk, r.Exit(), want[name], verdicts(r))
			}
		}
	}
	// The renumbered stretch held to a consensus node's running hash instead of a second mirror: caught the same way.
	w, file, _ := lateFile(t, "SCOPE2")
	topicD := w.root.Topics["D"]
	honest := w.m.copyOf().topics[topicD]
	plant["renumbering"](w.m, topicD)
	points := mirror.Points{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			points[id] = mirror.Point{Seq: ms[len(ms)-1].Seq, RunningHash: ms[len(ms)-1].RunningHash}
		}
	}
	last := len(w.m.topics[topicD])
	points[topicD] = mirror.Point{Seq: int64(last), RunningHash: honest[last-1].RunningHash}
	ow := w.open()
	ow.Witness = points
	if r := ow.Certificate(ctx, file); r.Exit() != 1 || !hasCode(r, CodeMirrorDisagrees) {
		t.Errorf("a renumbered Topic D against the reader's TopicInfoQuery: exit %d %s", r.Exit(), verdicts(r))
	}
}

// A WALK GIVEN NO END WITNESS AT ALL IS PENDING, NEVER A PASS: a World with a nil Witness exits 2 with UNVERIFIABLE lines
// naming the missing witness, and no line FAILs for it. Run never leaves the witness nil: one mirror with no second
// source and no file is mirror.Unwitnessed, judged by the mirror line (TestEveryRunNamesItsMirrorAndWhatWitnessedIt).
func TestAWalkGivenNoWitnessIsPendingNeverAPass(t *testing.T) {
	ctx := context.Background()
	w, file, _ := lateFile(t, "SCOPE2")
	bw := newWorld(t, "CBAM")
	ow, ob := w.open(), bw.open()
	ow.Witness, ob.Witness = nil, nil
	for walk, r := range map[string]Report{
		"statement":   ob.Statement(ctx, bw.statementBytes),
		"bundle":      ob.Bundle(ctx, bundleOf(t, bw)),
		"certificate": ow.Certificate(ctx, file),
	} {
		if r.Exit() != 2 || hasVerdict(r, Fail) || !caught(r, "no independent running hash") {
			t.Errorf("an unwitnessed %s walk: exit %d %s", walk, r.Exit(), verdicts(r))
		}
	}
	// A witnessed run of the same world passes, so the exit above is the witness's.
	if r := w.open().Certificate(ctx, file); r.Exit() != 0 {
		t.Errorf("the witnessed run: exit %d %s", r.Exit(), verdicts(r))
	}
}

// caught is a line naming what: a code, or the check in its text.
func caught(r Report, what string) bool {
	for _, l := range r.Lines {
		if l.Code == what || strings.Contains(l.Text, what) {
			return true
		}
	}
	return false
}

func hasVerdict(r Report, v Verdict) bool {
	for _, l := range r.Lines {
		if l.Verdict == v {
			return true
		}
	}
	return false
}

// bundleOf builds the served bundle over the world's statement and anchored rows, signed by the issuer.
func bundleOf(t testing.TB, w *world) []byte {
	t.Helper()
	node := func(pre map[string]any, topic string, seq int64) map[string]any {
		return map[string]any{"pre_image": pre, "checks": map[string]any{"hash_match": true, "signature_valid": true,
			"mirror_seq": map[string]any{"topic_id": topic, "seq": seq}}}
	}
	ingest := node(w.ingestPre, w.root.Topics["A"], w.ingestSeq)
	ingest["register_start_wh"], ingest["register_end_wh"] = 0, 1
	ingest["operator_key_custody"] = "CARBONI" // as the world's Topic D records the operator's key interval
	doc := map[string]any{"sv": bundlefmt.SV, "regulatory_standing": map[string]any{"is": bundlefmt.StandingIs, "is_not": bundlefmt.StandingIsNot,
		"statement": bundlefmt.StandingStatement},
		"statement":             map[string]any{"document": w.statement, "checks": map[string]any{}},
		"gc_batches":            []any{node(w.certPre, w.root.Topics["B"], w.issuedSeq)},
		"cancellations":         []any{node(w.cancellationPre, w.root.Topics["B"], w.cancelSeq)},
		"ingest_batches":        []any{ingest},
		"accreditation_acts":    []any{node(w.actPre, "0.0.20", w.actSeq)},
		"policy_versions":       []any{node(w.policyPre, w.root.Topics["D"], w.policySeq)},
		"grid_emission_factors": []any{node(w.factorPre, w.root.Topics["D"], w.factorSeq)},
		"storage_inputs":        []any{}, "colouring_cancellations": []any{}, "storage": []any{},
		"ppa": map[string]any{}}
	hashed := jcs(t, doc)
	h := hashOf(hashed)
	raw, err := stmt.Digest(h)
	if err != nil {
		t.Fatal(err)
	}
	doc["bundle_hash"], doc["bundle_sig"] = h, sign(w.issuer, raw)
	return jcs(t, doc)
}

// THE BUNDLE WALK (A2 §10.1): the identities, the statement walk, bundle_sig, every node against its anchor under the
// key its topic names, and the set composition — all from the file and the mirror.
func TestAnHonestBundlePassesNodeByNode(t *testing.T) {
	w := newWorld(t, "CBAM")
	r := w.open().Bundle(context.Background(), bundleOf(t, w))
	if r.Exit() != 0 {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
	for _, step := range []string{"B1", "B2", "B4", "B6", "B5 gc_batches[0]", "B5 ingest_batches[0]", "B5 accreditation_acts[0]",
		"B5 policy_versions[0]", "B5 grid_emission_factors[0]", "B5 cancellations[0]", "S5"} {
		if !hasLine(r, step, Pass) {
			t.Errorf("no PASS %s:\n%s", step, verdicts(r))
		}
	}
}

// A node whose pre-image is not what its anchor committed to, or whose set does not compose, fails naming the node.
func TestATamperedBundleNodeFailsByName(t *testing.T) {
	w := newWorld(t, "CBAM")
	w.factorPre["factor_value"] = "0.0001" // the anchor committed to the other value
	r := w.open().Bundle(context.Background(), bundleOf(t, w))
	if !hasLine(r, "B5 grid_emission_factors[0]", Fail) || r.Exit() != 1 {
		t.Errorf("a changed pre-image: %s", verdicts(r))
	}
	w = newWorld(t, "CBAM")
	w.certPre["source_topic_a_seqs"] = []any{999}
	r = w.open().Bundle(context.Background(), bundleOf(t, w))
	if !hasLine(r, "B6", Fail) {
		t.Errorf("an ingest node missing from the set: %s", verdicts(r))
	}
}

// THE CERTIFICATE (A2 §10.1): the DTO binds its anchored record hash and Matching key, everything else UNDETERMINED;
// the verification file binds every attribute and proves the release against the regulator-signed root.
func TestACertificateVerifiesFromItsDTOAndFromItsVerificationFile(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	gc := stmt.Str(w.certPre, "gc_id")
	dto := map[string]any{"production_starting_interval": w.certPre["production_hour"], "issue_market_zone": w.certPre["grid_zone_code"],
		"energy_source": "Solar", "carboni_ext": map[string]any{"gc_id": gc, "record_hash": hashOf(jcs(t, w.certPre)),
			"hcs_anchor": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"}}}
	r := w.open().Certificate(ctx, jcs(t, dto))
	// The DTO alone is INCOMPLETE, naming the verification file (A2 §10.1): withheld data never passes.
	if !hasLine(r, "W1", Pass) || !hasLine(r, "W2", Pass) || !hasLine(r, "W2", Incomplete) || r.Exit() != 1 || !strings.Contains(verdicts(r), "verification-file") {
		t.Errorf("the DTO: %s", verdicts(r))
	}
	members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"}
	p, ok := merkle.ProofFor(members, gc)
	if !ok {
		t.Fatal("no proof")
	}
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": w.approvalSeq, "approval_ref": "ERA-APR-2026-07", "root_membership": "IN_ROOT", "root": "PERIOD",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}})
	r = w.open().Certificate(ctx, jcs(t, file))
	if r.Exit() != 0 {
		t.Fatalf("the verification file: %s", verdicts(r))
	}
	obj(file["scheme_approval"])["inclusion_proof"] = map[string]any{"leaf_index": p.LeafIndex, "siblings": []any{}}
	if r := w.open().Certificate(ctx, jcs(t, file)); !hasLine(r, "W8", Fail) {
		t.Errorf("a broken proof: %s", verdicts(r))
	}
	w.certPre["device_name"] = "Another device"
	if r := w.open().Certificate(ctx, jcs(t, w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": file["issued"], "scheme_approval": nil}))); !hasLine(r, "W2", Fail) {
		t.Errorf("a changed attribute: %s", verdicts(r))
	}
	if !strings.Contains(Limits[1], "independence from Carboni") {
		t.Error("the limits do not state ADR-011 §1's")
	}
}

// A STATEMENT PDF CARRIES THE HASHED BYTES (A3 §6.4): the walk finds the anchor by its hash on the root's Topic C and
// runs the statement checks; the issuer's signature is the anchored envelope's.
func TestAStatementPDFsAttachmentVerifiesByItsAnchor(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	hashed, err := stmt.HashedOf(w.statementBytes)
	if err != nil {
		t.Fatal(err)
	}
	r := w.open().StatementPDF(context.Background(), hashed)
	if r.Exit() != 0 || !hasLine(r, "S3", Pass) {
		t.Fatalf("exit %d:\n%s", r.Exit(), verdicts(r))
	}
	if r := w.open().StatementPDF(context.Background(), append([]byte(nil), []byte(`{"statement_id":"x"}`)...)); r.Exit() == 0 {
		t.Errorf("an unanchored document passed: %s", verdicts(r))
	}
}

// THE SEQUENCE A RANGE NAMES IS HELD AS THE SCAN IS (one acceptance, both paths): a Topic B CANCELLED of exactly the
// range, a statement retirement, signed under the issuer key at its consensus. A forged CANCELLED at the named sequence
// fails, as does one that is not a statement's retirement; a re-report naming its original's genuine CANCELLED — an
// event that names the original statement, as A2 §10 states — holds on the named path and not on the scan's, which
// binds the event to this statement.
func TestTheNamedCancelledSequenceIsHeldAsTheScanIs(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	rng := obj(arr(w.statement["cancelled_serials"])[0])
	gc := stmt.Str(rng, "gc_id")
	start, _ := stmt.Int(rng, "serial_start")
	end, _ := stmt.Int(rng, "serial_end")
	payload := map[string]any{"event": "CANCELLED", "gc_id": gc, "serial_start": start,
		"serial_end": end, "statement_id": "STMT-EG-0002-20260630-0001", "topic_c_seq": 3, "purpose": "STATEMENT"}
	forged := w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.consumer, payload, hashOf([]byte("x"))).Seq
	colouring := map[string]any{}
	for k, v := range payload {
		colouring[k] = v
	}
	colouring["purpose"], colouring["statement_id"], colouring["topic_c_seq"] = "STORAGE_COLOURING", nil, nil
	notStatement := w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, colouring, hashOf([]byte("y"))).Seq
	original := w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, payload, hashOf([]byte("z"))).Seq
	ow := w.open()
	this := statementBinding{statementID: stmt.Str(w.statement, "statement_id"), topicCSeq: 99, this: true}
	for name, c := range map[string]struct {
		seq            int64
		named, scanned bool
	}{"forged": {forged, false, false}, "not a statement's": {notStatement, false, false}, "the original's": {original, true, false},
		"this statement's own": {w.cancelSeq, true, false}} {
		ev, found, err := ow.read(ctx, w.root.Topics["B"], c.seq)
		if err != nil || !found {
			t.Fatal(err)
		}
		if got := ow.cancellationHolds(ctx, ev, gc, start, end, statementBinding{}) == ""; got != c.named {
			t.Errorf("%s on the named path: holds=%v, want %v", name, got, c.named)
		}
		if got := ow.cancellationHolds(ctx, ev, gc, start, end, this) == ""; got != c.scanned {
			t.Errorf("%s on the scan's binding: holds=%v, want %v", name, got, c.scanned)
		}
	}
}

// CROSS-STATEMENT AND CROSS-RANGE (the named path's binding): a genuine, issuer-signed CANCELLED of ANOTHER range fails;
// for a compensating statement, a genuine CANCELLED that retired for a statement other than the original it corrects
// fails, and the original's passes.
func TestTheNamedCancelledMustBeThisRangeAndTheOriginalsRetirement(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	rng := obj(arr(w.statement["cancelled_serials"])[0])
	gc := stmt.Str(rng, "gc_id")
	start, _ := stmt.Int(rng, "serial_start")
	end, _ := stmt.Int(rng, "serial_end")
	genuine := func(statementID string, s, e int64) event {
		p := map[string]any{"event": "CANCELLED", "gc_id": gc, "serial_start": s, "serial_end": e,
			"statement_id": statementID, "topic_c_seq": 3, "purpose": "STATEMENT"}
		seq := w.envelope(t, w.root.Topics["B"], "B", "0.0.1234", w.issuer, p, hashOf(jcs(t, p))).Seq
		ev, _, err := w.open().read(ctx, w.root.Topics["B"], seq)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	ow := w.open()
	if why := ow.cancellationHolds(ctx, genuine("STMT-EG-0002-20260630-0001", start, end+1), gc, start, end, statementBinding{}); why == "" {
		t.Error("a genuine CANCELLED of another range held")
	}
	comp := statementBinding{original: "STMT-EG-0002-20260630-0001"}
	if why := ow.cancellationHolds(ctx, genuine("STMT-EG-0009-20260630-0001", start, end), gc, start, end, comp); why == "" {
		t.Error("a compensating statement held a CANCELLED of a statement other than its original")
	}
	if why := ow.cancellationHolds(ctx, genuine("STMT-EG-0002-20260630-0001", start, end), gc, start, end, comp); why != "" {
		t.Errorf("the original's CANCELLED did not hold: %s", why)
	}
}

// A TOPIC R ACT IS EGYPTERA'S (A6 §1.3): an approval signed by the epoch's Carboni-held shard — a member of the KeyList,
// but not EG-ERA's registered attribution key — does not prove the release.
func TestAnApprovalSignedByTheCarboniHeldShardDoesNotHold(t *testing.T) {
	w := buildWorld(t, "SCOPE2", false)
	ctx := context.Background()
	gc := stmt.Str(w.certPre, "gc_id")
	members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"}
	seq := w.approve(t, w.carboniShard, approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch,
		"2026-08-01T09:00:00Z", members, nil))
	p, _ := merkle.ProofFor(members, gc)
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}})
	if r := w.open().Certificate(ctx, jcs(t, file)); !hasLine(r, "W8", Fail) || !strings.Contains(verdicts(r), "not signed by EG-ERA's registered key") {
		t.Errorf("a Carboni-held shard's approval held: %s", verdicts(r))
	}
}

// ONE BUNDLE FORMAT IS READ (A2 §11.2; decision-log E303, refined 2026-11-21, and E341): sv 3, whose ingest nodes state
// OPERATOR or CARBONI, anything else failing the node by name; a bundle of any other sv — sv 1, which states no custody,
// and sv 2, which carries no storage chain, among them — is refused at B1 by its sv. The registry chooses the sv.
func TestTheBundleWalkReadsTheCurrentSVOnly(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		sv      int
		custody any
		ok      bool
	}{"sv 1": {1, nil, false}, "sv 1 stating custody": {1, "CARBONI", false}, "sv 2 CARBONI": {2, "CARBONI", false},
		"sv 3 CARBONI": {3, "CARBONI", true}, "sv 3 unstated": {3, nil, false}, "sv 3 other": {3, "SELF", false},
		"sv 4": {4, "CARBONI", false}} {
		w := newWorld(t, "CBAM")
		w.registerOperator(t, TopicDSV, "CARBONI")
		var doc map[string]any
		if err := json.Unmarshal(bundleOf(t, w), &doc); err != nil {
			t.Fatal(err)
		}
		delete(doc, "bundle_hash")
		delete(doc, "bundle_sig")
		doc["sv"] = c.sv
		delete(obj(arr(doc["ingest_batches"])[0]), "operator_key_custody")
		if c.custody != nil {
			obj(arr(doc["ingest_batches"])[0])["operator_key_custody"] = c.custody
		}
		hashed := jcs(t, doc)
		h := hashOf(hashed)
		raw, err := stmt.Digest(h)
		if err != nil {
			t.Fatal(err)
		}
		doc["bundle_hash"], doc["bundle_sig"] = h, sign(w.issuer, raw)
		r := w.open().Bundle(ctx, jcs(t, doc))
		if (r.Exit() == 0) != c.ok || (c.sv != bundlefmt.SV && (!hasLine(r, "B1", Fail) || !strings.Contains(verdicts(r), fmt.Sprintf("bundle sv %d", c.sv)))) {
			t.Errorf("%s: exit %d:\n%s", name, r.Exit(), verdicts(r))
		}
	}
}

// The bundle A2 §11.3 published at sv 1, before ingest nodes stated custody, is refused at B1 by name.
func TestThePublishedSV1BundleIsRefused(t *testing.T) {
	b, err := os.ReadFile("../testdata/bundle-hashed-sv1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	h := hashOf(b)
	raw, err := stmt.Digest(h)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, "CBAM")
	doc["bundle_hash"], doc["bundle_sig"] = h, sign(w.issuer, raw)
	r := w.open().Bundle(context.Background(), jcs(t, doc))
	if r.Exit() != 1 || !hasLine(r, "B1", Fail) || !strings.Contains(verdicts(r), "bundle sv 1") {
		t.Fatalf("the sv 1 bundle: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// registerOperator anchors an issuer-signed ACCOUNT_REGISTERED for the world's operator at the Topic D sv given, stating
// the custody given ("" for none), one second after the world's own registration so it is the interval in force.
func (w *world) registerOperator(t *testing.T, sv int, custody string) {
	t.Helper()
	p := map[string]any{"event_type": "ACCOUNT_REGISTERED", "entity_id": "OP-EG-0007", "public_key": multibase.Encode(mustPub(w.operator)),
		"key_valid_from": "2026-06-01T00:00:01Z", "kyc_status": "VERIFIED", "roles": []any{"OPERATOR"}, "account_id": "x"}
	if custody != "" {
		p["key_custody"] = custody
	}
	w.envelopeSV(t, sv, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf(jcs(t, p)))
}

// A KEY INTERVAL IS READ AT THE CURRENT TOPIC D VERSION ONLY, AND STATES ITS CUSTODY (A2 §3.4; decision-log E303,
// refined 2026-11-21): an operator's ACCOUNT_REGISTERED at an earlier sv — stating a custody or not — or at the current sv
// stating none FAILS the ingest node. It is never read as a history that predates custody, whose word the file may print.
func TestAKeyIntervalAtAnEarlierVersionOrWithoutCustodyFails(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		sv      int
		custody string
	}{"sv 1 stating none": {1, ""}, "sv 2 stating none": {2, ""}, "sv 2 stating CARBONI": {2, "CARBONI"},
		"sv 3 stating CARBONI": {3, "CARBONI"}, "the current sv stating none": {TopicDSV, ""}} {
		w := newWorld(t, "CBAM")
		w.registerOperator(t, c.sv, c.custody)
		r := w.open().Bundle(ctx, bundleWithCustody(t, w, "CARBONI"))
		if !hasLine(r, "B5 ingest_batches[0]", Fail) || r.Exit() != 1 || len(r.Notes) != 0 {
			t.Errorf("%s: exit %d notes %v\n%s", name, r.Exit(), r.Notes, verdicts(r))
		}
	}
}

// bundleWithCustody re-signs the world's bundle at the current sv with its ingest node stating custody.
func bundleWithCustody(t *testing.T, w *world, custody string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(bundleOf(t, w), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "bundle_hash")
	delete(doc, "bundle_sig")
	doc["sv"] = bundlefmt.SV
	obj(arr(doc["ingest_batches"])[0])["operator_key_custody"] = custody
	h := hashOf(jcs(t, doc))
	raw, err := stmt.Digest(h)
	if err != nil {
		t.Fatal(err)
	}
	doc["bundle_hash"], doc["bundle_sig"] = h, sign(w.issuer, raw)
	return jcs(t, doc)
}

// THE CUSTODY A BUNDLE STATES IS HELD TO TOPIC D (C1.2, C1.3): a bundle claiming the custody the operator's key
// interval does not record FAILS the node — OPERATOR custody claimed for a CARBONI-custody key is the forgery this
// guards — and the matching one is printed as Topic D's.
func TestTheBundlesCustodyIsHeldToTopicD(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "CBAM")
	w.registerOperator(t, TopicDSV, "CARBONI")
	r := w.open().Bundle(ctx, bundleWithCustody(t, w, "OPERATOR"))
	if !hasLine(r, "B5 ingest_batches[0]", Fail) || r.Exit() != 1 {
		t.Errorf("OPERATOR claimed for a CARBONI-custody key: %s", verdicts(r))
	}
	r = w.open().Bundle(ctx, bundleWithCustody(t, w, "CARBONI"))
	if r.Exit() != 0 || len(r.Notes) != 0 || !strings.Contains(verdicts(r), "CARBONI, as Topic D records it") {
		t.Errorf("the recorded custody: exit %d notes %v\n%s", r.Exit(), r.Notes, verdicts(r))
	}
}

// A ROTATION THAT DROPS THE CUSTODY DOES NOT LAUNDER IT: once the operator's history recorded CARBONI custody, a later
// ACCOUNT_KEY_ROTATED stating none FAILS the ingest node, as every interval without a custody does.
func TestARotationWithoutCustodyFails(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "CBAM")
	w.registerOperator(t, TopicDSV, "CARBONI")
	p := map[string]any{"event_type": "ACCOUNT_KEY_ROTATED", "entity_id": "OP-EG-0007", "public_key": multibase.Encode(mustPub(w.operator)),
		"previous_public_key": multibase.Encode(mustPub(w.operator)), "key_valid_from": "2026-06-01T00:00:02Z", "account_id": "x"}
	w.envelopeSV(t, TopicDSV, w.root.Topics["D"], "D", "0.0.1234", w.issuer, p, hashOf(jcs(t, p)))
	r := w.open().Bundle(ctx, bundleWithCustody(t, w, "CARBONI"))
	if !hasLine(r, "B5 ingest_batches[0]", Fail) || r.Exit() != 1 || len(r.Notes) != 0 {
		t.Errorf("a rotation without custody after CARBONI: exit %d notes %v\n%s", r.Exit(), r.Notes, verdicts(r))
	}
}

// THE REGISTRY'S OWN KEY-INTERVAL EVENTS HOLD THE BUNDLE'S CUSTODY END TO END (decision-log E303, the cross-stream
// contract): an ACCOUNT_REGISTERED of OPERATOR custody and an ACCOUNT_KEY_ROTATED into CARBONI custody, exactly as the
// registry's writers build them (testdata/topic-d-key-intervals.json, held to the writers by the registry's own tests), the
// keys substituted with this world's — the rotation's successor is the key the batch was signed under. A bundle stating
// CARBONI passes, printed as Topic D records it; a forged OPERATOR claim FAILS the ingest node.
func TestARegistryWrittenRotationHoldsTheBundlesCustody(t *testing.T) {
	ctx := context.Background()
	raw, err := os.ReadFile("../testdata/topic-d-key-intervals.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract map[string]map[string]any
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, "CBAM")
	outgoing, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	reg, rot := contract["ACCOUNT_REGISTERED"], contract["ACCOUNT_KEY_ROTATED"]
	reg["public_key"] = multibase.Encode(outgoing)
	rot["previous_public_key"] = multibase.Encode(outgoing)
	rot["public_key"] = multibase.Encode(mustPub(w.operator))
	for _, p := range []map[string]any{reg, rot} {
		d := w.digest(t, TopicDSV, "D", p)
		env := map[string]any{"sv": TopicDSV, "topic": "D", "nonce": "n", "ts": "t", "payload": p, "actor": "0.0.1234",
			"actor_sig": sign(w.issuer, d), "record_hash": hashOf(jcs(t, p))}
		w.m.post(w.root.Topics["D"], jcs(t, env))
	}
	r := w.open().Bundle(ctx, bundleWithCustody(t, w, "CARBONI"))
	if r.Exit() != 0 || len(r.Notes) != 0 || !strings.Contains(verdicts(r), "CARBONI, as Topic D records it") {
		t.Errorf("the registry-written CARBONI custody: exit %d notes %v\n%s", r.Exit(), r.Notes, verdicts(r))
	}
	r = w.open().Bundle(ctx, bundleWithCustody(t, w, "OPERATOR"))
	if !hasLine(r, "B5 ingest_batches[0]", Fail) || r.Exit() != 1 {
		t.Errorf("a forged OPERATOR claim over a CARBONI-custody key: exit %d\n%s", r.Exit(), verdicts(r))
	}
}

// A RELEASED CERTIFICATE'S FILE WITH NO PROOF FAILS (A2 §10 step 8b; A4 §4.1a): a released certificate is a leaf of its
// releasing approval's period root or its late root, so a file that proves neither is a retrospective insertion,
// whatever `root_membership` it states and wherever its ISSUED lies against the cutoff — FAIL, exit 1, never
// UNDETERMINED. A cited approval of another period or another scheme FAILs too.
func TestAVerificationFileWithoutAProofFails(t *testing.T) {
	for _, c := range []struct {
		name, claim string
		offset      time.Duration // the cutoff, from the ISSUED's consensus
		start, end  string
	}{
		{"stated in the late root, issued after the cutoff", "IN_LATE_ROOT", -time.Second, "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z"},
		{"stated in the root, issued after the cutoff", "IN_ROOT", -time.Second, "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z"},
		{"stated as an insertion", "RETROSPECTIVE_INSERTION", time.Second, "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z"},
		{"stating nothing", "", time.Second, "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z"},
		{"another period's approval", "IN_ROOT", -time.Second, "2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z"},
	} {
		w := buildWorld(t, "SCOPE2", false)
		gc := stmt.Str(w.certPre, "gc_id")
		others := []string{"EG-0001-F01-M01-SOLAR-20260701T11-B01", "EG-0001-F01-M01-SOLAR-20260701T12-B01"} // gc is not one
		seq := w.approve(t, w.era, approvalPayload("ERA-APR-2026-07", c.start, c.end, epoch, at(w.issuedAt.Add(c.offset)), others, nil))
		file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
			"issued":          map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
			"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07", "root_membership": c.claim}})
		r := w.open().Certificate(context.Background(), jcs(t, file))
		if !hasLine(r, "W8", Fail) || r.Exit() != 1 || hasLine(r, "W8", Pass) || hasLine(r, "W8", Undetermined) ||
			!strings.Contains(verdicts(r), "RETROSPECTIVE INSERTION") {
			t.Errorf("%s: want W8 FAIL, exit 1: exit %d %s", c.name, r.Exit(), verdicts(r))
		}
	}
	// A leaf of a root signed for another period, or by another scheme, is refused before its proof is read.
	for name, pay := range map[string]map[string]any{
		"another period": approvalPayload("ERA-APR-2026-05", "2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z", epoch, "2026-06-01T08:00:00Z", nil, nil),
		"another scheme": approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, "2026-08-01T08:00:00Z", nil, nil),
	} {
		w := buildWorld(t, "SCOPE2", false)
		gc := stmt.Str(w.certPre, "gc_id")
		members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01"}
		pay["released_count"], pay["released_root"] = 2, merkle.Root(members)
		if name == "another scheme" {
			pay["scheme_id"] = "OTHER-SCHEME"
		}
		seq := w.approve(t, w.era, pay)
		p, _ := merkle.ProofFor(members, gc)
		file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
			"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
			"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": stmt.Str(pay, "approval_ref"),
				"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}})
		if r := w.open().Certificate(context.Background(), jcs(t, file)); !hasLine(r, "W8", Fail) || hasLine(r, "W8", Pass) {
			t.Errorf("a proof against %s's root: %s", name, verdicts(r))
		}
	}
}

// THE BOUNDARIES OF THE BINDING. The production hour is 2026-07-01T10:00Z. A
// period whose start is that hour covers it, and the file's proof against its root passes; one whose end is that hour
// does not, since the period is [start, end); an unparsable period binds nothing. Each refusal is a FAIL with its own
// reason, none a PASS.
func TestTheCitedApprovalsBoundaries(t *testing.T) {
	for _, c := range []struct {
		name, start, end string
		reason           string // "" passes
	}{
		{"the hour is the period's start", "2026-07-01T10:00:00Z", "2026-08-01T00:00:00Z", ""},
		{"the hour is the period's end", "2026-06-01T00:00:00Z", "2026-07-01T10:00:00Z", "does not cover"},
		{"an unparsable period start", "July", "2026-08-01T00:00:00Z", "does not parse"},
		{"an unparsable period end", "2026-07-01T00:00:00Z", "", "does not parse"},
	} {
		w := buildWorld(t, "SCOPE2", false)
		gc := stmt.Str(w.certPre, "gc_id")
		members := []string{gc, "EG-0001-F01-M01-SOLAR-20260701T11-B01"}
		seq := w.approve(t, w.era, approvalPayload("ERA-APR-2026-07", c.start, c.end, epoch, "2026-08-01T09:00:00Z", members, nil))
		p, _ := merkle.ProofFor(members, gc)
		file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
			"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
			"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07",
				"root_membership": "IN_ROOT", "root": "PERIOD", "inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}})
		r := w.open().Certificate(context.Background(), jcs(t, file))
		if c.reason == "" {
			if r.Exit() != 0 {
				t.Errorf("%s: exit %d %s", c.name, r.Exit(), verdicts(r))
			}
			continue
		}
		if r.Exit() != 1 || !hasLine(r, "W8", Fail) || hasLine(r, "W8", Pass) || !strings.Contains(verdicts(r), c.reason) {
			t.Errorf("%s: want W8 FAIL %q, exit 1: exit %d %s", c.name, c.reason, r.Exit(), verdicts(r))
		}
	}
}

// A CERTIFICATE IN ITS CARRIER'S LATE ROOT VERIFIES (A2 §10 step 8b; A4 §4.1a IN_LATE_ROOT): the proof reaches the late
// root the carrier signed over late_count leaves, the home the file names holds the hour and its cutoff is before the
// ISSUED, the ISSUED lies inside the carrier's window, and the scheme's approvals on Topic R chain from the epoch. Exit 0.
func TestALateRootFileVerifies(t *testing.T) {
	w, file, _ := lateFile(t, "SCOPE2")
	r := w.open().Certificate(context.Background(), file)
	if r.Exit() != 0 || !hasLine(r, "W8", Pass) || !strings.Contains(verdicts(r), "in the late root") || !hasLine(r, "W8c", Pass) {
		t.Fatalf("a late-root file: exit %d %s", r.Exit(), verdicts(r))
	}
}

// A LATE-ROOT FILE IS HELD TO THE LEDGER, NOT TO ITS WORD (A2 §10 step 8b): a proof against the period root while the
// file says LATE, a missing or mismatched home, a home whose cutoff is not before the ISSUED, an ISSUED outside the
// carrier's window, and a late leaf of the approval whose own period holds the hour each FAIL; none PASSes C4.
func TestALateRootFileIsHeldToTheLedger(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, w *world, f map[string]any){
		"the period root named as the late one": func(t *testing.T, w *world, f map[string]any) {
			obj(f["scheme_approval"])["root"] = "PERIOD"
			obj(f["scheme_approval"])["root_membership"] = "IN_ROOT"
		},
		"no home": func(t *testing.T, w *world, f map[string]any) { delete(obj(f["scheme_approval"]), "home_approval") },
		"the home named as the carrier": func(t *testing.T, w *world, f map[string]any) {
			h := obj(obj(f["scheme_approval"])["home_approval"])
			h["seq"], h["approval_ref"] = w.approvalSeq, "ERA-APR-2026-08"
		},
		"a proof off the late root": func(t *testing.T, w *world, f map[string]any) {
			obj(obj(f["scheme_approval"])["inclusion_proof"])["siblings"] = []any{}
		},
	} {
		w, _, file := lateFile(t, "SCOPE2")
		mutate(t, w, file)
		r := w.open().Certificate(context.Background(), jcs(t, file))
		if r.Exit() != 1 || !hasLine(r, "W8", Fail) || hasLine(r, "W8", Pass) {
			t.Errorf("%s: exit %d %s", name, r.Exit(), verdicts(r))
		}
	}
	// The instants: a chain whose home is cut off at or after the ISSUED, or whose carrier is cut off before it.
	for name, c := range map[string]struct {
		homeCutoff, carrierCutoff time.Duration // from the ISSUED's consensus
		says                      string
	}{
		"issued at its home's cutoff":       {0, 24 * time.Hour, "it was never late"},
		"issued before its home's cutoff":   {time.Second, 24 * time.Hour, "it was never late"},
		"issued after the carrier's cutoff": {-time.Hour, -time.Second, "outside that approval's late window"},
	} {
		w := buildWorld(t, "SCOPE2", false)
		gc := stmt.Str(w.certPre, "gc_id")
		hc, cc := w.issuedAt.Add(c.homeCutoff), w.issuedAt.Add(c.carrierCutoff)
		homeSeq := w.approve(t, w.era, approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, at(hc), nil, nil))
		late := []string{gc}
		seq := w.approve(t, w.era, approvalPayload("ERA-APR-2026-08", "2026-08-01T00:00:00Z", "2026-09-01T00:00:00Z", at(hc), at(cc), nil, late))
		p, _ := merkle.ProofFor(late, gc)
		file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
			"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
			"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-08", "root": "LATE",
				"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings},
				"home_approval":   map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": homeSeq, "approval_ref": "ERA-APR-2026-07"}}})
		r := w.open().Certificate(context.Background(), jcs(t, file))
		if r.Exit() != 1 || !strings.Contains(verdicts(r), c.says) || hasLine(r, "W8", Pass) {
			t.Errorf("%s: want W8 FAIL %q: exit %d %s", name, c.says, r.Exit(), verdicts(r))
		}
	}
	// A late leaf of the approval whose own period holds the certificate's hour.
	w := buildWorld(t, "SCOPE2", false)
	gc := stmt.Str(w.certPre, "gc_id")
	late := []string{gc}
	seq := w.approve(t, w.era, approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, "2026-08-01T09:00:00Z", nil, late))
	p, _ := merkle.ProofFor(late, gc)
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07", "root": "LATE",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings},
			"home_approval":   map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07"}}})
	if r := w.open().Certificate(context.Background(), jcs(t, file)); r.Exit() != 1 || !strings.Contains(verdicts(r), "whose own period holds its hour") {
		t.Errorf("a late leaf of its own period's approval: exit %d %s", r.Exit(), verdicts(r))
	}
}

// AN UNRELEASED CERTIFICATE IS UNVERIFIABLE, EXIT 2 (A2 §10.1): the open verifier has no release to verify — where
// the registry's own check, reading the registry's record that nothing released it, says N/A and exits 0.
func TestAnUnreleasedFileIsUnverifiable(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	gc := stmt.Str(w.certPre, "gc_id")
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"}, "scheme_approval": nil})
	r := w.open().Certificate(context.Background(), jcs(t, file))
	if r.Exit() != 2 || !hasLine(r, "W8", Unverifiable) || hasLine(r, "W8", Undetermined) {
		t.Errorf("an unreleased certificate: exit %d %s", r.Exit(), verdicts(r))
	}
}

// A SCHEME_APPROVAL AT ANOTHER SV IS REFUSED BY NAME (A2 §3.6): the cited approval (C4) and any approval of the scheme on
// Topic R (C5), never read as one whose late set is missing.
func TestAnApprovalAtAnotherSVIsRefusedByName(t *testing.T) {
	w := buildWorld(t, "SCOPE2", false)
	gc := stmt.Str(w.certPre, "gc_id")
	members := []string{gc}
	pay := approvalPayload("ERA-APR-2026-07", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", epoch, "2026-08-01T09:00:00Z", members, nil)
	seq := w.envelopeSV(t, 1, "0.0.20", "R", "EG-ERA", w.era, pay, hashOf(jcs(t, pay))).Seq
	p, _ := merkle.ProofFor(members, gc)
	file := w.members(map[string]any{"gc_id": gc, "pre_image": w.certPre,
		"issued": map[string]any{"topic": "B", "topic_id": w.root.Topics["B"], "seq": w.issuedSeq, "network": "testnet"},
		"scheme_approval": map[string]any{"topic": "R", "network": "testnet", "topic_id": "0.0.20", "seq": seq, "approval_ref": "ERA-APR-2026-07",
			"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}}})
	if r := w.open().Certificate(context.Background(), jcs(t, file)); r.Exit() != 1 || !strings.Contains(verdicts(r), "envelope sv 1") || hasLine(r, "W8", Pass) {
		t.Errorf("the cited approval at sv 1: exit %d %s", r.Exit(), verdicts(r))
	}
	lw, lf, _ := lateFile(t, "SCOPE2")
	old := approvalPayload("ERA-APR-2026-06", "2026-06-01T00:00:00Z", "2026-07-01T00:00:00Z", epoch, at(lw.issuedAt.Add(-time.Hour)), nil, nil)
	lw.envelopeSV(t, 1, "0.0.20", "R", "EG-ERA", lw.era, old, hashOf(jcs(t, old)))
	if r := lw.open().Certificate(context.Background(), lf); r.Exit() != 1 || !hasLine(r, "W8c", Fail) || !strings.Contains(verdicts(r), "envelope sv 1") {
		t.Errorf("an approval of the scheme on Topic R at sv 1: exit %d %s", r.Exit(), verdicts(r))
	}
}

// THE CHAIN OF LATE WINDOWS OVER TOPIC R (A2 §10 step 8c, C5): every SCHEME_APPROVAL of the trust root's scheme on every
// epoch, sorted by snapshot_cutoff, the first late_after the Unix epoch and each later one its predecessor's cutoff. An
// approval posted beside the chain — a gap, an overlap, a second holder of the certificate's hour — FAILs C5; an epoch
// read past a planted omission FAILs by the check that caught it.
func TestTheChainOfLateWindowsIsReadFromTopicR(t *testing.T) {
	for name, post := range map[string]func(w *world) map[string]any{
		"a first link after the epoch": func(w *world) map[string]any {
			return approvalPayload("ERA-APR-2026-05", "2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z", at(w.issuedAt.Add(-48*time.Hour)),
				at(w.issuedAt.Add(-24*time.Hour)), nil, nil)
		},
		"an overlap": func(w *world) map[string]any {
			return approvalPayload("ERA-APR-2026-05", "2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z", epoch, at(w.issuedAt.Add(-time.Hour)), nil, nil)
		},
		"a later link with a gap": func(w *world) map[string]any {
			return approvalPayload("ERA-APR-2026-09", "2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z", at(w.issuedAt.Add(25*time.Hour)),
				at(w.issuedAt.Add(48*time.Hour)), nil, nil)
		},
	} {
		w, file, _ := lateFile(t, "SCOPE2")
		w.approve(t, w.era, post(w))
		r := w.open().Certificate(context.Background(), file)
		if r.Exit() != 1 || !hasLine(r, "W8c", Fail) || hasLine(r, "W8c", Pass) {
			t.Errorf("%s: exit %d %s", name, r.Exit(), verdicts(r))
		}
	}
	// A Topic R epoch read past a planted omission decides nothing: the chain FAILs by the check that caught it.
	w, file, _ := lateFile(t, "SCOPE2")
	for i := 0; i < 3; i++ {
		w.envelope(t, "0.0.20", "R", "EG-ERA", w.era, map[string]any{"event_type": "DEVICE_ACCREDITED"}, hashOf([]byte{byte(i)}))
	}
	second := w.m.copyOf()
	w.m.topics["0.0.20"] = append(append([]mirror.Message(nil), w.m.topics["0.0.20"][:1]...), w.m.topics["0.0.20"][2:]...)
	ow := w.open()
	ow.Witness = mirror.MirrorWitness{Source: second, Base: "second"}
	if r := ow.Certificate(context.Background(), file); r.Exit() != 1 || !caught(r, "continuity") {
		t.Errorf("an omission on Topic R: exit %d %s", r.Exit(), verdicts(r))
	}
}

// AN ATTESTATION IS BOUND TO ITS STATEMENT (A3 §6.1): the consumer's signature over one statement's evidence,
// carried into another statement of the same consumer and device, FAILs S5 — whether the evidence still names the
// statement it was made for, or is re-labelled to name the new one, which its signature then does not cover.
func TestAnAttestationMovedIntoAnotherStatementFailsS5(t *testing.T) {
	for name, move := range map[string]func(d map[string]any){
		"the evidence still names its own statement": func(d map[string]any) {
			d["statement_id"] = "STMT-EG-0002-20260701-0099"
		},
		"the evidence is re-labelled to the new statement": func(d map[string]any) {
			d["statement_id"] = "STMT-EG-0002-20260701-0099"
			obj(d["consumption_evidence"])["statement_id"] = "STMT-EG-0002-20260701-0099"
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldStated(t, "SCOPE2", true, nil, move)
			r := w.open().Statement(context.Background(), w.statementBytes)
			if !hasLine(r, "S5", Fail) || r.Exit() != 1 {
				t.Fatalf("an attestation moved into another statement did not FAIL S5:\n%s", verdicts(r))
			}
		})
	}
}
