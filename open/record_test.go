package open

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
)

// pdfCarryingRecord is a statement PDF in the registry writer's form (A3 §6.4): the signed bytes unfiltered, then the
// verification record Flate-compressed — the two attachments in the order the writer appends them.
func pdfCarryingRecord(t testing.TB, attached, record []byte) []byte {
	t.Helper()
	var z bytes.Buffer
	zw, err := zlib.NewWriterLevel(&z, zlib.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := bytes.NewBuffer(pdfCarrying(attached))
	fmt.Fprintf(b, "10 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Filter /FlateDecode /Params <</Size %d>> /Length %d>>\nstream\n",
		len(record), z.Len())
	b.Write(z.Bytes())
	b.WriteString("\nendstream\nendobj\n%%EOF\n")
	return b.Bytes()
}

func linesOf(r Report, prefix string) []Line {
	var out []Line
	for _, l := range r.Lines {
		if strings.HasPrefix(l.Step, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// A STATEMENT PDF CARRIES WHAT VERIFIES IT (A3 §6.4, A2 §10.1): the open verifier reads the verification record from the
// PDF's second attachment and walks each cited certificate W1–W16 from it, once, its lines naming the certificate; the
// same PDF without its record is INCOMPLETE at each step the record serves, never a pass.
func TestAStatementPDFIsWalkedWithTheRecordItCarries(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	hashed, err := stmt.HashedOf(w.statementBytes)
	if err != nil {
		t.Fatal(err)
	}
	gc := stmt.Str(w.certPre, "gc_id")
	out := runOn(t, w, pdfCarryingRecord(t, hashed, w.recordBytes))
	if out.Exit != 0 {
		t.Fatalf("the PDF with its record: exit %d\n%s", out.Exit, verdicts(out.Report))
	}
	for _, step := range []string{"W1", "W2", "W5", "W6", "W8", "W12"} {
		if !hasLine(out.Report, step+"["+gc+"]", Pass) {
			t.Errorf("no PASS %s[%s] line: the cited certificate was not walked from the record\n%s", step, gc, verdicts(out.Report))
		}
	}
	bare := runOn(t, w, pdfCarrying(hashed))
	if bare.Exit != 1 {
		t.Fatalf("the PDF without its record: exit %d\n%s", bare.Exit, verdicts(bare.Report))
	}
	for _, step := range []string{"S6b", "W"} {
		if l := linesOf(bare.Report, step); len(l) == 0 || l[0].Verdict != Incomplete || !strings.Contains(l[0].Text, "verification record") {
			t.Errorf("without its record, %s is not INCOMPLETE naming the record: %v", step, l)
		}
	}
}

// EVERY MEMBER OF THE RECORD IS PROVED OR FAILS IT (A4 §4.1a): a cited certificate it does not carry is INCOMPLETE, named;
// one carried twice or carried and not cited is a FAIL; a multiproof that does not recompute the signed root fails that
// certificate's W8; a root the record does not carry is INCOMPLETE.
func TestTheRecordIsHeldMemberByMember(t *testing.T) {
	ctx := context.Background()
	gc := "EG-0001-F01-M01-SOLAR-20260701T10-B01"
	for name, c := range map[string]struct {
		edit    func(t *testing.T, w *world, rec map[string]any)
		step    string
		verdict Verdict
		says    string
	}{
		"its data withheld": {func(_ *testing.T, _ *world, rec map[string]any) { rec["certificates"] = []any{} }, "W[" + gc + "]", Incomplete, "carries no data for the cited certificate"},
		"carried twice": {func(_ *testing.T, _ *world, rec map[string]any) {
			rec["certificates"] = append(arr(rec["certificates"]), arr(rec["certificates"])[0])
		}, "W[" + gc + "]", Fail, "more than once"},
		"one not cited": {func(_ *testing.T, _ *world, rec map[string]any) {
			extra := map[string]any{}
			for k, v := range obj(arr(rec["certificates"])[0]) {
				extra[k] = v
			}
			extra["gc_id"] = "EG-0001-F01-M01-SOLAR-20260701T11-B01"
			rec["certificates"] = append(arr(rec["certificates"]), extra)
		}, "W[EG-0001-F01-M01-SOLAR-20260701T11-B01]", Fail, "does not cite"},
		"a multiproof altered": {func(_ *testing.T, _ *world, rec map[string]any) {
			obj(arr(rec["approvals"])[0])["multiproof"] = []any{"sha256:" + strings.Repeat("0", 64), "sha256:" + strings.Repeat("1", 64)}
		}, "W8[" + gc + "]", Fail, "does not recompute"},
		"its root not carried":    {func(_ *testing.T, _ *world, rec map[string]any) { rec["approvals"] = []any{} }, "W8[" + gc + "]", Incomplete, "carries no single approvals entry"},
		"a root no approval has":  {func(_ *testing.T, _ *world, rec map[string]any) { obj(arr(rec["certificates"])[0])["root"] = "PERIODx" }, "W8[" + gc + "]", Incomplete, "carries no single approvals entry"},
		"its registration absent": {func(_ *testing.T, _ *world, rec map[string]any) { rec["registrations"] = map[string]any{} }, "W6[" + gc + "]", Incomplete, "device_registered"},
		"its rule set absent":     {func(_ *testing.T, _ *world, rec map[string]any) { rec["rule_sets"] = map[string]any{} }, "W5[" + gc + "]", Incomplete, "rule_set"},
		"its acts absent":         {func(_ *testing.T, _ *world, rec map[string]any) { rec["accreditation_acts"] = []any{} }, "W12[" + gc + "]", Incomplete, "accreditation_acts pair"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "SCOPE2")
			rec := map[string]any{}
			for k, v := range w.record {
				rec[k] = v
			}
			// The edits replace members, never write into the world's own record.
			rec["certificates"] = []any{copyMap(obj(arr(w.record["certificates"])[0]))}
			rec["approvals"] = []any{copyMap(obj(arr(w.record["approvals"])[0]))}
			c.edit(t, w, rec)
			ow := w.open()
			ow.Record = jcs(t, rec)
			r := ow.Statement(ctx, w.statementBytes)
			l, ok := lineOf(r, c.step)
			if r.Exit() != 1 || !ok || l.Verdict != c.verdict || !strings.Contains(l.Text, c.says) {
				t.Errorf("exit %d, want %s %s saying %q:\n%s", r.Exit(), c.verdict, c.step, c.says, verdicts(r))
			}
		})
	}
}

func copyMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// EACH CITED CERTIFICATE IS WALKED ONCE (A2 §10.1, the visited set): a statement citing two ranges of one certificate
// walks it once.
func TestACertificateCitedTwiceIsWalkedOnce(t *testing.T) {
	w := buildWorldStated(t, "SCOPE2", true, nil, func(d map[string]any) {
		r := obj(arr(d["cancelled_serials"])[0])
		half := copyMap(r)
		d["cancelled_serials"] = []any{r, half}
	})
	r := w.open().Statement(context.Background(), w.statementBytes)
	if n := len(linesOf(r, "W1[")); n != 1 {
		t.Fatalf("the certificate cited twice was walked %d times:\n%s", n, verdicts(r))
	}
}

// S6c's PRE-IMAGE HALF (A2 §10.1, A3 §2): a framework filtering on commissioning or government support is judged on each
// cited certificate's proven pre-image from the record — PASS when it holds, FAIL when it does not, INCOMPLETE when the
// record carries no pre-image that re-hashes to the ISSUED.
func TestS6cJudgesThePreImageAttributesFromTheRecord(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		floor   string
		strip   bool
		verdict Verdict
	}{
		"commissioned after the floor":  {"2020-01-01", false, Pass},
		"commissioned before the floor": {"2030-01-01", false, Fail},
		"the pre-image withheld":        {"2020-01-01", true, Incomplete},
	} {
		t.Run(name, func(t *testing.T) {
			w := buildWorldStated(t, "SCOPE2", true, nil, func(d map[string]any) {
				obj(obj(d["matching_framework"])["attributes"])["commissioning_after"] = c.floor
			})
			ow := w.open()
			if c.strip {
				rec := copyMap(w.record)
				cert := copyMap(obj(arr(rec["certificates"])[0]))
				pre := copyMap(obj(cert["pre_image"]))
				pre["device_name"] = "not the anchored record"
				cert["pre_image"] = pre
				rec["certificates"] = []any{cert}
				ow.Record = jcs(t, rec)
			}
			r := ow.Statement(ctx, w.statementBytes)
			if l, ok := lineOf(r, "S6c"); !ok || l.Verdict != c.verdict {
				t.Errorf("S6c %v, want %s:\n%s", l, c.verdict, verdicts(r))
			}
		})
	}
}

// S8's FIFTH CHECK (A2 §10, decision-log E250): each hour the remedy changed is a leaf under the consumption correction's
// anchored root, at the document's figure — from the record's consumption_effects. Leaves that do not root to the
// anchored root, a leaf at another figure, the leaves of another correction, and a record that carries none each fail
// to pass.
func TestS8HoldsTheRemedysHoursToTheConsumptionRoot(t *testing.T) {
	leaves := []string{"2026-07-01T10:00:00Z|dddddddd-0000-4000-8000-000000000001|9000|8500|500",
		"2026-07-01T11:00:00Z|dddddddd-0000-4000-8000-000000000001|9000|9000|0"}
	d := map[string]any{"statement_id": "S", "statement_hash": "sha256:" + strings.Repeat("a", 64),
		"per_hour_match": []any{map[string]any{"hour": "2026-07-01T10:00:00Z", "consumption_wh": jsonNum(8500), "cancelled_wh": jsonNum(9000)}}}
	mc := event{msg: mirror.Message{TopicID: "0.0.14", Seq: 41}, payload: map[string]any{"consumption_effects_root": merkle.Root(leaves),
		"affected_hour_count": jsonNum(2)}}
	rec := func(ls []string, seq int) []byte {
		as := make([]any, len(ls))
		for i, l := range ls {
			as[i] = l
		}
		return jcs(t, map[string]any{"sv": RecordSV, "statement_id": "S", "statement_hash": d["statement_hash"],
			"consumption_effects": map[string]any{"correction": pointer("D", "0.0.14", int64(seq)), "leaves": as}})
	}
	for name, c := range map[string]struct {
		record  []byte
		verdict Verdict
	}{
		"the anchored leaves":      {rec(leaves, 41), Pass},
		"a leaf at another figure": {rec([]string{strings.Replace(leaves[0], "|8500|", "|8400|", 1), leaves[1]}, 41), Fail},
		"another correction's":     {rec(leaves, 42), Fail},
		"leaves missing one":       {rec(leaves[:1], 41), Fail},
		"no consumption_effects":   {jcs(t, map[string]any{"sv": RecordSV, "statement_id": "S", "statement_hash": d["statement_hash"]}), Incomplete},
		"no record":                {nil, Incomplete},
		"another statement's":      {jcs(t, map[string]any{"sv": RecordSV, "statement_id": "T", "statement_hash": d["statement_hash"]}), Incomplete},
	} {
		w := &World{Record: c.record}
		var r Report
		w.remedyHours(&r, d, mc)
		if len(r.Lines) != 1 || r.Lines[0].Verdict != c.verdict {
			t.Errorf("%s: %v, want %s", name, r.Lines, c.verdict)
		}
	}
	// ONE KEY FOR AN HOUR (the "one parser, one key" sweep): a row repeated for one hour, and a row whose hour is not a
	// whole UTC hour, each FAIL rather than overwrite or collide with the hour the leaf names.
	row := obj(arr(d["per_hour_match"])[0])
	for name, rows := range map[string][]any{
		"a row repeated for one hour": {row, row},
		"a row at 10:00:00.5": {map[string]any{"hour": "2026-07-01T10:00:00.5Z", "consumption_wh": jsonNum(8500),
			"cancelled_wh": jsonNum(9000)}},
	} {
		dd := copyMap(d)
		dd["per_hour_match"] = rows
		w := &World{Record: rec(leaves, 41)}
		var r Report
		w.remedyHours(&r, dd, mc)
		if len(r.Lines) != 1 || r.Lines[0].Verdict != Fail {
			t.Errorf("%s: %v, want FAIL", name, r.Lines)
		}
	}
}

func jsonNum(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

// S9 IS DERIVED FROM THE W9 OF EVERY CITED CERTIFICATE ON A CORRECTED METER, NEVER ASSERTED (security finding): a
// correction over a cited hour whose leaf the record does not carry leaves W9 INCOMPLETE, and S9 then is INCOMPLETE too;
// with the leaf carried and proved, both pass.
func TestS9FollowsTheCitedCertificatesW9(t *testing.T) {
	ctx := context.Background()
	const id = "cccccccc-cccc-4ccc-8ccc-cccccccccccd"
	leaf := "2026-07-01T10:00:00Z|dddddddd-dddd-4ddd-8ddd-dddddddddddd|8500|9000|0|0|null|" + strings.Repeat("5e", 32)
	var seq int64
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		p := map[string]any{"event_type": "METER_CORRECTION", "correction_id": id, "device_id": "EG-0001-F01-M01", "side": "PRODUCTION",
			"correction_type": "UPWARD", "period_start": "2026-07-01T00:00:00Z", "period_end": "2026-07-02T00:00:00Z", "allocation_method": "PRO_RATA_VOLUME",
			"original_wh": 8500, "corrected_wh": 9000, "withdrawn_wh": 0, "carried_debt_wh": 0, "affected_hour_count": 1,
			"effects_root": merkle.Root([]string{leaf}), "corrected_topic_a_seq": nil, "evidence_hash": hashOf([]byte("report")), "approval_id_touched": false}
		seq = w.envelopeNonce(t, TopicDSV, w.root.Topics["D"], "D", mustNonce(t, "D", "METER_CORRECTION", id), w.issuer, p, hashOf([]byte("mc"))).Seq
	}})
	gc := stmt.Str(w.certPre, "gc_id")
	withLeaf := func(carry bool) []byte {
		rec := copyMap(w.record)
		cert := copyMap(obj(arr(rec["certificates"])[0]))
		effects := []any{}
		if carry {
			p, _ := merkle.ProofFor([]string{leaf}, leaf)
			effects = append(effects, map[string]any{"correction": pointer("D", w.root.Topics["D"], seq), "leaf": leaf,
				"inclusion_proof": map[string]any{"leaf_index": p.LeafIndex, "siblings": p.Siblings}})
		}
		cert["correction_effects"] = effects
		rec["certificates"] = []any{cert}
		return jcs(t, rec)
	}
	for _, c := range []struct {
		carry bool
		want  Verdict
	}{{false, Incomplete}, {true, Pass}} {
		ow := w.open()
		ow.Record = withLeaf(c.carry)
		r := ow.Statement(ctx, w.statementBytes)
		w9, _ := lineOf(r, "W9["+gc+"]")
		s9, ok := lineOf(r, "S9")
		if !ok || s9.Verdict != c.want || w9.Verdict != c.want {
			t.Errorf("leaf carried %v: W9 %s, S9 %v; want both %s\n%s", c.carry, w9.Verdict, s9, c.want, verdicts(r))
		}
	}
}

// A LATE-ROOT CERTIFICATE IN THE RECORD (A4 §4.1a): its entry names the LATE root and its own home approval, the
// approval's entry carries the multiproof over the late set, and W8 holds both as it holds a file's.
func TestALateRootCertificateIsWalkedFromTheRecord(t *testing.T) {
	w, _, file := lateFile(t, "SCOPE2")
	gc := stmt.Str(w.certPre, "gc_id")
	sa := obj(file["scheme_approval"])
	late := []string{gc, "EG-0001-F01-M01-SOLAR-20260702T09-B01"}
	idx, digests, ok := merkle.MultiproofFor(late, []string{gc})
	if !ok {
		t.Fatal("no multiproof")
	}
	mp := make([]any, len(digests))
	for i, d := range digests {
		mp[i] = d
	}
	rec := copyMap(w.record)
	cert := copyMap(obj(arr(rec["certificates"])[0]))
	cert["approval_ref"], cert["root"], cert["leaf_index"], cert["home_approval"] = "ERA-APR-2026-08", "LATE", idx[0], sa["home_approval"]
	rec["certificates"] = []any{cert}
	rec["approvals"] = []any{map[string]any{"topic": "R", "topic_id": "0.0.20", "seq": w.approvalSeq, "network": "testnet",
		"approval_ref": "ERA-APR-2026-08", "root": "LATE", "multiproof": mp}}
	ow := w.open()
	ow.Record = jcs(t, rec)
	r := ow.Statement(context.Background(), w.statementBytes)
	if !hasLine(r, "W8["+gc+"]", Pass) {
		t.Fatalf("the late-root certificate's release from the record:\n%s", verdicts(r))
	}
	delete(cert, "home_approval")
	ow.Record = jcs(t, rec)
	if r := ow.Statement(context.Background(), w.statementBytes); hasLine(r, "W8["+gc+"]", Pass) {
		t.Fatalf("a late-root entry with no home passed W8:\n%s", verdicts(r))
	}
}
