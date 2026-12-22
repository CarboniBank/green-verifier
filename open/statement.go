package open

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/trustroot"
)

// refuseRoot is the refusal before any check that every walk shares (A2 §10.1): a mock root, or a root whose DID is not
// its DID topic's. It answers true when it refused.
func (w *World) refuseRoot(r *Report) bool {
	if err := w.Root.Check(); err != nil {
		code := CodeTrustRootMismatch
		if errors.Is(err, trustroot.ErrMock) {
			code = CodeTrustRootMock
		}
		r.refuse(code, "%v", err)
		return true
	}
	return false
}

// Statement walks a served statement document (A3 §6.1; A2 §10.1, *A statement*).
func (w *World) Statement(ctx context.Context, served []byte) Report {
	var r Report
	if w.refuseRoot(&r) {
		return r
	}
	v, err := canonical.Parse(served)
	d, ok := v.(map[string]any)
	if err != nil || !ok {
		r.add("S1", Fail, "", "the file is not a statement document (JSON object)")
		return r
	}
	w.statement(ctx, &r, d, served, false, nil)
	return r
}

// statementChecks is what the bundle walk needs back from the statement walk.
type statementChecks struct {
	consensus mirror.Message
	held      bool
}

// bundle is the evidence bundle the statement is walked inside, whose nodes S6b reads; nil for a statement walked alone.
func (w *World) statement(ctx context.Context, r *Report, d map[string]any, served []byte, fromPDF bool, bundle map[string]any) statementChecks {
	var out statementChecks
	if did := stmt.Str(obj(d["issuer"]), "did"); did != w.Root.IssuerDID {
		r.refuse(CodeTrustRootMismatch, "the statement's issuer DID %s is not the trust root's %s", did, w.Root.IssuerDID)
		return out
	}
	a := obj(d["hcs_anchor"])
	topicID := stmt.Str(a, "topic_id")
	seq, seqOK := stmt.Int(a, "seq")
	if a == nil {
		r.add("S2", Unverifiable, "", "the statement carries no hcs_anchor: it is not anchored yet")
		return out
	}
	if !seqOK {
		r.add("S2", Fail, "", "the statement's hcs_anchor states no integer seq")
		return out
	}
	if why := w.pointerShape(a, "C"); why != "" {
		r.add("S2", Fail, "", "the statement's hcs_anchor %s", why)
		return out
	}
	if !w.rootTopic("C", topicID) || stmt.Str(a, "network") != w.Root.Network {
		r.refuse(CodeAnchorOffRoot, "the statement is anchored on %s (%s), not the trust root's Topic C %s on %s",
			topicID, stmt.Str(a, "network"), w.Root.Topics["C"], w.Root.Network)
		return out
	}
	// S1 — the hash recomputes over the document without its three excluded members.
	hashed, err := stmt.HashedOf(served)
	want := stmt.Str(d, "statement_hash")
	if err != nil || stmt.Hash(hashed) != want {
		r.add("S1", Fail, "", "the document does not re-hash to its statement_hash %s", want)
		return out
	}
	r.add("S1", Pass, "", "the document without statement_hash, issuer_sig and hcs_anchor re-hashes to %s", want)
	// S2 — the Topic C message at the anchor carries the hash, at the instant the document states.
	ev, found, err := w.read(ctx, topicID, seq)
	switch {
	case err != nil && !found:
		r.add("S2", failed(err), mirrorCode(err), "reading Topic C %s/%d: %v", topicID, seq, err)
		return out
	case !found:
		r.add("S2", Unverifiable, "", "the mirror holds no message at Topic C %s/%d yet", topicID, seq)
		return out
	case err != nil:
		r.add("S2", Fail, "", "Topic C %s/%d: %v", topicID, seq, err)
		return out
	}
	out.consensus = ev.msg
	if ev.env.SV != TopicCSV {
		r.add("S2", Fail, "", "the message at Topic C %s/%d is at envelope sv %d; this verifier reads Topic C sv %d only", topicID, seq, ev.env.SV, TopicCSV)
		return out
	}
	if stmt.Str(ev.payload, "statement_hash") != want || ev.env.Topic != "C" {
		r.add("S2", Fail, "", "the message at Topic C %s/%d does not carry statement_hash %s", topicID, seq, want)
		return out
	}
	if c := stmt.Str(a, "consensus_timestamp"); c != ev.msg.Consensus {
		r.add("S2", Fail, "", "the document states consensus %s; the mirror's message is at %s", c, ev.msg.Consensus)
		return out
	}
	r.add("S2", Pass, "", "Topic C %s/%d carries statement_hash at consensus %s", topicID, seq, ev.msg.Consensus)
	// S3 — the envelope and the document are the issuer's at that instant.
	key, err := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
	switch {
	case pending(err):
		r.add("S3", Unverifiable, "", "the issuer key at %s: %v", ev.msg.Consensus, err)
		return out
	case err != nil:
		r.add("S3", failed(err), mirrorCode(err), "the issuer key at %s: %v", ev.msg.Consensus, err)
		return out
	case !envelopeSigned(key, ev.env):
		r.add("S3", Fail, "", "the Topic C envelope's actor_sig does not verify under the issuer key in force at its consensus")
		return out
	case (!fromPDF || stmt.Str(d, "issuer_sig") != "") && !stmt.VerifyIssuer(key, want, stmt.Str(d, "issuer_sig")):
		r.add("S3", Fail, "", "the document's issuer_sig does not verify under the issuer key in force at its consensus")
		return out
	}
	r.add("S3", Pass, "", "actor_sig and issuer_sig verify under %s's key in force at the Topic C instant (DID topic %s, consensus intervals)",
		short(w.Root.IssuerDID), w.Root.Topics["DID"])
	// S4 — the anchored payload's echo equals the document.
	anchor, ok := stmt.AnchorOf(d, want)
	echo, eerr := canonical.Marshal(stmt.PayloadOf(anchor))
	got, gerr := canonical.Marshal(ev.env.Payload)
	if !ok || eerr != nil || gerr != nil || string(echo) != string(got) {
		r.add("S4", Fail, "", "the anchored payload does not echo the document (A2 §3.3)")
		return out
	}
	r.add("S4", Pass, "", "the anchored payload is A2 §3.3's echo of the document")
	// S5 — the consumer's attestation, except on a compensating statement.
	w.attestation(ctx, r, d, ev.msg)
	// S6 — every cited range was cancelled on Topic B for this statement.
	cited := w.cancellations(ctx, r, d, seq, ev.msg)
	// S6b — the consumer held each range at its CANCELLED (A2 §10.2).
	w.ownership(ctx, r, d, ev.msg, cited, bundle)
	// Each cited certificate, walked W1–W16 once from the statement's verification record (A2 §10.1). A bundle's walk
	// holds its nodes to their anchors instead (A2 §10.1, *A bundle*).
	if bundle == nil {
		w.citedCertificates(ctx, r, d, map[string]bool{})
	}
	// S7 — the disclosures the chain carries.
	w.disclosures(ctx, r, d, ev.msg, bundle == nil)
	// S1, S2, S4, S6, S6c, S8, S10, S11 — what the document claims, held to the ledger.
	w.statementClaims(ctx, r, d, ev.msg, bundle != nil)
	out.held = true
	return out
}

func (w *World) attestation(ctx context.Context, r *Report, d map[string]any, at mirror.Message) {
	if d["compensates"] != nil {
		r.add("S5", Pass, "", "a compensating statement carries no consumer attestation: issued on the registry's own authority (A3 §3.8)")
		return
	}
	evd := obj(d["consumption_evidence"])
	// The attestation names the statement it was made for (A3 §6.1): its statement_id and reporting period are
	// inside the signed evidence and must be this document's, so a signature lifted from another statement of the same
	// consumer and device does not pass here.
	for _, k := range []string{"statement_id", "reporting_period_start", "reporting_period_end"} {
		if v, ok := evd[k].(string); !ok || v != stmt.Str(d, k) {
			r.add("S5", Fail, "", "consumption_evidence names %s %v, the statement's is %q: the consumer's attestation was made for another statement (A3 §6.1)", k, evd[k], stmt.Str(d, k))
			return
		}
	}
	unsigned := map[string]any{}
	for k, v := range evd {
		if k != "consumer_attestation_sig" {
			unsigned[k] = v
		}
	}
	b, err := canonical.Marshal(unsigned)
	if err != nil {
		r.add("S5", Fail, "", "consumption_evidence does not canonicalise: %v", err)
		return
	}
	entity := stmt.Str(d, "consumer_account_id")
	key, anchor, err := w.AccountKeyAt(ctx, entity, at.ConsensusAt)
	switch {
	case pending(err):
		r.add("S5", Unverifiable, "", "%v", err)
		return
	case err != nil:
		r.add("S5", failed(err), mirrorCode(err), "%v", err)
		return
	}
	sum := sha256.Sum256(b)
	if !sigValid(key, sum[:], stmt.Str(evd, "consumer_attestation_sig")) {
		r.add("S5", Fail, "", "the consumer's attestation does not verify under %s's key anchored at Topic D %s/%d", entity, anchor.TopicID, anchor.Seq)
		return
	}
	r.add("S5", Pass, "", "the consumer's attestation verifies under %s's key anchored at Topic D %s/%d", entity, anchor.TopicID, anchor.Seq)
}

// statementBinding is which statement a CANCELLED must name. An original's ranges are cancelled for the statement
// itself, at its own Topic C sequence (A2 §3.3). A re-report's or a compensating statement's range names its CANCELLED's
// sequence, and that event names the ORIGINAL statement whose retirement it was (A2 §10): the walk then requires a
// statement retirement (`purpose` STATEMENT, naming a statement and its Topic C sequence), not this statement's id.
type statementBinding struct {
	statementID string
	topicCSeq   int64
	this        bool // the event must name this statement at its own sequence
	// original is the statement a compensating statement corrects (its `compensates.statement_id`, A3 §3.8): the
	// CANCELLED its ranges name must be that statement's retirement. A re-report carries no member naming its original
	// (roadmap *The statement names its original only by derivation*), so for it this is "" and the event is identified
	// by the exact range alone — a range of serials is cancelled once (A1 `cancellations`), so one CANCELLED carries it.
	original string
}

// cancellationHolds is the ONE acceptance of a Topic B CANCELLED for a cited range, on both paths (the sequence the
// range names, and the scan): a Topic B envelope, a CANCELLED of exactly the range, a statement retirement bound as
// `bind` says, signed under the issuer key in force at its own consensus. It answers "" when the event holds, or why not.
func (w *World) cancellationHolds(ctx context.Context, ev event, gc string, start, end int64, bind statementBinding) string {
	p := ev.payload
	s, sok := stmt.Int(p, "serial_start")
	e, eok := stmt.Int(p, "serial_end")
	cseq, cok := stmt.Int(p, "topic_c_seq")
	switch {
	case ev.env.Topic != "B":
		return "it is not a Topic B envelope"
	case stmt.Str(p, "event") != "CANCELLED" || stmt.Str(p, "gc_id") != gc || !sok || !eok || s != start || e != end:
		return fmt.Sprintf("it is not the CANCELLED of %s %d–%d", gc, start, end)
	case stmt.Str(p, "purpose") != "STATEMENT" || stmt.Str(p, "statement_id") == "" || !cok:
		return "it is not a statement's retirement"
	case bind.original != "" && stmt.Str(p, "statement_id") != bind.original:
		return fmt.Sprintf("it retires for statement %s, not the original %s this statement corrects", stmt.Str(p, "statement_id"), bind.original)
	case bind.this && (stmt.Str(p, "statement_id") != bind.statementID || cseq != bind.topicCSeq):
		return fmt.Sprintf("it names statement %s at Topic C %d, not this statement at %d", stmt.Str(p, "statement_id"), cseq, bind.topicCSeq)
	}
	key, err := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
	if err != nil || !envelopeSigned(key, ev.env) {
		return "its actor_sig does not verify under the issuer key in force at its consensus"
	}
	return ""
}

func (w *World) cancellations(ctx context.Context, r *Report, d map[string]any, topicCSeq int64, at mirror.Message) []citedRange {
	var cited []citedRange
	topicB := w.Root.Topics["B"]
	var scanned []event
	scannedOnce, scanErr := false, error(nil)
	for i, x := range arr(d["cancelled_serials"]) {
		c := obj(x)
		gc := stmt.Str(c, "gc_id")
		start, sok := stmt.Int(c, "serial_start")
		end, eok := stmt.Int(c, "serial_end")
		step := fmt.Sprintf("S6[%d]", i)
		if !sok || !eok {
			r.add(step, Fail, "", "cancelled_serials[%d] (%s) states no integer serial range", i, gc)
			continue
		}
		if seq, ok := stmt.Int(c, "cancelled_hcs_seq"); ok {
			ev, found, err := w.read(ctx, topicB, seq)
			switch {
			case err != nil && !found:
				r.add(step, failed(err), mirrorCode(err), "reading Topic B %s/%d: %v", topicB, seq, err)
			case !found:
				r.add(step, Unverifiable, "", "the mirror holds no Topic B %s/%d yet", topicB, seq)
			default:
				named := statementBinding{original: stmt.Str(obj(d["compensates"]), "statement_id")}
				if why := w.cancellationHolds(ctx, ev, gc, start, end, named); why != "" {
					r.add(step, Fail, "", "Topic B %s/%d: %s", topicB, seq, why)
					continue
				}
				r.add(step, Pass, "", "%s %d–%d cancelled at Topic B %s/%d", gc, start, end, topicB, seq)
				cited = append(cited, citedRange{i: i, gc: gc, start: start, end: end, ev: ev})
			}
			continue
		}
		if !scannedOnce {
			scannedOnce = true
			var bad error
			scanErr = w.scan(ctx, topicB, at.Consensus, func(m mirror.Message) bool {
				env, p, err := parse(m.Bytes)
				if err != nil {
					bad = w.malformed(ctx, m, env, err, true)
					return false
				}
				if stmt.Str(p, "event") == "CANCELLED" {
					if env.SV != TopicBSV || env.Topic != "B" {
						bad = &WrongSVError{TopicID: m.TopicID, Seq: m.Seq, Kind: "CANCELLED", Topic: env.Topic, SV: env.SV, Want: TopicBSV, Letter: "B"}
						return false
					}
					scanned = append(scanned, event{msg: m, env: env, payload: p})
				}
				return true
			})
			if scanErr == nil && bad != nil {
				scanned, scanErr = nil, bad
			}
		}
		var hit *event
		bind := statementBinding{statementID: stmt.Str(d, "statement_id"), topicCSeq: topicCSeq, this: true}
		for j := range scanned {
			if w.cancellationHolds(ctx, scanned[j], gc, start, end, bind) == "" {
				hit = &scanned[j]
				break
			}
		}
		switch {
		case hit != nil:
			r.add(step, Pass, "", "%s %d–%d cancelled for this statement at Topic B %s/%d", gc, start, end, topicB, hit.msg.Seq)
			cited = append(cited, citedRange{i: i, gc: gc, start: start, end: end, ev: *hit})
		case pending(scanErr):
			r.add(step, Unverifiable, "", "scanning Topic B: %v", scanErr)
		case scanErr != nil:
			r.add(step, failed(scanErr), mirrorCode(scanErr), "scanning Topic B: %v", scanErr)
		default:
			r.add(step, Unverifiable, "", "no CANCELLED of %s %d–%d naming this statement is on Topic B yet", gc, start, end)
		}
	}
	return cited
}

// disclosures reports what later acts did to the cited certificates as far as the chain carries it (A3 §6.3; A2 §10.1).
// walked is true when the statement's cited certificates were walked from its record in this run (not inside a bundle):
// only then does S9 have their W9 lines to judge from.
func (w *World) disclosures(ctx context.Context, r *Report, d map[string]any, at mirror.Message, walked bool) {
	cited := map[string]bool{}
	var hours []string // the cited batches' gc_ids, whose prefix is the meter's display code (A1 gc_id shape)
	for _, x := range arr(d["cancelled_serials"]) {
		gc := stmt.Str(obj(x), "gc_id")
		cited[gc] = true
		hours = append(hours, gc)
	}
	onCitedMeter := func(device string) bool {
		for _, gc := range hours {
			if device != "" && strings.HasPrefix(gc, device+"-") {
				return true
			}
		}
		return false
	}
	var revoked, withdrawn []string
	var bad error
	err := w.scan(ctx, w.Root.Topics["B"], at.Consensus, func(m mirror.Message) bool {
		env, p, perr := parse(m.Bytes)
		if perr != nil {
			bad = w.malformed(ctx, m, env, perr, true)
			return false
		}
		if k := stmt.Str(p, "event"); (k == "REVOKED" || k == "WITHDRAWN") && (env.SV != TopicBSV || env.Topic != "B") {
			bad = &WrongSVError{TopicID: m.TopicID, Seq: m.Seq, Kind: k, Topic: env.Topic, SV: env.SV, Want: TopicBSV, Letter: "B"}
			return false
		}
		switch stmt.Str(p, "event") {
		case "REVOKED":
			if cited[stmt.Str(p, "gc_id")] {
				revoked = append(revoked, fmt.Sprintf("%s at Topic B %d", stmt.Str(p, "gc_id"), m.Seq))
			}
		case "WITHDRAWN":
			if onCitedMeter(stmt.Str(p, "device_id")) {
				withdrawn = append(withdrawn, fmt.Sprintf("Topic B %d", m.Seq))
			}
		}
		return true
	})
	if err == nil {
		err = bad
	}
	switch {
	case pending(err):
		r.add("S7", Unverifiable, "", "scanning Topic B for disclosures: %v", err)
	case err != nil:
		r.add("S7", failed(err), mirrorCode(err), "scanning Topic B for disclosures: %v", err)
	case len(revoked) > 0:
		r.add("S7", Pass, "", "disclosed — REVOKED: %v", revoked)
	default:
		r.add("S7", Pass, "", "no REVOKED names a cited certificate on Topic B")
	}
	evs, err := w.TopicD(ctx)
	if err != nil {
		code := mirrorCode(err)
		if pending(err) {
			r.add("S7", Unverifiable, "", "reading Topic D: %v", err)
		} else {
			r.add("S7", Fail, code, "reading Topic D: %v", err)
		}
		return
	}
	var compensated, netted, corrections []string
	for _, e := range evs {
		switch stmt.Str(e.payload, "event_type") {
		case "CORRECTION_COMPENSATED":
			if stmt.Str(e.payload, "compensates_statement_id") == stmt.Str(d, "statement_id") {
				compensated = append(compensated, fmt.Sprintf("Topic D %d", e.msg.Seq))
			}
		case "CORRECTION_SETTLED":
			if cited[stmt.Str(e.payload, "gc_id")] {
				netted = append(netted, fmt.Sprintf("%s at Topic D %d", stmt.Str(e.payload, "gc_id"), e.msg.Seq))
			}
		case "METER_CORRECTION":
			if onCitedMeter(stmt.Str(e.payload, "device_id")) {
				corrections = append(corrections, fmt.Sprintf("Topic D %d", e.msg.Seq))
			}
		}
	}
	r.add("S7", Pass, "", "disclosed — compensation: %v; NETTED: %v", nonEmpty(compensated), nonEmpty(netted))
	if len(withdrawn)+len(corrections) > 0 && walked && w.recordFor(d) {
		v, text := s9FromW9(r, hours, withdrawn, corrections)
		r.add("S9", v, "", "%s", text)
	} else if len(withdrawn)+len(corrections) > 0 {
		r.add("S9", Undetermined, CodeNotPublic, "WITHDRAWN %v / METER_CORRECTION %v: whether the cited serials are among the voided ones is a leaf under effects_root, and the leaves are not public",
			nonEmpty(withdrawn), nonEmpty(corrections))
	}
}

func nonEmpty(s []string) any {
	if len(s) == 0 {
		return "none"
	}
	return s
}

// StatementPDF walks a statement PDF (A3 §6.4): its attachment is the hashed bytes — no statement_hash, issuer_sig or
// hcs_anchor — so the anchor is found by a completeness scan of the root's Topic C for the message carrying that hash,
// and the issuer's signature is the anchored envelope's, which commits to the hash. Then the statement walk runs.
func (w *World) StatementPDF(ctx context.Context, hashed []byte) Report {
	var r Report
	if w.refuseRoot(&r) {
		return r
	}
	v, err := canonical.Parse(hashed)
	d, ok := v.(map[string]any)
	if err != nil || !ok {
		r.add("S1", Fail, "", "the PDF's attachment is not a statement document")
		return r
	}
	h := stmt.Hash(hashed)
	var found *mirror.Message
	var bad error
	err = w.scan(ctx, w.Root.Topics["C"], "", func(m mirror.Message) bool {
		env, p, perr := parse(m.Bytes)
		if perr != nil {
			bad = w.malformed(ctx, m, env, perr, true)
			return false
		}
		if stmt.Str(p, "statement_hash") == h {
			if env.SV != TopicCSV || env.Topic != "C" {
				bad = &WrongSVError{TopicID: m.TopicID, Seq: m.Seq, Kind: "STATEMENT", Topic: env.Topic, SV: env.SV, Want: TopicCSV, Letter: "C"}
				return false
			}
			mm := m
			found = &mm
			return false
		}
		return true
	})
	if err == nil && bad != nil {
		err, found = bad, nil
	}
	switch {
	case found == nil && pending(err):
		r.add("S2", Unverifiable, "", "scanning Topic C: %v", err)
		return r
	case found == nil && err != nil:
		r.add("S2", failed(err), mirrorCode(err), "scanning Topic C: %v", err)
		return r
	case found == nil:
		r.add("S2", Unverifiable, "", "no Topic C message carries statement_hash %s yet", h)
		return r
	}
	// The served form is built as a new document beside the attachment, never by writing into the parsed file.
	full := make(map[string]any, len(d)+2)
	for k, v := range d {
		full[k] = v
	}
	d = full
	d["statement_hash"] = h
	d["hcs_anchor"] = map[string]any{"topic": "C", "topic_id": found.TopicID, "seq": json.Number(strconv.FormatInt(found.Seq, 10)),
		"consensus_timestamp": found.Consensus, "network": w.Root.Network}
	served, err := canonical.Marshal(d)
	if err != nil {
		r.add("S1", Fail, "", "%v", err)
		return r
	}
	w.statement(ctx, &r, d, served, true, nil)
	return r
}

// s9FromW9 is S9's verdict DERIVED from the W9 lines this run printed for every cited certificate (A2 §10.1 S9): a
// certificate with no W9 line, or one not a PASS, decides S9 — the worst of them by the exit precedence — so S9 never
// asserts a sub-check it did not consult. Every cited certificate is judged, not only those on the meter a disclosure
// names, since a correction need not name the batch.
func s9FromW9(r *Report, cited []string, withdrawn, corrections []string) (Verdict, string) {
	rank := map[Verdict]int{Pass: 0, PassOnRecord: 1, Undetermined: 2, Unverifiable: 3, Incomplete: 4, Fail: 5}
	worst, why := Pass, ""
	seen := map[string]bool{}
	for _, gc := range cited {
		if seen[gc] {
			continue
		}
		seen[gc] = true
		v, found := Pass, false
		for _, l := range r.Lines {
			if l.Step == "W9["+gc+"]" {
				found = true
				if rank[l.Verdict] > rank[v] {
					v = l.Verdict
				}
			}
		}
		if !found {
			v = Incomplete
		}
		if rank[v] > rank[worst] {
			worst, why = v, fmt.Sprintf("%s's W9 is %s", gc, v)
			if !found {
				why = fmt.Sprintf("%s has no W9 line: its corrections were not walked", gc)
			}
		}
	}
	if worst == Pass {
		return Pass, fmt.Sprintf("WITHDRAWN %v / METER_CORRECTION %v on a cited meter: every cited certificate's W9 passed, each correction over its hour proved by the carried effect leaf under the correction's effects_root",
			nonEmpty(withdrawn), nonEmpty(corrections))
	}
	return worst, fmt.Sprintf("WITHDRAWN %v / METER_CORRECTION %v on a cited meter: whether cited serials were voided rests on each cited certificate's W9, and %s",
		nonEmpty(withdrawn), nonEmpty(corrections), why)
}
