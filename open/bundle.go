package open

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/head"
	"github.com/CarboniBank/green-verifier/stmt"
)

// Bundle walks a served evidence bundle (A2 §11.3, §10.1 *A bundle*).
func (w *World) Bundle(ctx context.Context, served []byte) Report {
	var r Report
	if w.refuseRoot(&r) {
		return r
	}
	hashed, doc, err := bundlefmt.HashedOf(served)
	if err != nil {
		r.add("B1", Fail, "", "%v", err)
		return r
	}
	// B1 — the member set, the format version and the standing.
	var members []string
	for k := range doc {
		members = append(members, k)
	}
	want := slices.Clone(bundlefmt.MemberSet)
	slices.Sort(members)
	slices.Sort(want)
	sv, svOK := stmt.Int(doc, "sv")
	st := obj(doc["regulatory_standing"])
	switch {
	case !svOK || sv != bundlefmt.SV:
		// The sv first: an earlier format has another member set, and it is refused by its sv, by name.
		r.add("B1", Fail, "", "bundle sv %d is not the format this verifier reads (sv %d)", sv, bundlefmt.SV)
		return r
	case !slices.Equal(members, want):
		r.add("B1", Fail, "", "the members are %v; A2 §11.2's set is %v", members, want)
		return r
	case len(st) != 3 || st["is"] != bundlefmt.StandingIs || st["is_not"] != bundlefmt.StandingIsNot || st["statement"] != bundlefmt.StandingStatement:
		r.add("B1", Fail, "", "regulatory_standing is not A2 §11's, exactly: a bundle that overstates itself is refused")
		return r
	case len(obj(doc["statement"])) != 2 || obj(doc["statement"])["document"] == nil || obj(doc["statement"])["checks"] == nil:
		r.add("B1", Fail, "", "statement is not exactly {document, checks} (A2 §11.2)")
		return r
	case (obj(obj(doc["statement"])["document"])["ppa"] == nil) != (len(obj(doc["ppa"])) == 0):
		// The ppa node is present and empty exactly where the statement names no PPA (A2 §11.2); its content is the
		// frozen row the statement's pointer names, which nothing anchors, and the bundle says so.
		r.add("B1", Fail, "", "the ppa node is %d member(s) while the statement's ppa is %v: empty exactly where the statement names no PPA (A2 §11.2)",
			len(obj(doc["ppa"])), obj(obj(doc["statement"])["document"])["ppa"])
		return r
	}
	r.add("B1", Pass, "", "A2 §11.2's members, bundle sv %d; regulatory_standing %s, not a %s", sv, bundlefmt.StandingIs, bundlefmt.StandingIsNot)
	// B2 — the hash recomputes.
	h := stmt.Str(doc, "bundle_hash")
	if bundlefmt.Hash(hashed) != h {
		r.add("B2", Fail, "", "the document re-hashes to %s, not its bundle_hash %s", bundlefmt.Hash(hashed), h)
		return r
	}
	r.add("B2", Pass, "", "the document without bundle_hash and bundle_sig re-hashes to %s", h)
	// B3 — the statement inside, by the statement walk.
	d := obj(obj(doc["statement"])["document"])
	if d == nil || stmt.Str(d, "cancellation_purpose") != "CBAM" {
		r.add("B3", Fail, "", "statement.document is not a CBAM statement")
		return r
	}
	sb, err := canonical.Marshal(d)
	if err != nil {
		r.add("B3", Fail, "", "statement.document does not canonicalise: %v", err)
		return r
	}
	sc := w.statement(ctx, &r, d, sb, false, doc)
	if r.Refused || !sc.held {
		return r
	}
	// B4 — bundle_sig under the issuer key at the statement's Topic C instant.
	key, err := w.IssuerKeyAt(ctx, sc.consensus.ConsensusAt)
	if err != nil || !stmt.VerifyIssuer(key, h, stmt.Str(doc, "bundle_sig")) {
		r.add("B4", failed(err), mirrorCode(err), "bundle_sig does not verify over bundle_hash under the issuer key in force at the Topic C instant")
	} else {
		r.add("B4", Pass, "", "bundle_sig verifies over bundle_hash under the issuer key in force at the Topic C instant")
	}
	// B5 — every node against the message at its mirror_seq.
	for _, g := range bundlefmt.Groups {
		for i, x := range arr(doc[g]) {
			w.node(ctx, &r, g, i, obj(x))
		}
	}
	// B6 — set composition.
	w.composition(&r, doc, d)
	// B6s and B7 — the storage chain: its entries and nodes composed, each entry walked W11.1–W11.7.
	w.bundleStorage(ctx, &r, doc)
	return r
}

func (w *World) node(ctx context.Context, r *Report, g string, i int, n map[string]any) {
	step := fmt.Sprintf("B5 %s[%d]", g, i)
	c := obj(n["checks"])
	ms := obj(c["mirror_seq"])
	topicID := stmt.Str(ms, "topic_id")
	seq, seqOK := stmt.Int(ms, "seq")
	if !seqOK {
		r.add(step, Fail, "", "its checks.mirror_seq states no integer seq")
		return
	}
	triple := fmt.Sprintf("registry's assembly record: hash_match=%v signature_valid=%v", c["hash_match"], c["signature_valid"])
	letter := bundlefmt.GroupTopic[g]
	stated := ""
	if g == "ingest_batches" {
		// The node states the operator's key custody from its anchored interval (C1.3).
		if stated = stmt.Str(n, "operator_key_custody"); !slices.Contains(bundlefmt.Custodies, stated) {
			r.add(step, Fail, "", "the ingest node states operator_key_custody %q, not one of %v", stated, bundlefmt.Custodies)
			return
		}
	}
	ok, eraKeys, rerr := w.onRoot(ctx, letter, topicID)
	if rerr != nil {
		r.add(step, failed(rerr), mirrorCode(rerr), "reading Topic R's chain from %s: %v", w.Root.TopicRGenesis, rerr)
		return
	}
	if !ok {
		r.add(step, Fail, CodeAnchorOffRoot, "anchored on %s, which is not the trust root's Topic %s", topicID, letter)
		return
	}
	pre, err := canonical.Marshal(n["pre_image"])
	if err != nil || obj(n["pre_image"]) == nil {
		r.add(step, Fail, "", "its pre_image is not a canonical JSON object")
		return
	}
	sum := sha256.Sum256(pre)
	rh := "sha256:" + hex.EncodeToString(sum[:])
	ev, found, err := w.read(ctx, topicID, seq)
	switch {
	case err != nil && !found:
		r.add(step, failed(err), mirrorCode(err), "reading %s/%d: %v", topicID, seq, err)
		return
	case !found:
		r.add(step, Unverifiable, "", "the mirror holds no message at %s/%d yet", topicID, seq)
		return
	case err != nil:
		r.add(step, Fail, "", "%s/%d: %v", topicID, seq, err)
		return
	}
	if ev.env.RecordHash != rh {
		r.add(step, Fail, "", "the message at %s/%d anchors record_hash %s; the pre-image re-hashes to %s", topicID, seq, ev.env.RecordHash, rh)
		return
	}
	if letter == "D" && ev.env.SV != TopicDSV {
		r.add(step, Fail, "", "the message at %s/%d is anchored at Topic D sv %d; this verifier reads sv %d only", topicID, seq, ev.env.SV, TopicDSV)
		return
	}
	var signed bool
	switch letter {
	case "A":
		h, herr := head.Parse(ev.payload)
		if herr != nil {
			r.add(step, Fail, "", "the message at %s/%d does not carry an operator-signed head (A2 §3.1): %v", topicID, seq, herr)
			return
		}
		if ev.env.SV != TopicASV || h.OperatorID != ev.env.Actor {
			r.add(step, Fail, "", "the message at %s/%d is a Topic A sv %d head of operator %q submitted as %q; this verifier reads sv %d, the head's operator its actor",
				topicID, seq, ev.env.SV, h.OperatorID, ev.env.Actor, TopicASV)
			return
		}
		if h.ReadingsHash != stmt.Str(obj(n["pre_image"]), "readings_hash") {
			r.add(step, Fail, "", "the anchored head's readings_hash is not the pre-image's")
			return
		}
		ak, kerr := w.AccountKeyIntervalAt(ctx, ev.env.Actor, ev.msg.ConsensusAt)
		switch {
		case pending(kerr):
			r.add(step, Unverifiable, "", "%v", kerr)
			return
		case kerr != nil:
			r.add(step, failed(kerr), mirrorCode(kerr), "%v", kerr)
			return
		}
		signed = envelopeSigned(ak.Key, ev.env)
		// The custody the bundle states is held to the custody Topic D records for the key interval that signed.
		if signed && ak.Custody != stated {
			r.add(step, Fail, "", "the bundle states operator_key_custody %s; Topic D records %s for %s's key interval (anchor %s/%d)",
				stated, ak.Custody, ev.env.Actor, ak.Anchor.TopicID, ak.Anchor.Seq)
			return
		}
		triple += fmt.Sprintf("; operator key custody %s, as Topic D records it (%s/%d)", ak.Custody, ak.Anchor.TopicID, ak.Anchor.Seq)
	case "R":
		signed = w.eraSigned(ctx, ev.env, ev.msg.ConsensusAt, eraKeys)
		// EgyptERA is credited with what its signature covers and no more: each member of the record that the
		// signed payload also states is held to it, and the record's signature is the one anchored. The members the
		// payload does not state (the device and facility as registry UUIDs, the recording officer, created_at) are the
		// registry's record, and B6 says so.
		if signed {
			if why := actRecordHeldToSigned(obj(n["pre_image"]), ev.payload, ev.env.ActorSig); why != "" {
				r.add(step, Fail, "", "the act's record at %s/%d %s", topicID, seq, why)
				return
			}
			triple += "; the record's accreditation_id, status, effective_from, evidence_hash, order_ref, supersedes and era_signature are what EgyptERA signed"
		}
	default:
		key, kerr := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
		signed = kerr == nil && envelopeSigned(key, ev.env)
	}
	if !signed {
		r.add(step, Fail, "", "the actor_sig at %s/%d does not verify under the key A2 §2 names for Topic %s; %s", topicID, seq, letter, triple)
		return
	}
	r.add(step, Pass, "", "%s/%d anchors its pre-image's re-hash, signed as Topic %s requires, consensus %s; %s",
		topicID, seq, letter, ev.msg.Consensus, triple)
}

// composition holds the node sets to the statement and to each other (A2 §10.1).
func (w *World) composition(r *Report, doc, d map[string]any) {
	pres := func(g string) []map[string]any {
		var out []map[string]any
		for _, x := range arr(doc[g]) {
			out = append(out, obj(obj(x)["pre_image"]))
		}
		return out
	}
	certs, cancels, policies, acts := pres("gc_batches"), pres("cancellations"), pres("policy_versions"), pres("accreditation_acts")
	var fails []string
	for i, x := range arr(d["cancelled_serials"]) {
		c := obj(x)
		gc := stmt.Str(c, "gc_id")
		s, sok := stmt.Int(c, "serial_start")
		e, eok := stmt.Int(c, "serial_end")
		inBatch := 0
		for _, b := range certs {
			bs, bsok := stmt.Int(b, "serial_start")
			be, beok := stmt.Int(b, "serial_end")
			if sok && eok && bsok && beok && stmt.Str(b, "gc_id") == gc && bs <= s && e <= be {
				inBatch++
			}
		}
		matched := 0
		for _, k := range cancels {
			ks, ksok := stmt.Int(k, "cancelled_serial_start")
			ke, keok := stmt.Int(k, "cancelled_serial_end")
			if sok && eok && ksok && keok && ks == s && ke == e {
				matched++
			}
		}
		if inBatch != 1 || matched != 1 {
			fails = append(fails, fmt.Sprintf("range %d (%s %d–%d) lies in %d certificate node(s) and matches %d cancellation node(s)", i, gc, s, e, inBatch, matched))
		}
	}
	ingest := map[int64]bool{}
	for _, x := range arr(doc["ingest_batches"]) {
		if seq, ok := stmt.Int(obj(obj(obj(x)["checks"])["mirror_seq"]), "seq"); ok {
			ingest[seq] = true
		}
	}
	for _, b := range certs {
		for _, q := range arr(b["source_topic_a_seqs"]) {
			n, ok := stmt.Int(map[string]any{"n": q}, "n")
			if !ok || !ingest[n] {
				fails = append(fails, fmt.Sprintf("%s's Topic A sequence %v has no ingest node", stmt.Str(b, "gc_id"), q))
			}
		}
		found := false
		for _, p := range policies {
			params, err := canonical.Marshal(p["params"])
			if err != nil {
				continue
			}
			if h, err := bundlefmt.RulesHash(params, stmt.Str(b, "rules_engine_build")); err == nil && h == stmt.Str(b, "rules_hash") {
				found = true
			}
		}
		if !found {
			fails = append(fails, fmt.Sprintf("%s's rules_hash recomputes from no policy node", stmt.Str(b, "gc_id")))
		}
	}
	for i, a := range acts {
		dev, fac := stmt.Str(a, "device_id"), stmt.Str(a, "facility_id")
		hit := false
		for _, b := range certs {
			if (dev != "" && dev == stmt.Str(b, "device_id")) || (fac != "" && fac == stmt.Str(b, "facility_id")) {
				// Compared as instants, the hour read by the one parser: a spelling is never ordered as a string.
				f, fok := instant(a, "effective_from")
				h, _, why := ParseHour(stmt.Str(b, "production_hour"))
				if fok && why == "" && !f.After(h) {
					hit = true
				}
			}
		}
		if !hit {
			fails = append(fails, fmt.Sprintf("accreditation_acts[%d] covers no cited certificate's device or facility at its hour", i))
		}
	}
	if len(fails) > 0 {
		r.add("B6", Fail, "", "the node sets do not compose: %s", strings.Join(fails, "; "))
		return
	}
	r.add("B6", Pass, "", "every cited range lies in one certificate node and matches one cancellation node; every Topic A source has its ingest node; every rules_hash recomputes from a policy node; every act covers a cited certificate — by the device or facility the act's record names, which is the registry's record (EgyptERA's signature names the subject by code), at the effective date EgyptERA signed")
}

// actRecordHeldToSigned compares an accreditation act's record (its pre-image) with the payload EgyptERA signed: every
// member both state must agree, and the record's era_signature must be the anchored actor_sig. "" when they hold.
func actRecordHeldToSigned(pre, payload map[string]any, actorSig string) string {
	for _, k := range []string{"accreditation_id", "accreditation_status", "effective_from", "evidence_hash", "order_ref", "supersedes"} {
		if fmt.Sprint(pre[k]) != fmt.Sprint(payload[k]) {
			return fmt.Sprintf("states %s %v; EgyptERA signed %v", k, pre[k], payload[k])
		}
	}
	if stmt.Str(pre, "era_signature") != actorSig {
		return "carries an era_signature other than the actor_sig anchored with it"
	}
	return ""
}
