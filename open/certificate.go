package open

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
)

// Certificate walks a certificate file (A2 §10.1 *A certificate*): the A4 §4.1 DTO alone, or the holder's verification
// file (A4 §4.1a), which binds every attribute and proves the period release.
func (w *World) Certificate(ctx context.Context, file []byte) Report {
	var r Report
	if w.refuseRoot(&r) {
		return r
	}
	v, err := canonical.Parse(file)
	f, ok := v.(map[string]any)
	if err != nil || !ok {
		r.add("W1", Fail, "", "the file is not a certificate (JSON object)")
		return r
	}
	if ext := obj(f["carboni_ext"]); ext != nil {
		w.certificateDTO(ctx, &r, f, ext)
		return r
	}
	w.verificationFile(ctx, &r, f)
	return r
}

// issued reads and checks the Topic B ISSUED a pointer names: on the root's Topic B, the payload naming gc_id, the
// envelope signed under the issuer key at its consensus. It answers the event, or false with a line written.
func (w *World) issued(ctx context.Context, r *Report, p map[string]any, gcID string) (event, bool) {
	topicID := stmt.Str(p, "topic_id")
	seq, sok := stmt.Int(p, "seq")
	if !sok {
		r.add("W1", Fail, "", "the issued pointer is MALFORMED: it names no integer sequence")
		return event{}, false
	}
	if !w.rootTopic("B", topicID) || stmt.Str(p, "network") != w.Root.Network {
		r.refuse(CodeAnchorOffRoot, "the certificate is anchored on %s (%s), not the trust root's Topic B %s on %s",
			topicID, stmt.Str(p, "network"), w.Root.Topics["B"], w.Root.Network)
		return event{}, false
	}
	ev, found, err := w.read(ctx, topicID, seq)
	switch {
	case err != nil && !found:
		r.add("W1", failed(err), mirrorCode(err), "reading Topic B %s/%d: %v", topicID, seq, err)
		return event{}, false
	case !found:
		r.add("W1", Unverifiable, "", "the mirror holds no message at Topic B %s/%d yet", topicID, seq)
		return event{}, false
	case err == nil && (ev.env.SV != TopicBSV || ev.env.Topic != "B"):
		r.add("W1", Fail, "", "Topic B %s/%d is at envelope sv %d; this verifier reads Topic B sv %d only", topicID, seq, ev.env.SV, TopicBSV)
		return event{}, false
	case err != nil || stmt.Str(ev.payload, "event") != "ISSUED" || stmt.Str(ev.payload, "gc_id") != gcID:
		r.add("W1", Fail, "", "Topic B %s/%d is not %s's ISSUED", topicID, seq, gcID)
		return event{}, false
	}
	if did := stmt.Str(ev.payload, "issuer_did"); did != w.Root.IssuerDID {
		r.refuse(CodeTrustRootMismatch, "the ISSUED names issuer %s, not the trust root's %s", did, w.Root.IssuerDID)
		return event{}, false
	}
	key, err := w.IssuerKeyAt(ctx, ev.msg.ConsensusAt)
	switch {
	case err != nil:
		r.add("W1", failed(err), mirrorCode(err), "the issuer key in force at the ISSUED's consensus %s: %v", ev.msg.Consensus, err)
		return event{}, false
	case !envelopeSigned(key, ev.env):
		r.add("W1", Fail, "", "the ISSUED's actor_sig does not verify under the issuer key in force at its consensus")
		return event{}, false
	}
	r.add("W1", Pass, "", "Topic B %s/%d is %s's ISSUED, signed under the issuer key in force at consensus %s", topicID, seq, gcID, ev.msg.Consensus)
	return ev, true
}

func (w *World) certificateDTO(ctx context.Context, r *Report, dto, ext map[string]any) {
	gc := stmt.Str(ext, "gc_id")
	if obj(ext["hcs_anchor"]) == nil {
		r.add("W1", Fail, "", "the certificate carries no hcs_anchor: it is not anchored, or not a certificate")
		return
	}
	ev, ok := w.issued(ctx, r, obj(ext["hcs_anchor"]), gc)
	if !ok {
		return
	}
	if ev.env.RecordHash != stmt.Str(ext, "record_hash") {
		r.add("W2", Fail, "", "the ISSUED anchors record_hash %s; the DTO carries %s", ev.env.RecordHash, stmt.Str(ext, "record_hash"))
		return
	}
	r.add("W2", Pass, "", "the ISSUED anchors the DTO's record_hash %s", stmt.Str(ext, "record_hash"))
	p := ev.payload
	switch {
	case !SameHour(stmt.Str(p, "production_hour"), stmt.Str(dto, "production_starting_interval")),
		stmt.Str(p, "grid_zone") != stmt.Str(dto, "issue_market_zone"),
		!strings.EqualFold(stmt.Str(p, "energy_source"), stmt.Str(dto, "energy_source")):
		r.add("W2", Fail, "", "the ISSUED's echoed hour, zone and energy source are not the DTO's")
	default:
		r.add("W2", Pass, "", "the ISSUED echoes the DTO's hour, zone and energy source")
	}
	r.add("W2", Incomplete, "", "the DTO alone carries no pre-image: every other attribute (device name, capacity, location, commissioning date) and every step after W2 rests on the holder's verification file, GET /v1/gc-batches/{id}/verification-file (A4 §4.1a)")
}

func (w *World) verificationFile(ctx context.Context, r *Report, f map[string]any) {
	w.walkFile(ctx, r, f, map[string]bool{}, false)
}

// walkFile is the certificate walk on the holder's data (A2 §10.1 W1–W16): a verification file, or one certificate's data
// in the same shape. A predecessor (W16) is walked W1–W10 only, with W3 and W7 left to its own file. W11, a storage
// certificate's walk, stands in place of W3 and W7, and a storage certificate's file without its storage data is
// INCOMPLETE.
func (w *World) walkFile(ctx context.Context, r *Report, f map[string]any, visited map[string]bool, predecessor bool) {
	w.walkFileWith(ctx, r, f, visited, fileOpts{predecessor: predecessor})
}

// fileOpts is how a certificate's data reaches the walk: from a verification file, as a predecessor (W16, walked W1–W10
// only), or assembled from a statement's verification record (A4 §4.1a), whose accreditation acts are the statement's
// shared pool and whose release was proved by its approval's multiproof (release, when set, is that proof's failure).
type fileOpts struct {
	predecessor, fromRecord bool
	release                 *Line
	// cone answers a storage certificate's input certificates (W11.7); nil reads the file's own storage.cone. depth is
	// the certificate's storage depth below the one the walk began at.
	cone  coneSource
	depth int
}

func (w *World) walkFileWith(ctx context.Context, r *Report, f map[string]any, visited map[string]bool, o fileOpts) {
	predecessor := o.predecessor
	gc := stmt.Str(f, "gc_id")
	pre := obj(f["pre_image"])
	if gc == "" || pre == nil || stmt.Str(pre, "gc_id") != gc {
		r.add("W1", Fail, "", "the file is neither a certificate DTO nor a verification file whose pre_image names its gc_id")
		return
	}
	visited[gc] = true
	// Every member of the file is proved or fails it, the file's own version and every pointer's shape included (A4
	// §4.1a, §4.5): a member taken as stated is one an intermediary could change unnoticed.
	if sv, ok := stmt.Int(f, "sv"); !predecessor && (!ok || sv != VerificationFileSV) {
		r.add("W1", Fail, "", "the verification file is at sv %v; this verifier reads sv %d only", f["sv"], VerificationFileSV)
		return
	}
	if !predecessor && !o.fromRecord {
		if why := fileMembers(f); why != "" {
			r.add("W1", Fail, "", "the verification file %s (A4 §4.1a)", why)
			return
		}
	}
	in := obj(f["issued"])
	if in == nil {
		r.add("W1", Fail, "", "the verification file carries no issued anchor")
		return
	}
	if why := w.pointerShape(in, "B"); why != "" {
		r.add("W1", Fail, "", "the issued pointer %s", why)
		return
	}
	// A copy: the walk never writes into a map read from the file it is judging.
	issued := map[string]any{"topic": "B", "topic_id": in["topic_id"], "seq": in["seq"], "network": in["network"]}
	ev, ok := w.issued(ctx, r, issued, gc)
	if !ok {
		return
	}
	b, err := canonical.Marshal(pre)
	sum := sha256.Sum256(b)
	rh := "sha256:" + hex.EncodeToString(sum[:])
	if err != nil || ev.env.RecordHash != rh {
		r.add("W2", Fail, "", "the pre-image re-hashes to %s; the ISSUED anchors %s", rh, ev.env.RecordHash)
		return
	}
	hour, herr := time.Parse(time.RFC3339, stmt.Str(pre, "production_hour"))
	if herr != nil {
		r.add("W2", Fail, "", "the pre-image's production_hour %q does not parse", stmt.Str(pre, "production_hour"))
		return
	}
	c := &cert{gc: gc, file: f, pre: pre, issued: ev, hour: hour.UTC(), ids: splitGC(gc), pooled: o.fromRecord}
	switch {
	case identities(c) != "":
		r.add("W2", Fail, "", "the pre-image re-hashes to the anchored record_hash, but %s", identities(c))
	case echoes(ev.payload, pre, c.ids) != "":
		r.add("W2", Fail, "", "%s", echoes(ev.payload, pre, c.ids))
	default:
		r.add("W2", Pass, "", "the pre-image re-hashes to the anchored record_hash %s at sv %d, its own identities hold, and the ISSUED echoes it: every attribute it carries is bound", rh, preImageSV)
	}
	w.walkRegistration(ctx, r, c)
	if !predecessor && !isStorageGC(pre) {
		w.walkSources(ctx, r, c) // W11 stands in place of W3 for a storage certificate (A2 §10.1)
	}
	w.walkSegments(r, c)
	w.walkRuleSet(ctx, r, c)
	isStorage, typed := pre["is_storage_gc"].(bool)
	if !typed {
		r.add("W11", Fail, "", "is_storage_gc %v is MALFORMED: not a boolean, so whether W11 or W7 applies is not decided", pre["is_storage_gc"])
		return
	}
	if !predecessor && !isStorage {
		w.walkMeasured(ctx, r, c) // W11 stands in place of W3 and W7 for a storage certificate (A2 §10.1)
		w.walkDisjoint(ctx, r, c)
	}
	sa := obj(f["scheme_approval"])
	switch {
	case o.release != nil:
		r.add("W8", o.release.Verdict, o.release.Code, "%s", o.release.Text)
	case sa == nil:
		r.add("W8", Unverifiable, "", "not released yet: no approval has released this certificate — neither its own period's nor, for a certificate issued after its period's cutoff, a later approval's late set — so there is no release to verify")
	default:
		w.release(ctx, r, gc, pre, ev, sa)
	}
	w.walkCorrections(ctx, r, c)
	w.walkStatus(ctx, r, c)
	if predecessor {
		return
	}
	if _, replaces := pre["reissued_from_gc_batch_id"].(string); !replaces && f["predecessor"] != nil {
		r.add("W16", Fail, "", "the file carries a predecessor for a certificate that replaces none")
	}
	if !isStorage && pre["storage_tag_ref"] != nil {
		r.add("W11.1", Fail, "", "the pre-image names the discharge %v as its storage_tag_ref, and is not a storage certificate: only an SD-GC records a Storage Tag", pre["storage_tag_ref"])
	}
	if isStorage, ok := pre["is_storage_gc"].(bool); (!ok || !isStorage) && f["storage"] != nil {
		r.add("W11", Fail, "", "the file carries storage data for a certificate that is not a storage certificate")
	}
	if isStorage {
		cone := o.cone
		if cone == nil {
			cone = fileCone(obj(f["storage"]))
		}
		w.walkStorage(ctx, r, c, cone, visited, o.depth)
	}
	w.walkAccreditation(ctx, r, c)
	if !isStorage {
		w.walkExclusivity(ctx, r, c) // the storage mint reads no exclusivity term (A2 §4.2.1 storage pass)
	}
	w.walkSelfConsumed(ctx, r, c)
	w.walkFactor(ctx, r, c)
	w.walkWindow(ctx, r, c)
	w.walkLineage(ctx, r, c, visited)
}

// release is A2 §10 steps 8, 8b and 8c on a verification file (A2 §10.1): the SCHEME_APPROVAL the file cites as the one
// that released the certificate, read from Topic R and held to EgyptERA's signature; the file's inclusion proof against
// the root it names — the period root, whose signed period must hold the certificate's hour, or the late root, with the
// home the file names read from Topic R, the ISSUED after the home's cutoff and inside the carrier's late window
// (late_after, snapshot_cutoff]; and the scheme's chain of late windows over Topic R. The proof decides, and a file with
// no proof FAILs. What the file STATES about the standing — `root_membership`, `root`, and the home's reference, period
// and cutoff — is held to what the ledger proves: a file whose statement differs is not the registry's (A4 §4.1a).
func (w *World) release(ctx context.Context, r *Report, gc string, pre map[string]any, ev event, sa map[string]any) {
	ref := stmt.Str(sa, "approval_ref")
	if why := w.pointerShape(sa, "R"); why != "" {
		r.add("W8", Fail, "", "the scheme_approval pointer %s", why)
		return
	}
	seq, sok := stmt.Int(sa, "seq")
	if !sok {
		r.add("W8", Fail, "", "the scheme_approval pointer is MALFORMED: it names no integer sequence")
		return
	}
	carrier, ok := w.approvalAt(ctx, r, "W8", "the releasing approval", stmt.Str(sa, "topic_id"), seq, ref)
	if !ok {
		return
	}
	hour, herr := time.Parse(time.RFC3339, stmt.Str(pre, "production_hour"))
	if herr != nil {
		r.add("W8", Fail, "", "the pre-image's production_hour %q does not parse", stmt.Str(pre, "production_hour"))
		return
	}
	var home *approval
	defer func() { w.chain(ctx, r, carrier, home, hour) }()
	proof := obj(sa["inclusion_proof"])
	if proof == nil {
		r.add("W8", Fail, "", "RETROSPECTIVE INSERTION — the file carries no inclusion proof (it states %q): a certificate SCHEME_APPROVAL %s released is a leaf of its period root or its late root, and a file that proves neither is not a released certificate (A2 §10 step 8b)",
			stmt.Str(sa, "root_membership"), ref)
		return
	}
	idx, iok := stmt.Int(proof, "leaf_index")
	if !iok || idx < 0 {
		r.add("W8", Fail, "", "the inclusion proof is MALFORMED: it states no integer leaf_index")
		return
	}
	var sibs []string
	for _, s := range arr(proof["siblings"]) {
		if str, ok := s.(string); ok {
			sibs = append(sibs, str)
		}
	}
	p := merkle.Proof{LeafIndex: int(idx), Siblings: sibs}
	late := stmt.Str(sa, "root") == "LATE"
	// statesWhatWasProved holds the file's statement of the standing to what the proof established, once it has.
	statesWhatWasProved := func() bool {
		want, wantRoot := RootInRoot, "PERIOD"
		if late {
			want, wantRoot = RootInLateRoot, "LATE"
		}
		if stmt.Str(sa, "root_membership") == want && stmt.Str(sa, "root") == wantRoot {
			return true
		}
		r.add("W8", Fail, "", "the file states root_membership %q with root %q; a proof in the %s root is %s with root %s (A4 §4.1a)",
			stmt.Str(sa, "root_membership"), stmt.Str(sa, "root"), strings.ToLower(wantRoot), want, wantRoot)
		return false
	}
	if !late {
		// The approval is bound to the certificate before its root is: the trust root's scheme, and the pre-image's
		// production_hour inside the period EgyptERA signed, so a file cannot borrow another period's root.
		if !carrier.holds(hour) {
			r.add("W8", Fail, "", "the cited approval does not cover this certificate: SCHEME_APPROVAL %s signs %s over [%s, %s), and %s is %s's at %s",
				ref, stmt.Str(carrier.ev.payload, "scheme_id"), stmt.Str(carrier.ev.payload, "period_start"), stmt.Str(carrier.ev.payload, "period_end"),
				gc, w.Root.SchemeID, stmt.Str(pre, "production_hour"))
			return
		}
		count, cok := stmt.Int(carrier.ev.payload, "released_count")
		root := stmt.Str(carrier.ev.payload, "released_root")
		if !cok || !merkle.VerifyProof(gc, int(count), p, root) {
			r.add("W8", Fail, "", "the inclusion proof does not reach the released_root %s of %d certificates", root, count)
			return
		}
		if !statesWhatWasProved() {
			return
		}
		r.add("W8", Pass, "", "%s is in the released root %s of SCHEME_APPROVAL %s, signed by Topic R epoch %s's key (consensus %s)",
			gc, short(root), ref, carrier.topicID, carrier.ev.msg.Consensus)
		return
	}
	if carrier.holds(hour) {
		r.add("W8", Fail, "", "the file proves %s in the late root of SCHEME_APPROVAL %s, whose own period holds its hour; a late set carries only certificates of other approvals' periods (A2 §3.6)", gc, ref)
		return
	}
	count, cok := stmt.Int(carrier.ev.payload, "late_count")
	root := stmt.Str(carrier.ev.payload, "late_root")
	if !cok || !merkle.VerifyProof(gc, int(count), p, root) {
		r.add("W8", Fail, "", "the inclusion proof does not reach the late_root %s of %d certificates", root, count)
		return
	}
	hp := obj(sa["home_approval"])
	if hp == nil {
		r.add("W8", Fail, "", "the file proves %s in a late root and names no home_approval, the approval it was late against", gc)
		return
	}
	if why := w.pointerShape(hp, "R"); why != "" {
		r.add("W8", Fail, "", "the home_approval pointer %s", why)
		return
	}
	hseq, hok := stmt.Int(hp, "seq")
	if !hok {
		r.add("W8", Fail, "", "the home_approval pointer is MALFORMED: it names no integer sequence")
		return
	}
	h, ok := w.approvalAt(ctx, r, "W8", "the home approval", stmt.Str(hp, "topic_id"), hseq, stmt.Str(hp, "approval_ref"))
	if !ok {
		return
	}
	home = &h
	c := ev.msg.ConsensusAt.UTC()
	stated := func(k string) string { return stmt.Str(hp, k) }
	switch {
	case !h.holds(hour):
		r.add("W8", Fail, "", "the home approval %s signs [%s, %s), which does not hold %s's hour %s", h.ref,
			stmt.Str(h.ev.payload, "period_start"), stmt.Str(h.ev.payload, "period_end"), gc, stmt.Str(pre, "production_hour"))
	case !c.After(h.cutoff):
		r.add("W8", Fail, "", "%s is proven in SCHEME_APPROVAL %s's late root, yet its ISSUED at %s is not after its home %s's cutoff %s: it was never late",
			gc, ref, ev.msg.Consensus, h.ref, h.cutoff.Format(time.RFC3339))
	case !c.After(carrier.lateAfter) || c.After(carrier.cutoff):
		r.add("W8", Fail, "", "%s is proven in SCHEME_APPROVAL %s's late root, yet its ISSUED at %s lies outside that approval's late window (%s, %s]",
			gc, ref, ev.msg.Consensus, carrier.lateAfter.Format(time.RFC3339), carrier.cutoff.Format(time.RFC3339))
	case stated("period_start") != stmt.Str(h.ev.payload, "period_start") || stated("period_end") != stmt.Str(h.ev.payload, "period_end") ||
		stated("snapshot_cutoff") != stmt.Str(h.ev.payload, "snapshot_cutoff"):
		r.add("W8", Fail, "", "the file's home_approval %s states [%s, %s) with cutoff %s; its Topic R message signs [%s, %s) with cutoff %s",
			h.ref, stated("period_start"), stated("period_end"), stated("snapshot_cutoff"), stmt.Str(h.ev.payload, "period_start"),
			stmt.Str(h.ev.payload, "period_end"), stmt.Str(h.ev.payload, "snapshot_cutoff"))
	case !statesWhatWasProved():
	default:
		r.add("W8", Pass, "", "%s is in the late root %s of SCHEME_APPROVAL %s, signed by Topic R epoch %s's key (consensus %s): its ISSUED at %s is after its home %s's cutoff %s and inside the late window (%s, %s]",
			gc, short(root), ref, carrier.topicID, carrier.ev.msg.Consensus, ev.msg.Consensus, h.ref, h.cutoff.Format(time.RFC3339),
			carrier.lateAfter.Format(time.RFC3339), carrier.cutoff.Format(time.RFC3339))
	}
}

// VerificationFileSV is the version of the verification file this verifier reads (A4 §4.1a).
const VerificationFileSV = 2

// pointerShape holds a pointer the file states to A4 §4.5's one shape: its topic the letter the walk expects, its network
// the trust root's. "" when it holds; otherwise what differs. The topic id and sequence are proved by the message read.
func (w *World) pointerShape(p map[string]any, letter string) string {
	switch {
	case stmt.Str(p, "topic") != letter:
		return fmt.Sprintf("names topic %q, not %s", stmt.Str(p, "topic"), letter)
	case stmt.Str(p, "network") != w.Root.Network:
		return fmt.Sprintf("names network %q, not the trust root's %s", stmt.Str(p, "network"), w.Root.Network)
	}
	return ""
}

// verificationFileMembers is A4 §4.1a's member set: true for a member the walk reads, which must be present (null where
// the file states none), false for one A4 defines that the walk does not need.
var verificationFileMembers = map[string]bool{
	"sv": true, "gc_id": true, "pre_image": true, "issued": true, "scheme_approval": true, "device_registered": true,
	"facility_registered": true, "issuing_body": true, "rule_set": true, "accreditation_acts": true,
	"correction_effects": true, "predecessor": true, "storage": true, "topic_a_leaves": true, "exclusivity_term": true, "operator_key": false, "trust_root_hash": false,
}

// fileMembers names a member the walk reads that the file lacks, or one A4 does not define; "" when the set holds. An
// absent member is never read as null: "no predecessor" is a statement the file makes, not the shape of a gap.
func fileMembers(f map[string]any) string {
	for _, k := range sortedMemberKeys(verificationFileMembers) {
		if _, present := f[k]; verificationFileMembers[k] && !present {
			return "lacks its " + k + " member"
		}
	}
	for _, k := range sortedMemberKeys(f) {
		if _, defined := verificationFileMembers[k]; !defined {
			return "carries " + strconv.Quote(k) + ", a member A4 does not define"
		}
	}
	return ""
}

func sortedMemberKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isStorageGC says whether the pre-image states a storage certificate; a malformed flag is W11's to fail, and reads here
// as not storage so that W3 still runs over what the file names.
func isStorageGC(pre map[string]any) bool {
	b, ok := pre["is_storage_gc"].(bool)
	return ok && b
}
