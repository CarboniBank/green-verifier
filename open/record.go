package open

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/safetext"
	"github.com/CarboniBank/green-verifier/stmt"
)

// THE STATEMENT'S VERIFICATION RECORD (A4 §4.1a; A3 §6.4, the PDF's second attachment) carries, for every certificate a
// statement cites, the data its verification file would carry, with what is shared carried once: one multiproof per
// approval root, each meter's registrations, each rule set, the accreditation acts, EG-ERA's account. The walk assembles
// each certificate's data from it in the verification file's shape and walks the certificate W1–W16 once (a visited
// set). Nothing in it is taken as stated: each item is proved against the message it names, as the file's are, and an
// item the walk needs that the record does not carry is INCOMPLETE, named.

// statementRecord is the parsed record.
type statementRecord struct {
	doc map[string]any
	// certs is each certificate entry by gc_id, the cited ones and the storage cone's; twice names an entry carried more
	// than once, a contradiction never resolved by choosing.
	certs map[string]map[string]any
	twice map[string]bool
	cone  map[string]bool
}

func parseStatementRecord(raw []byte, statementID, statementHash string) (statementRecord, string) {
	var rec statementRecord
	v, err := canonical.Parse(raw)
	doc, ok := v.(map[string]any)
	switch {
	case err != nil || !ok:
		return rec, "the verification record supplied is not a JSON object"
	case func() bool { sv, ok := stmt.Int(doc, "sv"); return !ok || sv != RecordSV }():
		return rec, fmt.Sprintf("the verification record supplied is at sv %v; this verifier reads sv %d only", doc["sv"], RecordSV)
	case stmt.Str(doc, "statement_hash") != statementHash || stmt.Str(doc, "statement_id") != statementID:
		return rec, fmt.Sprintf("the verification record supplied is for %s (statement_hash %s), not this statement's %s (%s)",
			stmt.Str(doc, "statement_id"), stmt.Str(doc, "statement_hash"), statementID, statementHash)
	}
	rec = statementRecord{doc: doc, certs: map[string]map[string]any{}, twice: map[string]bool{}, cone: map[string]bool{}}
	add := func(x any, cone bool) {
		c := obj(x)
		gc := stmt.Str(c, "gc_id")
		if _, seen := rec.certs[gc]; seen {
			rec.twice[gc] = true
		}
		rec.certs[gc] = c
		if cone {
			rec.cone[gc] = true
		}
	}
	for _, x := range arr(doc["certificates"]) {
		add(x, false)
	}
	for _, x := range arr(doc["storage_cone"]) {
		add(x, true)
	}
	return rec, ""
}

// certificateFile is one certificate's data, assembled from the record in the verification file's shape (A4 §4.1a). The
// release's inclusion path is expanded from its approval's multiproof (expandRoots); release is set when it could not
// be, and W8 then reports it rather than a path.
func (rec statementRecord) certificateFile(gc string, paths map[string]merkle.Proof, why map[string]*Line) (map[string]any, *Line) {
	c := rec.certs[gc]
	pre := obj(c["pre_image"])
	f := map[string]any{"sv": json.Number(strconv.Itoa(VerificationFileSV)), "gc_id": gc, "pre_image": c["pre_image"], "issued": c["issued"],
		"issuing_body": rec.doc["issuing_body"], "accreditation_acts": rec.doc["accreditation_acts"],
		"correction_effects": c["correction_effects"], "predecessor": c["predecessor"], "storage": c["storage"],
		"exclusivity_term": c["exclusivity_term"]}
	// The Topic A leaves are one shared pool (A4 §4.1a): each certificate's walk takes the leaves of the batches the
	// ledger shows over its hour, and of its point's own meter for a self-consumed certificate.
	if v, ok := rec.doc["topic_a_leaves"]; ok {
		f["topic_a_leaves"] = v
	}
	if reg := obj(obj(rec.doc["registrations"])[splitGC(gc).meter]); reg != nil {
		f["device_registered"], f["facility_registered"] = reg["device_registered"], reg["facility_registered"]
	}
	if rs := obj(obj(rec.doc["rule_sets"])[stmt.Str(pre, "policy_version_id")]); rs != nil {
		f["rule_set"] = rs
	}
	if c["approval_ref"] == nil {
		return f, nil
	}
	key := approvalKey(stmt.Str(c, "approval_ref"), rootOf(c))
	if l := why[key]; l != nil {
		return f, l
	}
	ap := rec.approval(key)
	sa := map[string]any{"topic": ap["topic"], "topic_id": ap["topic_id"], "seq": ap["seq"], "network": ap["network"],
		"approval_ref": ap["approval_ref"], "root": rootOf(c), "root_membership": RootInRoot}
	if rootOf(c) == "LATE" {
		// A late root carries batches late against different homes, so each certificate names its own (A4 §4.1a).
		sa["root_membership"], sa["home_approval"] = RootInLateRoot, c["home_approval"]
	}
	if p, ok := paths[gc]; ok {
		sibs := make([]any, len(p.Siblings))
		for i, s := range p.Siblings {
			sibs[i] = s
		}
		sa["inclusion_proof"] = map[string]any{"leaf_index": json.Number(strconv.Itoa(p.LeafIndex)), "siblings": sibs}
	}
	f["scheme_approval"] = sa
	return f, nil
}

// rootOf is the root a certificate entry places it in, as stated: PERIOD, LATE, or what else it states, which no
// approvals entry carries and W8 then reports.
func rootOf(c map[string]any) string { return stmt.Str(c, "root") }

func approvalKey(ref, root string) string { return ref + "|" + root }

// approval is the record's approval entry for one root of one approval; nil when it carries none, or more than one.
func (rec statementRecord) approval(key string) map[string]any {
	var found map[string]any
	n := 0
	for _, x := range arr(rec.doc["approvals"]) {
		a := obj(x)
		root := stmt.Str(a, "root")
		if root != "PERIOD" && root != "LATE" {
			continue
		}
		if approvalKey(stmt.Str(a, "approval_ref"), root) == key {
			found, n = a, n+1
		}
	}
	if n != 1 {
		return nil
	}
	return found
}

// expandRoots expands each approval root's multiproof over the certificates the record places in it: the root's size
// read from the approval EgyptERA signed, the cited leaves at their stated positions. Each certificate gets its own
// inclusion path, which W8 then holds to the signed root as it holds a file's; a multiproof that does not recompute,
// a root the record does not carry, or an approval the mirror does not hold yet is the line W8 prints for each
// certificate in that root.
func (w *World) expandRoots(ctx context.Context, rec statementRecord) (map[string]merkle.Proof, map[string]*Line) {
	type leafAt struct {
		gc  string
		idx int
	}
	byRoot := map[string][]leafAt{}
	var order []string
	for gc, c := range rec.certs {
		if c["approval_ref"] == nil {
			continue
		}
		key := approvalKey(stmt.Str(c, "approval_ref"), rootOf(c))
		idx, ok := stmt.Int(c, "leaf_index")
		if _, seen := byRoot[key]; !seen {
			order = append(order, key)
		}
		if !ok || idx < 0 {
			idx = -1
		}
		byRoot[key] = append(byRoot[key], leafAt{gc, int(idx)})
	}
	sort.Strings(order)
	paths, why := map[string]merkle.Proof{}, map[string]*Line{}
	for _, key := range order {
		ref, root, _ := strings.Cut(key, "|")
		fail := func(v Verdict, code, format string, a ...any) {
			why[key] = &Line{Verdict: v, Code: code, Text: fmt.Sprintf(format, a...)}
		}
		ap := rec.approval(key)
		if ap == nil {
			fail(Incomplete, "", "the verification record carries no single approvals entry for %s's %s root, whose multiproof proves the release (A4 §4.1a)", ref, strings.ToLower(root))
			continue
		}
		seq, sok := stmt.Int(ap, "seq")
		if why := w.pointerShape(ap, "R"); why != "" || !sok {
			fail(Fail, "", "the record's approvals entry for %s %s", ref, firstOf(why, "names no integer sequence"))
			continue
		}
		ev, found, err := w.read(ctx, stmt.Str(ap, "topic_id"), seq)
		switch {
		case err != nil && !found:
			fail(failed(err), mirrorCode(err), "reading the approval %s at %s/%d: %v", ref, stmt.Str(ap, "topic_id"), seq, err)
			continue
		case !found:
			fail(Unverifiable, "", "the mirror holds no message at %s/%d (the approval %s) yet", stmt.Str(ap, "topic_id"), seq, ref)
			continue
		case err != nil:
			fail(Fail, "", "the approval %s at %s/%d: %v", ref, stmt.Str(ap, "topic_id"), seq, err)
			continue
		}
		countKey, rootKey := "released_count", "released_root"
		if root == "LATE" {
			countKey, rootKey = "late_count", "late_root"
		}
		count, cok := stmt.Int(ev.payload, countKey)
		leaves := map[int]string{}
		dup := false
		for _, l := range byRoot[key] {
			if _, taken := leaves[l.idx]; taken || l.idx < 0 {
				dup = true
			}
			leaves[l.idx] = l.gc
		}
		var digests []string
		for _, d := range arr(ap["multiproof"]) {
			s, isStr := d.(string)
			if !isStr {
				s = "" // not a digest: the expansion below refuses it
			}
			digests = append(digests, s)
		}
		ps, got, ok := merkle.ExpandMultiproof(int(count), leaves, digests)
		switch {
		case !cok:
			fail(Fail, "", "the approval %s at Topic R %d states no integer %s", ref, seq, countKey)
		case dup:
			fail(Fail, "", "the record places two certificates of %s's %s root at one position, or one at none", ref, strings.ToLower(root))
		case ap["multiproof"] == nil:
			fail(Incomplete, "", "the record's approvals entry for %s carries no multiproof, which proves the release (A4 §4.1a)", ref)
		case !ok || got != stmt.Str(ev.payload, rootKey):
			fail(Fail, "", "the record's multiproof over %s's %s root does not recompute the %s %s that EgyptERA signed at Topic R %d",
				ref, strings.ToLower(root), rootKey, short(stmt.Str(ev.payload, rootKey)), seq)
		default:
			for i, gc := range leaves {
				paths[gc] = ps[i]
			}
		}
	}
	return paths, why
}

func firstOf(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// citedCertificates walks each certificate the statement cites W1–W16, once, from the data the record carries (A2
// §10.1): a certificate whose data is not carried is INCOMPLETE, named; one carried twice, or carried and not cited, is
// a FAIL — every member of the record is proved or fails it. Each certificate's lines carry its gc_id.
func (w *World) citedCertificates(ctx context.Context, r *Report, d map[string]any, visited map[string]bool) {
	if w.Record == nil {
		r.add("W", Incomplete, "", "the statement's verification record was not supplied: each cited certificate is walked W1–W16 from the data it carries (A4 §4.1a); the holder has it attached to the statement's PDF")
		return
	}
	rec, why := parseStatementRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash"))
	if why != "" {
		r.add("W", Incomplete, "", "%s", why)
		return
	}
	var order []string
	cited := map[string]bool{}
	for _, x := range arr(d["cancelled_serials"]) {
		gc := stmt.Str(obj(x), "gc_id")
		if !cited[gc] {
			order = append(order, gc)
		}
		cited[gc] = true
	}
	for _, gc := range sortedKeysOf(rec.certs) {
		switch {
		case rec.twice[gc]:
			r.add(fmt.Sprintf("W[%s]", gc), Fail, "", "the verification record carries %s more than once: which entry is the certificate's is not decided", gc)
		case !cited[gc] && !rec.cone[gc]:
			r.add(fmt.Sprintf("W[%s]", gc), Fail, "", "the verification record carries %s, which the statement does not cite and no cited storage certificate draws on", gc)
		}
	}
	if d["compensates"] == nil && rec.doc["consumption_effects"] != nil {
		r.add("S8", Fail, "", "the verification record carries consumption_effects for a statement that compensates none")
	}
	paths, rootWhy := w.expandRoots(ctx, rec)
	for _, gc := range order {
		if rec.twice[gc] || visited[gc] {
			continue
		}
		if rec.certs[gc] == nil {
			r.add(fmt.Sprintf("W[%s]", gc), Incomplete, "", "the verification record carries no data for the cited certificate %s: its pre-image, ISSUED and release are walked from it (A4 §4.1a)", gc)
			continue
		}
		w.walkFromRecord(ctx, r, rec, gc, paths, rootWhy, visited)
	}
}

// walkFromRecord walks one certificate assembled from the record, its lines named by its gc_id.
func (w *World) walkFromRecord(ctx context.Context, r *Report, rec statementRecord, gc string, paths map[string]merkle.Proof,
	rootWhy map[string]*Line, visited map[string]bool) {
	f, release := rec.certificateFile(gc, paths, rootWhy)
	var sub Report
	cone := func(in string) (map[string]any, *Line, bool) {
		if rec.certs[in] == nil {
			return nil, nil, false
		}
		if rec.twice[in] {
			return nil, &Line{Verdict: Fail, Text: "the record carries " + in + " more than once"}, true
		}
		if rec.cone[in] {
			// The cone is carried as each input certificate's own verification-file data (A4 §4.1a), its release proved
			// by its own inclusion proof.
			return rec.certs[in], nil, true
		}
		f, l := rec.certificateFile(in, paths, rootWhy)
		return f, l, true
	}
	w.walkFileWith(ctx, &sub, f, visited, fileOpts{fromRecord: true, release: release, cone: cone})
	for _, l := range sub.Lines {
		step, rest, _ := strings.Cut(l.Step, " ")
		name := step + "[" + gc + "]"
		if rest != "" {
			name += " " + rest
		}
		r.Lines = append(r.Lines, Line{Step: safetext.Escape(name), Verdict: l.Verdict, Code: l.Code, Text: l.Text})
	}
	r.Refused = r.Refused || sub.Refused
}

// provenPreImage is a cited certificate's pre-image from the record, used only when it re-hashes to the record_hash its
// Topic B ISSUED anchors (W2's proof): nil otherwise.
func (rec statementRecord) provenPreImage(gc, anchored string) map[string]any {
	if rec.twice[gc] {
		return nil
	}
	pre := obj(rec.certs[gc]["pre_image"])
	b, err := canonical.Marshal(pre)
	if err != nil || pre == nil {
		return nil
	}
	sum := sha256.Sum256(b)
	if "sha256:"+hex.EncodeToString(sum[:]) != anchored {
		return nil
	}
	return pre
}

func sortedKeysOf[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
