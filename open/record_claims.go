package open

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/stmt"
)

// recordFor reports whether a verification record for this statement was supplied and reads as one.
func (w *World) recordFor(d map[string]any) bool {
	if w.Record == nil {
		return false
	}
	_, why := parseStatementRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash"))
	return why == ""
}

// preImageAttributes is S6c's half that only a cited certificate's pre-image states (A2 §10.1, A3 §2): the framework's
// commissioning floor and its government-support filter, judged on each cited certificate's pre-image from the
// verification record — only one that re-hashes to the record_hash its ISSUED anchors. nil when every certificate
// satisfies the framework; otherwise the line to print: INCOMPLETE where the record does not carry a proven pre-image,
// FAIL where one does not satisfy it.
func (w *World) preImageAttributes(d, attrs map[string]any, byGC map[string]event) *Line {
	if w.Record == nil {
		return &Line{Verdict: Incomplete, Text: "the framework filters on attributes only a cited certificate's pre-image states (commissioning_after, government_support_scheme): the statement's verification record carries the certificates' data (A4 §4.1a), and none was supplied"}
	}
	rec, why := parseStatementRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash"))
	if why != "" {
		return &Line{Verdict: Incomplete, Text: why}
	}
	seen := map[string]bool{}
	for _, x := range arr(d["cancelled_serials"]) {
		gc := stmt.Str(obj(x), "gc_id")
		if seen[gc] {
			continue
		}
		seen[gc] = true
		pre := rec.provenPreImage(gc, byGC[gc].env.RecordHash)
		if pre == nil {
			return &Line{Verdict: Incomplete, Text: fmt.Sprintf("the framework filters on what only %s's pre-image states, and the verification record carries no pre-image of it that re-hashes to its ISSUED's record_hash", gc)}
		}
		if floor, ok := attrs["commissioning_after"].(string); ok {
			// A3 §2: a commissioning date strictly after the floor; both are ISO dates, compared as dates.
			c, cerr := time.Parse("2006-01-02", stmt.Str(pre, "commissioning_date"))
			f, ferr := time.Parse("2006-01-02", floor)
			if cerr != nil || ferr != nil || !c.After(f) {
				return &Line{Verdict: Fail, Text: fmt.Sprintf("%s was commissioned %s; the statement's framework admits only devices commissioned after %s",
					gc, stmt.Str(pre, "commissioning_date"), floor)}
			}
		} else if attrs["commissioning_after"] != nil {
			return &Line{Verdict: Fail, Text: "the framework's commissioning_after is not a date"}
		}
		if s := attrs["government_support_scheme"]; s != nil {
			// A3 §2: the one value is NONE, admitting a certificate whose support type is NONE or unrecorded and whose
			// scheme names none.
			typ := stmt.Str(pre, "government_support_type")
			if s != "NONE" || (typ != "" && typ != "NONE") || pre["government_support_scheme"] != nil {
				return &Line{Verdict: Fail, Text: fmt.Sprintf("%s records government support %q (scheme %v); the statement's framework requires %v",
					gc, typ, pre["government_support_scheme"], s)}
			}
		}
	}
	return nil
}

// remedyHours is S8's fifth check (A2 §10's statement paragraph, decision-log E250): each hour whose figure the remedy
// changed is a leaf under the consumption correction's anchored consumption_effects_root, its corrected_wh the
// document's consumption_wh. The leaves are carried in the verification record's `consumption_effects` (A4 §4.1a): the
// correction's whole leaf set, re-hashed to the root before any leaf is read.
func (w *World) remedyHours(r *Report, d map[string]any, mc event) {
	if w.Record == nil {
		r.add("S8", Incomplete, "", "the hours the remedy changed are leaves under the correction's consumption_effects_root, carried in the statement's verification record (A4 §4.1a), which was not supplied")
		return
	}
	rec, why := parseStatementRecord(w.Record, stmt.Str(d, "statement_id"), stmt.Str(d, "statement_hash"))
	if why != "" {
		r.add("S8", Incomplete, "", "%s", why)
		return
	}
	ce := obj(rec.doc["consumption_effects"])
	if ce == nil {
		r.add("S8", Incomplete, "", "the verification record carries no consumption_effects: the hours the remedy changed are its leaves (A4 §4.1a)")
		return
	}
	cp := obj(ce["correction"])
	seq, sok := stmt.Int(cp, "seq")
	if !sok || stmt.Str(cp, "topic_id") != mc.msg.TopicID || seq != mc.msg.Seq {
		r.add("S8", Fail, "", "the record's consumption_effects name the correction at %v/%v, not the one compensates names at Topic D %d", cp["topic_id"], cp["seq"], mc.msg.Seq)
		return
	}
	var leaves []string
	for _, x := range arr(ce["leaves"]) {
		s, ok := x.(string)
		if !ok {
			r.add("S8", Fail, "", "a consumption_effects leaf is not a string")
			return
		}
		leaves = append(leaves, s)
	}
	root := stmt.Str(mc.payload, "consumption_effects_root")
	count, cok := stmt.Int(mc.payload, "affected_hour_count")
	if got := merkle.Root(leaves); got != root || (cok && count != int64(len(leaves))) {
		r.add("S8", Fail, "", "the record's %d consumption effect leaves root to %s; the correction at Topic D %d anchors %s over %v hours", len(leaves), short(got), mc.msg.Seq, short(root), mc.payload["affected_hour_count"])
		return
	}
	figure := map[string]int64{}
	for i, x := range arr(d["per_hour_match"]) {
		row := obj(x)
		h, hok := instant(row, "hour")
		cw, cwok := stmt.Int(row, "consumption_wh")
		key, whole := hourKey(h)
		if !hok || !cwok || !whole {
			r.add("S8", Fail, "", "per_hour_match[%d] does not state a whole UTC hour and an integer consumption_wh", i)
			return
		}
		if _, twice := figure[key]; twice {
			r.add("S8", Fail, "", "per_hour_match carries %s twice: one row per hour", key)
			return
		}
		figure[key] = cw
	}
	device := ""
	in := 0
	for _, l := range leaves {
		f := strings.Split(l, "|")
		if len(f) != 5 {
			r.add("S8", Fail, "", "the consumption effect leaf %q is not ADR-009's five fields", l)
			return
		}
		h, herr := time.Parse(time.RFC3339, f[0])
		if herr != nil {
			r.add("S8", Fail, "", "the consumption effect leaf %q names no hour", l)
			return
		}
		key, whole := hourKey(h)
		if !whole {
			r.add("S8", Fail, "", "the consumption effect leaf %q names %s, not a whole UTC hour", l, f[0])
			return
		}
		got, ok := figure[key]
		if !ok {
			continue // an hour of the correction outside this statement's period
		}
		if device != "" && device != f[1] {
			r.add("S8", Fail, "", "the correction's leaves name two consumption devices, %s and %s", device, f[1])
			return
		}
		device = f[1]
		in++
		if want, err := strconv.ParseInt(f[3], 10, 64); err != nil || want != got {
			r.add("S8", Fail, "", "the corrected hour %s reads %d Wh in the document; its leaf under the anchored root states %s", f[0], got, f[3])
			return
		}
	}
	if in == 0 {
		r.add("S8", Fail, "", "no hour of the correction at Topic D %d falls in the statement's period", mc.msg.Seq)
		return
	}
	r.add("S8", Pass, "", "the %d corrected hour(s) in the period are leaves under the consumption_effects_root anchored at Topic D %d, each at the document's consumption_wh", in, mc.msg.Seq)
}
