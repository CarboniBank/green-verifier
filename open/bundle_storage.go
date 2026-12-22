package open

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/stmt"
)

// A BUNDLE'S STORAGE CHAIN (A2 §11.2 `storage`, `storage_inputs`, `colouring_cancellations`; decision-log E341). Every
// storage certificate in the cited set and its colouring cone has one `storage` entry; each of its inputs is a node of
// the bundle — in the cited set where the statement cites it, otherwise a storage_inputs node, never both (one
// certificate, one node) — and each input range's colouring CANCELLED a colouring_cancellations node, each held to its
// anchor by B5. B6s holds the three to each other: every entry names a storage certificate node, every storage
// certificate node has its entry, every input of every charge is a node, every colouring cancellation node is exactly
// one input range's, and every input range has exactly one. B7 then walks each entry W11.1–W11.7 by the storage walk's own code, the entry
// carrying what a verification file's `storage` carries, its battery's DEVICE_REGISTERED and the battery's leaves.

// storageEntryMembers is a `storage` entry's member set, exactly.
var storageEntryMembers = []string{"device_registered", "gc_id", "storage", "topic_a_leaves"}

// colouringRange is one input range of a charge, as the entry's inputs_root members name it, with its charge.
type colouringRange struct {
	gc         string
	start, end int64
	scr        string
}

// StorageComposition holds a bundle's storage members to each other and to the cited set (A2 §11.2): every entry is
// exactly its members and names a storage certificate node, every storage certificate node has its entry, every input
// is a node — cited, or else a storage_inputs node, never both — and every storage_inputs node an input, every input
// range has exactly one colouring_cancellations node
// and every such node is one input range's colouring CANCELLED — read through read, the message at a node's mirror_seq
// — and no entry lies past A3 §5's depth cap. It answers every failure, the entries by gc_id, and the cancellation
// pre-images. Shared by both bundle walks, the open verifier's B6s and the registry's own check of a bundle.
func StorageComposition(doc map[string]any, read func(topicID string, seq int64) (map[string]any, bool)) (fails []string,
	entries map[string]map[string]any, cancels []any) {
	nodes := map[string]map[string]map[string]any{} // group → gc_id → node
	for _, g := range []string{"gc_batches", "storage_inputs"} {
		nodes[g] = map[string]map[string]any{}
		for _, x := range arr(doc[g]) {
			n := obj(x)
			nodes[g][stmt.Str(obj(n["pre_image"]), "gc_id")] = n
		}
	}
	nodeOf := func(gc string) map[string]any {
		if n := nodes["gc_batches"][gc]; n != nil {
			return n
		}
		return nodes["storage_inputs"][gc]
	}
	entries = map[string]map[string]any{}
	want := map[colouringRange]int{}
	inputs := map[string]bool{}
	for i, x := range arr(doc["storage"]) {
		e := obj(x)
		var members []string
		for k := range e {
			members = append(members, k)
		}
		slices.Sort(members)
		gc := stmt.Str(e, "gc_id")
		n := nodeOf(gc)
		switch {
		case !slices.Equal(members, storageEntryMembers):
			fails = append(fails, fmt.Sprintf("storage[%d]'s members are %v, not %v", i, members, storageEntryMembers))
			continue
		case n == nil:
			fails = append(fails, fmt.Sprintf("storage[%d] names %s, which no gc_batches or storage_inputs node carries", i, gc))
			continue
		case obj(n["pre_image"])["is_storage_gc"] != true:
			fails = append(fails, fmt.Sprintf("storage[%d] names %s, whose node is not a storage certificate", i, gc))
			continue
		case entries[gc] != nil:
			fails = append(fails, fmt.Sprintf("storage carries %s twice", gc))
			continue
		}
		entries[gc] = e
		sd := obj(e["storage"])
		scrOf := map[int64]string{}
		if ms, _, ok := parseAllocations(arr(sd["allocation_members"])); ok {
			for _, m := range ms {
				scrOf[m.scrSeq] = m.scr
			}
		}
		for _, ch := range arr(sd["charges"]) {
			c := obj(ch)
			seq, _ := stmt.Int(obj(c["scr_coloured"]), "seq")
			for _, in := range arr(c["inputs"]) {
				s, isStr := in.(string)
				if !isStr {
					fails = append(fails, fmt.Sprintf("%s carries a colouring input that is not a string", gc))
					continue
				}
				ig, rest, _ := strings.Cut(s, "#")
				span, _, _ := strings.Cut(rest, ":")
				lo, hi, _ := strings.Cut(span, "-")
				// The walk's own integer reading (W11.7, inputRangesOnce): base 10, nothing else.
				a, e1 := strconv.ParseInt(lo, 10, 64)
				b, e2 := strconv.ParseInt(hi, 10, 64)
				if e1 != nil || e2 != nil || a < 1 || b < a {
					fails = append(fails, fmt.Sprintf("%s's colouring input %q is not a range", gc, s))
					continue
				}
				want[colouringRange{ig, a, b, scrOf[seq]}] = 0
				inputs[ig] = true
			}
		}
	}
	// Every storage certificate node has its entry, and every storage_inputs node is an input of an entry's charge.
	for _, g := range []string{"gc_batches", "storage_inputs"} {
		for gc, n := range nodes[g] {
			if obj(n["pre_image"])["is_storage_gc"] == true && entries[gc] == nil {
				fails = append(fails, fmt.Sprintf("%s is a storage certificate node with no storage entry", gc))
			}
			if g == "storage_inputs" && !inputs[gc] {
				fails = append(fails, fmt.Sprintf("the storage_inputs node %s is no input of any carried charge", gc))
			}
		}
	}
	for gc := range nodes["storage_inputs"] {
		if nodes["gc_batches"][gc] != nil {
			fails = append(fails, fmt.Sprintf("%s is both a cited node and a storage_inputs node: a certificate is one node of the bundle", gc))
		}
	}
	for gc := range inputs {
		if nodeOf(gc) == nil {
			fails = append(fails, fmt.Sprintf("the colouring input %s is no node of the bundle: neither the cited set nor storage_inputs carries it", gc))
		}
	}
	// Every colouring cancellation node is exactly one input range's CANCELLED, for that range's charge; every range has
	// one. The node's message is the ledger's (B5 holds it to the pre-image's re-hash and the issuer's signature).
	for i, x := range arr(doc["colouring_cancellations"]) {
		n := obj(x)
		cancels = append(cancels, n["pre_image"])
		ms := obj(obj(n["checks"])["mirror_seq"])
		seq, sok := stmt.Int(ms, "seq")
		p, found := read(stmt.Str(ms, "topic_id"), seq)
		if !sok || !found {
			fails = append(fails, fmt.Sprintf("colouring_cancellations[%d]'s message cannot be read", i))
			continue
		}
		s, _ := stmt.Int(p, "serial_start")
		e, _ := stmt.Int(p, "serial_end")
		k := colouringRange{stmt.Str(p, "gc_id"), s, e, stmt.Str(obj(p["colouring"]), "scr_id")}
		if _, ok := want[k]; !ok || stmt.Str(p, "event") != "CANCELLED" || stmt.Str(p, "purpose") != "STORAGE_COLOURING" {
			fails = append(fails, fmt.Sprintf("colouring_cancellations[%d] (Topic B %d) is no carried input range's colouring CANCELLED", i, seq))
			continue
		}
		want[k]++
	}
	var keys []colouringRange
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
	for _, k := range keys {
		if want[k] != 1 {
			fails = append(fails, fmt.Sprintf("%s %d–%d of charge %s has %d colouring_cancellations nodes, not one", k.gc, k.start, k.end, k.scr, want[k]))
		}
	}
	// A3 §5's depth cap over the carried chain: an entry's depth is one more than its deepest storage input's.
	depth := map[string]int{}
	var depthOf func(gc string, seen map[string]bool) int
	depthOf = func(gc string, seen map[string]bool) int {
		if d, ok := depth[gc]; ok {
			return d
		}
		if seen[gc] {
			fails = append(fails, fmt.Sprintf("%s's colouring cone reaches itself", gc))
			return MaxStorageDepth + 1
		}
		seen[gc] = true
		d := 1
		for _, ch := range arr(obj(entries[gc]["storage"])["charges"]) {
			for _, in := range arr(obj(ch)["inputs"]) {
				s, isStr := in.(string)
				if !isStr {
					continue // refused above, where every input is parsed
				}
				ig, _, _ := strings.Cut(s, "#")
				if entries[ig] != nil {
					d = max(d, 1+depthOf(ig, seen))
				}
			}
		}
		depth[gc] = d
		return d
	}
	for gc := range entries {
		if d := depthOf(gc, map[string]bool{}); d > MaxStorageDepth {
			fails = append(fails, fmt.Sprintf("%s is %d storage levels deep, past A3 §5's cap of %d", gc, d, MaxStorageDepth))
		}
	}
	return fails, entries, cancels
}

func (w *World) bundleStorage(ctx context.Context, r *Report, doc map[string]any) {
	fails, entries, cancels := StorageComposition(doc, func(topicID string, seq int64) (map[string]any, bool) {
		ev, found, err := w.read(ctx, topicID, seq)
		return ev.payload, found && err == nil
	})
	nodes := map[string]map[string]map[string]any{}
	for _, g := range []string{"gc_batches", "storage_inputs"} {
		nodes[g] = map[string]map[string]any{}
		for _, x := range arr(doc[g]) {
			n := obj(x)
			nodes[g][stmt.Str(obj(n["pre_image"]), "gc_id")] = n
		}
	}
	nodeOf := func(gc string) map[string]any {
		if n := nodes["gc_batches"][gc]; n != nil {
			return n
		}
		return nodes["storage_inputs"][gc]
	}
	if len(fails) > 0 {
		r.add("B6s", Fail, "", "the storage chain does not compose: %s", strings.Join(fails, "; "))
		return
	}
	r.add("B6s", Pass, "", "%d storage entr(ies), each a storage certificate node's; every input a node, cited or in storage_inputs; every input range exactly one colouring cancellation node", len(entries))
	// B7 — each entry walked W11.1–W11.7 by the storage walk itself.
	// An input is read from its node, whichever group holds it (A2 §11.2): walked once there, by the cited set's own steps
	// or as a storage input.
	cone := func(gc string) (map[string]any, *Line, bool) {
		n := nodeOf(gc)
		if n == nil {
			return nil, nil, false
		}
		ms := obj(obj(n["checks"])["mirror_seq"])
		return map[string]any{"gc_id": gc, "pre_image": n["pre_image"],
			"issued": map[string]any{"topic": "B", "topic_id": ms["topic_id"], "seq": ms["seq"], "network": w.Root.Network}}, nil, true
	}
	var gcs []string
	for gc := range entries {
		gcs = append(gcs, gc)
	}
	sort.Strings(gcs)
	for _, gc := range gcs {
		var sub Report
		w.bundleEntry(ctx, &sub, gc, nodeOf(gc), entries[gc], cone, cancels)
		for _, l := range sub.Lines {
			r.Lines = append(r.Lines, Line{Step: "B7[" + gc + "] " + l.Step, Verdict: l.Verdict, Code: l.Code, Text: l.Text})
		}
	}
}

// bundleEntry walks one storage entry W11.1–W11.7: the certificate's ISSUED at its node's mirror_seq, its battery's
// DEVICE_REGISTERED at the entry's pointer (the walk's W6 for this purpose: the battery the gc_id names, the operator and
// owner it registers), and the storage walk over the entry, the colouring cancellations its W11.7 holds each input to.
func (w *World) bundleEntry(ctx context.Context, r *Report, gc string, n, e map[string]any, cone coneSource, cancels []any) {
	ms := obj(obj(n["checks"])["mirror_seq"])
	ev, ok := w.issued(ctx, r, map[string]any{"topic": "B", "topic_id": ms["topic_id"], "seq": ms["seq"], "network": w.Root.Network}, gc)
	if !ok {
		return
	}
	pre := obj(n["pre_image"])
	hour, err := time.Parse(time.RFC3339, stmt.Str(pre, "production_hour"))
	if err != nil {
		r.add("W11", Fail, "", "%s's pre-image states production_hour %q, which does not parse", gc, stmt.Str(pre, "production_hour"))
		return
	}
	c := &cert{gc: gc, pre: pre, issued: ev, hour: hour.UTC(), ids: splitGC(gc), bundled: true,
		file: map[string]any{"storage": e["storage"], "topic_a_leaves": e["topic_a_leaves"]}}
	dev, ok := w.pointed(ctx, r, pointerLine{"W11", "device_registered", "D", "DEVICE_REGISTERED"}, obj(e["device_registered"]))
	if !ok {
		return
	}
	if stmt.Str(dev.payload, "device_id") != c.ids.meter || stmt.Str(dev.payload, "technology") != "STORAGE" {
		r.add("W11", Fail, "", "the entry's DEVICE_REGISTERED is %s (%s), not the battery %s its gc_id names", stmt.Str(dev.payload, "device_id"),
			stmt.Str(dev.payload, "technology"), c.ids.meter)
		return
	}
	c.dev = dev.payload
	// The colouring cancellations travel as nodes, not in the entry: W11.7 reads them from there.
	sd := obj(e["storage"])
	withCancels := map[string]any{}
	for k, v := range sd {
		withCancels[k] = v
	}
	var charges []any
	for _, x := range arr(sd["charges"]) {
		ch := map[string]any{}
		for k, v := range obj(x) {
			ch[k] = v
		}
		ch["cancellations"] = cancels
		charges = append(charges, ch)
	}
	withCancels["charges"] = charges
	c.file["storage"] = withCancels
	w.walkStorage(ctx, r, c, cone, map[string]bool{gc: true}, 0)
}
