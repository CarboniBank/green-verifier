package open

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/canonical"
)

// EVERY FIELD OF A VERIFICATION FILE IS EITHER PROVED OR FAILS THE FILE (A2 §10.1; A4 §4.1a). The walk never accepts a
// member as stated: each is recomputed from, or held to, anchored data — the pre-image to the ISSUED's record_hash, the
// pointers to the messages they address, the proof to the signed root, and what the file states about the standing to
// what the proof and Topic R established. So for both valid files — a certificate in its period root, and one in the
// next approval's late root — changing ANY one leaf of the file, alone, must stop it exiting 0. A leaf a mutation can
// change without the walk noticing is a member the verifier takes on trust; the test names it.
func TestEveryLeafOfAVerificationFileIsHeldToTheLedger(t *testing.T) {
	w := newWorld(t, "CBAM")
	lw, lateValid, _ := lateFile(t, "CBAM")
	for _, c := range []struct {
		name  string
		w     *world
		valid []byte
	}{{"period root", w, inRootFile(t, w)}, {"late root", lw, lateValid}} {
		if r := c.w.open().Certificate(context.Background(), c.valid); r.Exit() != 0 {
			t.Fatalf("%s: the valid file itself: exit %d %s", c.name, r.Exit(), verdicts(r))
		}
		v, err := canonical.Parse(c.valid)
		if err != nil {
			t.Fatal(err)
		}
		var trusted []string
		n := 0
		for _, path := range leafPaths(v, "") {
			for _, mut := range mutationsOf(leafAt(v, path)) {
				m, err := canonical.Parse(c.valid)
				if err != nil {
					t.Fatal(err)
				}
				setLeaf(m, path, mut)
				b, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				n++
				if r := c.w.open().Certificate(context.Background(), b); r.Passed() {
					trusted = append(trusted, fmt.Sprintf("%s = %v", path, mut))
				}
			}
		}
		if n < 20 {
			t.Fatalf("%s: only %d mutations — the walk over the file's leaves measured nothing", c.name, n)
		}
		if len(trusted) > 0 {
			sort.Strings(trusted)
			t.Errorf("%s: %d of %d single-leaf mutations still exit 0 — taken on trust:\n  %s", c.name, len(trusted), n,
				strings.Join(trusted, "\n  "))
		}
	}
}

// leafPaths lists every scalar leaf of a parsed document as a dotted path; array elements as [i].
func leafPaths(v any, prefix string) []string {
	switch t := v.(type) {
	case map[string]any:
		var out []string
		for k, c := range t {
			out = append(out, leafPaths(c, prefix+"."+k)...)
		}
		return out
	case []any:
		var out []string
		for i, c := range t {
			out = append(out, leafPaths(c, fmt.Sprintf("%s[%d]", prefix, i))...)
		}
		return out
	default:
		return []string{prefix}
	}
}

func leafAt(v any, path string) any {
	cur := v
	for _, seg := range splitPath(path) {
		cur = descend(cur, seg)
	}
	return cur
}

func setLeaf(v any, path string, val any) {
	segs := splitPath(path)
	cur := v
	for _, seg := range segs[:len(segs)-1] {
		cur = descend(cur, seg)
	}
	last := segs[len(segs)-1]
	if i, ok := index(last); ok {
		if a, ok := cur.([]any); ok {
			a[i] = val
		}
		return
	}
	if m, ok := cur.(map[string]any); ok {
		m[last] = val
	}
}

// index reads a "[i]" path segment.
func index(seg string) (int, bool) {
	if !strings.HasPrefix(seg, "[") {
		return 0, false
	}
	i, err := strconv.Atoi(strings.Trim(seg, "[]"))
	return i, err == nil
}

// splitPath turns ".a.b[2].c" into [a b [2] c].
func splitPath(path string) []string {
	var out []string
	for _, p := range strings.Split(strings.TrimPrefix(path, "."), ".") {
		for {
			i := strings.Index(p, "[")
			if i < 0 {
				break
			}
			if i > 0 {
				out = append(out, p[:i])
			}
			j := strings.Index(p, "]")
			out = append(out, p[i:j+1])
			p = p[j+1:]
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func descend(cur any, seg string) any {
	if i, ok := index(seg); ok {
		if a, ok := cur.([]any); ok && i < len(a) {
			return a[i]
		}
		return nil
	}
	if m, ok := cur.(map[string]any); ok {
		return m[seg]
	}
	return nil
}

// mutationsOf gives one changed value per leaf kind: a string altered in place, a number moved by one, a boolean
// flipped, a null given a value.
func mutationsOf(v any) []any {
	switch t := v.(type) {
	case string:
		if t == "" {
			return []any{"x"}
		}
		return []any{t + "x"}
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return []any{json.Number(fmt.Sprint(i + 1))}
		}
		return []any{json.Number(t.String() + "1")}
	case float64:
		return []any{t + 1}
	case bool:
		return []any{!t}
	case nil:
		return []any{"x"}
	}
	return nil
}

// The same rule over the other two files the open verifier reads — the evidence bundle and a statement — so the class is
// held, not the instance: every single-leaf mutation of a valid file stops it exiting 0.
func TestEveryLeafOfABundleAndAStatementIsHeldToTheLedger(t *testing.T) {
	w := newWorld(t, "CBAM")
	b := bundleOf(t, w)
	for _, c := range []struct {
		name  string
		valid []byte
		walk  func([]byte) Report
	}{
		{"bundle", b, func(in []byte) Report { return w.open().Bundle(context.Background(), in) }},
		{"statement", w.statementBytes, func(in []byte) Report { return w.open().Statement(context.Background(), in) }},
		// The statement's verification record (A4 §4.1a), which S6b reads beside the statement.
		{"statement record", w.recordBytes, func(in []byte) Report {
			ow := w.open()
			ow.Record = in
			return ow.Statement(context.Background(), w.statementBytes)
		}},
	} {
		if r := c.walk(c.valid); r.Exit() != 0 {
			t.Fatalf("%s: the valid file itself: exit %d %s", c.name, r.Exit(), verdicts(r))
		}
		v, err := canonical.Parse(c.valid)
		if err != nil {
			t.Fatal(err)
		}
		var trusted []string
		n := 0
		for _, path := range leafPaths(v, "") {
			for _, mut := range mutationsOf(leafAt(v, path)) {
				m, err := canonical.Parse(c.valid)
				if err != nil {
					t.Fatal(err)
				}
				setLeaf(m, path, mut)
				out, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				n++
				if r := c.walk(out); r.Passed() {
					trusted = append(trusted, fmt.Sprintf("%s = %v", path, mut))
				}
			}
		}
		if len(trusted) > 0 {
			sort.Strings(trusted)
			t.Errorf("%s: %d of %d single-leaf mutations still exit 0 — taken on trust:\n  %s", c.name, len(trusted), n,
				strings.Join(trusted, "\n  "))
		}
	}
}
