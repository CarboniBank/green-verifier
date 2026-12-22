package open

import "testing"

// THE EXIT STATUS'S PRECEDENCE (A2 §10.1): 1, then 2, then 3, then 0 — 0 only when every line is a plain PASS.
func TestTheExitStatusPrecedence(t *testing.T) {
	for _, c := range []struct {
		name string
		vs   []Verdict
		want int
	}{
		{"every line PASS", []Verdict{Pass, Pass}, 0},
		{"one on the record", []Verdict{Pass, PassOnRecord}, 3},
		{"on the record and pending", []Verdict{PassOnRecord, Unverifiable}, 2},
		{"on the record and offline", []Verdict{PassOnRecord, Undetermined}, 2},
		{"on the record and failing", []Verdict{PassOnRecord, Unverifiable, Fail}, 1},
		{"incomplete", []Verdict{PassOnRecord, Incomplete}, 1},
		{"no line", nil, 1},
	} {
		var r Report
		for _, v := range c.vs {
			r.add("X", v, "", "x")
		}
		if got := r.Exit(); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
		if out := (Output{Exit: r.Exit()}); c.want == 3 && Outcome(out.Exit) == "PASS" {
			t.Errorf("%s: an on-record run is named a full pass", c.name)
		}
	}
}
