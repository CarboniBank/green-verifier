package open

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
)

// runRoot runs the world's certificate file on the given root mirrors, sources and witness.
func runRoot(t *testing.T, w *world, file []byte, mirrors []string, sources []mirror.Source, witness mirror.Witness) Output {
	t.Helper()
	r := w.root
	r.Mirrors = mirrors
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), "test", b, file, "", sources, witness)
}

func mirrorLines(r Report) []Line {
	var out []Line
	for _, l := range r.Lines {
		if l.Step == "MIRROR" {
			out = append(out, l)
		}
	}
	return out
}

// THE MIRROR LINE (A2 §10.1, decision-log E337): every run that reads a mirror carries one MIRROR line naming the mirror
// and its witness. On a mirror compiled in as Hedera's, unwitnessed, the run is a normal pass, exit 0, the line saying no
// second source witnessed it; on any other mirror, unwitnessed, the line is PASS_ON_RECORD and the run exits 3; a witness
// file or a second mirror is named on the line.
func TestEveryRunNamesItsMirrorAndWhatWitnessedIt(t *testing.T) {
	w, file, _ := lateFile(t, "SCOPE2")
	hedera := "https://testnet.mirrornode.hedera.com"
	points := mirror.Points{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			points[id] = mirror.Point{Seq: ms[len(ms)-1].Seq, RunningHash: ms[len(ms)-1].RunningHash}
		}
	}
	for name, c := range map[string]struct {
		mirrors []string
		sources []mirror.Source
		witness mirror.Witness
		exit    int
		verdict Verdict
		says    []string
	}{
		"Hedera's mirror, unwitnessed": {[]string{hedera}, []mirror.Source{w.m}, nil, 0, Pass,
			[]string{"no second source witnessed it", "Hedera's public mirror", hedera}},
		"another mirror, unwitnessed": {[]string{"https://mirror.example.org"}, []mirror.Source{w.m}, nil, 3, PassOnRecord,
			[]string{"no second source witnessed it", "https://mirror.example.org", "only the registry's trust root names"}},
		"Hedera's mirror, witnessed by a file": {[]string{hedera}, []mirror.Source{w.m}, points, 0, Pass,
			[]string{"TopicInfoQuery", hedera}},
		"another mirror, witnessed by a file": {[]string{"https://mirror.example.org"}, []mirror.Source{w.m}, points, 0, Pass,
			[]string{"TopicInfoQuery"}},
		"two mirrors": {[]string{hedera, "https://mirror.example.org"}, []mirror.Source{w.m, w.m.copyOf()}, nil, 0, Pass,
			[]string{"second mirror https://mirror.example.org"}},
	} {
		out := runRoot(t, w, file, c.mirrors, c.sources, c.witness)
		ls := mirrorLines(out.Report)
		if out.Exit != c.exit || len(ls) != 1 || ls[0].Verdict != c.verdict {
			t.Errorf("%s: exit %d, mirror lines %+v\n%s", name, out.Exit, ls, verdicts(out.Report))
			continue
		}
		for _, s := range c.says {
			if !strings.Contains(ls[0].Text, s) {
				t.Errorf("%s: the mirror line %q does not say %q", name, ls[0].Text, s)
			}
		}
		// In every format: the printed run and the JSON both carry the line.
		var b strings.Builder
		if err := out.Print(&b); err != nil || !strings.Contains(b.String(), ls[0].Text) {
			t.Errorf("%s: the printed run lacks the mirror line", name)
		}
		j, err := json.Marshal(out)
		if err != nil || !strings.Contains(string(j), `"step":"MIRROR"`) {
			t.Errorf("%s: the JSON run lacks the mirror line", name)
		}
	}
	// A refusal before any check reads no mirror and prints no mirror line.
	r := w.root
	r.Network = "mock"
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if out := Run(context.Background(), "test", b, file, "", []mirror.Source{w.m}, nil); len(mirrorLines(out.Report)) != 0 {
		t.Errorf("a refused run printed a mirror line: %s", verdicts(out.Report))
	}
}

// A STRETCH HEDERA'S MIRROR SERVED WITHOUT RUNNING HASHES (A2 §10.1, decision-log E337 point 4): the run still exits 0 on
// a compiled host, and a second MIRROR line names the topic and the first message served with none.
func TestAStretchWithoutRunningHashesIsNamedNotFailed(t *testing.T) {
	w, file, _ := lateFile(t, "SCOPE2")
	topicD := w.root.Topics["D"]
	for i := 1; i < len(w.m.topics[topicD]); i++ {
		w.m.topics[topicD][i].RunningHash, w.m.topics[topicD][i].RunningHashVersion = nil, 0
	}
	out := runRoot(t, w, file, []string{"https://testnet.mirrornode.hedera.com"}, []mirror.Source{w.m}, nil)
	ls := mirrorLines(out.Report)
	if out.Exit != 0 || len(ls) != 2 || !strings.Contains(ls[1].Text, "Hedera's mirror served no running hash for this stretch") ||
		!strings.Contains(ls[1].Text, topicD) || !strings.Contains(ls[1].Text, "message 2") {
		t.Fatalf("exit %d, mirror lines %+v\n%s", out.Exit, ls, verdicts(out.Report))
	}
	// The same stretch on a mirror not compiled in breaks.
	if out := runRoot(t, w, file, []string{"https://mirror.example.org"}, []mirror.Source{w.m}, nil); out.Exit != 1 {
		t.Errorf("a non-compiled mirror's null-hash stretch: exit %d\n%s", out.Exit, verdicts(out.Report))
	}
}
