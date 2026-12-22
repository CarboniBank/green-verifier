package open

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
)

// RunPage IS THE PAGE'S RUN (A2 §10.1): the witness file's text, when the reader gave one, is read exactly as --witness reads
// it, and a page run with it reaches a witnessed pass; a malformed one is a refusal naming the file, never a silent
// unwitnessed run; none at all is the unwitnessed run with its mirror line.
func TestAPageRunWithAWitnessFileReachesAWitnessedPass(t *testing.T) {
	w, file, _ := lateFile(t, "SCOPE2")
	r := w.root
	r.Mirrors = []string{"https://mirror.example.org"}
	root, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	pts := map[string]map[string]any{}
	for id, ms := range w.m.topics {
		if len(ms) > 0 {
			last := ms[len(ms)-1]
			pts[id] = map[string]any{"sequence_number": last.Seq, "running_hash": base64.StdEncoding.EncodeToString(last.RunningHash)}
		}
	}
	wf, err := json.Marshal(pts)
	if err != nil {
		t.Fatal(err)
	}
	src := []mirror.Source{w.m}
	if out := runPage(context.Background(), "test", root, file, "", string(wf), src); out.Exit != 0 || !caught(out.Report, "TopicInfoQuery") {
		t.Errorf("a page run with a witness file: exit %d\n%s", out.Exit, verdicts(out.Report))
	}
	if out := runPage(context.Background(), "test", root, file, "", "", src); out.Exit != 3 {
		t.Errorf("a page run with no witness file on a mirror not compiled in: exit %d\n%s", out.Exit, verdicts(out.Report))
	}
	out := runPage(context.Background(), "test", root, file, "", `{"0.0.5":{"sequence_number":1}}`, src)
	if out.Exit != 1 || !out.Report.Refused || !strings.Contains(verdicts(out.Report), "witness file") {
		t.Errorf("a malformed witness file: exit %d\n%s", out.Exit, verdicts(out.Report))
	}
}
