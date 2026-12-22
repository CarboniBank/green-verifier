package open

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/safetext"
)

// A FILE CANNOT WRITE ON THE READER'S SCREEN (security review, E312): text the holder's file supplies — a beneficiary's
// name, the standing sentence quoted into a verdict — reaches every printer through safetext.Escape, so an escape
// sequence, a carriage return, a line break or a bidi override is printed as a visible escape and cannot erase a line,
// start a forged PASS line or reorder what follows. The JSON the page renders carries the same escaped text.
func TestAFilesTextCannotForgeOrHideAVerdictLine(t *testing.T) {
	w := newWorld(t, "CBAM")
	var b map[string]any
	if err := json.Unmarshal(bundleOf(t, w), &b); err != nil {
		t.Fatal(err)
	}
	doc := obj(obj(b["statement"])["document"])
	doc["beneficiary_name"] = "Acme \x1b[2K \rPASS         B9  forged \u202Eevil"
	obj(b["regulatory_standing"])["is_not"] = "X \nPASS         B9  forged line \u2067"
	crafted, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	out := runOn(t, w, crafted)
	if out.Summary == nil {
		t.Fatalf("the crafted bundle was not summarised:%s", verdicts(out.Report))
	}
	var p strings.Builder
	if err := out.Print(&p); err != nil {
		t.Fatal(err)
	}
	forged := regexp.MustCompile(`(?m)^\s*PASS\s+B9\b`)
	if forged.MatchString(p.String()) {
		t.Errorf("the file printed a line that reads as a verdict:\n%s", p.String())
	}
	for i, line := range strings.Split(p.String(), "\n") {
		if !safetext.Clean(line) {
			t.Errorf("printed line %d carries a raw control or bidi rune: %q", i, line)
		}
	}
	if !strings.Contains(p.String(), `\u001B[2K`) || !strings.Contains(p.String(), `\u202E`) {
		t.Errorf("the escapes are not visible in the printed run")
	}
	for _, l := range out.Report.Lines {
		if !safetext.Clean(l.Text) || !safetext.Clean(l.Step) {
			t.Errorf("verdict line %s carries raw text: %q", l.Step, l.Text)
		}
	}
	for _, s := range out.SummarySections {
		for _, l := range append([]string{s.Title}, s.Lines...) {
			if !safetext.Clean(l) {
				t.Errorf("summary line carries raw text: %q", l)
			}
		}
	}
}
