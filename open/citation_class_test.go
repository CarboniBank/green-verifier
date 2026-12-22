package open

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// THE WALK CITES CARBONI'S OWN RULE FOR WHAT IS CARBONI'S. Where Carboni is stricter than EnergyTag, the walk cites
// Carboni: the no-cascade disclosure rests on A3 §5 and decision-log E333, and EnergyTag's Annex 4 B1
// is named, if at all, only as "consistent with" — never as the authority in parentheses.
func TestTheWalkNeverCitesAnnex4B1AsItsAuthority(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	cite := regexp.MustCompile(`Annex 4 B1`)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n++
		for i, line := range strings.Split(string(b), "\n") {
			if cite.MatchString(line) && !strings.Contains(line, "consistent with EnergyTag Annex 4 B1") {
				t.Errorf("%s:%d cites Annex 4 B1 as its authority: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if n == 0 {
		t.Fatal("no source read")
	}
}
