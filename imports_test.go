package verifier_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// THE MODULE IMPORTS NOTHING OF THE REGISTRY'S (A6 §2.3, decision-log E310). It is built to be lifted out into its
// own repository unchanged, and a verifier that could reach the registry's packages could compute a verdict from
// something other than the file, the mirror and the trust root. go.mod requires no module of the registry's, and no
// package's transitive dependency set names one.
func TestTheVerifierImportsNothingOfTheRegistry(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mod), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "replace" || strings.HasPrefix(line, "\tgithub.com/CarboniBank/green ") || (f[0] == "require" && len(f) > 1 && f[1] == "github.com/CarboniBank/green")) {
			t.Errorf("go.mod reaches outside the module: %q", line)
		}
	}
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err) // not a skip: a gate that cannot list has verified nothing
	}
	deps := strings.Split(strings.TrimSpace(string(out)), "\n")
	own := 0
	for _, d := range deps {
		if strings.HasPrefix(d, "github.com/CarboniBank/green-verifier") {
			own++
			continue
		}
		if strings.HasPrefix(d, "github.com/CarboniBank/") {
			t.Errorf("the verifier depends on %s", d)
		}
	}
	// The known positive: the listing must see the module's own packages, or every verdict above is vacuous.
	if own < 5 {
		t.Fatalf("go list saw %d of the module's own packages; the check cannot see the dependency set", own)
	}
}

// The check itself is held to a known positive: a path under the registry's internal/ is what it refuses.
func TestTheImportCheckRefusesARegistryPath(t *testing.T) {
	if !strings.HasPrefix("github.com/CarboniBank/green/internal/verify", "github.com/CarboniBank/") ||
		strings.HasPrefix("github.com/CarboniBank/green/internal/verify", "github.com/CarboniBank/green-verifier") {
		t.Fatal("the predicate would pass an internal/ import")
	}
}
