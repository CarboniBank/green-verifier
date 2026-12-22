//go:build demo

package open

import (
	"context"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/trustroot"
)

// THE DEMONSTRATION BUILD READS THE MOCK (A2 §10.1): a mock root naming the mock worker's loopback mirror is
// accepted, its loopback host is the mock's compiled-in mirror, and a run's mirror line names the mock's mirror, never
// Hedera's. The mock walk end to end is demo.sh's leg.
func TestTheDemoBuildSaysItReadTheMocksMirror(t *testing.T) {
	w, _, _ := lateFile(t, "SCOPE2")
	root := w.root
	root.Network, root.Mirrors = "mock", []string{"http://127.0.0.1:8095"}
	if err := root.Check(); err != nil {
		t.Fatalf("the demo build refused a mock root: %v", err)
	}
	if !trustroot.Compiled("mock", root.Mirrors[0]) {
		t.Fatal("the mock's loopback mirror is not compiled into the demo build")
	}
	ow := &World{Root: root, Source: w.m, Witness: mirror.Unwitnessed{Base: root.Mirrors[0], Compiled: true}, HederaHost: true}
	if _, err := ow.stretch(context.Background(), root.Topics["D"]); err != nil {
		t.Fatal(err)
	}
	out := Output{}
	out.Report.add("W1", Pass, "", "a line")
	finish(&out, ow, root.Mirrors[0], true)
	ls := mirrorLines(out.Report)
	if out.Exit != 0 || len(ls) != 1 || !strings.Contains(ls[0].Text, "mock worker's loopback mirror") || strings.Contains(ls[0].Text, "Hedera") {
		t.Fatalf("exit %d, mirror lines %+v", out.Exit, ls)
	}
}
