//go:build demo

package main

import (
	"bytes"
	"strings"
	"testing"
)

// THE DEMONSTRATION BUILD READS A LOOPBACK --mirror ON A NETWORK ROOT: the fault proxy stands on loopback
// in front of the testnet mirror, so X9's planted-fault legs point --mirror at it. The argument is accepted (the run then
// fails only on the unreachable mirror here, never on the refusal).
func TestTheDemoBuildReadsALoopbackMirrorOnATestnetRoot(t *testing.T) {
	dir := t.TempDir()
	root := write(t, dir, "root.json", testnetRoot)
	file := write(t, dir, "s.json", `{}`)
	var out, errb bytes.Buffer
	run([]string{"--trust-root", root, "--mirror", "http://127.0.0.1:1", file}, &out, &errb)
	if strings.Contains(errb.String(), "--mirror:") {
		t.Fatalf("the demonstration build refused the loopback mirror: %s", errb.String())
	}
}
