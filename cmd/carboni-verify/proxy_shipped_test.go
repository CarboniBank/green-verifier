//go:build !demo

package main

import (
	"bytes"
	"strings"
	"testing"
)

// THE SHIPPED BUILD READS NO LOOPBACK --mirror ON A NETWORK ROOT (A2 §10.1): a reader's --mirror is held to the root's
// rule, and only a local node's root reads a loopback mirror. The fault proxy's legs run on the demonstration build.
func TestTheShippedBuildRefusesALoopbackMirrorOnATestnetRoot(t *testing.T) {
	dir := t.TempDir()
	root := write(t, dir, "root.json", testnetRoot)
	file := write(t, dir, "s.json", `{}`)
	var out, errb bytes.Buffer
	if code := run([]string{"--trust-root", root, "--mirror", "http://127.0.0.1:8096", file}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "--mirror") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}
