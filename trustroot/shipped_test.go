//go:build !demo

package trustroot

import (
	"errors"
	"testing"
)

// THE SHIPPED BUILD REFUSES A MOCK ROOT (A2 §10.1): only the demonstration build, never shipped, reads the mock's
// loopback mirror. This test runs in every build without the `demo` tag, so a shipped verifier that accepted a mock root
// would fail here.
func TestTheShippedBuildRefusesAMockRootWithALoopbackMirror(t *testing.T) {
	if DemoBuild {
		t.Fatal("a build without the demo tag reports itself a demonstration build")
	}
	r := good()
	r.Network, r.Mirrors = "mock", []string{"http://127.0.0.1:5591"}
	if err := r.Check(); !errors.Is(err, ErrMock) {
		t.Errorf("the shipped build answered %v for a mock root", err)
	}
	if Compiled("mock", "http://127.0.0.1:5591") {
		t.Error("the shipped build compiles a mock mirror in")
	}
}
