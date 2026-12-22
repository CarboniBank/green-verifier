//go:build demo

package trustroot

import "testing"

// THE DEMONSTRATION BUILD ACCEPTS A MOCK ROOT NAMING THE MOCK WORKER'S LOOPBACK MIRROR (A2 §10.1), and compiles that
// loopback host in as the mock's mirror; it still refuses a mock root naming anything else.
func TestTheDemoBuildAcceptsAMockRootOnItsLoopbackMirror(t *testing.T) {
	if !DemoBuild {
		t.Fatal("the demo tag did not make a demonstration build")
	}
	r := good()
	r.Network, r.Mirrors = "mock", []string{"http://127.0.0.1:5591"}
	if err := r.Check(); err != nil {
		t.Fatalf("the demo build refused a mock root: %v", err)
	}
	if !Compiled("mock", "http://127.0.0.1:5591") || Compiled("mock", "https://testnet.mirrornode.hedera.com") {
		t.Error("the demo build's mock mirror is not exactly the loopback host")
	}
	r.Mirrors = []string{"https://mirror.example.org"}
	if err := r.Check(); err == nil {
		t.Error("the demo build accepted a mock root naming a public host")
	}
}
