//go:build demo

package trustroot

// DemoBuild is true only in the demonstration build (`go build -tags demo`), which is never shipped: it accepts a mock
// root naming the mock worker's loopback mirror, so the mock walks run the open verifier's checks (A2 §10.1).
const DemoBuild = true
