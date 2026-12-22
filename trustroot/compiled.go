package trustroot

import (
	"net"
	"net/url"
	"slices"
)

// HederaMirrors are Hedera's own public mirror hosts, per network, compiled into the verifier (A2 §10.1, decision-log
// E337). A trust root names the mirrors read; whether one of them is Hedera's is this list's to say, never the root's,
// because the root is the registry's document. A run on one of these with no second source is a normal pass that says no
// second source witnessed it; a run on any other mirror with no witness rests on the registry's word and exits 3.
var HederaMirrors = map[string][]string{
	"testnet":    {"https://testnet.mirrornode.hedera.com"},
	"mainnet":    {"https://mainnet-public.mirrornode.hedera.com", "https://mainnet.mirrornode.hedera.com"},
	"previewnet": {"https://previewnet.mirrornode.hedera.com"},
}

// Compiled reports whether base is a mirror this build carries as the network's own: one of HederaMirrors, in any
// spelling; and, in the demonstration build only, the mock worker's loopback mirror for the mock network.
func Compiled(network, base string) bool {
	id := MirrorIdentity(base)
	for _, m := range HederaMirrors[network] {
		if MirrorIdentity(m) == id {
			return true
		}
	}
	return DemoBuild && network == "mock" && loopbackMirror(base)
}

// loopbackMirror is an http or https base URL on the loopback interface with an explicit port: the mock worker's mirror.
func loopbackMirror(base string) bool {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Port() == "" {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// mockMirrorsLoopback holds a demonstration build's mock root to its one shape: every mirror the mock worker's loopback one.
func mockMirrorsLoopback(mirrors []string) bool {
	return len(mirrors) > 0 && !slices.ContainsFunc(mirrors, func(m string) bool { return !loopbackMirror(m) })
}
