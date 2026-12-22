package trustroot

import "testing"

// WHICH MIRROR IS HEDERA'S IS COMPILED IN, NOT READ FROM THE ROOT (A2 §10.1, decision-log E337): the root is the
// registry's document, so its naming a host makes nothing Hedera's. Each network's hosts are its own, in any spelling.
func TestHederasMirrorsAreCompiledInPerNetwork(t *testing.T) {
	for _, c := range []struct {
		network, base string
		want          bool
	}{
		{"testnet", "https://testnet.mirrornode.hedera.com", true},
		{"testnet", "https://TESTNET.mirrornode.hedera.com/", true},
		{"testnet", "https://testnet.mirrornode.hedera.com:443", true},
		{"mainnet", "https://mainnet-public.mirrornode.hedera.com", true},
		{"mainnet", "https://mainnet.mirrornode.hedera.com", true},
		{"previewnet", "https://previewnet.mirrornode.hedera.com", true},
		{"testnet", "https://mainnet-public.mirrornode.hedera.com", false},
		{"mainnet", "https://testnet.mirrornode.hedera.com", false},
		{"testnet", "http://testnet.mirrornode.hedera.com", false},
		{"testnet", "https://testnet.mirrornode.hedera.com.evil.example", false},
		{"testnet", "https://mirror.example.org", false},
		{"local", "http://127.0.0.1:5551", false},
	} {
		if got := Compiled(c.network, c.base); got != c.want {
			t.Errorf("Compiled(%s, %s) = %v, want %v", c.network, c.base, got, c.want)
		}
	}
}
