package open

import (
	"crypto/ed25519"
	"fmt"

	"github.com/CarboniBank/green-verifier/mirror"
)

// submitKeyList, keyOf and sameKeyList are the mirror package's key readers (mirror.DecodeKey, mirror.KeyOf,
// mirror.SameKeys), named here as the walks use them.
func submitKeyList(hexKey string) ([]ed25519.PublicKey, int, error) { return mirror.DecodeKey(hexKey) }
func keyOf(typ, hexKey string) ([]ed25519.PublicKey, int, error)    { return mirror.KeyOf(typ, hexKey) }
func sameKeyList(a []ed25519.PublicKey, at int, b []ed25519.PublicKey, bt int) bool {
	return mirror.SameKeys(a, at, b, bt)
}

// eraSubmitKeyHolds checks an epoch's submit key against the KeyList its succession registers for EgyptERA (A2 §3.6, A6
// §1.2): the same keys, every one required. "" when it holds.
func eraSubmitKeyHolds(hexKey string, registered []ed25519.PublicKey) string {
	keys, threshold, err := submitKeyList(hexKey)
	if err != nil {
		return err.Error()
	}
	if threshold != len(keys) || len(keys) != len(registered) {
		return fmt.Sprintf("it is %d-of-%d over %d key(s); the succession registers a %d-of-%d KeyList", threshold, len(keys), len(keys), len(registered), len(registered))
	}
	for _, r := range registered {
		found := false
		for _, k := range keys {
			found = found || k.Equal(r)
		}
		if !found {
			return "it does not list every key the succession registers for EgyptERA"
		}
	}
	return ""
}
