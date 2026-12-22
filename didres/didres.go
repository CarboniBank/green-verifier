// Package didres is A2 §3.5's `versionTime` resolution — the ONE implementation of it. The registry's own
// issuer-key gate (the worker's startup, the mint, the Topic B consumer) feeds it the anchored `did_documents`
// rows; the offline walk feeds it the versions it reads from the WORM archive; the open verifier feeds it the
// versions it reads from the DID topic on a public mirror, by their consensus intervals (A2 §10.1). The gate
// reuses the verifier rather than the verifier trusting the writer, so a defect in how the DID is written cannot
// be copied into how it is checked.
package didres

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/CarboniBank/green-verifier/multibase"
)

// Version is one anchored version of a DID as the resolution sees it: the instant it takes effect and its
// document.
type Version struct {
	ValidFrom time.Time
	Document  map[string]any
}

// InForce is `versionTime` resolution (A2 §3.5): the version whose interval contains `at`. The intervals
// partition time, so each version runs from its own `ValidFrom` to its successor's; the order the caller supplies
// is not relied on.
func InForce(vs []Version, at time.Time) (map[string]any, bool) {
	sorted := append([]Version(nil), vs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ValidFrom.Before(sorted[j].ValidFrom) })
	for i, v := range sorted {
		if !at.Before(v.ValidFrom) && (i+1 == len(sorted) || at.Before(sorted[i+1].ValidFrom)) {
			return v.Document, true
		}
	}
	return nil, false
}

// AssertionKey is the Ed25519 key a DID document names as its first assertion method — the key every
// `actor_sig` the issuer makes verifies under (A2 §3.5). The key comes from the document, never from the
// identifier's key segment.
func AssertionKey(doc map[string]any) (ed25519.PublicKey, error) {
	am, ok := doc["assertionMethod"].([]any)
	if !ok || len(am) == 0 {
		return nil, errors.New("no assertionMethod")
	}
	ref, ok := am[0].(string)
	if !ok {
		return nil, errors.New("assertionMethod[0] is not a reference")
	}
	vms, ok := doc["verificationMethod"].([]any)
	if !ok {
		return nil, errors.New("no verificationMethod")
	}
	for _, v := range vms {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := m["id"].(string); ok && id == ref {
			enc, ok := m["publicKeyMultibase"].(string)
			if !ok {
				return nil, fmt.Errorf("%s carries no publicKeyMultibase", ref)
			}
			return multibase.ParseMulticodecEd25519(enc)
		}
	}
	return nil, fmt.Errorf("no verificationMethod named %s", ref)
}

// KeyAt resolves the assertion key of the version in force at `at`.
func KeyAt(vs []Version, at time.Time) (ed25519.PublicKey, error) {
	doc, ok := InForce(vs, at)
	if !ok {
		return nil, fmt.Errorf("no anchored version was in force at %s", at.UTC().Format(time.RFC3339))
	}
	return AssertionKey(doc)
}
