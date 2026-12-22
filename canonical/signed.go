package canonical

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
)

// SignedDigest is the message `actor_sig` signs on Topics B, C, D and DID (A2 §2): the 32 raw bytes of
// SHA-256(JCS({"sv": sv, "topic": topic, "payload": payload})). The signed document is the envelope's version, its topic
// and its payload, so a signature made at one version or for one topic verifies at no other: a registry that published a
// signed payload under another `sv` or `topic` would break the signature, never change what a reader concludes from it.
//
// ONE CONSTRUCTION, ONE IMPLEMENTATION. Every signer and every verifier of those four topics goes through here — the
// issuer's envelope builders, the publish-time admission, the registry's verify walk and its public check, the open
// verifier, the signing reconciler and the operator tooling — because two copies of a digest rule are two rules, and the
// one that drifts is found only when a signature stops verifying. Topic A's `actor_sig` is the operator's over
// `canonical_payload_hash` (A2 §3.1) and Topic R's is EgyptERA's over the payload (A2 §3.6): neither is this one.
//
// payload is a value tree in the form Marshal takes (canonical.Parse's output, or map[string]any with json.Number).
func SignedDigest(sv int64, topic string, payload any) ([]byte, error) {
	if sv <= 0 {
		return nil, fmt.Errorf("signed document: sv must be a positive schema version, got %d", sv)
	}
	if topic == "" {
		return nil, fmt.Errorf("signed document: topic is required")
	}
	if _, ok := payload.(map[string]any); !ok {
		return nil, fmt.Errorf("signed document: the payload is %T, not a JSON object", payload)
	}
	b, err := Marshal(map[string]any{"sv": json.Number(strconv.FormatInt(sv, 10)), "topic": topic, "payload": payload})
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(b)
	return d[:], nil
}
