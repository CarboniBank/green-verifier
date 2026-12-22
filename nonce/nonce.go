// Package nonce is A2 §2's deterministic envelope nonce, as a verifier recomputes it: uuidv5(CARBONI_NS, topic ‖
// event_type ‖ domain_event_id), the components joined by a single U+007C and each UTF-8 NFC. The walk uses it where a
// pre-image names a row by its key and the ledger names the event by the nonce over that key (A2 §10.1 W5, W6, W9): the
// row key is not on the wire, the nonce is, and one recomputes to the other.
package nonce

import (
	"crypto/sha1" //nolint:gosec // RFC 4122 §4.3 fixes SHA-1 for a version-5 UUID; it is an identifier, not a MAC
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// CarboniNS is the namespace A2 §2 states.
const CarboniNS = "6b1f2c84-0d3a-5e77-9c41-2a8f7e05b3d6"

// Of is the nonce of an event: topic, event type and the domain key's components, none empty and none carrying the
// separator (A2 §2), so two keys never share one nonce.
func Of(topic, eventType string, key ...string) (string, error) {
	parts := append([]string{topic, eventType}, key...)
	if len(key) == 0 {
		return "", errors.New("nonce: a domain key is required")
	}
	for i, p := range parts {
		if p == "" || strings.Contains(p, "|") {
			return "", errors.New("nonce: a component is empty or carries the separator")
		}
		parts[i] = norm.NFC.String(p)
	}
	ns, err := hex.DecodeString(strings.ReplaceAll(CarboniNS, "-", ""))
	if err != nil {
		return "", err
	}
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns)
	h.Write([]byte(strings.Join(parts, "|")))
	u := h.Sum(nil)[:16]
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	s := hex.EncodeToString(u)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32], nil
}
