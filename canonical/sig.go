package canonical

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

// ErrSigRendering is every way a string can fail to be an `ed25519:<base64>` rendering.
var ErrSigRendering = errors.New("not an ed25519:<base64> signature rendering")

// ParseSig decodes A2 §2's `ed25519:<base64>` rendering into the 64 signature bytes, and is the one
// parser of it — every site that reads a signature someone else rendered goes through here.
//
// THE STRING MUST BE THE CANONICAL RFC 4648 §4 ENCODING OF THE BYTES IT DECODES TO. A2 §2 pins the
// standard, padded alphabet, and a stored signature is the string received, never re-rendered: it is
// a pre-image member (`ingest_batches.operator_sig`) and an anchored `actor_sig` or `era_signature`.
// Go's default decoder skips `\r` and `\n` and ignores non-zero pad bits, so it maps many strings to
// one signature, and each of them would anchor as a different attestation of the same bytes. RFC 4648
// §3.3 has a conforming decoder reject characters outside the alphabet; the re-encoding test refuses
// those and the pad bits together.
func ParseSig(s string) ([]byte, error) {
	raw, ok := strings.CutPrefix(s, "ed25519:")
	if !ok {
		return nil, ErrSigRendering
	}
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(b) != raw {
		return nil, ErrSigRendering
	}
	return b, nil
}
