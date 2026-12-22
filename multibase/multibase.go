package multibase

import (
	"crypto/ed25519"
	"fmt"
	"math/big"
	"strings"
)

// `account_key_registrations.public_key` is "Ed25519, multibase" (A1). Multibase prefixes the
// body with a character naming its base; `z` is base58btc, the bitcoin alphabet.
//
// This is implemented rather than imported. It is an ENCODING, not a cipher — the reason "do
// not roll your own" applies to crypto does not reach here — and it is checked against the
// multibase specification's own published vector rather than against our own encoder.
//
// DELETE THIS FILE THE DAY A DEPENDENCY ALREADY IN `go.mod` EXPORTS base58. That day is not
// the Hedera SDK's arrival: `hiero-sdk-go` v2.84.0 resolves 71 modules and not one of them is
// a base58 or multiformats package — it carries no exported base58 of its own either, so
// adding the SDK does not retire this. The condition is an EXPORTED decoder in a module we
// already depend on for another reason; pulling one in *for* these forty lines is the trade
// this file exists to refuse.
//
// The swap is safe when it comes, and `multibase_test.go` is why: the tests assert against the
// specification's published vector and the leading-zero case, not against this implementation.
// Point them at the replacement, keep them green, delete this. A test written as a round-trip
// against our own encoder could not have licensed that.
const (
	base58btcPrefix = 'z'
	base58Alphabet  = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

func Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("multibase value is empty")
	}
	if s[0] != base58btcPrefix {
		// Refused, never guessed. Multibase exists so an encoding announces itself; treating
		// an unknown prefix as base58 would decode a base16 key into a different key of the
		// right length, which verifies against nothing and looks like a bad signature.
		return nil, fmt.Errorf("multibase prefix %q is not base58btc (%q)", s[0], base58btcPrefix)
	}
	body := s[1:]

	n := new(big.Int)
	radix := big.NewInt(58)
	for _, c := range body {
		idx := strings.IndexRune(base58Alphabet, c)
		if idx < 0 {
			return nil, fmt.Errorf("character %q is not in the base58btc alphabet", c)
		}
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(idx)))
	}

	// Leading '1's are zero bytes carried positionally: they contribute nothing to the
	// integer, so they must be restored by counting rather than recovered from the value.
	// Dropping them returns a short key, which fails ed25519's size check and surfaces as a
	// bad signature for a key that was registered correctly.
	var leading int
	for leading < len(body) && body[leading] == base58Alphabet[0] {
		leading++
	}
	return append(make([]byte, leading), n.Bytes()...), nil
}

// EncodeMultibase renders raw bytes in the form `account_key_registrations.public_key`
// stores. Exported for the meter-data simulator, which generates an operator key and must
// print it in exactly the form the column will be seeded with — a simulator that encoded it
// its own way would produce a key the door decodes to something else, and the failure would
// surface as BATCH_SIGNATURE_INVALID with nothing to point at.

// Encode renders raw bytes as multibase base58btc.
func Encode(raw []byte) string {
	n := new(big.Int).SetBytes(raw)
	radix := big.NewInt(58)
	zero := big.NewInt(0)
	mod := new(big.Int)

	var sb []byte
	for n.Cmp(zero) > 0 {
		n.DivMod(n, radix, mod)
		sb = append(sb, base58Alphabet[mod.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		sb = append(sb, base58Alphabet[0])
	}
	for i, j := 0, len(sb)-1; i < j; i, j = i+1, j-1 {
		sb[i], sb[j] = sb[j], sb[i]
	}
	return string(base58btcPrefix) + string(sb)
}

// parseOperatorKey decodes a registered key and gates its SIZE before it can reach a verifier.
//
// ed25519.Verify panics on a wrong-sized public key. This value comes out of the database and
// the signature it will check comes off the wire, so a malformed registration would turn one
// operator's bad row into a panic in the ingest path for every submission it touches.
// ParseEd25519 decodes a multibase public key and refuses anything that is not 32 raw bytes.
func ParseEd25519(multibase string) (ed25519.PublicKey, error) {
	raw, err := Decode(multibase)
	if err != nil {
		return nil, fmt.Errorf("decoding registered operator key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("registered operator key is %d bytes, want %d",
			len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// EncodeMulticodecEd25519 renders an Ed25519 public key as a Multikey `publicKeyMultibase`:
// base58btc over the multicodec prefix `0xed 0x01` followed by the 32 raw key bytes — the
// `z6Mk…` form HIP-1219's own worked example carries (A2 §3.5). Distinct from Encode, which is
// the bare-key form `account_key_registrations.public_key` stores: the two encode one key as two
// strings, and a DID document must carry the one its verification-method type names.
func EncodeMulticodecEd25519(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("ed25519 public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	return Encode(append([]byte{0xed, 0x01}, pub...)), nil
}

// ParseMulticodecEd25519 is EncodeMulticodecEd25519's inverse: a Multikey `publicKeyMultibase` whose
// decoded bytes are the multicodec prefix `0xed 0x01` and 32 raw key bytes. Anything else — the bare
// form, another codec, a wrong length — is refused, because a verifier that took the bare form here
// would verify a DID document against a key its verification-method type does not name.
func ParseMulticodecEd25519(s string) (ed25519.PublicKey, error) {
	raw, err := Decode(s)
	if err != nil {
		return nil, fmt.Errorf("decoding a Multikey: %w", err)
	}
	if len(raw) != 2+ed25519.PublicKeySize || raw[0] != 0xed || raw[1] != 0x01 {
		return nil, fmt.Errorf("not an Ed25519 Multikey (%d bytes)", len(raw))
	}
	return ed25519.PublicKey(raw[2:]), nil
}
