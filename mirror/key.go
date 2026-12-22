package mirror

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// DecodeKey decodes a topic's `submit_key` as a mirror serves it — the hex of a HAPI `Key` (basic_types.proto) — into
// the Ed25519 keys it lists and how many of them must sign: a ThresholdKey (field 5: threshold 1, KeyList 2) or a bare
// KeyList (field 6), whose every member must sign. It reads STRICTLY, failing closed: protobuf merges a repeated or
// duplicated field, so a reader that took one occurrence and Hedera, which merges them, could read two different key
// lists from one set of bytes. So at every level read — Key, ThresholdKey, KeyList, each member Key — a field appearing
// twice where it is singular, an unknown field, a duplicate key member and trailing bytes are each refused; only
// Ed25519 members are read, and a nested list or a key of another kind is refused too.
func DecodeKey(hexKey string) ([]ed25519.PublicKey, int, error) {
	if hexKey == "" {
		return nil, 0, errors.New("the mirror serves no submit key")
	}
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, 0, fmt.Errorf("the submit key is not hex: %v", err)
	}
	f, v, rest, err := protoField(b)
	if err != nil || len(rest) != 0 {
		return nil, 0, errors.New("the submit key is not exactly one protobuf Key field")
	}
	switch f {
	case 5: // ThresholdKey { uint32 threshold = 1; KeyList keys = 2; }
		threshold, sawThreshold, sawKeys := 0, false, false
		var keys []ed25519.PublicKey
		for len(v) > 0 {
			switch v[0] {
			case 1 << 3: // threshold, a varint
				if sawThreshold {
					return nil, 0, errors.New("the threshold key states its threshold twice")
				}
				t, n := binary.Uvarint(v[1:])
				if n <= 0 || t > uint64(^uint32(0)) {
					return nil, 0, errors.New("the threshold key's threshold is not a uint32 varint")
				}
				threshold, sawThreshold, v = int(t), true, v[1+n:]
			case 2<<3 | 2: // the key list
				if sawKeys {
					return nil, 0, errors.New("the threshold key holds two key lists")
				}
				var tv []byte
				if _, tv, v, err = protoField(v); err != nil {
					return nil, 0, errors.New("the threshold key's key list is malformed")
				}
				if keys, err = keyListMembers(tv); err != nil {
					return nil, 0, err
				}
				sawKeys = true
			default:
				return nil, 0, fmt.Errorf("the threshold key holds an unknown field (tag byte %#x)", v[0])
			}
		}
		if !sawThreshold || threshold < 1 || !sawKeys {
			return nil, 0, errors.New("the threshold key states no threshold or no key list")
		}
		return keys, threshold, nil
	case 6: // KeyList: every member signs
		keys, err := keyListMembers(v)
		return keys, len(keys), err
	case 2: // a single Ed25519 key
		if len(v) != ed25519.PublicKeySize {
			return nil, 0, errors.New("the key is not a 32-byte Ed25519 key")
		}
		return []ed25519.PublicKey{ed25519.PublicKey(v)}, 1, nil
	}
	return nil, 0, fmt.Errorf("the submit key is not a key list (protobuf Key field %d)", f)
}

// keyListMembers reads a KeyList's members (repeated field 1, each a Key holding exactly ed25519 = 2), refusing any
// other field, a member with anything beside its one Ed25519 key, and a key listed twice.
func keyListMembers(b []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for len(b) > 0 {
		f, k, rest, err := protoField(b)
		if err != nil || f != 1 {
			return nil, errors.New("the key list holds something other than keys")
		}
		kf, raw, krest, err := protoField(k)
		if err != nil || kf != 2 || len(krest) != 0 || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("a key list member is not exactly one Ed25519 key")
		}
		for _, seen := range keys {
			if seen.Equal(ed25519.PublicKey(raw)) {
				return nil, errors.New("the key list names one key twice")
			}
		}
		keys = append(keys, ed25519.PublicKey(raw))
		b = rest
	}
	if len(keys) == 0 {
		return nil, errors.New("the key list is empty")
	}
	return keys, nil
}

// protoField reads one length-delimited protobuf field: its number, its bytes and what follows. A tag of any other wire
// type is refused.
func protoField(b []byte) (int, []byte, []byte, error) {
	tag, n := binary.Uvarint(b)
	if n <= 0 || tag&7 != 2 {
		return 0, nil, nil, errors.New("not a length-delimited field")
	}
	l, m := binary.Uvarint(b[n:])
	if m <= 0 || uint64(len(b)-n-m) < l {
		return 0, nil, nil, errors.New("a malformed length")
	}
	start := n + m
	return int(tag >> 3), b[start : start+int(l)], b[start+int(l):], nil
}

// KeyOf decodes a key as the mirror serves it, by its `_type` (A2 §10.1): `ED25519` is the raw 32-byte key, one key
// that signs alone; `ProtobufEncoded` is a HAPI `Key`, read strictly by DecodeKey. Any other type, an ECDSA key
// among them, is refused: no key this design registers is one.
func KeyOf(typ, hexKey string) ([]ed25519.PublicKey, int, error) {
	switch typ {
	case "ED25519":
		b, err := hex.DecodeString(hexKey)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, 0, errors.New("the ED25519 key is not 32 bytes of hex")
		}
		return []ed25519.PublicKey{ed25519.PublicKey(b)}, 1, nil
	case "ProtobufEncoded", "":
		return DecodeKey(hexKey)
	}
	return nil, 0, fmt.Errorf("the key is of type %s, which no key this design registers is", typ)
}

// SameKeys reports whether two keys require the same signers: the same Ed25519 members and the same threshold.
func SameKeys(a []ed25519.PublicKey, at int, b []ed25519.PublicKey, bt int) bool {
	if at != bt || len(a) != len(b) {
		return false
	}
	for _, x := range a {
		found := false
		for _, y := range b {
			found = found || x.Equal(y)
		}
		if !found {
			return false
		}
	}
	return true
}
