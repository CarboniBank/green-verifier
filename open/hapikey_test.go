package open

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// A KEY ENCODING IS READ STRICTLY : protobuf merges a repeated or duplicated field, so a parser
// that reads the first or last occurrence and Hedera, which merges them, could read two different key lists from one
// set of bytes. Any field appearing twice, a duplicate key member, an unknown field and trailing bytes are refused at
// every level read — Key, ThresholdKey, KeyList — and the honest 2-of-2 is read.
func TestTheSubmitKeyEncodingIsReadStrictly(t *testing.T) {
	a, b, c := mustPub(key(t)), mustPub(key(t)), mustPub(key(t))
	field := func(n int, v []byte) []byte {
		out := []byte{byte(n<<3 | 2)}
		out = binary.AppendUvarint(out, uint64(len(v)))
		return append(out, v...)
	}
	varint := func(n int, v uint64) []byte { return append([]byte{byte(n << 3)}, binary.AppendUvarint(nil, v)...) }
	member := func(k ed25519.PublicKey) []byte { return field(1, field(2, k)) }
	list := func(keys ...ed25519.PublicKey) []byte {
		var l []byte
		for _, k := range keys {
			l = append(l, member(k)...)
		}
		return l
	}
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	honest := field(5, cat(varint(1, 2), field(2, list(a, b))))
	if keys, th, err := submitKeyList(hex.EncodeToString(honest)); err != nil || th != 2 || len(keys) != 2 {
		t.Fatalf("the honest 2-of-2: %v %d %v", keys, th, err)
	}
	for name, enc := range map[string][]byte{
		"a second key list in the threshold key": field(5, cat(varint(1, 2), field(2, list(a, b)), field(2, list(c)))),
		"a second threshold":                     field(5, cat(varint(1, 2), varint(1, 1), field(2, list(a, b)))),
		"a duplicate key member":                 field(5, cat(varint(1, 2), field(2, list(a, a)))),
		"an unknown field in the threshold key":  field(5, cat(varint(1, 2), field(2, list(a, b)), field(3, []byte{1}))),
		"an unknown varint in the threshold key": field(5, cat(varint(1, 2), field(2, list(a, b)), varint(4, 1))),
		"trailing bytes after the Key":           cat(honest, []byte{0}),
		"a second Key field":                     cat(honest, field(6, list(c))),
		"an unknown field in a key member":       field(5, cat(varint(1, 2), field(2, cat(member(a), field(1, cat(field(2, b), field(9, []byte{1}))))))),
		"a duplicate member in a bare key list":  field(6, list(a, b, a)),
	} {
		if keys, th, err := submitKeyList(hex.EncodeToString(enc)); err == nil {
			t.Errorf("%s: read as %d-of-%d", name, th, len(keys))
		}
	}
}
