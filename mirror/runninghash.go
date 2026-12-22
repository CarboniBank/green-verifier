package mirror

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// RunningHashVersion is the topic running hash's version every message this verifier reads is computed under (A2 §10.1).
const RunningHashVersion = 3

// RunningHashSize is a running hash's length: a SHA-384 digest.
const RunningHashSize = 48

// The Java serialization the consensus node writes its running-hash input through (reference library, "Hiero Consensus
// Node source": an ObjectOutputStream, the two 48-byte values by writeObject of a byte[], the integers as block data).
var (
	streamHead  = []byte{0xAC, 0xED, 0x00, 0x05}
	arrayHead   = []byte{0x75, 0x72, 0x00, 0x02, '[', 'B', 0xAC, 0xF3, 0x17, 0xF8, 0x06, 0x08, 0x54, 0xE0, 0x02, 0x00, 0x00, 0x78, 0x70}
	arrayAgain  = []byte{0x75, 0x71, 0x00, 0x7E, 0x00, 0x00}
	blockFields = 8 + 3*8 + 3*8 + 8 + 4 + 8
)

// RunningHash is a topic's running hash after m, version 3 (A2 §10.1): SHA-384 over the previous running hash, the
// version, the payer's and the topic's shard, realm and number, the consensus seconds and nanoseconds, the sequence
// number and SHA-384 of the message bytes, in the consensus node's serialized form. A topic's first message follows 48
// zero bytes.
func RunningHash(prev []byte, m Message) ([]byte, error) {
	if m.RunningHashVersion != RunningHashVersion {
		return nil, fmt.Errorf("message %d on %s states running-hash version %d; this verifier computes version %d only",
			m.Seq, m.TopicID, m.RunningHashVersion, RunningHashVersion)
	}
	if len(prev) != RunningHashSize {
		return nil, fmt.Errorf("a previous running hash of %d bytes", len(prev))
	}
	payer, err := entity(m.PayerAccountID)
	if err != nil {
		return nil, fmt.Errorf("message %d on %s: payer_account_id: %w", m.Seq, m.TopicID, err)
	}
	topic, err := entity(m.TopicID)
	if err != nil {
		return nil, fmt.Errorf("message %d: topic_id: %w", m.Seq, err)
	}
	sec, nano, ok := strings.Cut(m.Consensus, ".")
	s, serr := strconv.ParseInt(sec, 10, 64)
	n, nerr := strconv.ParseInt(nano, 10, 32)
	if !ok || len(nano) != 9 || serr != nil || nerr != nil {
		return nil, fmt.Errorf("message %d on %s: consensus timestamp %q is not seconds.nanoseconds", m.Seq, m.TopicID, m.Consensus)
	}
	block := make([]byte, 0, blockFields)
	block = binary.BigEndian.AppendUint64(block, RunningHashVersion)
	for _, v := range append(payer, topic...) {
		block = binary.BigEndian.AppendUint64(block, uint64(v))
	}
	block = binary.BigEndian.AppendUint64(block, uint64(s))
	block = binary.BigEndian.AppendUint32(block, uint32(n))
	block = binary.BigEndian.AppendUint64(block, uint64(m.Seq))
	digest := sha512.Sum384(m.Bytes)
	size := binary.BigEndian.AppendUint32(nil, RunningHashSize)
	in := bytes.Join([][]byte{streamHead, arrayHead, size, prev, {0x77, byte(len(block))}, block, arrayAgain, size, digest[:]}, nil)
	sum := sha512.Sum384(in)
	return sum[:], nil
}

// entity reads `shard.realm.num`.
func entity(id string) ([]int64, error) {
	parts := strings.Split(id, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%q is not shard.realm.num", id)
	}
	out := make([]int64, 3)
	for i, p := range parts {
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("%q is not shard.realm.num", id)
		}
		out[i] = v
	}
	return out, nil
}
