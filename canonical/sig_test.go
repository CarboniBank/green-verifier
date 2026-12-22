package canonical

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseSigAdmitsOnlyTheCanonicalRendering(t *testing.T) {
	// A fixed key, so the fixture is the same every run: its rendering must carry a `+` or `/`, or the
	// base64url case below would be the canonical string and prove nothing.
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)), []byte("m"))
	body := base64.StdEncoding.EncodeToString(sig)
	if !strings.ContainsAny(body, "+/") {
		t.Fatalf("fixture %s carries neither + nor /", body)
	}
	got, err := ParseSig("ed25519:" + body)
	if err != nil || !bytes.Equal(got, sig) {
		t.Fatalf("the canonical rendering: %v", err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, body[len(body)-3])
	for name, s := range map[string]string{
		"no prefix":         body,
		"a line feed":       "ed25519:" + body[:20] + "\n" + body[20:],
		"a carriage return": "ed25519:" + body[:20] + "\r" + body[20:],
		"non-zero pad bits": "ed25519:" + body[:len(body)-3] + string(alphabet[last|1]) + "==",
		"unpadded":          "ed25519:" + strings.TrimRight(body, "="),
		"base64url":         "ed25519:" + base64.URLEncoding.EncodeToString(sig),
		"short":             "ed25519:" + base64.StdEncoding.EncodeToString(sig[:63]),
	} {
		if _, err := ParseSig(s); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}
