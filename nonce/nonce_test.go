package nonce

import "testing"

// The nonces A2 publishes in its vectors (§3.1 Topic A, §3.2 ISSUED and EXPIRED): a verifier's recomputation is the
// registry's to the byte, and a different key is a different nonce.
func TestTheNonceIsTheOneA2Publishes(t *testing.T) {
	for _, c := range []struct {
		topic, event string
		key          []string
		want         string
	}{
		{"A", "INGEST", []string{"b0c1b0c1-b0c1-4b0c-8b0c-b0c1b0c1b0c1", "EXPORT"}, "9a4abc97-8448-5277-9d4a-a75d5fba7d53"},
		{"B", "ISSUED", []string{"EG-0001-F01-M01-SOLAR-20260701T10-B01"}, "de0ecded-311d-5236-98f9-bd8d1fc1305f"},
		{"B", "EXPIRED", []string{"EG-0001-F01-M01-SOLAR-20260701T10-B01"}, "27377cef-1a7b-531b-b009-3ccffe2e57c8"},
	} {
		got, err := Of(c.topic, c.event, c.key...)
		if err != nil || got != c.want {
			t.Errorf("%s|%s|%v: %s %v, want %s", c.topic, c.event, c.key, got, err, c.want)
		}
	}
	a, err1 := Of("D", "DEVICE_REGISTERED", "11111111-1111-4111-8111-111111111111")
	b, err2 := Of("D", "DEVICE_REGISTERED", "11111111-1111-4111-8111-111111111112")
	if err1 != nil || err2 != nil || a == b || a == "" {
		t.Fatalf("two keys, one nonce: %s %s", a, b)
	}
	for _, bad := range [][]string{{}, {""}, {"a|b"}} {
		if _, err := Of("D", "X", bad...); err == nil {
			t.Errorf("key %q was accepted", bad)
		}
	}
}
