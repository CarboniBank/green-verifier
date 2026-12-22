package head

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/merkle"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// A batch that starts and ends mid-hour: [10:30, 12:15) at 15 minutes, seven intervals over three hours.
func partial() []Interval {
	return []Interval{
		{T: at("2026-07-01T10:30:00Z"), Wh: 100},
		{T: at("2026-07-01T10:45:00Z"), Wh: 110, Flags: []string{"CLOCK_DRIFT"}},
		{T: at("2026-07-01T11:00:00Z"), Wh: 120},
		{T: at("2026-07-01T11:15:00Z"), Wh: 130, Flags: []string{"TAMPER_EVENT"}},
		{T: at("2026-07-01T11:30:00Z"), Wh: 140},
		{T: at("2026-07-01T11:45:00Z"), Wh: 150, Flags: []string{"CLOCK_DRIFT", "ESTIMATED"}},
		{T: at("2026-07-01T12:00:00Z"), Wh: 160},
	}
}

func TestEachLeafIsItsHourItsEnergyAndTheMarkedPositionsCountedFromTheHoursStart(t *testing.T) {
	got, err := Leaves(testBatch, partial(), testSecret)
	if err != nil {
		t.Fatal(err)
	}
	salt := func(h string) string {
		s, err := HourSalt(testSecret, testBatch, at(h))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := []string{
		"2026-07-01T10:00:00Z|210||" + salt("2026-07-01T10:00:00Z"), // positions 2 and 3; CLOCK_DRIFT is not marked
		"2026-07-01T11:00:00Z|540|1,3|" + salt("2026-07-01T11:00:00Z"),
		"2026-07-01T12:00:00Z|160||" + salt("2026-07-01T12:00:00Z"),
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("leaves:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range got {
		h, wh, marks, sl, err := ParseLeaf(l)
		if err != nil || Leaf(h, wh, marks, sl) != l {
			t.Fatalf("leaf %q does not round-trip: %v", l, err)
		}
	}
}

func TestLeavesRefuseIntervalsOffTheGridOutOfOrderOrRepeated(t *testing.T) {
	for name, ivs := range map[string][]Interval{
		"off the grid": {{T: at("2026-07-01T10:05:00Z"), Wh: 1}},
		"out of order": {{T: at("2026-07-01T10:15:00Z"), Wh: 1}, {T: at("2026-07-01T10:00:00Z"), Wh: 1}},
		"repeated":     {{T: at("2026-07-01T10:00:00Z"), Wh: 1}, {T: at("2026-07-01T10:00:00Z"), Wh: 1}},
		"negative":     {{T: at("2026-07-01T10:00:00Z"), Wh: -1}},
	} {
		if _, err := Leaves(testBatch, ivs, testSecret); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Leaves(Batch{MeterID: "EG-0001-F01-M01", Direction: "EXPORT", Kind: KindRead, IntervalMinutes: 7}, partial(), testSecret); err == nil {
		t.Error("an interval length that does not divide the hour was accepted")
	}
	for _, bad := range []string{"", strings.Repeat("5A", 32), strings.Repeat("5a", 31), strings.Repeat("5a", 33)} {
		if _, err := Leaves(testBatch, partial(), bad); err == nil {
			t.Errorf("batch secret %q was accepted", bad)
		}
	}
}

func TestParseLeafRefusesEveryNonCanonicalSpelling(t *testing.T) {
	good := "|" + strings.Repeat("5a", 32)
	// Each spelling carries a well-formed salt, so the named fault is the only one.
	for _, l := range []string{
		"2026-07-01T10:00:00Z|210",               // marks segment missing
		"2026-07-01T10:00:00.000Z|210|",          // fractional instant
		"2026-07-01T10:30:00Z|210|",              // not an hour boundary
		"2026-07-01T10:00:00Z|0210|",             // leading zero
		"2026-07-01T10:00:00Z|210|3,1",           // marks not ascending
		"2026-07-01T10:00:00Z|210|1,1",           // a mark repeated
		"2026-07-01T10:00:00Z|210| 1",            // whitespace
		"2026-07-01T10:00:00Z|-1|",               // negative energy
		"2026-07-01T10:00:00Z|210|1,",            // trailing comma
		"2026-07-01T10:00:00+00:00|210|",         // offset form
		"2026-07-01T10:00:00Z|210|60",            // past the hour at any interval length
		"2026-07-01T10:00:00Z|9007199254740992|", // outside the canonical integer range
	} {
		if _, _, _, _, err := ParseLeaf(l + good); err == nil {
			t.Errorf("ParseLeaf(%q) accepted", l+good)
		}
	}
	for _, l := range []string{
		"2026-07-01T10:00:00Z|210|",                                   // no salt (the unsalted form)
		"2026-07-01T10:00:00Z|210||" + strings.Repeat("A", 64),        // salt not lower-case
		"2026-07-01T10:00:00Z|210||" + strings.Repeat("a", 63),        // salt short
		"2026-07-01T10:00:00Z|210||" + strings.Repeat("a", 64) + "|x", // a fifth segment
	} {
		if _, _, _, _, err := ParseLeaf(l); err == nil {
			t.Errorf("ParseLeaf(%q) accepted", l)
		}
	}
	if _, _, _, _, err := ParseLeaf("2026-07-01T10:00:00Z|210|" + good); err != nil {
		t.Errorf("the canonical spelling was refused: %v", err)
	}
}

func goldenHead(t *testing.T) Head {
	t.Helper()
	leaves, err := Leaves(testBatch, partial(), testSecret)
	if err != nil {
		t.Fatal(err)
	}
	return Head{
		OperatorID: "OP-EG-0007", MeterID: "EG-0001-F01-M01", Direction: "EXPORT", Kind: KindRead, Network: "testnet",
		IntervalMinutes: 15, PeriodStart: at("2026-07-01T10:30:00Z"), PeriodEnd: at("2026-07-01T12:15:00Z"),
		RecordCount: 7, TotalWh: 910, ReadingsHash: "sha256:" + strings.Repeat("ab", 32),
		HourCount: len(leaves), HoursRoot: merkle.Root(leaves),
	}
}

func TestThePayloadRoundTripsAndParseRefusesAnyOtherMemberSet(t *testing.T) {
	h := goldenHead(t)
	p, err := h.Payload()
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonical.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	got, err := Parse(back)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != h {
		t.Fatalf("round trip:\n%+v\nwant\n%+v", got, h)
	}
	for name, mutate := range map[string]func(m map[string]any){
		"an extra member":            func(m map[string]any) { m["operator_batch_id"] = "x" },
		"the old hash member":        func(m map[string]any) { delete(m, "readings_hash"); m["canonical_payload_hash"] = h.ReadingsHash },
		"a missing member":           func(m map[string]any) { delete(m, "network") },
		"an unknown kind":            func(m map[string]any) { m["kind"] = "CORRECTED" },
		"an unknown network":         func(m map[string]any) { m["network"] = "Testnet" },
		"a string where an integer":  func(m map[string]any) { m["total_wh"] = "910" },
		"a fractional instant":       func(m map[string]any) { m["period_start"] = "2026-07-01T10:30:00.000Z" },
		"a hash in another form":     func(m map[string]any) { m["readings_hash"] = strings.Repeat("ab", 32) },
		"a direction outside domain": func(m map[string]any) { m["direction"] = "export" },
	} {
		m := map[string]any{}
		for k, v := range back {
			m[k] = v
		}
		mutate(m)
		if _, err := Parse(m); err == nil {
			t.Errorf("%s: Parse accepted it", name)
		}
	}
}

func TestTheSignatureIsOverTheSignedDocumentAndNeverTheBareReadingsHash(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := goldenHead(t)
	d, err := h.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p, err := h.Payload()
	if err != nil {
		t.Fatal(err)
	}
	want, err := canonical.SignedDigest(SV, Topic, p)
	if err != nil || string(want) != string(d) {
		t.Fatal("the head's digest is not A2 §2's signed document {sv, topic, payload}")
	}
	if !Verify(h, pub, ed25519.Sign(priv, d)) {
		t.Fatal("a signature over the signed document does not verify")
	}
	bare := sha256.Sum256([]byte("readings"))
	h.ReadingsHash = "sha256:" + hexOf(bare[:])
	raw := bare[:]
	if Verify(h, pub, ed25519.Sign(priv, raw)) {
		t.Fatal("a signature over the bare readings hash verified as the head's")
	}
	other := goldenHead(t)
	other.Network = "mainnet"
	if Verify(other, pub, ed25519.Sign(priv, d)) {
		t.Fatal("a head signed for testnet verified as a mainnet head")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// A PROOF REVEALS ONLY ITS OWN HOUR. A holder carries one hour's leaf and its inclusion proof. The proof's
// first sibling is the neighbouring hour's leaf digest, and that hour's start is known, so if a leaf held nothing secret
// the neighbour's energy could be found by trying every value. With a per-hour secret in each leaf, the same search
// finds nothing.
func TestAProofDoesNotRevealTheNeighbouringHour(t *testing.T) {
	leaves, err := Leaves(testBatch, partial(), testSecret)
	if err != nil {
		t.Fatal(err)
	}
	// The holder of the 11:00 hour: its own leaf and its proof.
	p, ok := merkle.ProofFor(leaves, leaves[1])
	if !ok || len(p.Siblings) == 0 {
		t.Fatal("no proof for the 11:00 leaf")
	}
	neighbour := strings.TrimPrefix(p.Siblings[0], "sha256:")
	hour := at("2026-07-01T10:00:00Z")
	for wh := int64(0); wh <= 200_000; wh++ {
		for _, marks := range [][]int{nil, {0}, {1}, {2}, {3}, {2, 3}, {0, 1}, {0, 1, 2, 3}} {
			if hexOf(leafDigest(unsaltedLeaf(hour, wh, marks))) == neighbour {
				t.Fatalf("the neighbouring hour's energy was recovered from the proof: %d Wh", wh)
			}
		}
	}
}

// unsaltedLeaf is the leaf as it would be built with no salt: the hour, the energy and the marks, nothing secret.
func unsaltedLeaf(hour time.Time, wh int64, marks []int) string {
	parts := make([]string, len(marks))
	for i, m := range marks {
		parts[i] = fmt.Sprint(m)
	}
	return instant(hour) + "|" + fmt.Sprint(wh) + "|" + strings.Join(parts, ",")
}

func leafDigest(member string) []byte {
	d := sha256.Sum256(append([]byte{0x00}, member...))
	return d[:]
}

var testSecret = strings.Repeat("5a", 32)

// A REFUSED SECRET IS NEVER ECHOED. A near-valid batch secret — upper case, one digit short, a stray space — is still
// nearly the secret, so the error that refuses it states only what is wrong, never the value or any part of it: errors
// reach logs and refusal bodies.
func TestARefusedSecretIsNotInItsError(t *testing.T) {
	for _, bad := range []string{strings.ToUpper(testSecret), testSecret[:63], testSecret + " ", " " + testSecret,
		strings.Repeat("g", 64), testSecret[:32]} {
		for name, err := range map[string]error{
			"CheckSecret": CheckSecret(bad),
			"HourSalt":    func() error { _, err := HourSalt(bad, testBatch, at("2026-07-01T10:00:00Z")); return err }(),
			"Leaves":      func() error { _, err := Leaves(testBatch, partial(), bad); return err }(),
		} {
			if err == nil {
				t.Fatalf("%s accepted %q", name, bad)
			}
			msg := err.Error()
			for i := 0; i+8 <= len(strings.TrimSpace(bad)); i++ {
				if sub := strings.TrimSpace(bad)[i : i+8]; strings.Contains(msg, sub) {
					t.Fatalf("%s's error carries part of the refused secret (%q): %s", name, sub, msg)
				}
			}
		}
	}
}

// A refused leaf is not echoed either: it carries its hour's salt.
func TestARefusedLeafIsNotInItsError(t *testing.T) {
	salt := strings.Repeat("c3", 32)
	for _, bad := range []string{"2026-07-01T10:30:00Z|210||" + salt, "2026-07-01T10:00:00Z|0210||" + salt,
		"2026-07-01T10:00:00Z|210|3,1|" + salt, "2026-07-01T10:00:00Z|9007199254740992||" + salt} {
		_, _, _, _, err := ParseLeaf(bad)
		if err == nil {
			t.Fatalf("accepted %q", bad)
		}
		if strings.Contains(err.Error(), salt[:8]) || strings.Contains(err.Error(), "2026-07-01T10") {
			t.Fatalf("the error quotes the leaf: %v", err)
		}
	}
}

var testBatch = Batch{MeterID: "EG-0001-F01-M01", Direction: "EXPORT", Kind: KindRead, IntervalMinutes: 15,
	PeriodStart: at("2026-07-01T10:30:00Z"), PeriodEnd: at("2026-07-01T12:15:00Z")}

// A SALT NAMES ITS BATCH AND HOUR. With one secret, an hour's salt differs for another meter, direction, kind,
// interval or span, so no two leaves anywhere share a salt even if a secret were reused; a batch the input cannot name
// unambiguously is refused.
func TestASaltNamesTheMeterDirectionBatchAndHour(t *testing.T) {
	hour := at("2026-07-01T11:00:00Z")
	base, err := HourSalt(testSecret, testBatch, hour)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{base: "the batch"}
	for name, edit := range map[string]func(b *Batch){
		"another meter":     func(b *Batch) { b.MeterID = "EG-0001-F01-M02" },
		"another direction": func(b *Batch) { b.Direction = "IMPORT" },
		"another kind":      func(b *Batch) { b.Kind = KindReread },
		"another interval":  func(b *Batch) { b.IntervalMinutes = 5 },
		"another start":     func(b *Batch) { b.PeriodStart = at("2026-07-01T10:45:00Z") },
		"another end":       func(b *Batch) { b.PeriodEnd = at("2026-07-01T12:30:00Z") },
	} {
		b := testBatch
		edit(&b)
		s, err := HourSalt(testSecret, b, hour)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if prev, dup := seen[s]; dup {
			t.Fatalf("%s shares its salt with %s", name, prev)
		}
		seen[s] = name
	}
	if other, err := HourSalt(testSecret, testBatch, at("2026-07-01T12:00:00Z")); err != nil || other == base {
		t.Fatal("two hours of one batch share a salt")
	}
	for name, edit := range map[string]func(b *Batch){
		"a meter carrying the separator": func(b *Batch) { b.MeterID = "EG-0001|F01" },
		"a lower-case meter":             func(b *Batch) { b.MeterID = "eg-0001-f01-m01" },
		"no direction":                   func(b *Batch) { b.Direction = "" },
		"an unknown kind":                func(b *Batch) { b.Kind = "CORRECTED" },
	} {
		b := testBatch
		edit(&b)
		if _, err := HourSalt(testSecret, b, hour); err == nil {
			t.Errorf("%s: a salt was derived", name)
		}
	}
}
