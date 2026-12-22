// Package head is Topic A's operator-signed head (A2 §3.1, decision-log E329): the payload an operator signs for each
// batch, its hourly leaves and their root. The registry's door, its signers and the open verifier build and read the
// head through this one package, so the bytes an operator signs, the bytes the door recomputes and the bytes a third
// party re-hashes are produced by one rule.
package head

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/merkle"
)

// SV is Topic A's own envelope schema version: the number an operator's signer embeds in the signed document. It is
// independent of the registry's `ingest_batches` projection version and moves only when what an operator signs moves
// (A2 §3.1).
const SV = 3

// Topic is the signed document's `topic` member.
const Topic = "A"

// The two kinds a head states (A2 §3.1): a first reading, taken at the ordinary door, and a corrected re-read, taken at
// the corrected re-read route (A4 §5.4). Each door accepts its own and refuses the other.
const (
	KindRead   = "READ"
	KindReread = "REREAD"
)

// Networks is the domain of a head's `network`: the networks a deployment anchors to (A6 §1.3), and `mock`, the
// in-memory ledger a development deployment runs on. A head is accepted only by a deployment of the network it names.
var Networks = []string{"mainnet", "testnet", "previewnet", "local", "mock"}

// Marked is the set of declared flags a leaf marks: the two BR-DEV-06 turns into a hold. CLOCK_DRIFT is signed in the
// readings and holds nothing, so it is not marked (A2 §3.1).
var Marked = map[string]bool{"ESTIMATED": true, "TAMPER_EVENT": true}

// Head is the payload of a Topic A message: what the operator signs, member for member (A2 §3.1).
type Head struct {
	OperatorID      string // the operator's entity code
	MeterID         string // the meter's display id
	Direction       string // EXPORT | IMPORT
	Kind            string // READ | REREAD
	Network         string // one of Networks
	IntervalMinutes int
	PeriodStart     time.Time // inclusive
	PeriodEnd       time.Time // exclusive
	RecordCount     int
	TotalWh         int64
	ReadingsHash    string // sha256:<hex> over A2 §3.1's readings document
	HourCount       int
	HoursRoot       string // A2 §2's Merkle root over the leaves
}

// Interval is one reading as the leaves read it: its start, its energy and the operator's declared flags.
type Interval struct {
	T     time.Time
	Wh    int64
	Flags []string
}

var hashForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func instant(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") + "Z" }

// secretForm is a batch secret's and an hour salt's one spelling: 32 bytes as 64 lower-case hexadecimal digits.
var secretForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CheckSecret refuses a batch secret that is not 32 bytes in its one spelling (A2 §3.1). The error states what is
// wrong and never the value: a near-valid secret is nearly the secret, and errors reach logs and refusal bodies.
func CheckSecret(secret string) error {
	if !secretForm.MatchString(secret) {
		return fmt.Errorf("batch_secret is not 64 lower-case hexadecimal digits (got %d characters)", len(secret))
	}
	return nil
}

// Batch names the batch an hour's salt belongs to (A2 §3.1): the head's meter, direction, kind, interval and
// span. Every member is in the head, so the door, the registry and the operator name the batch alike.
type Batch struct {
	MeterID, Direction, Kind string
	IntervalMinutes          int
	PeriodStart, PeriodEnd   time.Time
}

// saltInput is the derivation's message: `A|HOUR_SALT|{meter}|{direction}|{kind}|{interval}|{period_start}|{period_end}|{hour}`.
// It is unambiguous because no member can carry the separator: a meter id is upper-case letters, digits and hyphens,
// direction and kind are closed words, and each instant has one fixed-width form.
func saltInput(b Batch, hour time.Time) (string, error) {
	if !meterForm.MatchString(b.MeterID) || !oneOf(b.Direction, "EXPORT", "IMPORT") || !oneOf(b.Kind, KindRead, KindReread) ||
		b.IntervalMinutes <= 0 || b.IntervalMinutes > 60 {
		return "", fmt.Errorf("the batch a salt names is incomplete or malformed")
	}
	return strings.Join([]string{"A", "HOUR_SALT", b.MeterID, b.Direction, b.Kind, strconv.Itoa(b.IntervalMinutes),
		instant(b.PeriodStart), instant(b.PeriodEnd), instant(hour)}, "|"), nil
}

var meterForm = regexp.MustCompile(`^[A-Z0-9]+(-[A-Z0-9]+)*$`)

// HourSalt is the hour's secret inside its leaf (A2 §3.1): HMAC-SHA256 keyed by the batch secret's
// 32 bytes over saltInput — the meter, direction, kind, interval and span of the batch and the hour — rendered as 64
// lower-case hexadecimal digits. One hour's salt says nothing about another's, and naming the batch keeps two leaves
// anywhere from sharing a salt even if a secret were reused.
func HourSalt(secret string, b Batch, hour time.Time) (string, error) {
	if err := CheckSecret(secret); err != nil {
		return "", err
	}
	in, err := saltInput(b, hour)
	if err != nil {
		return "", err
	}
	key, err := hex.DecodeString(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(in))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// Leaf renders one hour's leaf: `{hour}|{wh}|{marks}|{salt}`, the hour in A2 §2's canonical instant form, the hour's
// energy, the marked positions ascending and comma-joined (empty when none), and the hour's salt. Without the salt a
// leaf is an hour and a small number, and a proof's sibling digest would give away the neighbouring hour's energy.
func Leaf(hour time.Time, wh int64, marks []int, salt string) string {
	parts := make([]string, len(marks))
	for i, m := range marks {
		parts[i] = strconv.Itoa(m)
	}
	return instant(hour) + "|" + strconv.FormatInt(wh, 10) + "|" + strings.Join(parts, ",") + "|" + salt
}

var leafForm = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:00:00Z)\|(0|[1-9]\d*)\|((?:0|[1-9]\d*)(?:,(?:0|[1-9]\d*))*)?\|([0-9a-f]{64})$`)

// ParseLeaf reads a leaf and refuses any spelling Leaf would not produce: a leaf is hashed as its bytes, so a second
// spelling of one meaning would be a second leaf. Its errors never quote the leaf, which carries its hour's salt.
func ParseLeaf(s string) (time.Time, int64, []int, string, error) {
	m := leafForm.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, 0, nil, "", fmt.Errorf("the leaf is not `{hour}|{wh}|{marks}|{salt}` in its canonical form (%d characters)", len(s))
	}
	hour, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		return time.Time{}, 0, nil, "", fmt.Errorf("the leaf's hour: %v", err)
	}
	wh, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || wh > canonical.MaxSafeInteger {
		return time.Time{}, 0, nil, "", fmt.Errorf("the leaf's energy is outside the canonical integer range")
	}
	var marks []int
	if m[3] != "" {
		for _, p := range strings.Split(m[3], ",") {
			n, err := strconv.Atoi(p)
			if err != nil || n >= 60 || (len(marks) > 0 && n <= marks[len(marks)-1]) {
				return time.Time{}, 0, nil, "", fmt.Errorf("the leaf's marks are not ascending, distinct positions inside the hour")
			}
			marks = append(marks, n)
		}
	}
	return hour, wh, marks, m[4], nil
}

// Leaves builds one leaf per hour the intervals touch, in hour order (A2 §3.1), each salted from the batch secret for
// the batch b names. The intervals are the batch's, in reading order, each on the grid of `intervalMinutes`. A position counts intervals from
// the hour's start, so a batch covering part of an hour marks positions a reader places without knowing where the batch
// began.
func Leaves(b Batch, ivs []Interval, secret string) ([]string, error) {
	if err := CheckSecret(secret); err != nil {
		return nil, err
	}
	intervalMinutes := b.IntervalMinutes
	leaf := func(hour time.Time, wh int64, marks []int) (string, error) {
		salt, err := HourSalt(secret, b, hour)
		return Leaf(hour, wh, marks, salt), err
	}
	if intervalMinutes <= 0 || 60%intervalMinutes != 0 {
		return nil, fmt.Errorf("interval_minutes %d does not divide the hour", intervalMinutes)
	}
	step := time.Duration(intervalMinutes) * time.Minute
	var out []string
	var hour time.Time
	var wh int64
	var marks []int
	open := false
	var prev time.Time
	for i, iv := range ivs {
		t := iv.T.UTC()
		if !t.Equal(t.Truncate(step)) || t.Sub(t.Truncate(time.Hour))%step != 0 {
			return nil, fmt.Errorf("the interval at %s is not on the %d-minute grid", instant(t), intervalMinutes)
		}
		if i > 0 && !t.After(prev) {
			return nil, fmt.Errorf("the interval at %s is not after the one before it", instant(t))
		}
		if iv.Wh < 0 || iv.Wh > canonical.MaxSafeInteger {
			return nil, fmt.Errorf("the interval at %s carries %d Wh", instant(t), iv.Wh)
		}
		prev = t
		h := t.Truncate(time.Hour)
		if open && !h.Equal(hour) {
			l, err := leaf(hour, wh, marks)
			if err != nil {
				return nil, err
			}
			out = append(out, l)
			wh, marks = 0, nil
		}
		hour, open = h, true
		wh += iv.Wh
		if wh > canonical.MaxSafeInteger {
			return nil, fmt.Errorf("the hour %s sums past the canonical integer range", instant(h))
		}
		for _, f := range iv.Flags {
			if Marked[f] {
				marks = append(marks, int(t.Sub(h)/step))
				break
			}
		}
	}
	if open {
		l, err := leaf(hour, wh, marks)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// Root is the head's `hours_root`: A2 §2's Merkle root over the leaves. The canonical instant leads every leaf, so the
// rule's ascending order is hour order.
func Root(leaves []string) string { return merkle.Root(leaves) }

func oneOf(v string, set ...string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

func (h Head) check() error {
	switch {
	case h.OperatorID == "" || h.MeterID == "":
		return fmt.Errorf("head: operator_id and meter_id are required")
	case !oneOf(h.Direction, "EXPORT", "IMPORT"):
		return fmt.Errorf("head: direction %q is not EXPORT or IMPORT", h.Direction)
	case !oneOf(h.Kind, KindRead, KindReread):
		return fmt.Errorf("head: kind %q is not READ or REREAD", h.Kind)
	case !oneOf(h.Network, Networks...):
		return fmt.Errorf("head: network %q is not one of %s", h.Network, strings.Join(Networks, ", "))
	case !hashForm.MatchString(h.ReadingsHash):
		return fmt.Errorf("head: readings_hash %q is not sha256:<lower-case hex>", h.ReadingsHash)
	case !hashForm.MatchString(h.HoursRoot):
		return fmt.Errorf("head: hours_root %q is not sha256:<lower-case hex>", h.HoursRoot)
	case h.PeriodStart.IsZero() || h.PeriodEnd.IsZero():
		return fmt.Errorf("head: the period is required")
	}
	for name, v := range map[string]int64{"interval_minutes": int64(h.IntervalMinutes), "record_count": int64(h.RecordCount),
		"total_wh": h.TotalWh, "hour_count": int64(h.HourCount)} {
		if v < 0 || v > canonical.MaxSafeInteger {
			return fmt.Errorf("head: %s %d is outside the canonical integer range", name, v)
		}
	}
	return nil
}

// Payload renders the head as the Topic A `payload` object, every integer a json.Number and every instant in A2 §2's
// canonical form, for canonical.Marshal.
func (h Head) Payload() (map[string]any, error) {
	if err := h.check(); err != nil {
		return nil, err
	}
	n := func(v int64) json.Number { return json.Number(strconv.FormatInt(v, 10)) }
	return map[string]any{
		"operator_id":      h.OperatorID,
		"meter_id":         h.MeterID,
		"direction":        h.Direction,
		"kind":             h.Kind,
		"network":          h.Network,
		"interval_minutes": n(int64(h.IntervalMinutes)),
		"period_start":     instant(h.PeriodStart),
		"period_end":       instant(h.PeriodEnd),
		"record_count":     n(int64(h.RecordCount)),
		"total_wh":         n(h.TotalWh),
		"readings_hash":    h.ReadingsHash,
		"hour_count":       n(int64(h.HourCount)),
		"hours_root":       h.HoursRoot,
	}, nil
}

var members = []string{"direction", "hour_count", "hours_root", "interval_minutes", "kind", "meter_id", "network",
	"operator_id", "period_end", "period_start", "readings_hash", "record_count", "total_wh"}

// Members is the head's member set, sorted.
func Members() []string { return append([]string(nil), members...) }

// Parse reads a Topic A payload as a head. Exactly the head's members, each of its type and form, or an error: a
// member outside the set is one no signature covers, and the old `canonical_payload_hash` is refused by name, so a
// reader built for the earlier payload fails to parse rather than verifying a signature over the bare readings hash.
func Parse(p map[string]any) (Head, error) {
	if _, old := p["canonical_payload_hash"]; old {
		return Head{}, fmt.Errorf("head: canonical_payload_hash is the earlier payload's member; the head carries readings_hash")
	}
	got := make([]string, 0, len(p))
	for k := range p {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(members, ",") {
		return Head{}, fmt.Errorf("head: members %v, not the head's %v", got, members)
	}
	str := func(k string) (string, error) {
		s, ok := p[k].(string)
		if !ok {
			return "", fmt.Errorf("head: %s is not a string", k)
		}
		return s, nil
	}
	num := func(k string) (int64, error) {
		switch v := p[k].(type) {
		case json.Number:
			if n, err := strconv.ParseInt(string(v), 10, 64); err == nil {
				return n, nil
			}
		case float64:
			if v == float64(int64(v)) {
				return int64(v), nil
			}
		}
		return 0, fmt.Errorf("head: %s is not an integer", k)
	}
	when := func(k string) (time.Time, error) {
		s, err := str(k)
		if err != nil {
			return time.Time{}, err
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil || instant(t) != s {
			return time.Time{}, fmt.Errorf("head: %s %q is not in the canonical instant form", k, s)
		}
		return t.UTC(), nil
	}
	var h Head
	var err error
	strs := map[string]*string{"operator_id": &h.OperatorID, "meter_id": &h.MeterID, "direction": &h.Direction,
		"kind": &h.Kind, "network": &h.Network, "readings_hash": &h.ReadingsHash, "hours_root": &h.HoursRoot}
	for k, dst := range strs {
		if *dst, err = str(k); err != nil {
			return Head{}, err
		}
	}
	var iv, rc, hc int64
	for k, dst := range map[string]*int64{"interval_minutes": &iv, "record_count": &rc, "hour_count": &hc, "total_wh": &h.TotalWh} {
		if *dst, err = num(k); err != nil {
			return Head{}, err
		}
	}
	h.IntervalMinutes, h.RecordCount, h.HourCount = int(iv), int(rc), int(hc)
	if h.PeriodStart, err = when("period_start"); err != nil {
		return Head{}, err
	}
	if h.PeriodEnd, err = when("period_end"); err != nil {
		return Head{}, err
	}
	return h, h.check()
}

// Digest is the message an operator's Ed25519 signs: SHA-256 over JCS({sv, topic, payload}), the 32 raw bytes — the one
// construction every topic uses (A2 §2).
func (h Head) Digest() ([]byte, error) {
	p, err := h.Payload()
	if err != nil {
		return nil, err
	}
	return canonical.SignedDigest(SV, Topic, p)
}

// Verify says whether sig is the key's Ed25519 over the head's signed document. A wrong-sized key or signature verifies
// nothing rather than panicking: both are attacker-reachable.
func Verify(h Head, pub ed25519.PublicKey, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	d, err := h.Digest()
	return err == nil && ed25519.Verify(pub, d, sig)
}
