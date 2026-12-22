// Package stmt is the Cancellation Statement's verification primitives (A3 §6.1, A2 §3.3): the hash rule, the
// three members outside the hashed bytes, the issuer signature's check, and the Topic C payload's member set and
// construction — the echo a verifier rebuilds from the document and compares with the anchored payload. The
// registry's writer builds its anchor through PayloadOf after its own bound checks, so the
// echo a third party recomputes and the payload the registry published are one construction (A2 §10.1).
package stmt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
)

// Excluded are the three members OUTSIDE the hashed bytes (A3 §6.1): `statement_hash` cannot commit to itself,
// `issuer_sig` is over the hash, and `hcs_anchor` is assigned by consensus after the document is signed.
var Excluded = []string{"statement_hash", "issuer_sig", "hcs_anchor"}

// MatchPct is A3 §3.2's `100 × num / den` as the DECIMAL(5,2) the column stores — two decimals, rounded half away
// from zero — rendered as the fixed-scale string the document carries, "" where it is undefined. Exact over every integer
// the totals can hold (A2 §2's ±(2^53 − 1)). The registry's statement builder and the open verifier's S4 share it.
func MatchPct(num, den int64) string {
	if den <= 0 || num < 0 {
		return ""
	}
	n := new(big.Int).Mul(big.NewInt(num), big.NewInt(10000)) // hundredths of a percent, before rounding
	twice := new(big.Int).Mul(n, big.NewInt(2))
	twice.Add(twice, big.NewInt(den))
	q := new(big.Int).Quo(twice, new(big.Int).Mul(big.NewInt(den), big.NewInt(2)))
	s := q.String()
	for len(s) < 3 {
		s = "0" + s
	}
	return s[:len(s)-2] + "." + s[len(s)-2:]
}

// Temporal is the one value of `matching_framework.temporal` (A1 `chk_stmt_framework_shape`).
const Temporal = "hourly"

var hashForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ErrDocument is a statement document that does not parse or does not hold together.
var ErrDocument = errors.New("statement document")

// Hash is `statement_hash`: `sha256:<lower hex>` over the hashed bytes.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// HashedOf is A3 §6.1's verification step one: drop exactly the three excluded members and canonicalize. A
// verifier hashes what this returns and compares it with the document's `statement_hash`.
func HashedOf(served []byte) ([]byte, error) {
	v, err := canonical.Parse(served)
	if err != nil {
		return nil, fmt.Errorf("%w: the document does not parse: %v", ErrDocument, err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: the document is not an object", ErrDocument)
	}
	for _, k := range Excluded {
		delete(doc, k)
	}
	return canonical.Marshal(doc)
}

// Digest is the 32 raw bytes a `sha256:<64 lower hex>` rendering names — what every signature over a hash is
// taken over, never the rendering (A2 §2).
func Digest(h string) ([]byte, error) {
	if !hashForm.MatchString(h) {
		return nil, fmt.Errorf("%q is not sha256:<64 lower-case hex>", h)
	}
	return hex.DecodeString(strings.TrimPrefix(h, "sha256:"))
}

// VerifyIssuer checks `issuer_sig` over `statement_hash` under pub: the issuer key's Ed25519 over the hash's 32
// raw bytes, rendered `ed25519:` + padded base64 (A3 §6.1).
func VerifyIssuer(pub ed25519.PublicKey, statementHash, sig string) bool {
	raw, err := Digest(statementHash)
	if err != nil || !strings.HasPrefix(sig, "ed25519:") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, "ed25519:"))
	return err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, raw, b)
}

// Anchor is what a statement's Topic C message carries (A2 §3.3) — join keys, the matching key, the claim's scope
// and the statement hash; `beneficiary_name`, `matching_framework.attributes` and `issuer_signature` are bound by
// `statement_hash` and deliberately not echoed.
type Anchor struct {
	StatementID           string
	ConsumerAccount       string // the consumer's entity_code (A2 §3.4's naming rule)
	PeriodStart           time.Time
	PeriodEnd             time.Time // exclusive
	TotalConsumptionWh    int64
	TotalCancelledWh      int64
	MatchPct              string
	Geographic            string
	GeographicGranularity string
	Purpose               string
	ClaimScope            string
	BatchCount            int64
	RangeCount            int64
	StatementHash         string
}

// Instant renders t in A2 §2's canonical instant form — `YYYY-MM-DDTHH:MM:SSZ`, second precision, UTC, literal Z,
// truncated toward negative infinity.
func Instant(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") + "Z" }

func integer(v int64) json.Number { return json.Number(strconv.FormatInt(v, 10)) }

// PayloadOf is the Topic C payload's construction (A2 §3.3): the member set and each member's rendering, and
// nothing else. The registry's writer bounds every member before it calls this; a verifier calls it on the
// members it read from the document and compares the result, canonically, with the anchored payload.
func PayloadOf(a Anchor) map[string]any {
	return map[string]any{
		"statement_id":           a.StatementID,
		"consumer_account":       a.ConsumerAccount,
		"reporting_period_start": Instant(a.PeriodStart),
		"reporting_period_end":   Instant(a.PeriodEnd),
		"total_consumption_wh":   integer(a.TotalConsumptionWh),
		"total_cancelled_wh":     integer(a.TotalCancelledWh),
		"match_pct":              a.MatchPct,
		"matching_framework": map[string]any{
			"temporal":               Temporal,
			"geographic":             a.Geographic,
			"geographic_granularity": a.GeographicGranularity,
		},
		"cancellation_purpose": a.Purpose,
		"claim_scope":          a.ClaimScope,
		"batch_count":          integer(a.BatchCount),
		"range_count":          integer(a.RangeCount),
		"statement_hash":       a.StatementHash,
	}
}

// AnchorOf reads the echoed members from a parsed statement document: the counts are derived — the distinct
// batches and the ranges `cancelled_serials` cites — and `ok` is false when the ranges are not an array. An
// instant that does not parse reads as the zero time, which echoes nothing.
func AnchorOf(d map[string]any, statementHash string) (Anchor, bool) {
	at := func(k string) time.Time {
		t, err := time.Parse(time.RFC3339, Str(d, k))
		if err != nil {
			return time.Time{}
		}
		return t.UTC()
	}
	fw := Obj(d, "matching_framework")
	ranges, ok := d["cancelled_serials"].([]any)
	if !ok {
		return Anchor{}, false
	}
	batches := map[string]bool{}
	for _, r := range ranges {
		if m, ok := r.(map[string]any); ok {
			batches[Str(m, "gc_id")] = true
		}
	}
	tc, tcOK := Int(d, "total_consumption_wh")
	tx, txOK := Int(d, "total_cancelled_wh")
	if !tcOK || !txOK {
		return Anchor{}, false // a statement states both totals as integers (A3 §6.1); none is read as zero
	}
	return Anchor{StatementID: Str(d, "statement_id"), ConsumerAccount: Str(d, "consumer_account_id"),
		PeriodStart: at("reporting_period_start"), PeriodEnd: at("reporting_period_end"),
		TotalConsumptionWh: tc, TotalCancelledWh: tx,
		MatchPct: Str(d, "match_pct"), Geographic: Str(fw, "geographic"), GeographicGranularity: Str(fw, "geographic_granularity"),
		Purpose: Str(d, "cancellation_purpose"), ClaimScope: Str(d, "claim_scope"),
		BatchCount: int64(len(batches)), RangeCount: int64(len(ranges)), StatementHash: statementHash}, true
}

// Str reads a string member; absent or mistyped reads as "".
func Str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

// Obj reads a nested object member; absent or mistyped reads as nil, whose members read as absent.
func Obj(m map[string]any, k string) map[string]any {
	if v, ok := m[k].(map[string]any); ok {
		return v
	}
	return nil
}

// Int reads an integer member from a document parsed either by encoding/json (float64) or by canonical.Parse
// (json.Number); a fraction or a mistyped member is not an integer.
func Int(m map[string]any, k string) (int64, bool) {
	switch v := m[k].(type) {
	case float64:
		if v != float64(int64(v)) {
			return 0, false
		}
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}
