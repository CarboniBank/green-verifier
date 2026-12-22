// Package canonical implements RFC 8785 (JCS) — the one rule this design uses to turn a value
// into the exact bytes that get signed, hashed and anchored.
//
// IT IS A LEAF, AND IT MUST STAY ONE. Every hash-bound artefact in the registry resolves through
// these bytes, so the package that decides them must not be able to reach a row or a response: a
// canonicalizer that could read the database could produce different bytes for the same value.
//
// WHY A GENERAL CANONICALIZER EXISTS ALONGSIDE `measure`'s CLOSED-SHAPE EMITTER. That emitter
// writes A2 §3.1's fixed shape directly, and says why: "the shape is closed, so a general
// canonicalizer would add reachable code paths this payload can never take." It also says what to
// do when a second JCS document is built — "the common parts belong in one place rather than two."
// This is that second document, and it is NOT closed: `audit_log.detail` is `JSONB`, an arbitrary
// value tree, so the closed-shape technique cannot express it. The two live side by side and a
// test cross-checks them on the same document, because two implementations of one rule that are
// never compared are two rules.
package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Marshal returns the JCS bytes of v.
//
// v is the result of `json.Unmarshal` into `any` WITH `UseNumber` — see Parse. Passing a Go struct
// would work by accident and is not supported: JCS is defined over a JSON value, and a struct
// carries field order and tag decisions that are not part of one.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Parse decodes JSON into the value tree Marshal expects.
//
// `UseNumber` IS THE WHOLE POINT. Without it `encoding/json` decodes every number into `float64`,
// which silently loses precision above 2^53 and reformats — so a document round-tripped through
// the default decoder can canonicalize to different bytes than the one that arrived. With the
// literal kept, writeNumber sees what was written: an integer past ±(2^53 − 1) is refused by name
// (A2 §2) instead of arriving pre-rounded, where nothing could tell it from the value it became.
func Parse(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}
	if d.More() {
		return nil, fmt.Errorf("trailing content after the JSON value")
	}
	return v, nil
}

func write(b *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		return writeString(b, t)
	case json.Number:
		return writeNumber(b, t)
	case float64:
		// Reachable only if a caller decoded without UseNumber. Refused rather than formatted:
		// accepting it would produce bytes that depend on how the value was decoded, which is the
		// one thing a canonical form may not do.
		return fmt.Errorf("float64 in the value tree: decode with canonical.Parse (UseNumber), not encoding/json's default")
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		return writeObject(b, t)
	default:
		return fmt.Errorf("%T is not a JSON value", v)
	}
	return nil
}

// writeObject emits members in JCS order.
//
// THE ORDER IS BY UTF-16 CODE UNIT, NOT BY BYTE, and the difference is real rather than
// theoretical. Go compares strings bytewise, i.e. by UTF-8; RFC 8785 §3.2.3 sorts by the UTF-16
// code units of the key. The two agree for every code point in the BMP and DISAGREE above it —
// a supplementary-plane character (U+10000 and up) is one high surrogate 0xD800–0xDBFF in UTF-16,
// which sorts BELOW U+E000–U+FFFF, while in UTF-8 it sorts above. An emoji key beside a
// private-use key is enough to order two documents differently, and the resulting hash mismatch
// would be attributed to anything but the sort.
func writeObject(b *bytes.Buffer, raw map[string]any) error {
	// Keys are NFC-normalised BEFORE the sort, because the sort is over UTF-16 code units of the
	// key as written, and two canonically-equivalent spellings sort differently. Two raw keys
	// that collapse to one normalised key are a document with a duplicate member, which
	// RFC 8785 §3.1 makes an error, not a last-write-wins.
	m := make(map[string]any, len(raw))
	for k, v := range raw {
		nk := norm.NFC.String(k)
		if _, dup := m[nk]; dup {
			return fmt.Errorf("canonical: duplicate object member %q after NFC normalisation", nk)
		}
		m[nk] = v
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })

	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		if err := writeString(b, k); err != nil {
			return err
		}
		b.WriteByte(':')
		if err := write(b, m[k]); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// MaxSafeInteger is the largest integer magnitude canonicalization admits: 2^53 − 1, I-JSON's
// interoperable range (RFC 7493 §2.2). Every integer in ±MaxSafeInteger has exactly one IEEE-754 double,
// so its verbatim digits and RFC 8785's ECMAScript form are the same bytes (A2 §2).
const MaxSafeInteger int64 = 1<<53 - 1

// writeNumber emits ECMAScript `Number.prototype.toString` form (RFC 8785 §3.2.2.3).
//
// AN INTEGER IS EMITTED VERBATIM, AND ONLY INSIDE ±(2^53 − 1). Inside that range the verbatim digits
// are exactly what RFC 8785's double form produces, so the bytes are stock JCS and a third-party
// verifier reproduces them. Outside it the two forms part — RFC 8785 rounds 2^53 + 1 to 2^53, verbatim
// keeps it — so either answer is a Carboni variant a stock verifier hashes differently. Such an
// integer is REFUSED (A2 §2): a value that large is carried as a string, as ADR-009 already requires
// of an anchored projection's decimals. The bound applies to the VALUE, in any spelling — `1e21`,
// `9007199254740992.0` — because under RFC 8785's number model every double at or past 2^53 is an
// integer, and the refusal must not depend on how the literal was written.
func writeNumber(b *bytes.Buffer, n json.Number) error {
	if i, err := n.Int64(); err == nil {
		if i > MaxSafeInteger || i < -MaxSafeInteger {
			return fmt.Errorf("integer %s is outside ±(2^53 − 1), the I-JSON range JCS reproduces exactly", n.String())
		}
		b.WriteString(strconv.FormatInt(i, 10))
		return nil
	}
	f, err := n.Float64()
	if err != nil {
		// A number too large for both — an arbitrary-precision literal. Refused rather than
		// truncated: JCS has no representation for it that survives a round trip, and silently
		// narrowing it would bind a different value than the one submitted.
		return fmt.Errorf("number %s is outside the representable range", n.String())
	}
	if math.Abs(f) > float64(MaxSafeInteger) {
		// Past 2^53 − 1 every double is an integer, and one past int64 has already been rounded by
		// Float64 — `100000000000000000001` arrives here as 1e20. Refused, never emitted.
		return fmt.Errorf("number %s is outside ±(2^53 − 1), the I-JSON range JCS reproduces exactly", n.String())
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("NaN and Infinity are not JSON numbers")
	}
	if f == 0 {
		// JCS emits "0" for both zeroes; -0 must not survive as "-0".
		b.WriteString("0")
		return nil
	}
	// 'e' with the shortest round-trip precision, then reshaped into ECMAScript form.
	b.WriteString(ecmaScriptNumber(f))
	return nil
}

// ecmaScriptNumber renders a float in ECMAScript's `ToString(Number)` form.
//
// Go's %g and ECMAScript agree on the DIGITS (both use the shortest representation that round
// trips) and disagree on the EXPONENT: Go writes `1e+21`, ECMAScript writes `1e+21` too, but Go
// writes `1e-07` where ECMAScript writes `1e-7`, and Go switches to exponent form earlier. The
// rule below is ECMAScript's, not Go's.
func ecmaScriptNumber(f float64) string {
	abs := math.Abs(f)
	// ECMAScript uses fixed notation for 1e-6 <= |x| < 1e21.
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Go: "1.5e+21" / "1e-07". ECMAScript: "1.5e+21" / "1e-7" — strip the exponent's leading zeros.
	for i := 0; i < len(s); i++ {
		if s[i] == 'e' {
			mant, exp := s[:i], s[i+1:]
			sign := ""
			if len(exp) > 0 && (exp[0] == '+' || exp[0] == '-') {
				sign, exp = string(exp[0]), exp[1:]
			}
			for len(exp) > 1 && exp[0] == '0' {
				exp = exp[1:]
			}
			return mant + "e" + sign + exp
		}
	}
	return s
}

// writeString emits a JSON string with JCS's escaping (RFC 8785 §3.2.2.2).
//
// THE ESCAPE SET IS EXACTLY THE ONE JCS NAMES, and `encoding/json` does not produce it: that
// package escapes `<`, `>` and `&` as < etc. unless HTML escaping is disabled, and emits
// U+2028/U+2029 escaped as well. Both are valid JSON and NEITHER is JCS — a document canonicalized
// through `json.Marshal` hashes differently from one canonicalized by a conforming implementation,
// which is exactly the interoperability failure a canonical form exists to prevent.
// writeString emits one JSON string, NFC-NORMALISED FIRST.
//
// A2 §2 pins the pre-image as "type-pinned (… Unicode NFC) and JCS-normalized (RFC 8785) as the
// final step". JCS canonicalizes STRUCTURE — key order, number form, escaping — and does not
// touch the inside of a string, so "é" as U+00E9 and as U+0065 U+0301 are one text and two
// pre-images with two record_hashes. The first non-ASCII value to reach an anchored projection is
// a device_name, and it will arrive from a form field whose composition is whatever the client's
// keyboard produced. Normalising here, inside the canonicalizer, is what makes the rule hold for
// every caller rather than for the ones that remembered.
func writeString(b *bytes.Buffer, raw string) error {
	s := norm.NFC.String(raw)
	if !utf8.ValidString(s) {
		// Invalid UTF-8 has no canonical form: Go would substitute U+FFFD and the bytes would
		// then depend on the substitution rather than on the value.
		return fmt.Errorf("string is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				// The ONLY other escapes JCS admits, lower-case hex.
				fmt.Fprintf(b, `\u%04x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return nil
}

// Hash is `sha256:<lowercase hex>` over the JCS form of a JSON document.
//
// ONE IMPLEMENTATION, because two would be two answers. The registry hashes canonical JSON in more
// than one place — a scheme rule set (`policy_versions.params_hash`) and a held admin act
// (`admin_approvals.payload_hash`) — and both must hash the CANONICAL form rather than the bytes
// that arrived, or the hash identifies a rendering rather than a document. A second copy of that
// reasoning is a second place it can be got wrong.
func Hash(doc []byte) (string, error) {
	v, err := Parse(doc)
	if err != nil {
		return "", err
	}
	b, err := Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
