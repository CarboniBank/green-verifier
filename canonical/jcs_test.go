package canonical

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustCanonical(t *testing.T, in string) string {
	t.Helper()
	v, err := Parse([]byte(in))
	if err != nil {
		t.Fatalf("parsing %s: %v", in, err)
	}
	b, err := Marshal(v)
	if err != nil {
		t.Fatalf("marshalling %s: %v", in, err)
	}
	return string(b)
}

// THE ORDER IS BY UTF-16 CODE UNIT, NOT BY BYTE — and the two disagree only above the BMP, which
// is why a bytewise sort passes every ASCII test and is still wrong.
//
// U+1F600 (an emoji) is the surrogate pair D83D DE00 in UTF-16, so it sorts BELOW U+E000 (a
// private-use character, one code unit E000). In UTF-8 it sorts above. A document carrying both
// keys canonicalizes differently under the two rules, and the hash mismatch would be blamed on
// anything but the sort.
func TestKeysSortByUTF16CodeUnitAndNotByByte(t *testing.T) {
	const emoji = "\U0001F600"
	const pua = ""
	if !lessUTF16(emoji, pua) {
		t.Error("U+1F600 must sort below U+E000 in UTF-16 order")
	}
	// The premise, asserted: Go's own bytewise order is the OPPOSITE, so a sort.Strings here
	// would be wrong in exactly this case and right everywhere a test is likely to look.
	if pua >= emoji {
		t.Error("premise failed: in Go's bytewise order U+E000 sorts below U+1F600")
	}
	got := mustCanonical(t, `{"`+pua+`":1,"`+emoji+`":2}`)
	want := `{"` + emoji + `":2,"` + pua + `":1}`
	if got != want {
		t.Fatalf("\n got %q\nwant %q — the sort is bytewise, not UTF-16", got, want)
	}
}

// THE INTEGER RANGE IS I-JSON'S (RFC 7493 §2.2): |n| <= 2^53 − 1, the range in which every integer has
// exactly one IEEE-754 double. Inside it Carboni's verbatim integer and RFC 8785's ECMAScript form are the
// same bytes; outside it they differ, so an integer there is REFUSED — never emitted verbatim (a stock
// RFC 8785 verifier would hash other bytes) and never rounded through float64 (the wrong value would be
// hash-bound). Tested at both edges, in both signs, and in every spelling that names an integer.
func TestIntegersAreBoundedAtTheIJSONRange(t *testing.T) {
	for _, in := range []string{
		`9007199254740991`,  // 2^53 − 1
		`-9007199254740991`, // −(2^53 − 1)
		`9007199254740991.0`,
		`0`, `1`, `-1`,
	} {
		want := strings.TrimSuffix(in, ".0")
		if got := mustCanonical(t, `{"n":`+in+`}`); got != `{"n":`+want+`}` {
			t.Errorf("%s canonicalized to %s, want {\"n\":%s}", in, got, want)
		}
	}
	for _, in := range []string{
		`9007199254740992`,      // 2^53: the first integer two doubles' worth of spellings share
		`-9007199254740992`,     // −2^53
		`9007199254740993`,      // 2^53 + 1: not a double at all
		`9223372036854775807`,   // int64's maximum
		`-9223372036854775808`,  // int64's minimum, whose magnitude int64 cannot hold
		`100000000000000000001`, // past int64: would round through float64
		`9007199254740992.0`,    // 2^53 spelled as a fraction
		`9.007199254740992e15`,  // 2^53 spelled with an exponent
		`1e21`, `1E30`, `-1e300`,
	} {
		v, err := Parse([]byte(`{"n":` + in + `}`))
		if err != nil {
			t.Fatalf("parse %s: %v", in, err)
		}
		if b, err := Marshal(v); err == nil {
			t.Errorf("%s canonicalized to %s; an integer outside ±(2^53 − 1) must be refused", in, b)
		}
	}
}

// A caller that decoded without UseNumber is REFUSED rather than served, because the bytes would
// then depend on how the value was decoded.
func TestAFloat64InTheTreeIsRefused(t *testing.T) {
	var v any
	if err := json.Unmarshal([]byte(`{"n":1}`), &v); err != nil {
		t.Fatal(err)
	}
	if _, err := Marshal(v); err == nil {
		t.Fatal("a float64 tree was canonicalized; its bytes depend on the decoder")
	}
}

// encoding/json escapes <, > and & by default and JCS does not. A document canonicalized through
// json.Marshal hashes differently from a conforming implementation's — the exact interoperability
// failure a canonical form exists to prevent.
func TestHTMLCharactersAreNotEscaped(t *testing.T) {
	got := mustCanonical(t, `{"k":"<a>&</a>"}`)
	// The ESCAPED forms must be absent — the literal characters are exactly what JCS emits.
	if strings.Contains(got, `\u003c`) || strings.Contains(got, `\u0026`) {
		t.Fatalf("HTML escaping leaked into the canonical form: %s", got)
	}
	if got != `{"k":"<a>&</a>"}` {
		t.Fatalf("got %s", got)
	}
	// The premise: encoding/json DOES escape them, so this is a real divergence and not a
	// property Go would have given us anyway.
	b, err := json.Marshal("<&>")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `<`) {
		t.Skip("encoding/json no longer HTML-escapes by default; the trap is gone")
	}
}

func TestOnlyTheJCSEscapesAreEmitted(t *testing.T) {
	in := map[string]any{"k": "\x08\t\n\x0c\r\"\\\x01"}
	b, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	// U+0001 is in the input deliberately: a control below 0x20 with no short escape takes
	// the lower-case uXXXX form, and JCS admits no escape beyond these.
	want := `{"k":"\b\t\n\f\r\"\\\u0001"}`
	if string(b) != want {
		t.Fatalf("\n got %s\nwant %s", b, want)
	}
}

func TestNumbersTakeECMAScriptForm(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`0`, `0`},
		{`-0`, `0`},
		{`1.0`, `1`},
		{`1e2`, `100`},
		{`1e-7`, `1e-7`},
		{`0.000001`, `0.000001`},
		{`1e-6`, `0.000001`},
		{`-1.5e-9`, `-1.5e-9`},
		{`4.50`, `4.5`},
		{`2e-3`, `0.002`},
	} {
		if got := mustCanonical(t, `{"n":`+c.in+`}`); got != `{"n":`+c.want+`}` {
			t.Errorf("%s canonicalized to %s, want {\"n\":%s}", c.in, got, c.want)
		}
	}
}

// JCS does NOT reorder arrays — an array's order is part of the value.
func TestArraysAreNotReordered(t *testing.T) {
	if got := mustCanonical(t, `{"a":[3,1,2]}`); got != `{"a":[3,1,2]}` {
		t.Fatalf("the array was reordered: %s", got)
	}
}

func TestNestedObjectsAreOrderedAtEveryDepth(t *testing.T) {
	got := mustCanonical(t, `{"b":{"z":1,"a":{"y":2,"b":3}},"a":0}`)
	want := `{"a":0,"b":{"a":{"b":3,"y":2},"z":1}}`
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func TestLiteralsAndWhitespaceAreNormalised(t *testing.T) {
	got := mustCanonical(t, "{\n  \"l\" : [ null , true , false ]\n}")
	if got != `{"l":[null,true,false]}` {
		t.Fatalf("got %s", got)
	}
}

func TestInvalidUTF8IsRefused(t *testing.T) {
	if _, err := Marshal(map[string]any{"k": string([]byte{0xff, 0xfe})}); err == nil {
		t.Fatal("invalid UTF-8 was canonicalized; the bytes would depend on the substitution")
	}
}

func TestTrailingContentIsRefused(t *testing.T) {
	if _, err := Parse([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("two documents parsed as one")
	}
}

// The same value canonicalizes to the same bytes whatever order it arrived in — which is the
// whole claim, stated once directly rather than only implied by the cases above.
func TestCanonicalisationIsIndependentOfInputOrder(t *testing.T) {
	a := mustCanonical(t, `{"z":1,"a":{"n":2,"m":3},"k":[1,2]}`)
	b := mustCanonical(t, `{"k":[1,2],"a":{"m":3,"n":2},"z":1}`)
	if a != b {
		t.Fatalf("two renderings of one value differ:\n %s\n %s", a, b)
	}
}

// A2 §2: the pre-image is "type-pinned (… Unicode NFC) and JCS-normalized as the final step".
// JCS does not touch the inside of a string, so the same text in two Unicode compositions is
// two pre-images — and two record_hashes — unless the canonicalizer normalises first.
func TestStringsAreNFCNormalisedBeforeCanonicalization(t *testing.T) {
	composed := "Benban étude"    // U+00E9
	decomposed := "Benban étude" // U+0065 U+0301
	if composed == decomposed {
		t.Fatal("fixture: the two spellings are already identical")
	}
	a, err := Marshal(map[string]any{"device_name": composed})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(map[string]any{"device_name": decomposed})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("one text, two canonical forms:\n %s\n %s", a, b)
	}
	// ...and the form kept is NFC (composed), not NFD.
	if !strings.Contains(string(a), "é") {
		t.Fatalf("the canonical form is not NFC: %s", a)
	}
}

// Keys are normalised BEFORE the sort — the sort is over UTF-16 units of the key as written, and
// two equivalent spellings sort differently. Two raw keys that collapse to one are a duplicate
// member (RFC 8785 §3.1), refused rather than silently doubled.
func TestObjectKeysAreNFCNormalisedAndDuplicatesRefused(t *testing.T) {
	a, err := Marshal(map[string]any{"café": "x", "z": "y"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(map[string]any{"café": "x", "z": "y"})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("one key, two canonical forms:\n %s\n %s", a, b)
	}
	if _, err := Marshal(map[string]any{"café": "x", "café": "y"}); err == nil {
		t.Fatal("two keys that normalise to one member were accepted")
	}
}
