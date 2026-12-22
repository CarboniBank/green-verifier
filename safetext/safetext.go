// Package safetext is the one sanitiser for text a verifier prints that a file it was handed could have written: a
// beneficiary's name, a standing sentence, a figure quoted into a verdict line. A crafted file must not be able to move
// the terminal's cursor, erase a line, start a new one, or reverse the order of what follows it, because any of those
// lets it forge a PASS line, hide a FAIL or reorder figures on the screen the reader trusts (A2 §10.1).
//
// Escape renders every control character (C0, DEL and C1 — ESC, CR and LF among them), the Unicode line and paragraph
// separators and every bidirectional formatting character (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069) as
// a visible escape, `\u` and four hex digits, and every byte that is not UTF-8 as `\x` and two. Nothing else changes:
// Arabic, Latin and every other script stays readable as written.
package safetext

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Unsafe reports whether r is a rune Escape renders as an escape.
func Unsafe(r rune) bool {
	switch {
	case unicode.IsControl(r): // C0, DEL, C1
		return true
	case r == 0x2028 || r == 0x2029: // line and paragraph separators
		return true
	case r == 0x061C || r == 0x200E || r == 0x200F: // ALM, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	}
	return false
}

// Escape returns s with every unsafe rune and every invalid byte rendered visibly.
func Escape(s string) string {
	if Clean(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02X`, s[i])
		case Unsafe(r):
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// Clean reports whether s holds valid UTF-8 and no unsafe rune: whether Escape would leave it as it is.
func Clean(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if Unsafe(r) {
			return false
		}
	}
	return true
}

// Escapef formats as fmt.Sprintf does and escapes the result: the one way a printer composes a sentence that quotes a
// value the file supplied.
func Escapef(format string, a ...any) string { return Escape(fmt.Sprintf(format, a...)) }
