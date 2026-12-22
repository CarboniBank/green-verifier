// Package whsum is the one way a verifier adds energy (A2 §10, §10.1): every Wh sum a verdict compares goes through it,
// so no sum wraps. A verifier must never wrap: a total that overflows int64 turns negative and then passes "issued ≤
// measured" or "claimed ≤ supplied". Each function answers false where the arithmetic would leave int64 or an operand
// is negative — no Wh figure is — and its caller FAILs the line.
package whsum

import "math"

// Add is a + b, false on a negative operand or a sum past math.MaxInt64.
func Add(a, b int64) (int64, bool) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, false
	}
	return a + b, true
}

// Sum is the sum of xs by Add, false at the first that fails.
func Sum(xs ...int64) (int64, bool) {
	var s int64
	for _, x := range xs {
		var ok bool
		if s, ok = Add(s, x); !ok {
			return 0, false
		}
	}
	return s, true
}

// Span is the size of the serial range [lo, hi], hi − lo + 1, false unless 1 ≤ lo ≤ hi and the size fits.
func Span(lo, hi int64) (int64, bool) {
	if lo < 1 || hi < lo || hi == math.MaxInt64 {
		return 0, false
	}
	return hi - lo + 1, true
}

// Over is max(a − b, 0) for two Wh figures, false on a negative operand.
func Over(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	return max(a-b, 0), true
}
